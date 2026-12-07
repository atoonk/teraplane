// memstack-middlebox: a minimal NFV middle-box on the memstack SDK, service-
// chained by routing. The daemon steers a service prefix at the NF; the NF
// filters and rewrites at level 1 (raw frames, batched) and re-emits into the
// graph, which routes the result onward. The embedded netstack answers ARP the
// whole time, so the daemon resolves the NF like any neighbor and the NF
// resolves its gateway; no static config anywhere.
//
//	gen (m0) --> teraplane --route 198.51.100.0/24 via NF--> NF (m1)
//	                 <-- rewritten dst 10.244.2.2 ------
//	                 --> routed to sink (m2)
//
// The function itself: drop UDP to a blocked port (a scrubber rule), DNAT the
// VIP to the real backend (dst IP rewrite + RFC 1624 incremental IP checksum
// update), forward everything else untouched to the stack (ARP, ICMP).
//
//	memstack-middlebox -socket /run/m1.sock -addr 10.244.1.2/24 -gw 10.244.1.1 \
//	    -vip 198.51.100.10 -backend 10.244.2.2 -block 6666
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/internal/memstack"
)

const (
	maxBatch = 256
	maxFrame = 2048
)

type nf struct {
	vip, backend [4]byte
	block        uint16
	gwMAC, myMAC net.HardwareAddr
	ready        atomic.Bool // gwMAC resolved; until then VIP frames are dropped

	// per-burst re-emit batch (RawTap fills, RawFlush sends)
	batch [maxBatch][maxFrame]byte
	blen  [maxBatch]int
	nbat  int
	send  func(count int, fill func(i int, buf []byte) int) int

	matched, dropped, fwd atomic.Uint64
}

// tap is the packet function: called for every received frame, before the
// netstack. Return true = consumed here.
func (x *nf) tap(f []byte) bool {
	// IPv4 + dst == VIP? Everything else (ARP, ND, ICMP to our addr) goes to
	// the embedded stack.
	if len(f) < 42 || f[12] != 0x08 || f[13] != 0x00 || [4]byte(f[30:34]) != x.vip {
		return false
	}
	x.matched.Add(1)
	if !x.ready.Load() { // gateway MAC not yet resolved (startup): can't re-emit
		x.dropped.Add(1)
		return true
	}
	if f[23] == 17 && binary.BigEndian.Uint16(f[36:38]) == x.block {
		x.dropped.Add(1) // scrubber rule: swallow
		return true
	}
	if x.nbat == maxBatch { // burst larger than our batch: emit what we have
		x.flush()
	}
	b := x.batch[x.nbat][:len(f)]
	copy(b, f)
	// DNAT: dst IP VIP -> backend, IP checksum updated incrementally (RFC 1624
	// eqn 3, per 16-bit word: HC' = ~(~HC + ~m + m')).
	csum := binary.BigEndian.Uint16(b[24:26])
	for w := 0; w < 2; w++ {
		old := binary.BigEndian.Uint16(b[30+2*w : 32+2*w])
		new_ := binary.BigEndian.Uint16(x.backend[2*w : 2*w+2])
		s := uint32(^csum) + uint32(^old&0xffff) + uint32(new_)
		for s>>16 != 0 {
			s = s&0xffff + s>>16
		}
		csum = ^uint16(s)
	}
	copy(b[30:34], x.backend[:])
	binary.BigEndian.PutUint16(b[24:26], csum)
	// UDP checksum: covered by the pseudo-header; loadgen sends csum=0 (not
	// computed). If a real one is present, fix it the same incremental way.
	if f[23] == 17 && binary.BigEndian.Uint16(b[40:42]) != 0 {
		uc := binary.BigEndian.Uint16(b[40:42])
		for w := 0; w < 2; w++ {
			old := binary.BigEndian.Uint16(f[30+2*w : 32+2*w])
			new_ := binary.BigEndian.Uint16(x.backend[2*w : 2*w+2])
			s := uint32(^uc) + uint32(^old&0xffff) + uint32(new_)
			for s>>16 != 0 {
				s = s&0xffff + s>>16
			}
			uc = ^uint16(s)
		}
		binary.BigEndian.PutUint16(b[40:42], uc)
	}
	// re-emit toward the gateway: the graph routes it to the backend
	copy(b[0:6], x.gwMAC)
	copy(b[6:12], x.myMAC)
	x.blen[x.nbat] = len(b)
	x.nbat++
	return true
}

// flush emits the accumulated batch. A transiently full TX ring (the daemon is
// mid-burst elsewhere) is BACKPRESSURE, not loss: retry with a yield until it
// drains. Stalling here stalls our own RX in turn, which is exactly the right
// propagation. Only a peer that stays wedged (daemon gone) drops the batch.
func (x *nf) flush() {
	if x.nbat == 0 {
		return
	}
	n, want, spins := 0, x.nbat, 0
	for n < want {
		got := x.send(want-n, func(i int, buf []byte) int {
			return copy(buf, x.batch[n+i][:x.blen[n+i]])
		})
		if got <= 0 {
			spins++
			if spins > 1<<20 { // ~seconds of yielding: peer is dead, not busy
				break
			}
			runtime.Gosched()
			continue
		}
		spins = 0
		n += got
	}
	x.fwd.Add(uint64(n))
	x.nbat = 0
}

func main() {
	socket := flag.String("socket", "", "memif master socket path")
	id := flag.Uint("id", 0, "memif interface id")
	addrS := flag.String("addr", "", "NF address, e.g. 10.244.1.2/24")
	gwS := flag.String("gw", "", "gateway (the daemon's interface address)")
	vipS := flag.String("vip", "", "service VIP this NF terminates (routed here by the daemon)")
	backendS := flag.String("backend", "", "real backend the VIP DNATs to")
	block := flag.Int("block", 6666, "UDP dst port to drop (scrubber rule)")
	flag.Parse()

	addr, err := netip.ParsePrefix(*addrS)
	must(err, "-addr")
	gw, err := netip.ParseAddr(*gwS)
	must(err, "-gw")
	vip, err := netip.ParseAddr(*vipS)
	must(err, "-vip")
	backend, err := netip.ParseAddr(*backendS)
	must(err, "-backend")

	x := &nf{vip: vip.As4(), backend: backend.As4(), block: uint16(*block)}
	n, err := memstack.Attach(memstack.Config{
		Socket: *socket, ID: uint32(*id), Addr: addr, Gateway: gw,
		BusyPoll: true, RawTap: x.tap, RawFlush: x.flush,
	})
	must(err, "attach")
	defer n.Close()
	x.send = n.SendFrames
	x.myMAC = n.MAC()
	x.gwMAC, err = n.ResolveLinkAddr(gw, 3*time.Second)
	must(err, "resolve gateway")
	x.ready.Store(true)
	fmt.Fprintf(os.Stderr, "NF up: %s  vip=%s -> backend=%s  block=%d  gw=%s(%s)\n",
		addr, vip, backend, *block, gw, x.gwMAC)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	tick := time.NewTicker(time.Second)
	var lastF uint64
	for {
		select {
		case <-tick.C:
			f := x.fwd.Load()
			fmt.Printf("NF matched=%d forwarded=%d dropped=%d  (%.3f Mpps)\n",
				x.matched.Load(), f, x.dropped.Load(), float64(f-lastF)/1e6)
			lastF = f
		case <-sig:
			fmt.Printf("NF total: matched=%d forwarded=%d dropped=%d\n", x.matched.Load(), x.fwd.Load(), x.dropped.Load())
			return
		}
	}
}

func must(err error, what string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s: %v\n", what, err)
		os.Exit(1)
	}
}
