package main

// One worker with several memif and vhost-user ports, and traffic whose exit
// changes with nearly every packet. What each peer gets has to be complete, in
// the order it was sent in, and unchanged, also while another peer goes away
// and comes back.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

const (
	mixUDPHead = 14 + 20 + 8
	mixTCPHead = 14 + 20 + 20
	mixMSS     = 1448
)

// mixPayload is what the payloads are cut from: its offset depends on the
// packet, so that no packet can pass for another one.
var mixPayload = func() []byte {
	b := make([]byte, 1<<17)
	rand.New(rand.NewSource(7)).Read(b[:1<<16])
	copy(b[1<<16:], b) // a stream repeats it
	return b
}()

type mixPort struct {
	name  string
	vhost bool
	sock  string
	mac   [6]byte // of the router
	peer  [6]byte
	m     *memif.Peer
	f     *vhostuser.Frontend
}

type mixRig struct {
	t     *testing.T
	eng   *engine.Engine
	ports []*mixPort
	r     *rand.Rand

	udpSent, udpNext map[[2]int]uint32 // by source and exit: the next sequence number
	tcpSent, tcpNext map[[2]int]uint32 // of the stream, in bytes
	got              []int             // packets, by exit
	supers           []int             // super-frames that arrived whole, by exit

	// A super-frame for a port that takes none is cut up in the graph, and its
	// segments go through ip4-rewrite once more. What came after it in the same
	// vector is sent before them, so there the order of a stream is not checked,
	// only that each byte of a burst arrives once.
	cut   bool
	early map[[2]int]map[uint32]uint32 // parts that arrived before their turn: start to end
	late  []int                        // how many did, by exit
}

func mixSum(b []byte, sum uint32) uint16 {
	for ; len(b) > 1; b = b[2:] {
		sum += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

func mixPseudo(ip []byte, l4 int) uint32 { return uint32(mixSum(ip[12:20], uint32(ip[9])+uint32(l4))) }

func newMixRig(t *testing.T, kinds string) *mixRig {
	t.Helper()
	dir := t.TempDir()
	g := &mixRig{t: t, r: rand.New(rand.NewSource(1)),
		udpSent: map[[2]int]uint32{}, udpNext: map[[2]int]uint32{},
		tcpSent: map[[2]int]uint32{}, tcpNext: map[[2]int]uint32{},
		got: make([]int, len(kinds)), supers: make([]int, len(kinds)),
		early: map[[2]int]map[uint32]uint32{}, late: make([]int, len(kinds))}
	var ifs, neigh strings.Builder
	for i, k := range kinds {
		p := &mixPort{name: fmt.Sprintf("p%d", i), vhost: k == 'v', sock: filepath.Join(dir, fmt.Sprintf("p%d.sock", i)),
			mac: [6]byte{2, 0xfe, 0, 0, 1, byte(i)}, peer: [6]byte{2, 0xfe, 0, 0, 2, byte(i)}}
		g.ports = append(g.ports, p)
		driver := fmt.Sprintf("driver memif; memif { socket %s; id 0; }", p.sock)
		if p.vhost {
			driver = fmt.Sprintf("driver vhostuser; vhost-user { socket %s; }", p.sock)
		}
		fmt.Fprintf(&ifs, "    %s { %s mac 02:fe:00:00:01:%02x; address 10.0.%d.1/24; }\n", p.name, driver, i, i)
		fmt.Fprintf(&neigh, "    neighbor 10.0.%d.2 02:fe:00:00:02:%02x;\n", i, i)
	}
	g.eng = bootMemifd(t, dir, "interfaces {\n"+ifs.String()+"}\nrouting {\n    table main { }\n"+neigh.String()+"}\n")
	if n := len(g.eng.Runner().Workers); n != 1 {
		t.Fatalf("%d workers, not one", n)
	}
	t.Cleanup(func() {
		for _, p := range g.ports {
			p.close()
		}
	})
	for i := range g.ports {
		g.connect(i)
	}
	return g
}

func (g *mixRig) connect(i int) {
	g.t.Helper()
	p := g.ports[i]
	var err error
	if p.vhost {
		// The guest posts buffers of a usual size: a super-frame takes several.
		p.f, err = vhostuser.Connect(p.sock, vhostuser.FrontendConfig{BufSize: 1 << 16, RxBufSize: 2048, RingSize: 1024})
	} else {
		p.m, err = memif.Connect(memif.PeerConfig{Socket: p.sock, Mode: memif.ModeEthernet})
	}
	if err != nil {
		g.t.Fatalf("connect %s: %v", p.name, err)
	}
	if p.vhost {
		waitVhost(g.t, g.eng, p.name)
	} else {
		waitPeer(g.t, g.eng, p.name)
	}
}

func (p *mixPort) close() {
	if p.m != nil {
		p.m.Close()
	}
	if p.f != nil {
		p.f.Close()
	}
	p.m, p.f = nil, nil
}

// mixFrame is a frame for a port to send; gso is for a super-frame.
type mixFrame struct {
	b   []byte
	gso bool
}

func (g *mixRig) ip(src, dst, proto, l4 int) []byte {
	b := make([]byte, 34+l4)
	copy(b, g.ports[src].mac[:])
	copy(b[6:], g.ports[src].peer[:])
	b[12] = 8
	ip := b[14:34]
	ip[0], ip[8], ip[9] = 0x45, 64, byte(proto)
	binary.BigEndian.PutUint16(ip[2:], uint16(20+l4))
	copy(ip[12:], []byte{10, 0, byte(src), 2, 10, 0, byte(dst), 2})
	binary.BigEndian.PutUint16(ip[10:], ^mixSum(ip, 0))
	return b
}

func (g *mixRig) udp(src, dst int) mixFrame {
	k := [2]int{src, dst}
	seq := g.udpSent[k]
	g.udpSent[k]++
	n := 4 + int(seq*37%1400)
	b := g.ip(src, dst, 17, 8+n)
	binary.BigEndian.PutUint16(b[34:], 1000)
	binary.BigEndian.PutUint16(b[36:], 2000)
	binary.BigEndian.PutUint16(b[38:], uint16(8+n))
	binary.BigEndian.PutUint32(b[mixUDPHead:], seq)
	copy(b[mixUDPHead+4:], mixPayload[seq%4096:])
	return mixFrame{b: b}
}

// tcp is the next part of a stream: a segment, or a super-frame.
func (g *mixRig) tcp(src, dst int, super bool) mixFrame {
	k := [2]int{src, dst}
	seq := g.tcpSent[k]
	n := 1 + g.r.Intn(mixMSS)
	if super {
		n = mixMSS*2 + g.r.Intn(20000)
	}
	g.tcpSent[k] += uint32(n)
	b := g.ip(src, dst, 6, 20+n)
	tcp := b[34:]
	binary.BigEndian.PutUint16(tcp, 3000)
	binary.BigEndian.PutUint16(tcp[2:], 4000)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12], tcp[13] = 5<<4, 0x10
	copy(tcp[20:], mixPayload[seq%(1<<16):][:n])
	sum := mixPseudo(b[14:34], 20+n)
	if super {
		binary.BigEndian.PutUint16(tcp[16:], uint16(sum)) // the rest is for whoever cuts it up
	} else {
		binary.BigEndian.PutUint16(tcp[16:], ^mixSum(tcp, sum))
	}
	return mixFrame{b, super}
}

func (g *mixRig) send(src int, frames []mixFrame) {
	g.t.Helper()
	p := g.ports[src]
	if !p.vhost { // all of them at once
		if n := p.m.TxBurst(len(frames), func(i int, buf []byte) int { return copy(buf, frames[i].b) }); n != len(frames) {
			g.t.Fatalf("%s took %d of %d", p.name, n, len(frames))
		}
		return
	}
	for _, f := range frames {
		var err error
		if f.gso {
			err = p.f.InjectQGSO(0, f.b, 1, mixMSS, mixTCPHead, 34)
		} else {
			err = p.f.Inject(f.b)
		}
		if err != nil {
			g.t.Fatal(err)
		}
	}
}

// take checks a frame that port dst was given.
func (g *mixRig) take(dst int, b []byte) {
	g.t.Helper()
	p := g.ports[dst]
	if len(b) < mixUDPHead || b[12] != 8 || b[13] != 0 || b[14+16] != 10 || b[14+18] != byte(dst) || b[14+19] != 2 {
		return // not of the test: ND, ICMP
	}
	ip := b[14:]
	src := int(ip[14])
	if !bytes.Equal(b[:6], p.peer[:]) || !bytes.Equal(b[6:12], p.mac[:]) || ip[8] != 63 || mixSum(ip[:20], 0) != 0xffff {
		g.t.Fatalf("%s: wrong header %x", p.name, b[:34])
	}
	b = b[:14+int(binary.BigEndian.Uint16(ip[2:]))]
	k := [2]int{src, dst}
	switch ip[9] {
	case 17:
		seq := binary.BigEndian.Uint32(b[mixUDPHead:])
		if want := g.udpNext[k]; seq != want {
			g.t.Fatalf("%s: packet %d from %d, expected %d", p.name, seq, src, want)
		}
		g.udpNext[k] = seq + 1
		body := b[mixUDPHead+4:]
		if len(body) != int(seq*37%1400) || !bytes.Equal(body, mixPayload[seq%4096:][:len(body)]) {
			g.t.Fatalf("%s: packet %d from %d has other contents", p.name, seq, src)
		}
	case 6:
		seq, body := binary.BigEndian.Uint32(b[38:]), b[mixTCPHead:]
		early := g.early[k]
		if want := g.tcpNext[k]; g.cut && !p.vhost && int32(seq-want) > 0 {
			if early == nil {
				early = map[uint32]uint32{}
				g.early[k] = early
			}
			if _, twice := early[seq]; twice {
				g.t.Fatalf("%s: byte %d from %d twice", p.name, seq, src)
			}
			early[seq] = seq + uint32(len(body))
			g.late[dst]++
		} else if seq != want {
			g.t.Fatalf("%s: stream from %d at byte %d, expected %d (%d bytes)", p.name, src, seq, want, len(body))
		}
		if seq == g.tcpNext[k] {
			next, more := seq+uint32(len(body)), true
			for more {
				g.tcpNext[k] = next
				at := next
				next, more = early[at]
				delete(early, at)
			}
		}
		if !bytes.Equal(body, mixPayload[seq%(1<<16):][:len(body)]) {
			g.t.Fatalf("%s: stream from %d has other contents at byte %d", p.name, src, seq)
		}
		if len(body) > mixMSS {
			g.supers[dst]++
			if !p.vhost {
				g.t.Fatalf("%s: a super-frame of %d bytes on a memif", p.name, len(body))
			}
		} else if mixSum(b[34:], mixPseudo(ip, len(b)-34)) != 0xffff {
			g.t.Fatalf("%s: wrong TCP checksum at byte %d", p.name, seq)
		}
	}
	g.got[dst]++
}

func (g *mixRig) receive() {
	g.t.Helper()
	for i, p := range g.ports {
		if p.m != nil {
			p.m.RxBurst(func(b []byte) { g.take(i, b) })
		}
		if p.f != nil {
			for _, b := range p.f.Recv(time.Time{}) {
				g.take(i, b)
			}
		}
	}
}

// round sends a burst from each of the sources to the other ports by turns and
// at random, and waits until those that are up have all of it.
func (g *mixRig) round(sources []int, tcp, super bool) {
	g.t.Helper()
	const burst = 360 // that no ring overflows
	for _, src := range sources {
		if g.ports[src].m == nil && g.ports[src].f == nil {
			continue
		}
		frames, last := make([]mixFrame, 0, burst), -1
		for len(frames) < burst/len(sources) {
			dst := g.r.Intn(len(g.ports))
			if dst == src || dst == last && g.r.Intn(8) != 0 {
				continue
			}
			last = dst
			switch {
			case tcp && g.r.Intn(3) != 0:
				frames = append(frames, g.tcp(src, dst, super && g.ports[src].vhost && g.r.Intn(8) == 0))
			default:
				frames = append(frames, g.udp(src, dst))
			}
		}
		g.send(src, frames)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		g.receive()
		missing := g.missing()
		if missing == "" {
			return
		}
		if time.Now().After(deadline) {
			g.t.Fatalf("missing after a burst: %s", missing)
		}
		time.Sleep(50 * time.Microsecond)
	}
}

// missing says which ports that are up have not got everything.
func (g *mixRig) missing() (s string) {
	for what, m := range map[string][2]map[[2]int]uint32{"packets": {g.udpSent, g.udpNext}, "bytes": {g.tcpSent, g.tcpNext}} {
		for k, sent := range m[0] {
			if p := g.ports[k[1]]; sent != m[1][k] && (p.m != nil || p.f != nil) {
				s += fmt.Sprintf(" %d->%d %d of %d %s;", k[0], k[1], m[1][k], sent, what)
			}
		}
	}
	return s
}

// resync forgets what a port that was away has missed.
func (g *mixRig) resync(dst int) {
	for k, sent := range g.udpSent {
		if k[1] == dst {
			g.udpNext[k] = sent
		}
	}
	for k, sent := range g.tcpSent {
		if k[1] == dst {
			g.tcpNext[k] = sent
			delete(g.early, k)
		}
	}
}

func (g *mixRig) run(sources []int, away int, tcp, super bool) {
	g.t.Helper()
	const rounds = 200
	for i := 0; i < rounds; i++ {
		g.round(sources, tcp, super)
	}
	for n := 0; n < 2; n++ { // a peer goes away and comes back, the others go on
		g.ports[away].close()
		for i := 0; i < rounds; i++ {
			g.round(sources, tcp, super)
		}
		g.connect(away)
		g.resync(away)
		before := g.got[away]
		for i := 0; i < rounds/3; i++ {
			g.round(sources, tcp, super)
		}
		if g.got[away] == before {
			g.t.Fatalf("nothing for %s after it came back", g.ports[away].name)
		}
	}
	g.t.Logf("packets by exit %v, super-frames %v, before their turn %v", g.got, g.supers, g.late)
}

func TestMixedPorts(t *testing.T) {
	for _, tc := range []struct {
		name, kinds string
		sources     []int
		away        int
		tcp, super  bool
	}{
		{"memif2", "mmm", []int{0}, 2, true, false},
		{"memif4", "mmmmm", []int{0}, 2, true, false},
		{"memif4 all send", "mmmm", []int{0, 1, 2, 3}, 3, true, false},
		{"memif to both kinds, memif goes", "mvmvm", []int{0}, 2, true, false},
		{"memif to both kinds, vhost goes", "mvmvm", []int{0}, 3, true, false},
		{"vhost to both kinds, memif goes", "vvmvm", []int{0}, 2, true, false},
		{"vhost to both kinds, vhost goes", "vvmvm", []int{0}, 3, true, false},
		{"both kinds, all send", "vmvm", []int{0, 1, 2, 3}, 2, true, false},
		{"super-frames to vhost", "vvv", []int{0}, 2, true, true},
		{"super-frames to memif", "vmm", []int{0}, 2, true, true},
		{"super-frames to both kinds, vhost goes", "vvmvm", []int{0}, 3, true, true},
		{"super-frames to both kinds, memif goes", "vvmvm", []int{0}, 2, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(tc.super))
			g := newMixRig(t, tc.kinds)
			g.cut = tc.super
			g.run(tc.sources, tc.away, tc.tcp, tc.super)
			for i, p := range g.ports {
				if tc.super && p.vhost && i != 0 && g.supers[i] == 0 {
					t.Errorf("no super-frame arrived whole at %s", p.name)
				}
			}
		})
	}
}
