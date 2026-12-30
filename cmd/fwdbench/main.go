// fwdbench — a reusable forwarding-capacity benchmark harness (docs/DESIGN-BENCH-
// FORWARDING.md). One binary, four modes, sharing the same packet format so the
// generator and sink are byte-identical whether the DUT is teraplane or VPP:
//
//	fwdbench gen  -sock IN   ...   memif-slave generator (blasts flows into the DUT)
//	fwdbench sink -sock OUT  ...   memif-slave sink (validates loss/dup/reorder/ttl)
//	fwdbench wire -in IN -out OUT  memif-master passthrough (Phase-0 harness ceiling)
//	fwdbench teraplane -in IN -out OUT  teraplane DUT: an N-VRF loopback-chained router
//
// gen/sink run for -dur then print counts; wire/teraplane run until SIGTERM.
package main

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memif"
)

// Shared topology constants — the generator/sink only depend on these; the DUT's
// internal per-hop addressing is its own business (documented asymmetry).
const (
	benchDst = uint32(0xC6120001) // 198.18.0.1 — routed through the whole chain

	// spreadBase is the base of the destination /24 block used for FIB working-set
	// tests. Prefix i is spreadBase + i*256 (a distinct /24), installed in EVERY
	// VRF pointing onward so a packet to any of them traverses the full chain. The
	// generator's -dstn selects how many of the installed prefixes are actively
	// hit: a small -dstn is a hot-cache subset, -dstn == routes spreads across the
	// whole table. Must match gen-vpp-chain.py's block base (11.0.0.0).
	spreadBase = uint32(0x0B000000) // 11.0.0.0
)

// spreadDst returns the destination address for the i-th active destination:
// host .1 inside the i-th /24 of the block, so it matches installed prefix i.
func spreadDst(i int) uint32 { return spreadBase + uint32(i)*256 + 1 }

// --- IPv6 addressing (mirror of the v4 block) --------------------------------
//
// All prefixes share the root ply (bytes 0-1 = 0x2001, i.e. 2001::/16) so lookups
// funnel through it and fan out only at deeper plies — the way a real provider's
// many customer subnets sit under one aggregate. The prefix index is encoded
// big-endian into the network bytes 2..(plen/8-1), so at /64 the index spans bytes
// 2-7 (six trie levels below the root — the deep walk we want to stress). The host
// is byte 15 = 1. benchDst6 is a fixed /128 outside the block for the single-dst
// baseline.
func benchDst6() [16]byte {
	return [16]byte{0x20, 0x01, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
}

// spreadPrefix6 returns the network address of the i-th installed prefix at plen.
func spreadPrefix6(i, plen int) [16]byte {
	var a [16]byte
	a[0], a[1] = 0x20, 0x01
	v := uint64(i)
	for b := plen/8 - 1; b >= 2; b-- {
		a[b] = byte(v)
		v >>= 8
	}
	return a
}

// spreadDst6 is spreadPrefix6 plus a host bit, so it matches installed prefix i.
func spreadDst6(i, plen int) [16]byte {
	a := spreadPrefix6(i, plen)
	a[15] = 1
	return a
}

// nh6 builds the per-hop IPv6 next-hop (link-local fe80::<k>:2) resolved to macB.
func nh6(k int) [16]byte {
	return [16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(k), 0, 2}
}

// srcIP6 gives each flow a distinct ULA source (fd00::<flow>); not looked up.
func srcIP6(flow int) [16]byte {
	return [16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(flow >> 8), byte(flow), 0, 1}
}

var (
	routerInMAC = [6]byte{0x02, 0, 0, 0, 0, 0x00} // gen sends here; DUT ifIn MAC
	genMAC      = [6]byte{0x02, 0xaa, 0, 0, 0, 1}
	sinkNbrMAC  = [6]byte{0x02, 0xff, 0, 0, 0, 9} // DUT rewrites egress dst-mac to this
	routerOut   = [6]byte{0x02, 0, 0, 0, 0, 0x01}
)

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "fwdbench:", err)
		os.Exit(1)
	}
}

func main() {
	if len(os.Args) < 2 {
		die(fmt.Errorf("usage: fwdbench gen|sink|wire|teraplane [flags]"))
	}
	mode := os.Args[1]
	fs := os.Args[2:]
	get := func(name, def string) string { // tiny flag parser (mode-agnostic)
		for i := 0; i < len(fs)-1; i++ {
			if fs[i] == "-"+name {
				return fs[i+1]
			}
		}
		return def
	}
	atoi := func(s string) int { var n int; fmt.Sscan(s, &n); return n }

	switch mode {
	case "gen":
		runGen(get("sock", ""), atoi(get("size", "64")), atoi(get("flows", "1024")),
			atoi(get("hops", "6")), atoi(get("dur", "10")), atoi(get("dstn", "0")), atoi(get("scatter", "0")),
			atoi(get("family", "4")), atoi(get("plen", "64")), atoi(get("workers", "1")))
	case "sink":
		runSink(get("sock", ""), atoi(get("flows", "1024")), atoi(get("hops", "6")),
			atoi(get("dur", "10")), atoi(get("workers", "1")), atoi(get("ecmp", "0")))
	case "wire":
		runWire(get("in", ""), get("out", ""))
	case "recirc":
		runRecirc(atoi(get("hops", "6")), atoi(get("routes", "0")), atoi(get("dur", "5")),
			atoi(get("family", "4")), atoi(get("plen", "64")), atoi(get("size", "64")),
			atoi(get("scatter", "0")))
	case "memchain":
		runMemchain(get("in", ""), get("out", ""), atoi(get("hops", "6")), atoi(get("batch", "256")))
	case "grev6":
		runGre6fwd(get("in", ""), get("out", ""), atoi(get("batch", "256")))
	case "ecmp":
		runEcmp(get("in", ""), get("out", ""), atoi(get("k", "4")), atoi(get("batch", "256")),
			atoi(get("family", "4")), atoi(get("withdraw", "0")), get("weights", ""))
	case "teraplane":
		runTeraplane(get("in", ""), get("out", ""), atoi(get("hops", "6")), atoi(get("routes", "0")),
			atoi(get("batch", "256")), atoi(get("acl", "0")), get("acldepth", "deep"),
			atoi(get("family", "4")), atoi(get("plen", "64")), atoi(get("policer", "0")), atoi(get("policercaps", "1")))
	default:
		die(fmt.Errorf("unknown mode %q", mode))
	}
}

// dialRetry connects a memif slave, retrying until the master's socket is up.
func dialRetry(sock string) *memif.Peer {
	for i := 0; i < 200; i++ {
		p, err := memif.Connect(memif.PeerConfig{Socket: sock, ID: 0, Mode: memif.ModeEthernet, Log2RingSize: 11})
		if err == nil {
			return p
		}
		time.Sleep(50 * time.Millisecond)
	}
	die(fmt.Errorf("could not connect to %s", sock))
	return nil
}

// runGen blasts flows into the DUT. dstn selects the destination distribution:
// 0 keeps the single benchDst (the small-table baseline); dstn > 0 spreads packets
// deterministically over dstn distinct installed /24 prefixes (round-robin), so a
// small dstn is a hot-cache working set and dstn == routes stresses the whole FIB.
// Dst spread is independent of flow (used for seq validation), so loss/dup/reorder
// tracking is unaffected and every destination still traverses the exact N hops.
// socketList returns the memif socket(s) for `workers` independent DUT pipelines.
// A single worker whose `base` already ends in .sock is used verbatim (legacy
// single-worker callers). Otherwise `base` is a prefix and each worker gets
// base-{i}.sock — including the N=1 multi-worker case, so it matches the chain
// generator's naming.
func socketList(base string, workers int) []string {
	if workers <= 1 && strings.HasSuffix(base, ".sock") {
		return []string{base}
	}
	if workers < 1 {
		workers = 1
	}
	s := make([]string, workers)
	for i := range s {
		s[i] = fmt.Sprintf("%s-%d.sock", base, i)
	}
	return s
}

func runGen(sock string, size, flows, hops, dur, dstn, scatter, family, plen, workers int) {
	runtime.LockOSThread()
	socks := socketList(sock, workers)
	peers := make([]*memif.Peer, len(socks))
	for i, s := range socks {
		peers[i] = dialRetry(s)
	}
	defer func() {
		for _, p := range peers {
			p.Close()
		}
	}()
	N := len(peers)
	// clamp to the family's minimum so the length the closure returns matches the
	// template the receiver validates (v6 headers are 20B larger than v4).
	if family == 6 && size < minSize6 {
		size = minSize6
	} else if family != 6 && size < minSize {
		size = minSize
	}
	var tmpl []byte
	if family == 6 {
		tmpl = buildTemplate6(size, routerInMAC, genMAC, benchDst6(), byte(hops+1))
	} else {
		tmpl = buildTemplate(size, routerInMAC, genMAC, benchDst, byte(hops+1)) // TTL = hops+1
	}
	// Each worker owns a disjoint contiguous flow block, so a flow only ever egresses
	// one DUT's out-socket and the sink still sees monotonic per-flow sequence.
	flowsPerW := flows / N
	if flowsPerW == 0 {
		flowsPerW = 1
	}
	seq := make([]uint32, flows)
	cnt := make([]int, N) // per-worker packet counter (drives flow + dst index)
	// stamp writes worker w's k-th packet into buf and returns its length.
	stamp := func(buf []byte, w, k int) int {
		f := w*flowsPerW + (k % flowsPerW)
		if family == 6 {
			dst := benchDst6()
			if dstn > 0 {
				idx := k % dstn
				if scatter != 0 {
					idx = int((uint64(k) * 1000003) % uint64(dstn))
				}
				dst = spreadDst6(idx, plen)
			}
			stampPacket6(buf, tmpl, uint16(f), seq[f], srcIP6(f), dst, 0)
		} else {
			var dst uint32
			if dstn > 0 {
				idx := k % dstn
				if scatter != 0 {
					idx = int((uint64(k) * 1000003) % uint64(dstn))
				}
				dst = spreadDst(idx)
			}
			stampPacket(buf, tmpl, uint16(f), seq[f], 0x0a000001|uint32(f&0xffff)<<8, dst, 0)
		}
		seq[f]++
		return size
	}
	var tx uint64
	b := 0
	t0 := time.Now()
	deadline := t0.Add(time.Duration(dur) * time.Second)
	for time.Now().Before(deadline) {
		w := b % N // round-robin whole bursts across the N pipelines
		b++
		base := cnt[w]
		n := peers[w].TxBurst(256, func(i int, buf []byte) int { return stamp(buf, w, base+i) })
		cnt[w] += n
		tx += uint64(n)
		if n == 0 {
			runtime.Gosched() // ring full: DUT is the bottleneck (correct backpressure)
		}
	}
	fmt.Printf("GEN tx=%d dur=%.3f\n", tx, time.Since(t0).Seconds())
}

func runSink(sock string, flows, hops, dur, workers, ecmp int) {
	runtime.LockOSThread()
	socks := socketList(sock, workers)
	peers := make([]*memif.Peer, len(socks))
	for i, s := range socks {
		peers[i] = dialRetry(s)
	}
	defer func() {
		for _, p := range peers {
			p.Close()
		}
	}()
	last := make([]int64, flows) // last seq seen per flow (-1 = none); flows are
	for i := range last {        // partitioned across pipelines so ids never collide
		last[i] = -1
	}
	var rx, loss, dup, reorder, corrupt, ttlbad uint64
	// ECMP distribution: the DUT rewrites the egress dst MAC to the chosen next-hop,
	// whose low byte is the path index. hist[path] counts the share; flowPath pins a
	// flow to its path (a change = a pinning violation, i.e. non-sticky hashing).
	var ecmpHist [256]uint64
	var ecmpPinViol, ecmpFlowsSeen, ecmpFlowsMoved uint64
	flowPath := make([]int16, flows)
	flowMoved := make([]bool, flows)
	for i := range flowPath {
		flowPath[i] = -1
	}
	var started bool
	var t0 time.Time
	deadline := time.Now().Add(time.Duration(dur+2) * time.Second)
	var idle int
	handle := func(pl []byte) {
		mag, flow, sq, ttl, _, ok := parsePacket(pl)
		if !ok || mag != benchMag {
			corrupt++
			return
		}
		if !started {
			started = true
			t0 = time.Now()
		}
		rx++
		if ttl != 1 { // exactly `hops` decrements => arrives with TTL 1
			ttlbad++
		}
		if ecmp > 0 && len(pl) >= 6 { // egress dst MAC low byte = ECMP path index
			path := pl[5]
			ecmpHist[path]++
			if int(flow) < flows {
				if flowPath[flow] < 0 {
					flowPath[flow] = int16(path)
					ecmpFlowsSeen++
				} else if flowPath[flow] != int16(path) {
					ecmpPinViol++
					if !flowMoved[flow] { // count each flow that ever changed path once
						flowMoved[flow] = true
						ecmpFlowsMoved++
					}
				}
			}
		}
		if int(flow) < flows {
			exp := last[flow] + 1
			switch {
			case int64(sq) == exp:
			case int64(sq) < exp:
				dup++ // repeat or old
			default:
				loss += uint64(int64(sq) - exp) // gap
			}
			if int64(sq) < last[flow] {
				reorder++
			}
			if int64(sq) > last[flow] {
				last[flow] = int64(sq)
			}
		}
	}
	for time.Now().Before(deadline) {
		got := 0
		for _, p := range peers { // sweep every pipeline's out-socket, aggregate
			got += p.RxBurst(handle)
		}
		if got == 0 {
			idle++
			if started && idle > 20000 {
				break // traffic stopped
			}
			runtime.Gosched()
		} else {
			idle = 0
		}
	}
	el := time.Since(t0).Seconds()
	fmt.Printf("SINK rx=%d loss=%d dup=%d reorder=%d corrupt=%d ttlbad=%d dur=%.3f\n",
		rx, loss, dup, reorder, corrupt, ttlbad, el)
	if ecmp > 0 {
		// per-path share + max deviation from the ideal 1/k, and pinning violations.
		ideal := float64(rx) / float64(ecmp)
		maxDev, shares := 0.0, make([]string, ecmp)
		for i := 0; i < ecmp; i++ {
			frac := 0.0
			if rx > 0 {
				frac = float64(ecmpHist[i]) / float64(rx) * 100
			}
			shares[i] = fmt.Sprintf("%.2f", frac)
			if d := (float64(ecmpHist[i]) - ideal) / ideal * 100; d > maxDev || -d > maxDev {
				if d < 0 {
					d = -d
				}
				maxDev = d
			}
		}
		churn := 0.0
		if ecmpFlowsSeen > 0 {
			churn = float64(ecmpFlowsMoved) / float64(ecmpFlowsSeen) * 100
		}
		fmt.Printf("ECMP k=%d dist=[%s]%% maxdev=%.2f%% pinviol=%d churn=%.1f%% (%d/%d flows)\n",
			ecmp, strings.Join(shares, " "), maxDev, ecmpPinViol, churn, ecmpFlowsMoved, ecmpFlowsSeen)
	}
}

// runWire: a memif-master passthrough (Phase-0 ceiling). Copies in.RX -> out.TX
// with zero forwarding — measures the harness's max sustainable rate.
func runWire(inSock, outSock string) {
	runtime.LockOSThread()
	pIn := openPort(inSock, 0)
	pOut := openPort(outSock, 1)
	defer pIn.Close()
	defer pOut.Close()
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 0, Outputs: 2})
	f := dp.GetFrame()
	stop := signalStop()
	waitConnected(pIn, pOut)
	for !stop() {
		f.N = 0
		n := pIn.Read(dp, f, dataplane.MaxFrame)
		if n == 0 {
			continue
		}
		pOut.Write(dp, f)
	}
}

// recircSource is an in-process packet source of benchDst packets — no memif, no
// I/O — used by the recirc ceiling to measure the maximum graph/frame-processing
// rate (NOT real edge throughput: there is no interface copy on either side).
type recircSource struct {
	tmpls [][]byte
	next  int
}

func newRecircSource(size, family, plen, hops, routes, scatter int) *recircSource {
	if family == 6 && size < minSize6 {
		size = minSize6
	} else if family != 6 && size < minSize {
		size = minSize
	}
	// scatter=1 (v4, with a spread block installed): spray destinations across
	// the `routes` /24s instead of hammering the single benchDst slot. With one
	// dst the whole trie path is L1-resident and a lookup-side change is
	// invisible. Template count matters as much as route count: with only a few
	// thousand distinct dsts each recurs quickly and its trie path stays
	// cache-resident, hiding FIB memory behavior. 64k templates give real
	// flow-diversity (each dst recurs every 64k packets — effectively cold).
	nt := 256
	scatter4 := scatter != 0 && family != 6 && routes > 0
	if scatter4 {
		nt = 1 << 16
	}
	rng := rand.New(rand.NewSource(42))
	s := &recircSource{tmpls: make([][]byte, nt)}
	for j := 0; j < nt; j++ {
		if family == 6 {
			t := buildTemplate6(size, routerInMAC, genMAC, benchDst6(), byte(hops+1))
			src := srcIP6(j) // vary src for flow diversity
			copy(t[ethLen+8:ethLen+24], src[:])
			s.tmpls[j] = t
		} else {
			t := buildTemplate(size, routerInMAC, genMAC, benchDst, byte(hops+1))
			ip := t[ethLen:]
			binary.BigEndian.PutUint32(ip[12:16], 0x0a000001|uint32(j%256)<<8)
			if scatter4 {
				dst := spreadBase + uint32(rng.Intn(routes))*256 + 2
				binary.BigEndian.PutUint32(ip[16:20], dst)
			}
			ip[10], ip[11] = 0, 0
			binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip[:ipLen]))
			s.tmpls[j] = t
		}
	}
	return s
}

func (s *recircSource) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	pool := dp.Pool
	n := 0
	for n < max {
		id, ok := pool.Alloc()
		if !ok {
			break
		}
		t := s.tmpls[s.next]
		s.next++
		if s.next == len(s.tmpls) {
			s.next = 0
		}
		if copy(pool.Data(id)[dataplane.Headroom:], t) != len(t) {
			panic(fmt.Sprintf("a packet of %d bytes does not fit into a buffer", len(t)))
		}
		pool.Meta(id).Reset(dataplane.Headroom, uint16(len(t)), 0)
		f.Buffers[f.N] = id
		f.N++
		n++
	}
	return n
}

func (s *recircSource) Close() error { return nil }

// runRecirc: one core, one N-VRF loopback chain, packets recirculated entirely
// in-process (tx frees in place, no Sink). Prints the graph ceiling — edge rate
// (packets pulled from the source) and forwarding-decision rate (× hops). This is
// a CEILING, not achievable edge throughput: it omits both memif copies.
func runRecirc(hops, routes, dur, family, plen, size, scatter int) {
	if most := dataplane.MinBufSize - dataplane.Headroom; size > most {
		fmt.Fprintf(os.Stderr, "-size %d is more than a buffer has room for, which is %d\n", size, most)
		os.Exit(2)
	}
	runtime.LockOSThread()
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	if family == 6 {
		buildChain6(dp, hops, routes, plen)
	} else {
		buildChain(dp, hops, routes)
	}
	src := newRecircSource(size, family, plen, hops, routes, scatter)
	lookup := "ip4-lookup"
	if family == 6 {
		lookup = "ip6-lookup"
	}
	var pkts uint64
	t0 := time.Now()
	deadline := t0.Add(time.Duration(dur) * time.Second)
	for time.Now().Before(deadline) {
		pkts += uint64(dp.RunVector(src, dataplane.MaxFrame, 1<<20))
	}
	el := time.Since(t0).Seconds()
	var vec uint64
	if id, ok := dp.NodeByName(lookup); ok {
		vec = dp.Nodes[id].Vectors
	}
	fmt.Printf("RECIRC family=%d hops=%d edge_mpps=%.2f decisions_mpps=%.2f pkts=%d decisions=%d dur=%.3f\n",
		family, hops, float64(pkts)/el/1e6, float64(vec)/el/1e6, pkts, vec, el)
}

// runEcmp: a single-hop DUT that routes benchDst over K equal-cost next-hops on
// port 1. Each next-hop has a distinct MAC {02:..:pathIndex} so the sink can read
// the egress dst MAC to histogram the load distribution and verify flow pinning.
// The generator varies the source IP per flow, so the 5-tuple hash spreads flows
// across the K buckets.
func runEcmp(inSock, outSock string, k, batch, family, withdraw int, weightsCSV string) {
	runtime.LockOSThread()
	pIn := openPort(inSock, 0)
	pOut := openPort(outSock, 1)
	defer pIn.Close()
	defer pOut.Close()
	mp := memif.NewMultiPort(pIn, pOut)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.Sink = mp
	dp.SetPortMAC(0, routerInMAC)
	dp.SetPortMAC(1, routerOut)
	ifIDs := make([]uint16, k)
	for i := range ifIDs {
		ifIDs[i] = 1
	}
	nhs := make([]uint32, k)
	nh6s := make([][16]byte, k)
	weights := make([]uint16, k) // parallel per-path weights (nil-equivalent when unset)
	for i := range weights {
		weights[i] = 1
	}
	if weightsCSV != "" {
		for i, f := range strings.Split(weightsCSV, ",") {
			if i >= k {
				break
			}
			w, _ := strconv.Atoi(strings.TrimSpace(f))
			if w >= 1 {
				weights[i] = uint16(w)
			}
		}
	}
	install := func(n int) { // program benchDst over the first n next-hops (in-place
		if family == 6 { // update keeps surviving flows on their path)
			dp.UpdateRoute6MultiW(benchDst6(), 128, nh6s[:n], ifIDs[:n], weights[:n])
		} else {
			dp.UpdateRouteV4MultiW(benchDst, 32, nhs[:n], ifIDs[:n], weights[:n])
		}
	}
	for i := 0; i < k; i++ {
		mac := [6]byte{0x02, 0, 0, 0, 0, byte(i)} // path index in the MAC low byte
		if family == 6 {
			nh := [16]byte{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(2 + i)}
			dp.AddNeighbor6Static(1, nh, mac)
			nh6s[i] = nh
		} else {
			nh := uint32(0x0a990002) + uint32(i) // distinct next-hop IPs on port 1
			dp.AddNeighborStatic(1, nh, mac)
			nhs[i] = nh
		}
	}
	install(k)
	stop := signalStop()
	waitConnected(pIn, pOut)
	if batch > dataplane.MaxFrame {
		batch = dataplane.MaxFrame
	}
	fmt.Printf("ECMP ready pid=%d k=%d family=%d withdraw=%ds batch=%d\n", os.Getpid(), k, family, withdraw, batch)
	t0 := time.Now()
	withdrawn := false
	for !stop() {
		if withdraw > 0 && !withdrawn && time.Since(t0).Seconds() > float64(withdraw) {
			install(k - 1) // drop the last path mid-run: measures member-change churn
			withdrawn = true
		}
		dp.RunVector(mp, batch, 1<<20)
	}
}

// runGre6fwd: a GRE-over-IPv6 encapsulator. Inner IPv4 packets to benchDst arrive
// on port 0, are routed into a GRE-over-IPv6 tunnel, encapsulated in an outer IPv6
// header, re-looked-up in the v6 FIB, and egressed to the remote endpoint on the
// underlay (port 1) — the real memif end-to-end encap rate. The sink reads the
// encapsulated frame and validates the inner packet.
func runGre6fwd(inSock, outSock string, batch int) {
	runtime.LockOSThread()
	pIn := openPort(inSock, 0)
	pOut := openPort(outSock, 1)
	defer pIn.Close()
	defer pOut.Close()
	mp := memif.NewMultiPort(pIn, pOut)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.Sink = mp
	dp.SetPortMAC(0, routerInMAC)
	dp.SetPortMAC(1, routerOut)
	local6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}  // tunnel src on port 1
	remote6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9} // remote endpoint
	dp.SetInterfaceAddr6(1, local6)
	dp.AddNeighbor6Static(1, remote6, sinkNbrMAC)
	dp.AddRoute6(remote6, 128, remote6, 1) // underlay route to the remote via port 1
	tun := dp.AddGRETunnel6(local6, remote6, dataplane.GREOptions{})
	dp.AddRouteViaGRE4(0, benchDst, 32, tun) // inner v4 dst -> GRE-over-IPv6 tunnel
	stop := signalStop()
	waitConnected(pIn, pOut)
	if batch > dataplane.MaxFrame {
		batch = dataplane.MaxFrame
	}
	fmt.Printf("GRE6FWD ready pid=%d batch=%d\n", os.Getpid(), batch)
	for !stop() {
		dp.RunVector(mp, batch, 1<<20)
	}
}

// runMemchain: 6 VRFs chained by REAL in-process memif cables (a master+slave
// pair per hop), instead of the virtual loopback re-injection of runTeraplane. A packet
// crosses a real memif interface (RX+TX copy) at every hop — the "real interfaces"
// topology. Port layout for `hops` VRFs (2*hops interfaces):
//
//	VRF k  in-port = 2k   out-port = 2k+1
//	cable k (k<hops-1): master = out-port 2k+1 <-> slave = in-port 2k+2  (/tmp/mc-k.sock)
//	port 0  = ingress master (gen connects on inSock)
//	port 2*hops-1 = egress master (sink connects on outSock)
func runMemchain(inSock, outSock string, hops, batch int) {
	runtime.LockOSThread()
	nports := 2 * hops
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: nports})
	for v := 0; v < hops; v++ {
		dp.V4FibIndex(dataplane.FibID(v))
	}
	ifaces := make([]memif.Iface, nports)
	// masters: ingress (port 0), each cable egress (2k+1, k<hops-1), egress (last)
	ifaces[0] = openPort(inSock, 0)
	ifaces[nports-1] = openPort(outSock, uint16(nports-1))
	for k := 0; k < hops-1; k++ {
		ifaces[2*k+1] = openPort(fmt.Sprintf("/tmp/mc-%d.sock", k), uint16(2*k+1))
	}
	// slaves: each cable ingress (2k+2) dials its cable master's socket
	for k := 0; k < hops-1; k++ {
		ifaces[2*k+2] = dialRetry(fmt.Sprintf("/tmp/mc-%d.sock", k))
	}
	mi := memif.NewMultiIface(ifaces...)
	dp.Sink = mi
	// MACs, VRF bindings, routes: VRF k routes benchDst out port 2k+1 toward the
	// next VRF's in-port MAC (so the receiving cable slave accepts it for L3).
	for i := 0; i < nports; i++ {
		dp.SetPortMAC(uint16(i), [6]byte{0x02, 0, 0, 0, 0, byte(i)})
	}
	for k := 0; k < hops; k++ {
		inp, outp := uint16(2*k), uint16(2*k+1)
		dp.BindInterfaceV4Fib(inp, dataplane.FibID(k))
		dp.BindInterfaceV4Fib(outp, dataplane.FibID(k))
		nh := 0x0a000002 | uint32(k)<<16
		var mac [6]byte
		if k < hops-1 {
			mac = [6]byte{0x02, 0, 0, 0, 0, byte(2*k + 2)} // next VRF's in-port MAC
		} else {
			mac = sinkNbrMAC
		}
		dp.AddNeighborStatic(outp, nh, mac)
		dp.AddRouteV4(benchDst, 32, nh, outp)
	}
	stop := signalStop()
	// wait for all cables (slaves dialed masters) + gen/sink to connect
	for i := 0; i < 400 && !mi.AllConnected(); i++ {
		time.Sleep(25 * time.Millisecond)
	}
	if batch > dataplane.MaxFrame {
		batch = dataplane.MaxFrame
	}
	fmt.Printf("MEMCHAIN ready pid=%d hops=%d ifaces=%d connected=%v\n", os.Getpid(), hops, nports, mi.AllConnected())
	for !stop() {
		dp.RunVector(mi, batch, 1<<20)
	}
}

func runTeraplane(inSock, outSock string, hops, routes, batch, acl int, acldepth string, family, plen, policer, policercaps int) {
	runtime.LockOSThread()
	pIn := openPort(inSock, 0)
	pOut := openPort(outSock, 1)
	defer pIn.Close()
	defer pOut.Close()
	mp := memif.NewMultiPort(pIn, pOut)
	cfg := dataplane.Config{Routes: -1, Outputs: 2}
	if acl > 0 || policer > 0 { // splice the ingress ACL feature into the graph
		cfg.IPv4Features = []dataplane.Feature{{Name: "acl-input", Fn: dataplane.AclInputFn}}
	}
	dp := dataplane.NewForwarder(cfg)
	dp.Sink = mp
	t0 := time.Now()
	if family == 6 {
		buildChain6(dp, hops, routes, plen)
	} else {
		inputIfs := buildChain(dp, hops, routes)
		if acl > 0 {
			installACL(dp, inputIfs, acl, acldepth)
		} else if policer > 0 { // permit-all metered through `policercaps` policer buckets
			installPolicer(dp, inputIfs, policer, policercaps)
		}
	}
	loadMs := time.Since(t0).Seconds() * 1000
	// Report FIB build cost and post-convergence RSS right after the install (before
	// waiting on peers) so the characterization can capture them without slaves.
	fmt.Printf("TERAPLANE loaded pid=%d hops=%d routes=%d family=%d plen=%d acl=%d depth=%s loadms=%.1f rsskB=%d\n",
		os.Getpid(), hops, routes, family, plen, acl, acldepth, loadMs, rssKB())
	stop := signalStop()
	waitConnected(pIn, pOut)
	if batch > dataplane.MaxFrame {
		batch = dataplane.MaxFrame
	}
	fmt.Printf("TERAPLANE ready pid=%d batch=%d\n", os.Getpid(), batch)
	for !stop() {
		dp.RunVector(mp, batch, 1<<20)
	}
	// report average vector size across all hops: ip4-lookup runs once per hop,
	// so its Vectors/Calls is the effective vector size of the forwarding loop.
	if id, ok := dp.NodeByName("ip4-lookup"); ok {
		nd := &dp.Nodes[id]
		if nd.Calls > 0 {
			fmt.Printf("TERAPLANE avgvec=%.1f calls=%d vectors=%d\n", float64(nd.Vectors)/float64(nd.Calls), nd.Calls, nd.Vectors)
		}
	}
}

// buildChain wires an N-VRF loopback chain: port0 (ifIn) in VRF0, port1 (ifOut)
// in VRF(N-1), connected by N-1 loopback pairs. Every VRF routes both benchDst
// AND the whole `routes`-entry /24 spread block toward the NEXT stage (loopback
// for k<N-1, sink for k=N-1), so a packet to ANY installed prefix traverses the
// full N-hop chain and the sink's TTL==1 check still proves exactly N hops. The
// block is identical in every VRF, so growing `routes` grows every table's FIB.
// buildChain returns the ingress interface at every hop — port 0 (hop 1) plus each
// loopback's receiving end (hops 2..N) — so an ingress feature (ACL) can be attached
// on all of them and thus re-applied once per hop, like the forwarding work.
func buildChain(dp *dataplane.Dataplane, hops, routes int) []uint16 {
	dp.SetPortMAC(0, routerInMAC)
	dp.SetPortMAC(1, routerOut)
	for v := 0; v < hops; v++ {
		dp.V4FibIndex(dataplane.FibID(v))
	}
	dp.BindInterfaceV4Fib(0, 0)
	dp.BindInterfaceV4Fib(1, dataplane.FibID(hops-1))
	inputIfs := []uint16{0} // hop 1 arrives on port 0
	for k := 0; k < hops; k++ {
		var nh uint32
		var egress uint16
		if k < hops-1 {
			macA := [6]byte{0x02, 0, 0, 0, byte(k), 0xa0}
			macB := [6]byte{0x02, 0, 0, 0, byte(k), 0xb0}
			a, b := dp.AddLoopbackPair(macA, macB)
			dp.BindInterfaceV4Fib(a, dataplane.FibID(k))
			dp.BindInterfaceV4Fib(b, dataplane.FibID(k+1))
			nh = 0x0a000002 | uint32(k)<<16
			dp.AddNeighborStatic(a, nh, macB)
			egress = a
			inputIfs = append(inputIfs, b) // hop k+2 re-enters on b
		} else {
			nh = 0x0a990002
			dp.AddNeighborStatic(1, nh, sinkNbrMAC)
			egress = 1
		}
		dp.AddRouteV4(benchDst, 32, nh, egress) // the baseline single hot dst
		// the spread block: `routes` distinct /24s, all toward the same onward
		// next-hop (so they share one adjacency; the cost is FIB/mtrie memory).
		for i := 0; i < routes; i++ {
			dp.AddRouteV4(spreadBase+uint32(i)*256, 24, nh, egress)
		}
	}
	return inputIfs
}

// buildChain6 is the IPv6 mirror of buildChain: an N-VRF loopback chain with
// distinct IPv6 tables, routing both benchDst6 (/128) and the `routes`-entry
// prefix block (each at `plen`) toward the next stage, so any v6 destination
// traverses the full N hops and the sink's HopLimit==1 check proves exactly N.
func buildChain6(dp *dataplane.Dataplane, hops, routes, plen int) {
	dp.SetPortMAC(0, routerInMAC)
	dp.SetPortMAC(1, routerOut)
	for v := 0; v < hops; v++ {
		dp.V6FibIndex(dataplane.FibID(v))
	}
	dp.BindInterfaceV6Fib(0, 0)
	dp.BindInterfaceV6Fib(1, dataplane.FibID(hops-1))
	bench := benchDst6()
	for k := 0; k < hops; k++ {
		var nh [16]byte
		var egress uint16
		if k < hops-1 {
			macA := [6]byte{0x02, 0, 0, 0, byte(k), 0xa0}
			macB := [6]byte{0x02, 0, 0, 0, byte(k), 0xb0}
			a, b := dp.AddLoopbackPair(macA, macB)
			dp.BindInterfaceV6Fib(a, dataplane.FibID(k))
			dp.BindInterfaceV6Fib(b, dataplane.FibID(k+1))
			nh = nh6(k)
			dp.AddNeighbor6Static(a, nh, macB)
			egress = a
		} else {
			nh = [16]byte{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99, 0, 2}
			dp.AddNeighbor6Static(1, nh, sinkNbrMAC)
			egress = 1
		}
		dp.AddRoute6(bench, 128, nh, egress) // single hot dst
		for i := 0; i < routes; i++ {
			dp.AddRoute6(spreadPrefix6(i, plen), uint8(plen), nh, egress)
		}
	}
}

// aclDummyBase is the source /32 block the ACL dummy terms match — 172.16.0.0
// upward, disjoint from the generator's 10.x sources, so a real packet never
// matches a dummy term and the linear scan runs its full length.
const aclDummyBase = uint32(0xAC100000) // 172.16.0.0

// installACL programs one `aclN`-term ingress ACL and attaches it to every hop's
// input interface, so the per-hop cost is aclN linear-scan comparisons. depth
// controls where the matching term sits — the ACL analog of the FIB hot-vs-broad
// working set:
//   - "early": a permit-any term FIRST (every packet matches at depth 1); the
//     remaining aclN-1 dummy terms are installed but never reached.
//   - "deep":  aclN non-matching dummy /32 terms, then a default permit — every
//     packet scans all aclN terms (worst case for a linear scan).
//
// installPolicer attaches a permit-all ingress ACL metered through `caps` policer
// buckets (a bit-rate, plus a packet-rate when caps>=2) at `rateMbps` — set high so
// all traffic conforms, isolating the token-bucket CHARGE cost.
func installPolicer(dp *dataplane.Dataplane, inputIfs []uint16, rateMbps, caps int) {
	rateBps := float64(rateMbps) * 1e6 / 8
	policers := []dataplane.ACLPolicerSpec{{Name: "bw", Rate: rateBps, Burst: rateBps * 0.25}}
	names := []string{"bw"}
	if caps >= 2 {
		pps := float64(rateMbps) * 1e6 / (64 * 8) // ~same rate in pps for 64B frames
		policers = append(policers, dataplane.ACLPolicerSpec{Name: "pps", Rate: pps, Burst: pps * 0.25, PerPacket: true})
		names = append(names, "pps")
	}
	attach := map[uint16]dataplane.ACLAttach{}
	var maxIf uint16
	for _, ifID := range inputIfs {
		attach[ifID] = dataplane.ACLAttach{Ingress: []string{"p"}}
		if ifID > maxIf {
			maxIf = ifID
		}
	}
	rule := dataplane.ACLRuleSpec{Name: "lim", Family: 4, Proto: aclAnyProto, Disp: dataplane.ACLPermit, Policers: names}
	filter := dataplane.ACLSpec{Name: "p", HasDefault: true, DefaultPermit: true, Rules: []dataplane.ACLRuleSpec{rule}}
	dp.SetACL(dataplane.ACLConfig{
		Policers: policers,
		Filters:  []dataplane.ACLSpec{filter},
		Attach:   attach, MaxIf: maxIf, HasIn: true,
	})
}

func installACL(dp *dataplane.Dataplane, inputIfs []uint16, aclN int, depth string) {
	rules := make([]dataplane.ACLRuleSpec, 0, aclN)
	permitAny := dataplane.ACLRuleSpec{Name: "a", Family: 4, Disp: dataplane.ACLPermit, Proto: aclAnyProto}
	if depth == "early" {
		rules = append(rules, permitAny)
	}
	n := aclN
	if depth == "early" {
		n = aclN - 1 // the permit-any already counts as one installed term
	}
	for i := 0; i < n; i++ {
		rules = append(rules, dataplane.ACLRuleSpec{
			Name: "a", Family: 4, Disp: dataplane.ACLPermit, Proto: aclAnyProto,
			SrcNet: aclDummyBase + uint32(i), SrcMask: 0xffffffff,
		})
	}
	attach := map[uint16]dataplane.ACLAttach{}
	var maxIf uint16
	for _, ifID := range inputIfs {
		attach[ifID] = dataplane.ACLAttach{Ingress: []string{"a"}}
		if ifID > maxIf {
			maxIf = ifID
		}
	}
	dp.SetACL(dataplane.ACLConfig{
		Filters: []dataplane.ACLSpec{{Name: "a", Rules: rules, HasDefault: true, DefaultPermit: true}},
		Attach:  attach, MaxIf: maxIf, HasIn: true,
	})
}

// aclAnyProto mirrors the dataplane wildcard-protocol sentinel.
const aclAnyProto = uint16(0x100)

// rssKB returns the process resident set size in kB (/proc/self/status VmRSS).
func rssKB() int {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			var kb int
			fmt.Sscanf(strings.TrimSpace(line[6:]), "%d", &kb)
			return kb
		}
	}
	return 0
}

func openPort(sock string, port uint16) *memif.Port {
	p, err := memif.Open(memif.Config{Name: fmt.Sprintf("p%d", port), Socket: sock, ID: 0, Mode: memif.ModeEthernet, Port: port})
	die(err)
	return p
}

func waitConnected(ports ...*memif.Port) {
	for i := 0; i < 400; i++ {
		all := true
		for _, p := range ports {
			all = all && p.Connected()
		}
		if all {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	die(fmt.Errorf("peers did not connect"))
}

func signalStop() func() bool {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGTERM, syscall.SIGINT)
	stopped := false
	go func() { <-ch; stopped = true }()
	return func() bool { return stopped }
}

var _ = binary.BigEndian
