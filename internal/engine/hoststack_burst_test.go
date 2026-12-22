package engine

import (
	"io"
	"log/slog"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/hoststack"
	"github.com/atoonk/teraplane/internal/runner"
)

// hbBurstRoutes is how many routes the burst test announces: 20000, the size
// that took two sessions down; 5000, the size that first lost packets, with
// -short; or what TERAPLANE_TEST_HOSTSTACK_BURST says.
func hbBurstRoutes(t *testing.T) int {
	if v := os.Getenv("TERAPLANE_TEST_HOSTSTACK_BURST"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 32768 {
			t.Fatalf("TERAPLANE_TEST_HOSTSTACK_BURST=%q: want a route count up to 32768", v)
		}
		return n
	}
	if testing.Short() {
		return 5000
	}
	return 20000
}

// The router's speaker learns a burst of routes from one neighbor and
// announces every one of them to two others: one behind an irb unit, whose
// packets go through the forwarding graph, and one on a routed port, whose
// packets are written to the port. All of it leaves by the one egress queue
// and the one pump. Both neighbors end with exactly the routes announced,
// then with none when they are withdrawn, then with all again; no session
// leaves ESTABLISHED and the queue never overflows.
//
// With a command to a worker for every packet of the irb neighbor, the pump
// fell behind the speaker, the queue filled, and the packets dropped there
// were the port neighbors' as much as the irb neighbor's.
func TestHostStackBurstToAnIRBNeighborAndAPortNeighbor(t *testing.T) {
	n := hbBurstRoutes(t)
	const (
		srcIP, portIP, irbIP = "192.0.2.3", "192.0.2.2", "10.0.0.5"
	)
	var (
		wanMAC  = [6]byte{0x02, 0x0d, 0x57, 0, 0, 0x02}
		srcMAC  = [6]byte{0x02, 0x44, 0, 0, 0, 0x03}
		portMAC = [6]byte{0x02, 0x44, 0, 0, 0, 0x02}
	)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	wan := dp.AddInterface(0, 0)
	dp.SetPortMAC(0, wanMAC)
	dp.BindInterfaceV4Fib(wan, 0)
	dp.SetInterfaceAddr(wan, 0xc0000201) // 192.0.2.1/24
	dp.AddConnectedV4(0xc0000200, 24, wan)
	dp.AddNeighborStatic(wan, 0xc0000202, portMAC)
	dp.AddNeighborStatic(wan, 0xc0000203, srcMAC)
	member := dp.AddInterface(1, 0)
	dp.SetInterfaceL2Bridge(member, 1)
	bvi := dp.AddBVI(1, hstGwMAC)
	dp.BindInterfaceV4Fib(bvi, 0)
	dp.SetInterfaceAddr(bvi, 0x0a000001) // 10.0.0.1/24
	dp.AddConnectedV4(0x0a000000, 24, bvi)
	dp.AddNeighborStatic(bvi, 0x0a000005, hstPeerMAC)

	// The router's stack, with the engine's own egress queue and callback.
	out := make(chan hostPkt, 2048)
	routerStack, err := hoststack.New([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("10.0.0.1/24")},
		1500, false, hostEnqueue(out))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(routerStack.Close)
	dp.SetLocalStack(routerStack)

	// What a neighbor sends arrives on its port as a frame.
	type inFrame struct {
		port  uint16
		frame []byte
	}
	toRouter := make(chan inFrame, 16384)
	var peerQueueFull atomic.Uint64
	// A neighbor takes what is sent to it from a queue of its own, as a host
	// takes frames from its NIC: what its stack then does with a packet is
	// its own time, not the router's pump's or worker's.
	type peer struct {
		stack *hoststack.Stack
		in    chan []byte
	}
	var peerWG sync.WaitGroup
	peerStop := make(chan struct{})
	var peerInFull atomic.Uint64
	deliver := func(p *peer, ip []byte) {
		select {
		case p.in <- append([]byte(nil), ip...):
		default:
			peerInFull.Add(1) // again the neighbor's loss
		}
	}
	peerStack := func(addr string, mac [6]byte, port uint16, gw [6]byte) *peer {
		s, err := hoststack.New([]netip.Prefix{netip.MustParsePrefix(addr + "/24")}, 1500, false, func(ip []byte, _ hoststack.GSOInfo) {
			f := make([]byte, 0, 14+len(ip))
			f = append(f, gw[:]...)
			f = append(f, mac[:]...)
			f = append(f, 0x08, 0)
			f = append(f, ip...)
			select {
			case toRouter <- inFrame{port, f}:
			default:
				peerQueueFull.Add(1) // the neighbor's loss, not the router's: TCP retransmits
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		p := &peer{stack: s, in: make(chan []byte, 65536)}
		peerWG.Add(1)
		go func() {
			defer peerWG.Done()
			for {
				select {
				case ip := <-p.in:
					s.InjectInbound(ip)
				case <-peerStop:
					return
				}
			}
		}()
		return p
	}
	defer func() { close(peerStop); peerWG.Wait() }()
	srcStack := peerStack(srcIP, srcMAC, 0, wanMAC)
	portStack := peerStack(portIP, portMAC, 0, wanMAC)
	irbStack := peerStack(irbIP, hstPeerMAC, 1, hstGwMAC)

	// What the dataplane transmits by the member port, to the irb neighbor,
	// from the gateway, reaches it. It transmits nothing else.
	var strays atomic.Uint64
	dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, f []byte) {
		if m.OutputIf != 1 || [6]byte(f[:6]) != hstPeerMAC || [6]byte(f[6:12]) != hstGwMAC || f[12] != 0x08 || f[13] != 0 {
			strays.Add(1)
			return
		}
		deliver(irbStack, f[14:])
	}
	r, stop := runner.NewBusyTestRunner(dp)
	defer stop()
	r.SetTestPortIfIndexes(hbWireIf, 0)
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	e := &Engine{}
	e.run.Store(r)
	peers := map[netip.Addr]string{netip.MustParseAddr(srcIP): "", netip.MustParseAddr(portIP): "", netip.MustParseAddr(irbIP): ""}
	e.peerTable.Store(&peers)

	// What the pump writes to the routed port reaches the neighbor it is
	// addressed to, as the kernel would send it: checksum finished.
	var wireStrays atomic.Uint64
	st := newHostEgressState(func(ifIndex int, vh afpacket.VirtioHdr, frame []byte) error {
		if vh.Flags&afpacket.VirtioNeedsCsum != 0 {
			finishL4Checksum(frame[14:], int(vh.CsumStart)-14, int(vh.CsumOffset))
		}
		switch {
		case ifIndex != hbWireIf || [6]byte(frame[6:12]) != wanMAC:
			wireStrays.Add(1)
		case [6]byte(frame[:6]) == portMAC:
			deliver(portStack, frame[14:])
		case [6]byte(frame[:6]) == srcMAC:
			deliver(srcStack, frame[14:])
		default:
			wireStrays.Add(1)
		}
		return nil
	}, newHostGraphQueue())
	done, pumped := make(chan struct{}), make(chan struct{})
	go func() {
		e.pumpHostEgress(out, done, st)
		close(pumped)
	}()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the neighbors' frames, into the dataplane
		defer wg.Done()
		batch := make([]inFrame, 0, 64)
		for {
			select {
			case <-done:
				return
			case f := <-toRouter:
				batch = append(batch[:0], f)
			more:
				for len(batch) < cap(batch) {
					select {
					case f = <-toRouter:
						batch = append(batch, f)
					default:
						break more
					}
				}
				r.Exec(func(dp *dataplane.Dataplane) {
					for _, in := range batch {
						id, ok := dp.Pool.Alloc()
						if !ok {
							continue
						}
						copy(dp.Pool.Data(id)[dataplane.Headroom:], in.frame)
						dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(in.frame)), in.port)
						f := dp.GetFrame()
						f.Buffers[0], f.N = id, 1
						dp.SendFrame(dp.EthernetInput, f)
					}
				})
			}
		}
	}()
	defer func() { close(done); <-pumped; wg.Wait() }()

	// Speakers. Every speaker of a process dials through the stack of the
	// one started last, so the router is: it opens all three sessions.
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	permit := []config.BGPFilterRule{{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"}}
	type learnedSet struct {
		count atomic.Int64
		want  atomic.Int64                   // the size worth keeping a copy of
		full  atomic.Pointer[[]netip.Prefix] // the last set of that size
	}
	speaker := func(s *hoststack.Stack, as uint32, local string, nbrs map[string][2]string, got *learnedSet) *bgp.Manager {
		cfg := &config.BGPConfig{LocalAS: as, RouterID: netip.MustParseAddr(local),
			Filters:   map[string]*config.BGPFilter{"any": {Rules: permit}},
			Neighbors: map[netip.Addr]*config.BGPNeighbor{}}
		var listen []netip.Prefix
		seen := map[string]bool{}
		for peer, v := range nbrs { // peer -> {its AS, the local address}
			peerAS, _ := strconv.Atoi(v[0])
			cfg.Neighbors[netip.MustParseAddr(peer)] = &config.BGPNeighbor{LocalAddress: netip.MustParseAddr(v[1]),
				PeerAS: uint32(peerAS), Import: []string{"any"}, Export: []string{"any"}}
			if !seen[v[1]] {
				seen[v[1]] = true
				listen = append(listen, netip.MustParsePrefix(v[1]+"/24"))
			}
		}
		m, err := bgp.Start(cfg, listen, s, log, func(rs []bgp.Route) {
			if got == nil {
				return
			}
			got.count.Store(int64(len(rs)))
			if int64(len(rs)) == got.want.Load() {
				ps := make([]netip.Prefix, len(rs))
				for i := range rs {
					ps[i] = rs[i].Prefix
				}
				got.full.Store(&ps)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Stop)
		return m
	}
	var atPort, atIRB learnedSet
	atPort.want.Store(int64(n))
	atIRB.want.Store(int64(n))
	src := speaker(srcStack.stack, 65003, srcIP, map[string][2]string{"192.0.2.1": {"65001", srcIP}}, nil)
	speaker(portStack.stack, 65004, portIP, map[string][2]string{"192.0.2.1": {"65001", portIP}}, &atPort)
	speaker(irbStack.stack, 65002, irbIP, map[string][2]string{"10.0.0.1": {"65001", irbIP}}, &atIRB)
	router := speaker(routerStack, 65001, "192.0.2.1", map[string][2]string{
		srcIP: {"65003", "192.0.2.1"}, portIP: {"65004", "192.0.2.1"}, irbIP: {"65002", "10.0.0.1"}}, nil)

	established := func() int {
		up := 0
		for _, nb := range router.Neighbors() {
			if nb.SessionState == "ESTABLISHED" {
				up++
			}
		}
		return up
	}
	waitFor := func(what string, limit time.Duration, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(limit); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: not within %v. %d of 3 sessions ESTABLISHED; the port neighbor has %d routes and the irb neighbor %d, of %d; "+
					"queue-full %d, deepest queue %d", what, limit, established(), atPort.count.Load(), atIRB.count.Load(), n,
					hsDropQueueFull.Load(), hsQueueHigh.Load())
			}
		}
	}
	waitFor("the three sessions", 30*time.Second, func() bool { return established() == 3 })

	// From here on a session that leaves ESTABLISHED is a failure, and so is
	// a packet the queue had no room for.
	var flapped atomic.Bool
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			case <-time.After(50 * time.Millisecond):
				if established() != 3 {
					flapped.Store(true)
				}
			}
		}
	}()
	hsQueueHigh.Store(0)
	hsGraphQueueHigh.Store(0)
	before := hbCount()

	routes := make([]bgp.Route, n)
	want := make(map[netip.Prefix]bool, n)
	for i := range routes {
		a := uint32(0xc6120000) + uint32(i)<<2 // 198.18.0.0/15, in /30s
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)}), 30)
		routes[i], want[p] = bgp.Route{Prefix: p, NextHop: netip.IPv4Unspecified()}, true
	}
	exactly := func(got *learnedSet) bool {
		if got.count.Load() != int64(n) {
			return false
		}
		ps := got.full.Load()
		if ps == nil || len(*ps) != n {
			return false
		}
		seen := make(map[netip.Prefix]bool, n)
		for _, p := range *ps {
			if !want[p] || seen[p] {
				t.Fatalf("a neighbor holds %s, which was not announced or is there twice", p)
			}
			seen[p] = true
		}
		return true
	}
	limit := 90 * time.Second
	for round, step := range []string{"announced", "withdrawn", "announced again"} {
		start := time.Now()
		if round == 1 {
			atPort.full.Store(nil)
			atIRB.full.Store(nil)
			if err := src.SetOriginated(nil); err != nil {
				t.Fatal(err)
			}
			waitFor("the routes withdrawn at both neighbors", limit, func() bool { return atPort.count.Load() == 0 && atIRB.count.Load() == 0 })
		} else {
			if err := src.SetOriginated(routes); err != nil {
				t.Fatal(err)
			}
			waitFor("exactly the announced routes at both neighbors ("+step+")", limit, func() bool { return exactly(&atPort) && exactly(&atIRB) })
		}
		d := hbCount().since(before)
		t.Logf("%d routes %s: at both neighbors after %v; so far %d packets through the graph in %d commands, %d written to the port; "+
			"deepest queue %d of %d, deepest graph queue %d of %d", n, step, time.Since(start).Round(time.Millisecond),
			d.graphPkts, d.batches, d.sent, hsQueueHigh.Load(), cap(out), hsGraphQueueHigh.Load(), hostGraphQueueDepth)
	}
	if flapped.Load() || established() != 3 {
		t.Errorf("a session left ESTABLISHED during the burst (%d of 3 are now)", established())
	}
	d := hbCount().since(before)
	if d.queueFull != 0 || d.graphFull != 0 || d.refused != 0 || d.noRunner != 0 || d.noTable != 0 {
		t.Errorf("the router's egress dropped: %+v (deepest queue %d of %d, deepest graph queue %d of %d)",
			d, hsQueueHigh.Load(), cap(out), hsGraphQueueHigh.Load(), hostGraphQueueDepth)
	}
	// What the neighbors of the rig lost is theirs, and TCP's to repair:
	// said, so that a slow run can be read.
	t.Logf("the rig's neighbors: %d of their packets found the way to the router full, %d of the router's found a neighbor's queue full",
		peerQueueFull.Load(), peerInFull.Load())
	if d.injected == 0 || d.sent == 0 || d.injected != d.graphPkts {
		t.Errorf("%d packets taken by the graph of %d submitted, %d written to the port: both ways were to carry the burst", d.injected, d.graphPkts, d.sent)
	}
	if strays.Load() != 0 || wireStrays.Load() != 0 {
		t.Errorf("%d frames left the dataplane and %d the port for no neighbor", strays.Load(), wireStrays.Load())
	}
	var panics uint64
	r.Exec(func(dp *dataplane.Dataplane) { panics = dp.Panics })
	if panics != 0 {
		t.Errorf("%d dataplane panics", panics)
	}
}

// The stack queues small packets faster than a command a packet can take
// them: 100 a millisecond, every other one for the forwarding graph. None is
// dropped, of either kind.
func TestHostPumpKeepsUpWithAMixedBurst(t *testing.T) {
	g := newHBRigOn(t, runner.NewBusyTestRunner, false)
	out, stop := g.start(t)
	enqueue := hostEnqueue(out)
	graph, wire := g.blueBGP(0).ip, g.wire4(0).ip
	const bursts, perBurst = 150, 100
	hsQueueHigh.Store(0)
	before := hbCount()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for b := 0; b < bursts; b++ {
		for i := 0; i < perBurst/2; i++ {
			enqueue(graph, hoststack.GSOInfo{})
			enqueue(wire, hoststack.GSOInfo{})
		}
		<-tick.C
	}
	stop()
	d := hbCount().since(before)
	want := hbCounters{injected: bursts * perBurst / 2, sent: bursts * perBurst / 2, graphPkts: bursts * perBurst / 2}
	d.batches = 0
	if d != want {
		t.Errorf("%d packets in bursts of %d a millisecond: %+v\nwant %+v (deepest queue %d of %d)", bursts*perBurst, perBurst, d, want, hsQueueHigh.Load(), cap(out))
	}
}

// BenchmarkHostPump measures the mechanism and nothing around it: packets a
// second from the stack's queue to injected (or, for a port, handed to a
// wire that is a stub here), with a worker that never parks and a dataplane
// that transmits to nothing. It is not what a daemon sends: there a command
// wakes a parked worker and a packet is written to a socket. What it shows
// is the cost of a command a packet against a command a batch.
//
// "graph" is packets for the forwarding graph only, "mixed" every other one
// for a port. "queued" is the pump and the graph consumer as they run, the
// feeder holding back while the graph queue is half full so that nothing is
// dropped; "one-by-one" submits each graph packet in a command of its own.
func BenchmarkHostPump(b *testing.B) {
	for _, mix := range []string{"graph", "mixed"} {
		for _, how := range []string{"queued", "one-by-one"} {
			b.Run(mix+"/"+how, func(b *testing.B) {
				g := newHBRigOn(b, runner.NewBusyTestRunner, false)
				g.warm()
				pkts := [2]hostPkt{g.blueBGP(0), g.blueBGP(1)}
				if mix == "mixed" {
					pkts[1] = g.wire4(0)
				}
				before := hbCount()
				finished := func() bool { d := hbCount().since(before); return d.injected+d.sent == uint64(b.N) }
				b.ReportAllocs()
				b.ResetTimer()
				if how == "one-by-one" {
					for i := 0; i < b.N; i++ {
						g.add(pkts[i&1])
						g.flush()
					}
				} else {
					out, _ := g.start(b)
					for i := 0; i < b.N; i++ {
						for len(g.st.graphq.ch) > hostGraphQueueDepth/2 {
							runtime.Gosched()
						}
						out <- pkts[i&1]
					}
					// A packet that was dropped is never counted as injected or
					// sent: say so, and do not wait for it.
					for !finished() {
						if d := hbCount().since(before); d.graphFull != 0 || d.queueFull != 0 {
							b.Fatalf("packets were dropped: %+v", d)
						}
						runtime.Gosched()
					}
				}
				b.StopTimer()
				d := hbCount().since(before)
				if !finished() || d.graphFull != 0 {
					b.Fatalf("%d packets queued, %d injected and %d written: %+v", b.N, d.injected, d.sent, d)
				}
				b.ReportMetric(float64(b.N)/b.Elapsed().Seconds()/1000, "kpps")
				if d.batches > 0 {
					b.ReportMetric(float64(d.graphPkts)/float64(d.batches), "pkts/command")
				}
			})
		}
	}
}
