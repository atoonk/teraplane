package engine

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/hoststack"
	"github.com/atoonk/teraplane/internal/runner"
)

// The host stack's packets leave two ways. What is for a port the pump
// writes as it comes. What is for the forwarding graph it hands to a queue,
// which a goroutine of its own empties into the graph, a command to a worker
// for all it finds there. These tests are about that: that the pump never
// waits for a worker, how many commands there are, in what order packets
// leave, how each is counted, and what a stop or a replaced runner does to
// the packets in the queue.

// sendHostPkt sends one packet and waits for it: a drain of one, and what it
// queued for the graph submitted here, as the consumer would.
func (e *Engine) sendHostPkt(p hostPkt, st *hostEgressState) {
	if st.graphq == nil {
		st.graphq, st.viaGraph = newHostGraphQueue(), map[egressKey]struct{}{}
	}
	e.addHostPkt(p, st)
	st.endDrain()
	hbConsumeNow(e, st.graphq)
}

// hbConsumeNow submits what the graph queue holds, in the caller's
// goroutine, as hostGraphConsume does in its own.
func hbConsumeNow(e *Engine, q *hostGraphQueue) {
	for batch := q.fill(nil); len(batch) > 0; batch = q.fill(batch[:0]) {
		e.submitHostGraph(batch)
		q.done(batch)
	}
}

const hbWireIf = 7 // the kernel ifindex the rig gives port 0

var (
	hbSrc4   = [4]byte{192, 0, 2, 1}
	hbWire4  = [4]byte{192, 0, 2, 2}
	hbBlue4  = [4]byte{10, 0, 0, 5} // a BGP neighbor of table blue, by port 2
	hbOther4 = [4]byte{10, 0, 0, 6} // not a neighbor: by port 1, in main
	hbMain4  = [4]byte{10, 0, 1, 1} // port 1's own address
	hbSrc6   = hbIP6(2, 1)
	hbWire6  = hbIP6(2, 2)
	hbMain6  = hbIP6(1, 1)
	hbPeer6  = hbIP6(1, 2) // a BGP neighbor of main, by port 1
)

func hbIP6(net, host byte) [16]byte {
	return [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, net, 0, 0, 0, 0, 0, 0, 0, 0, 0, host}
}

// hbTCP4 and hbTCP6 are bare TCP packets numbered in their sequence field.
func hbTCP4(src, dst [4]byte, dport uint16, seq uint32) []byte {
	p := hstSYN(src, dst, 40000)
	binary.BigEndian.PutUint16(p[22:], dport)
	binary.BigEndian.PutUint32(p[24:], seq)
	return p
}

func hbTCP6(src, dst [16]byte, dport uint16, seq uint32) []byte {
	p := make([]byte, 60)
	p[0], p[5], p[6], p[7] = 0x60, 20, 6, 64
	copy(p[8:24], src[:])
	copy(p[24:40], dst[:])
	binary.BigEndian.PutUint16(p[40:], 40000)
	binary.BigEndian.PutUint16(p[42:], dport)
	binary.BigEndian.PutUint32(p[44:], seq)
	p[52], p[53] = 0x50, 2
	return p
}

// hbSeen is one packet as it left: its destination, its number, and the port
// (or, on the wire, the kernel ifindex) it left by.
type hbSeen struct {
	dst netip.Addr
	seq uint32
	by  int
}

func (s hbSeen) String() string { return fmt.Sprintf("%s#%d by %d", s.dst, s.seq, s.by) }

func hbParse(ip []byte, by int) hbSeen {
	if ip[0]>>4 == 4 {
		return hbSeen{netip.AddrFrom4([4]byte(ip[16:20])), binary.BigEndian.Uint32(ip[24:]), by}
	}
	return hbSeen{netip.AddrFrom16([16]byte(ip[24:40])), binary.BigEndian.Uint32(ip[44:]), by}
}

// hbRig is a forwarder whose port 0 has a netdev (what the host stack sends
// by it is written to the wire, here to wire) and whose ports 1 and 2 have
// none (what it sends by them is injected). Port 1 is in main, port 2 in
// table blue.
type hbRig struct {
	r  *runner.Runner
	e  *Engine
	st *hostEgressState

	record bool
	mu     sync.Mutex
	graph  []hbSeen // what the dataplane transmitted, in order
	wire   []hbSeen // what was written to the wire, in order
	// atWire, when set, is called for each packet written to the wire,
	// before it is recorded.
	atWire func(hbSeen)
}

func newHBRig(t testing.TB) *hbRig { return newHBRigOn(t, runner.NewTestRunner, true) }

// newHBRigOn is the rig on a runner of the caller's making; record false
// keeps no account of what left (a benchmark's packets).
func newHBRigOn(t testing.TB, start func(*dataplane.Dataplane) (*runner.Runner, func()), record bool) *hbRig {
	t.Helper()
	g := &hbRig{record: record}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 3})
	for i := uint16(0); i < 3; i++ {
		dp.SetPortMAC(i, [6]byte{2, 1, 1, 1, 1, byte(i)})
		dp.BindInterfaceV4Fib(i, 0)
		dp.BindInterfaceV6Fib(i, 0)
	}
	dp.BindInterfaceV4Fib(2, 1)
	dp.SetInterfaceAddr(0, 0xc0000201) // 192.0.2.1/24
	dp.AddConnectedV4(0xc0000200, 24, 0)
	dp.AddNeighborStatic(0, 0xc0000202, [6]byte{2, 2, 2, 2, 2, 0})
	dp.SetInterfaceAddr6(0, hbSrc6)
	dp.AddConnected6(hbIP6(2, 0), 64, 0)
	dp.AddNeighbor6Static(0, hbWire6, [6]byte{2, 2, 2, 2, 2, 0})
	dp.SetInterfaceAddr(1, 0x0a000101) // 10.0.1.1/24
	dp.AddNeighborStatic(1, 0x0a000102, [6]byte{2, 2, 2, 2, 2, 1})
	dp.SetInterfaceAddr6(1, hbMain6)
	dp.AddConnected6(hbIP6(1, 0), 64, 1)
	dp.AddNeighbor6Static(1, hbPeer6, [6]byte{2, 2, 2, 2, 2, 1})
	dp.SetInterfaceAddr(2, 0x0a000201) // 10.0.2.1/24
	dp.AddNeighborStatic(2, 0x0a000202, [6]byte{2, 2, 2, 2, 2, 2})
	dp.AddRouteV4(0x0a000006, 32, 0x0a000102, 1) // main: the other destination, by port 1
	dp.AddRouteV4(0x0a000005, 32, 0x0a000102, 1) // main: the neighbor's address, by port 1 (the wrong table's answer)
	if record {
		dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, f []byte) {
			s := hbParse(f[14:], int(m.OutputIf))
			g.mu.Lock()
			g.graph = append(g.graph, s)
			g.mu.Unlock()
		}
	}
	r, stop := start(dp)
	t.Cleanup(stop)
	r.Exec(func(dp *dataplane.Dataplane) { dp.AddRouteV4(0x0a000005, 32, 0x0a000202, 2) }) // blue: the neighbor, by port 2
	r.SetTestGraphOnlyPorts(1, 2)
	r.SetTestPortIfIndexes(hbWireIf, 0, 0)
	r.FibIDs = map[string]dataplane.FibID{"main": 0, "blue": 1}
	g.r = r
	g.e = &Engine{}
	g.e.run.Store(r)
	peers := map[netip.Addr]string{
		netip.AddrFrom4(hbBlue4):  "blue",
		netip.AddrFrom4(hbWire4):  "",
		netip.AddrFrom16(hbPeer6): "",
	}
	g.e.peerTable.Store(&peers)
	g.st = g.newState()
	return g
}

// newState is a pump's state of its own, over the rig's wire.
func (g *hbRig) newState() *hostEgressState {
	record := g.record
	return newHostEgressState(func(ifIndex int, _ afpacket.VirtioHdr, frame []byte) error {
		if !record {
			return nil
		}
		s := hbParse(frame[14:], ifIndex)
		if g.atWire != nil {
			g.atWire(s)
		}
		g.mu.Lock()
		g.wire = append(g.wire, s)
		g.mu.Unlock()
		return nil
	}, newHostGraphQueue())
}

// The five flows of the rig, each by the way it leaves.
func (g *hbRig) blueBGP(seq uint32) hostPkt { return hostPkt{ip: hbTCP4(hbSrc4, hbBlue4, 179, seq)} }  // graph, table blue, port 2
func (g *hbRig) other(seq uint32) hostPkt   { return hostPkt{ip: hbTCP4(hbMain4, hbOther4, 80, seq)} } // graph, by its source, port 1
func (g *hbRig) bgp6(seq uint32) hostPkt    { return hostPkt{ip: hbTCP6(hbMain6, hbPeer6, 179, seq)} } // graph, table main, port 1
func (g *hbRig) wire4(seq uint32) hostPkt   { return hostPkt{ip: hbTCP4(hbSrc4, hbWire4, 179, seq)} }  // wire
func (g *hbRig) wire6(seq uint32) hostPkt   { return hostPkt{ip: hbTCP6(hbSrc6, hbWire6, 8080, seq)} } // wire
func (g *hbRig) add(p hostPkt)              { g.e.addHostPkt(p, g.st) }
func (g *hbRig) flush()                     { g.st.endDrain(); hbConsumeNow(g.e, g.st.graphq) }
func (g *hbRig) settle() {
	g.r.Exec(func(*dataplane.Dataplane) {})
	g.r.Exec(func(*dataplane.Dataplane) {})
}
func (g *hbRig) seen() (graph, wire []hbSeen) {
	g.settle()
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.graph), slices.Clone(g.wire)
}

// warm sends one packet of each flow, so that the pump remembers every
// destination's way out and asks no worker for it afterwards.
func (g *hbRig) warm() {
	for _, p := range []hostPkt{g.blueBGP(0), g.other(0), g.bgp6(0), g.wire4(0), g.wire6(0)} {
		g.add(p)
	}
	g.flush()
	g.settle()
	g.mu.Lock()
	g.graph, g.wire = nil, nil
	g.mu.Unlock()
}

// hold keeps the rig's worker, and the runner's sequencer with it, in a
// command until the returned release is called (twice does no harm; the
// test's end calls it too): what a large route batch does to a router for
// some milliseconds.
func (g *hbRig) hold(t testing.TB) (release func()) {
	t.Helper()
	held, free, freed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		g.r.Exec(func(*dataplane.Dataplane) { close(held); <-free })
		close(freed)
	}()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("the worker never took the command that holds it")
	}
	release = sync.OnceFunc(func() { close(free); <-freed })
	t.Cleanup(release)
	return release
}

// start runs the engine's pump and its graph consumer over the rig's state,
// as hostPump does, fed by the returned queue. stop ends them as a shutdown
// does and returns when both have.
func (g *hbRig) start(t testing.TB) (out chan hostPkt, stop func()) {
	t.Helper()
	out = make(chan hostPkt, 2048)
	done, pumped := make(chan struct{}), make(chan struct{})
	go func() {
		g.e.pumpHostEgress(out, done, g.st)
		close(pumped)
	}()
	stop = sync.OnceFunc(func() {
		close(done)
		select {
		case <-pumped:
		case <-time.After(30 * time.Second):
			t.Error("the pump and its graph consumer did not stop")
		}
	})
	t.Cleanup(stop)
	return out, stop
}

// hbWait polls for ok, and reports whether it held within limit.
func hbWait(limit time.Duration, ok func() bool) bool {
	for deadline := time.Now().Add(limit); !ok(); time.Sleep(200 * time.Microsecond) {
		if time.Now().After(deadline) {
			return false
		}
	}
	return true
}

// hbCounters is the egress accounting, for deltas.
type hbCounters struct {
	injected, sent, batches, graphPkts                                      uint64
	queueFull, graphFull, refused, noTable, noRunner, superFrame, malformed uint64
}

func hbCount() hbCounters {
	return hbCounters{hsInjected.Load(), hsSent.Load(), hsGraphBatches.Load(), hsGraphPkts.Load(),
		hsDropQueueFull.Load(), hsDropGraphQueueFull.Load(), hsDropRefused.Load(), hsDropResolve[dataplane.EgressNoTable].Load(),
		hsDropNoRunner.Load(), hsDropSuperFrame.Load(), hsDropMalformed.Load()}
}

func (a hbCounters) since(b hbCounters) hbCounters {
	return hbCounters{a.injected - b.injected, a.sent - b.sent, a.batches - b.batches, a.graphPkts - b.graphPkts,
		a.queueFull - b.queueFull, a.graphFull - b.graphFull, a.refused - b.refused, a.noTable - b.noTable,
		a.noRunner - b.noRunner, a.superFrame - b.superFrame, a.malformed - b.malformed}
}

// The worker takes no command (a route batch has the sequencer) while the
// stack queues packets for a port and packets for the graph, turn about.
// Every packet for the port is written while the worker is still held: the
// pump waits for no worker. The packets for the graph wait in their queue,
// and when the worker is free they leave in order, 64 to a command.
func TestHostPumpWritesToPortsWhileTheWorkerIsHeld(t *testing.T) {
	g := newHBRig(t)
	g.warm()
	out, stop := g.start(t)
	release := g.hold(t)
	const n = 256 // of each kind
	before := hbCount()
	for i := uint32(0); i < n; i++ {
		out <- g.blueBGP(i)
		out <- g.wire4(i)
	}
	if !hbWait(10*time.Second, func() bool { return hbCount().since(before).sent == n }) {
		t.Errorf("with the worker held, %d of %d packets for the port were written: the pump is waiting for the worker",
			hbCount().since(before).sent, n)
	}
	if d := hbCount().since(before); d.injected != 0 || d.batches != 0 || d.queueFull != 0 || d.graphFull != 0 {
		t.Errorf("with the worker held: %+v; want nothing injected and nothing dropped", d)
	}
	release()
	stop()
	d := hbCount().since(before)
	// The consumer had taken the first packets when it met the held worker;
	// the rest waited, and left 64 to a command.
	if want := uint64(1 + (n+hostDrainBatch-1)/hostDrainBatch); d.batches > want {
		t.Errorf("%d graph packets left in %d commands, want at most %d: they are to share commands", n, d.batches, want)
	}
	if d.graphPkts != n || d.injected != n || d.sent != n || d.graphFull != 0 || d.queueFull != 0 {
		t.Errorf("%+v; want %d submitted, injected and written, none dropped", d, n)
	}
	graph, wire := g.seen()
	if len(graph) != n || len(wire) != n {
		t.Fatalf("the dataplane transmitted %d and the wire took %d, want %d each", len(graph), len(wire), n)
	}
	for i := range graph {
		if graph[i] != (hbSeen{netip.AddrFrom4(hbBlue4), uint32(i), 2}) || wire[i] != (hbSeen{netip.AddrFrom4(hbWire4), uint32(i), hbWireIf}) {
			t.Fatalf("packet %d: the dataplane sent %v and the wire took %v", i, graph[i], wire[i])
		}
	}
}

// The worker is held for longer than the graph queue covers. What does not
// fit is dropped there and counted there: the stack's own queue loses
// nothing, and every packet for a port is written.
func TestHostGraphQueueOverflowLosesOnlyGraphPackets(t *testing.T) {
	g := newHBRigOn(t, runner.NewTestRunner, false)
	g.warm()
	out, stop := g.start(t)
	release := g.hold(t)
	const n = hostGraphQueueDepth + 1000 // of each kind
	enqueue := hostEnqueue(out)
	graph, wire := g.blueBGP(0).ip, g.wire4(0).ip
	before := hbCount()
	for i := 0; i < n; i++ {
		enqueue(graph, hoststack.GSOInfo{})
		enqueue(wire, hoststack.GSOInfo{})
		if i%256 == 255 { // the stack's own queue is not what is being filled
			hbWait(10*time.Second, func() bool { return len(out) == 0 })
		}
	}
	if !hbWait(10*time.Second, func() bool { return hbCount().since(before).sent == n }) {
		t.Errorf("with the worker held, %d of %d packets for the port were written", hbCount().since(before).sent, n)
	}
	d := hbCount().since(before)
	// The consumer holds up to one batch it took before it met the worker.
	if lo, hi := uint64(n-hostGraphQueueDepth-hostDrainBatch), uint64(n-hostGraphQueueDepth-1); d.graphFull < lo || d.graphFull > hi {
		t.Errorf("%d graph packets queued against a queue of %d: %d dropped there, want %d to %d", n, hostGraphQueueDepth, d.graphFull, lo, hi)
	}
	if d.queueFull != 0 || d.injected != 0 {
		t.Errorf("with the worker held: %+v; want no drop at the stack's queue and nothing injected yet", d)
	}
	release()
	stop()
	d = hbCount().since(before)
	if d.injected+d.graphFull != n || d.sent != n || d.queueFull != 0 || d.refused != 0 || d.noRunner != 0 {
		t.Errorf("%+v; want injected and graph-queue drops to add up to %d, %d written, and no other drop", d, n, n)
	}
	if high := hsGraphQueueHigh.Load(); high != hostGraphQueueDepth {
		t.Errorf("the graph queue's high-water mark is %d, want %d: it was full", high, hostGraphQueueDepth)
	}
}

// Five flows interleaved (IPv4 and IPv6, two tables, by the graph and by a
// port): each arrives whole and in the order it was queued, by its own way
// out.
func TestHostEgressKeepsEachFlowInOrder(t *testing.T) {
	g := newHBRig(t)
	flows := []struct {
		name string
		mk   func(uint32) hostPkt
		dst  netip.Addr
		by   int
		wire bool
	}{
		{"BGP to a neighbor of blue", g.blueBGP, netip.AddrFrom4(hbBlue4), 2, false},
		{"another service's packet", g.other, netip.AddrFrom4(hbOther4), 1, false},
		{"BGP over IPv6 to a neighbor of main", g.bgp6, netip.AddrFrom16(hbPeer6), 1, false},
		{"BGP to a neighbor on a port", g.wire4, netip.AddrFrom4(hbWire4), hbWireIf, true},
		{"IPv6 by a port", g.wire6, netip.AddrFrom16(hbWire6), hbWireIf, true},
	}
	const n = 60 // packets a flow: 300 in all, five drains
	next := make([]uint32, len(flows))
	out, stop := g.start(t)
	before := hbCount()
	for i, queued := 0, 0; queued < n*len(flows); i++ {
		f := (i*i + i/3) % len(flows) // uneven turns, runs of one flow among them
		if next[f] < n {
			out <- flows[f].mk(next[f])
			next[f]++
			queued++
		}
	}
	stop()
	if d := hbCount().since(before); d.graphPkts != 3*n || d.injected != 3*n || d.sent != 2*n || d.batches >= 3*n {
		t.Errorf("%+v; want %d through the graph in fewer commands than that, and %d written to the wire", d, 3*n, 2*n)
	}
	graph, wire := g.seen()
	for _, f := range flows {
		from := graph
		if f.wire {
			from = wire
		}
		var got []uint32
		for _, s := range from {
			if s.dst == f.dst {
				if s.by != f.by {
					t.Fatalf("%s: packet %d left by %d, want %d", f.name, s.seq, s.by, f.by)
				}
				got = append(got, s.seq)
			}
		}
		if len(got) != n || !slices.IsSorted(got) {
			t.Errorf("%s: %d packets arrived, in order %v; want %d in the order sent: %v", f.name, len(got), slices.IsSorted(got), n, got)
		}
	}
}

// A destination reached through the graph turns up behind a port, with its
// earlier packets still in the graph queue: the first packet for the port
// is written only when all of them have been submitted. Until then, and
// with the worker held, a packet of another destination is written to its
// port at once.
func TestHostEgressWaitsForQueuedGraphPacketsWhenTheirDestinationTurnsToAPort(t *testing.T) {
	g := newHBRig(t)
	g.warm()
	other := netip.AddrFrom4(hbOther4)
	// The other destination is by port 0 from now on. The pump still
	// remembers it as reached through the graph.
	g.r.Exec(func(dp *dataplane.Dataplane) { dp.AddRouteV4(0x0a000006, 32, 0xc0000202, 0) })
	consumed := make(chan struct{})
	go g.e.hostGraphConsume(g.st.graphq, consumed)
	defer func() { close(g.st.graphq.ch); <-consumed }()

	before := hbCount()
	var atWire []string
	g.atWire = func(s hbSeen) {
		atWire = append(atWire, fmt.Sprintf("%s#%d after %d graph packets", s.dst, s.seq, hbCount().since(before).graphPkts))
	}
	release := g.hold(t)
	const queued = 3*hostDrainBatch + 10 // more than the command the consumer is in, and the next
	for i := uint32(1); i <= queued; i++ {
		g.add(g.other(i))
	}
	g.add(g.wire4(1)) // another destination, by a port
	if want := []string{"192.0.2.2#1 after 0 graph packets"}; !slices.Equal(atWire, want) {
		t.Fatalf("with the worker held and %d packets queued for the graph, written to the wire: %q; want %q", queued, atWire, want)
	}
	// What the pump remembered of the destination goes. Its next packet is
	// resolved afresh, which waits for the worker like every command.
	delete(g.st.cache, egressKey{dst: other, table: "main"})
	added := make(chan struct{})
	go func() {
		g.add(g.other(queued + 1))
		g.add(g.other(queued + 2))
		close(added)
	}()
	select {
	case <-added:
		t.Fatal("a destination was resolved while the worker was held")
	case <-time.After(20 * time.Millisecond):
	}
	release()
	<-added
	g.st.endDrain()
	want := []string{"192.0.2.2#1 after 0 graph packets",
		fmt.Sprintf("10.0.0.6#%d after %d graph packets", queued+1, queued),
		fmt.Sprintf("10.0.0.6#%d after %d graph packets", queued+2, queued)}
	if !slices.Equal(atWire, want) {
		t.Errorf("written to the wire: %q\nwant: %q", atWire, want)
	}
	if d := hbCount().since(before); d.graphPkts != queued || d.injected != queued || d.sent != 3 || d.graphFull != 0 {
		t.Errorf("%+v; want %d through the graph and 3 written to the wire", d, queued)
	}
	// The queued packets were looked up when the graph dispatched them,
	// after the route changed: they left by port 0 too, in order.
	graph, _ := g.seen()
	if len(graph) != queued {
		t.Fatalf("the dataplane transmitted %d packets, want %d", len(graph), queued)
	}
	for i, s := range graph {
		if s != (hbSeen{other, uint32(i + 1), 0}) {
			t.Fatalf("the dataplane's packet %d is %v, want %v", i, s, hbSeen{other, uint32(i + 1), 0})
		}
	}
}

// One command carries packets with four different ends: taken in the
// neighbor's table, taken in the table of its source address, refused for
// want of a buffer, and not injected because its table is gone. Each is
// counted once, under its own name.
func TestHostEgressCountsEachPacketOfABatchOnce(t *testing.T) {
	g := newHBRig(t)
	// A neighbor whose table went after the pump resolved it.
	gone := netip.MustParseAddr("10.0.0.7")
	peers := map[netip.Addr]string{netip.AddrFrom4(hbBlue4): "blue", gone: "green"}
	g.e.peerTable.Store(&peers)
	g.st.cache[egressKey{dst: gone, table: "green"}] = egressL2{ifIndex: runner.TunnelIfIndex}
	g.add(g.blueBGP(100)) // both destinations are resolved before the buffers go
	g.add(g.other(100))
	g.flush()
	g.settle()

	// Two buffers are left: the dataplane takes two packets and refuses the rest.
	var held []dataplane.BufferID
	var noBuffer uint64
	g.r.Exec(func(dp *dataplane.Dataplane) {
		for {
			id, ok := dp.Pool.Alloc()
			if !ok {
				break
			}
			held = append(held, id)
		}
		dp.Pool.FreeN(held[len(held)-2:])
		held = held[:len(held)-2]
		noBuffer = dp.Drops[dataplane.ErrNoBuffer]
	})
	super := hostPkt{ip: append(hbTCP4(hbSrc4, hbBlue4, 179, 9), make([]byte, 100)...),
		gso: hoststack.GSOInfo{Kind: 4, MSS: 10, L3HdrLen: 20}}

	before := hbCount()
	g.add(g.blueBGP(0))                                             // taken, in blue
	g.add(hostPkt{ip: hbTCP4(hbSrc4, [4]byte(gone.As4()), 179, 0)}) // its table is gone
	g.add(g.other(0))                                               // taken, by its source
	g.add(super)                                                    // a super-frame: never queued
	g.add(g.blueBGP(1))                                             // refused
	g.add(g.other(1))                                               // refused
	// Queued is not injected: nothing but the super-frame is counted yet.
	if d := hbCount().since(before); d != (hbCounters{superFrame: 1}) {
		t.Errorf("before the queue was emptied: %+v, want the super-frame counted and nothing else", d)
	}
	g.flush()
	g.r.Exec(func(dp *dataplane.Dataplane) {
		noBuffer = dp.Drops[dataplane.ErrNoBuffer] - noBuffer
		dp.Pool.FreeN(held)
	})
	want := hbCounters{injected: 2, refused: 2, noTable: 1, superFrame: 1, batches: 1, graphPkts: 5}
	if d := hbCount().since(before); d != want {
		t.Errorf("counted %+v\nwant    %+v", d, want)
	}
	if noBuffer != 2 {
		t.Errorf("the dataplane counted %d no-buffer drops, want 2", noBuffer)
	}
	graph, _ := g.seen()
	if n := len(graph); n != 4 || graph[2] != (hbSeen{netip.AddrFrom4(hbBlue4), 0, 2}) || graph[3] != (hbSeen{netip.AddrFrom4(hbOther4), 0, 1}) {
		t.Errorf("the dataplane transmitted %v, want (after the two that resolved the destinations) the first packet of each flow by its port", graph)
	}
}

// Packets wait in the graph queue while the runner is replaced. They are
// injected into the one that replaced it, by the names of their tables,
// which it numbers otherwise: nothing of the first runner crossed the queue.
func TestHostGraphQueueFollowsAReplacedRunner(t *testing.T) {
	g := newHBRig(t)
	g.add(g.blueBGP(0))
	g.flush()
	if graph, _ := g.seen(); !slices.Equal(graph, []hbSeen{{netip.AddrFrom4(hbBlue4), 0, 2}}) {
		t.Fatalf("on the first runner the dataplane transmitted %v", graph)
	}
	g.add(g.blueBGP(1)) // queued, with the first runner in place
	g.add(g.blueBGP(2))
	g.st.endDrain()

	// The second runner: blue is its table 2 (table 1 is another), and the
	// neighbor is by port 1 there.
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 3})
	for i := uint16(0); i < 3; i++ {
		dp.SetPortMAC(i, [6]byte{2, 1, 1, 1, 1, byte(i)})
		dp.BindInterfaceV4Fib(i, 0)
	}
	dp.BindInterfaceV4Fib(1, 2)
	dp.BindInterfaceV4Fib(2, 1)
	dp.SetInterfaceAddr(0, 0xc0000201)
	dp.SetInterfaceAddr(1, 0x0a000101)
	dp.SetInterfaceAddr(2, 0x0a000201)
	dp.AddNeighborStatic(1, 0x0a000102, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddNeighborStatic(2, 0x0a000202, [6]byte{2, 2, 2, 2, 2, 2})
	dp.AddRouteV4(0x0a000005, 32, 0x0a000102, 1) // blue (table 2): by port 1
	dp.AddRouteV4(0x0a000005, 32, 0x0a000202, 2) // table 1: by port 2
	var second []hbSeen
	var mu sync.Mutex
	dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, f []byte) {
		mu.Lock()
		second = append(second, hbParse(f[14:], int(m.OutputIf)))
		mu.Unlock()
	}
	r2, stop := runner.NewTestRunner(dp)
	defer stop()
	r2.SetTestGraphOnlyPorts(1, 2)
	r2.FibIDs = map[string]dataplane.FibID{"main": 0, "red": 1, "blue": 2}
	g.e.run.Store(r2)
	before := hbCount()
	hbConsumeNow(g.e, g.st.graphq)
	g.add(g.blueBGP(3)) // and a packet queued after
	g.flush()
	r2.Exec(func(*dataplane.Dataplane) {})
	r2.Exec(func(*dataplane.Dataplane) {})
	mu.Lock()
	defer mu.Unlock()
	blue := netip.AddrFrom4(hbBlue4)
	if !slices.Equal(second, []hbSeen{{blue, 1, 1}, {blue, 2, 1}, {blue, 3, 1}}) {
		t.Errorf("the replacing runner transmitted %v, want packets 1, 2 and 3 by port 1, its table blue's way", second)
	}
	if d := hbCount().since(before); d != (hbCounters{injected: 3, batches: 2, graphPkts: 3}) {
		t.Errorf("counted %+v, want 3 injected in two commands", d)
	}
}

// The workers stop, or the runner goes, while packets wait in the graph
// queue: each is a no-dataplane drop, counted once, no command is counted
// (none ran), and the pump remembers nothing more than it did.
func TestHostGraphQueueOnAStoppedRunner(t *testing.T) {
	for _, gone := range []string{"stopped", "absent"} {
		g := newHBRig(t)
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
		dp.SetPortMAC(1, [6]byte{2, 1, 1, 1, 1, 1})
		dp.BindInterfaceV4Fib(1, 0)
		dp.SetInterfaceAddr(1, 0x0a000101)
		dp.AddNeighborStatic(1, 0x0a000102, [6]byte{2, 2, 2, 2, 2, 1})
		dp.AddRouteV4(0x0a000005, 32, 0x0a000102, 1)
		dp.AddRouteV4(0x0a000006, 32, 0x0a000102, 1)
		r, stop := runner.NewTestRunner(dp)
		r.SetTestGraphOnlyPorts(1)
		r.FibIDs = map[string]dataplane.FibID{"main": 0, "blue": 0}
		g.e.run.Store(r)
		before := hbCount()
		g.add(g.blueBGP(0))
		g.add(g.other(0))
		g.add(g.blueBGP(1))
		remembered := len(g.st.cache)
		stop()
		if gone == "absent" {
			g.e.run.Store(nil)
		}
		g.flush()
		if d := hbCount().since(before); d != (hbCounters{noRunner: 3}) {
			t.Errorf("runner %s: counted %+v, want 3 no-dataplane drops and nothing else", gone, d)
		}
		g.add(g.bgp6(0)) // a destination not resolved yet
		g.flush()
		if len(g.st.cache) != remembered || len(g.st.graphq.ch) != 0 {
			t.Errorf("runner %s: the pump remembers %d destinations (it did %d) and %d packets are queued", gone, len(g.st.cache), remembered, len(g.st.graphq.ch))
		}
	}
}

// A stop finds packets in both queues (the worker is held, so the graph
// queue cannot empty) and more arrive just after, a session's last: all of
// them are sent before the pump reports that it has stopped, by a port and
// through the graph, and neither goroutine is left behind. The worker is
// freed only after the pump has run out of packets, so the report waits for
// the graph consumer. Fifty stops in a row, each a pump and a consumer of
// its own.
func TestHostPumpStopSendsWhatBothQueuesHold(t *testing.T) {
	g := newHBRig(t)
	g.warm()
	blue, w := netip.AddrFrom4(hbBlue4), netip.AddrFrom4(hbWire4)
	settle := func() int {
		n := runtime.NumGoroutine()
		for i := 0; i < 200; i++ {
			time.Sleep(5 * time.Millisecond)
			if m := runtime.NumGoroutine(); m == n {
				break
			} else {
				n = m
			}
		}
		return n
	}
	goroutines := settle()
	for round := 0; round < 50; round++ {
		g.mu.Lock()
		g.graph, g.wire = nil, nil
		g.mu.Unlock()
		g.st = g.newState()
		g.st.cache[egressKey{dst: blue, table: "blue"}] = egressL2{ifIndex: runner.TunnelIfIndex}
		g.add(g.wire4(0)) // resolved before the worker is held
		g.wire = nil
		out := make(chan hostPkt, 2048)
		done, pumped := make(chan struct{}), make(chan struct{})
		before := hbCount()
		release := g.hold(t)
		for _, p := range []hostPkt{g.blueBGP(0), g.wire4(1), g.blueBGP(1), g.wire4(2)} {
			out <- p
		}
		go func() {
			g.e.pumpHostEgress(out, done, g.st)
			close(pumped)
		}()
		close(done)
		var released atomic.Bool
		go func() {
			time.Sleep(hostDrainIdle / 5)
			out <- g.blueBGP(2) // queued after the stop
			out <- g.wire4(3)
			// The pump has nothing more to wait for, and the graph queue
			// still holds packets: the worker is free only now.
			time.Sleep(2 * hostDrainIdle)
			released.Store(true)
			release()
		}()
		select {
		case <-pumped:
		case <-time.After(10 * time.Second):
			t.Fatalf("round %d: the pump did not stop", round)
		}
		if !released.Load() {
			t.Fatalf("round %d: the pump reported that it had stopped with packets for the graph still queued behind a held worker", round)
		}
		// Counted when it stopped, not some time after.
		if d := hbCount().since(before); d != (hbCounters{injected: 3, graphPkts: 3, batches: d.batches, sent: 3}) || d.batches == 0 {
			t.Fatalf("round %d: when the pump had stopped: %+v, want 3 injected and 3 written to the wire", round, d)
		}
		graph, wire := g.seen()
		if !slices.Equal(graph, []hbSeen{{blue, 0, 2}, {blue, 1, 2}, {blue, 2, 2}}) ||
			!slices.Equal(wire, []hbSeen{{w, 1, hbWireIf}, {w, 2, hbWireIf}, {w, 3, hbWireIf}}) {
			t.Fatalf("round %d: the dataplane transmitted %v and the wire took %v", round, graph, wire)
		}
	}
	if after := settle(); after > goroutines {
		t.Errorf("%d goroutines before fifty stops and %d after: a pump or a consumer was left behind", goroutines, after)
	}
}

// A lone packet leaves at once: neither the pump nor the graph consumer
// waits for a second one, nor for a timer, to make a batch of it.
func TestHostPumpSendsALonePacketAtOnce(t *testing.T) {
	// The pump alone, with nothing behind it that takes time: from queued
	// to the end of its drain.
	out := make(chan hostPkt, 2048)
	done, pumped := make(chan struct{}), make(chan struct{})
	flushed := make(chan int, 1)
	added := 0
	go pumpHostPkts(out, done, pumped, func(hostPkt) { added++ }, func() { flushed <- added; added = 0 })
	const n = 200
	took := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		start := time.Now()
		out <- hostPkt{} // and nothing behind it
		select {
		case got := <-flushed:
			if got != 1 {
				t.Fatalf("packet %d: a drain of %d packets, and one was queued", i, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("packet %d was not sent: the pump waits for more than one packet", i)
		}
		took = append(took, time.Since(start))
	}
	close(done)
	<-pumped
	// A wait of a millisecond to fill a batch would put every packet over
	// this; a busy machine puts a few.
	slices.Sort(took)
	if median := took[n/2]; median > time.Millisecond {
		t.Errorf("the median lone packet took %v from queued to the end of its drain (the slowest %v): something waits before sending", median, took[n-1])
	}

	// And through the graph queue, on a worker that takes a command at
	// once: from queued to injected, a command for each.
	g := newHBRigOn(t, runner.NewBusyTestRunner, true)
	g.warm()
	egress, _ := g.start(t)
	before := hbCount()
	took = took[:0]
	for i := uint32(0); i < n; i++ {
		start := time.Now()
		egress <- g.blueBGP(i)
		if !hbWait(5*time.Second, func() bool { return hbCount().since(before).injected == uint64(i)+1 }) {
			t.Fatalf("lone packet %d was not injected", i)
		}
		took = append(took, time.Since(start))
	}
	if d := hbCount().since(before); d != (hbCounters{injected: n, batches: n, graphPkts: n}) {
		t.Errorf("%d lone packets: counted %+v; want a command each", n, d)
	}
	slices.Sort(took)
	if median := took[n/2]; median > 2*time.Millisecond {
		t.Errorf("the median lone packet took %v from queued to injected (the slowest %v): something waits before injecting", median, took[n-1])
	}
}
