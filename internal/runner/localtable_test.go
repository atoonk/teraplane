package runner

import (
	"maps"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// A packet injected for a named table carries the table and nothing resolved
// in it. The worker runs the commands in its mailbox before it dispatches the
// frames those commands left, so a route change posted right behind the
// injection runs first: here it deletes the route to the peer and adds an
// unrelated one in another table, which takes the adjacency index the deleted
// route gave back. A packet that carried that index would leave by the
// unrelated route's port. Looked up at dispatch, it leaves by the peer's port
// or, when the change won the race, is dropped for want of a route.
func TestInjectLocalInTableSurvivesRouteChurnInTheMailbox(t *testing.T) {
	const peer, unrelated = uint32(0x0a000005), uint32(0x0b000005)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 3})
	for i := uint16(0); i < 3; i++ {
		dp.SetPortMAC(i, [6]byte{2, 1, 1, 1, 1, byte(i)})
		dp.BindInterfaceV4Fib(i, 0)
		dp.SetInterfaceAddr(i, 0xc0000201+uint32(i)*256) // 192.0.2.1, 192.0.3.1, 192.0.4.1
	}
	dp.BindInterfaceV4Fib(1, 1) // port 1 is the peer's table; the source address (port 0) is main's
	dp.AddNeighborStatic(1, 0xc0000302, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddNeighborStatic(2, 0xc0000402, [6]byte{2, 2, 2, 2, 2, 2})
	dp.AddRouteV4(peer, 32, 0xc0000302, 1)
	var good, wrong, other atomic.Int32
	dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, _ []byte) {
		switch m.OutputIf {
		case 1:
			good.Add(1)
		case 2:
			wrong.Add(1)
		default:
			other.Add(1)
		}
	}
	r, stopWorker := NewTestRunner(dp)
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			stopWorker()
		}
	}
	defer stop()
	r.FibIDs = map[string]dataplane.FibID{"main": 0, "blue": 1}

	// 192.0.2.1 -> 10.0.0.5, TCP to port 179.
	pkt := []byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, 2, 1, 10, 0, 0, 5,
		0xab, 1, 0, 179, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0}
	inBlue := []HostInject{{IP: pkt, Table: "blue", InTable: true}}
	// adjTo is the index of the complete adjacency that rewrites to mac, or 0.
	adjTo := func(dp *dataplane.Dataplane, mac [6]byte) int {
		for i := range dp.Adj {
			if a := &dp.Adj[i]; a.L2Len != 0 && [6]byte(a.L2[:6]) == mac {
				return i
			}
		}
		return 0
	}
	var reused atomic.Int32 // changes after which the peer's adjacency index was the unrelated route's
	gone := func(dp *dataplane.Dataplane) {
		was := adjTo(dp, [6]byte{2, 2, 2, 2, 2, 1})
		dp.DeleteRouteV4ByFib(1, peer, 32)
		dp.AddRouteV4(unrelated, 32, 0xc0000402, 2)
		if was != 0 && adjTo(dp, [6]byte{2, 2, 2, 2, 2, 2}) == was {
			reused.Add(1)
		}
	}
	back := func(dp *dataplane.Dataplane) {
		dp.DeleteRouteV4ByFib(0, unrelated, 32)
		dp.AddRouteV4(peer, 32, 0xc0000302, 1)
	}
	var droppedBefore uint64
	var reusedBefore int32
	check := func(what string, sent int) {
		t.Helper()
		var noRoute, panics uint64
		r.Exec(func(dp *dataplane.Dataplane) { noRoute, panics = dp.Drops[dataplane.ErrNoRoute], dp.Panics })
		// The hazard has to have been there: the change ran before the
		// packet's frame was dispatched (it found no route), and the index
		// the packet would have carried was the unrelated route's by then.
		if noRoute == droppedBefore || reused.Load() == reusedBefore {
			t.Errorf("%s: %d packets were dispatched after the change and the adjacency index was reused %d times; the test needs both to happen",
				what, noRoute-droppedBefore, reused.Load()-reusedBefore)
		}
		droppedBefore, reusedBefore = noRoute, reused.Load()
		t.Logf("%s: %d by the peer's port, %d dropped with the route gone, %d by the unrelated route's port",
			what, good.Load(), noRoute, wrong.Load())
		if wrong.Load() != 0 || other.Load() != 0 {
			t.Errorf("%s: %d packets left by the unrelated route's port and %d by another: port 2 was never a route to the peer",
				what, wrong.Load(), other.Load())
		}
		if got := uint64(good.Load()) + noRoute; got != uint64(sent) || panics != 0 {
			t.Errorf("%s: %d packets accounted for of %d, %d panics", what, got, sent, panics)
		}
	}

	// The change in the same command as the injection, every time: the
	// packet is in a frame the worker has not dispatched yet. (It is
	// dropped, unless the command that puts the route back got into the
	// same visit to the mailbox: then the route is there at dispatch.)
	const rounds = 300
	for i := 0; i < rounds; i++ {
		r.Exec(func(dp *dataplane.Dataplane) {
			dp.InjectLocalInTable(pkt, 1)
			gone(dp)
		})
		r.Exec(back)
	}
	check("changed before dispatch", rounds)
	// And as two commands, the route change queued behind the sender's
	// while the worker is busy with a third: it takes both in one visit to
	// its mailbox, and dispatches after.
	w := r.Workers[0]
	for i := 0; i < rounds; i++ {
		busy, injected, changed := make(chan struct{}), make(chan HostInjectResult, 1), make(chan struct{})
		entered := make(chan struct{})
		w.post(func(*dataplane.Dataplane) { close(entered); <-busy })
		// The worker is in the blocking command, so that command is out of
		// the mailbox: what the mailbox holds next is the injection.
		<-entered
		go func() { injected <- r.InjectHostBatch(inBlue) }()
		for deadline := time.Now().Add(5 * time.Second); len(w.mbox) == 0; {
			if time.Now().After(deadline) {
				t.Fatal("the injection was never queued")
			}
			time.Sleep(50 * time.Microsecond)
		}
		w.post(func(dp *dataplane.Dataplane) { gone(dp); close(changed) })
		close(busy)
		if res := <-injected; res != (HostInjectResult{Accepted: 1}) {
			t.Fatalf("round %d: inject = %+v", i, res)
		}
		<-changed
		r.Exec(back)
	}
	check("changed by the next command in the mailbox", 2*rounds)
	// With nothing changing, the packet leaves by the peer's port.
	r.Exec(func(*dataplane.Dataplane) {})
	r.Exec(func(*dataplane.Dataplane) {})
	before := good.Load()
	if res := r.InjectHostBatch(inBlue); res != (HostInjectResult{Accepted: 1}) {
		t.Fatalf("inject = %+v; want 1 accepted and nothing else", res)
	}
	r.Exec(func(*dataplane.Dataplane) {})
	r.Exec(func(*dataplane.Dataplane) {})
	if n := good.Load() - before; n != 1 {
		t.Errorf("%d packets left by the peer's port, want the one sent with its route in place", n)
	}

	if res := r.InjectHostBatch([]HostInject{{IP: pkt, Table: "green", InTable: true}}); res != (HostInjectResult{NoTable: 1}) {
		t.Errorf("a table the runner does not have: inject = %+v, want 1 no-table", res)
	}
	stop()
	if res := r.InjectHostBatch(inBlue); res != (HostInjectResult{Stopped: 1}) {
		t.Errorf("after the workers stopped: inject = %+v, want 1 stopped", res)
	}
}

// A runner whose workers have stopped resolves nothing: the answer is
// "stopped", not the unset one (ok, by port 0, with no header) that a caller
// would act on and remember.
func TestResolveEgressOnAStoppedRunnerIsStopped(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{2, 1, 1, 1, 1, 0})
	dp.BindInterfaceV4Fib(0, 0)
	dp.BindInterfaceV6Fib(0, 0)
	dp.SetInterfaceAddr(0, 0xc0000201)
	dp.AddConnectedV4(0xc0000200, 24, 0)
	dp.AddNeighborStatic(0, 0xc0000202, [6]byte{2, 2, 2, 2, 2, 1})
	r, stop := NewTestRunner(dp)
	r.SetTestGraphOnlyPorts(0)
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	v4, v6 := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::2")
	if _, idx, st := r.ResolveEgressInTable(v4, "main"); st != dataplane.EgressOK || idx != TunnelIfIndex {
		stop()
		t.Fatalf("with a worker: %s, ifindex %d; want ok, through the graph", st, idx)
	}
	stop()
	for _, dst := range []netip.Addr{v4, v6} {
		if l2, idx, st := r.ResolveEgressInTable(dst, "main"); st != dataplane.EgressStopped || l2 != nil || idx != 0 {
			t.Errorf("%s after the workers stopped: %s, ifindex %d, header %x; want stopped and nothing else", dst, st, idx, l2)
		}
	}
	if note := r.PingSend("main", v4, 1); note == "" {
		t.Error("an echo request after the workers stopped was reported sent")
	}
}

// One burst of the host stack's packets is one command to one worker,
// whatever tables its packets name: each is looked up in its own (the table
// named, main when it is named by "" or by name, the table of its source
// address when none is), a packet whose table this runner lacks is left out
// and counted, and the burst costs no allocation a packet.
func TestInjectHostBatchIsOneCommandForPacketsOfSeveralTables(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 3})
	for i := uint16(0); i < 3; i++ {
		dp.SetPortMAC(i, [6]byte{2, 1, 1, 1, 1, byte(i)})
		dp.BindInterfaceV4Fib(i, 0)
		dp.SetInterfaceAddr(i, 0xc0000201+uint32(i)*256) // 192.0.2.1, 192.0.3.1, 192.0.4.1
	}
	dp.BindInterfaceV4Fib(1, 1) // port 1 and its address are blue's
	dp.AddNeighborStatic(1, 0xc0000302, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddNeighborStatic(2, 0xc0000402, [6]byte{2, 2, 2, 2, 2, 2})
	dp.AddRouteV4(0x0a000005, 32, 0xc0000302, 1) // blue: by port 1
	dp.AddRouteV4(0x0a000005, 32, 0xc0000402, 2) // main: by port 2
	var mu sync.Mutex
	left := map[byte]uint16{} // packet number -> the port it left by
	dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, f []byte) {
		mu.Lock()
		left[f[14+27]] = m.OutputIf
		mu.Unlock()
	}
	// The worker's mailbox is served here, so that every command it is
	// sent is counted: one command and a command a packet look the same to
	// a caller, and the same in a mailbox that is looked at once.
	w := newWorker(0, dp, busyPort{}, -1)
	var commands atomic.Int64
	served := make(chan struct{})
	go func() {
		defer close(served)
		for {
			select {
			case fn := <-w.mbox:
				commands.Add(1)
				fn(dp)
				dp.RunPending() // as the worker does between two visits to its mailbox
			case <-w.stop:
				return
			}
		}
	}()
	r := &Runner{Workers: []*Worker{w}}
	stop := sync.OnceFunc(func() { w.requestStop(); <-served })
	defer stop()
	r.FibIDs = map[string]dataplane.FibID{"main": 0, "blue": 1}
	pkt := func(n, srcNet byte) []byte { // 192.0.<srcNet>.1 -> 10.0.0.5, TCP to port 179, numbered n
		return []byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 0, srcNet, 1, 10, 0, 0, 5,
			0xab, 1, 0, 179, 0, 0, 0, n, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0}
	}
	burst := []HostInject{
		{IP: pkt(0, 2), Table: "blue", InTable: true}, // an address of main, named blue
		{IP: pkt(1, 3)}, // an address of blue, named nothing
		{IP: pkt(2, 3), Table: "main", InTable: true}, // an address of blue, named main
		{IP: pkt(3, 3), InTable: true},                // an address of blue, named main by ""
		{IP: pkt(4, 2), Table: "green", InTable: true},
		{IP: pkt(5, 2)}, // an address of main, named nothing
	}

	sent := commands.Load()
	if res := r.InjectHostBatch(burst); res != (HostInjectResult{Accepted: 5, NoTable: 1}) {
		t.Errorf("inject = %+v, want 5 accepted and 1 with no table", res)
	}
	if n := commands.Load() - sent; n != 1 {
		t.Errorf("a burst of %d packets naming three tables was %d commands to the worker, want 1", len(burst), n)
	}
	r.Exec(func(*dataplane.Dataplane) {})
	r.Exec(func(*dataplane.Dataplane) {})
	mu.Lock()
	if want := map[byte]uint16{0: 1, 1: 1, 2: 2, 3: 2, 5: 2}; !maps.Equal(left, want) {
		t.Errorf("packets left by ports %v, want %v (1 is blue's way, 2 is main's)", left, want)
	}
	mu.Unlock()

	// A burst of 64 allocates what a burst of 2 does.
	small, big := burst[:2], make([]HostInject, 64)
	for i := range big {
		big[i] = burst[i%4]
	}
	r.InjectHostBatch(big) // the scratch grows once
	perSmall := testing.AllocsPerRun(50, func() { r.InjectHostBatch(small) })
	perBig := testing.AllocsPerRun(50, func() { r.InjectHostBatch(big) })
	if perBig > perSmall {
		t.Errorf("a burst of 64 packets allocates %.0f times and one of 2 allocates %.0f: something is allocated for each packet", perBig, perSmall)
	}

	// Refused by the dataplane: every buffer is held but one.
	var held []dataplane.BufferID
	r.Exec(func(dp *dataplane.Dataplane) {
		for {
			id, ok := dp.Pool.Alloc()
			if !ok {
				break
			}
			held = append(held, id)
		}
		dp.Pool.Free(held[len(held)-1])
		held = held[:len(held)-1]
	})
	res := r.InjectHostBatch(burst)
	r.Exec(func(dp *dataplane.Dataplane) { dp.Pool.FreeN(held) })
	if res != (HostInjectResult{Accepted: 1, Refused: 4, NoTable: 1}) {
		t.Errorf("with one buffer left: inject = %+v, want 1 accepted, 4 refused, 1 with no table", res)
	}
	stop()
	if res := r.InjectHostBatch(burst); res != (HostInjectResult{Stopped: len(burst)}) {
		t.Errorf("after the workers stopped: inject = %+v, want all %d stopped", res, len(burst))
	}
}
