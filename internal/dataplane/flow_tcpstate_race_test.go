package dataplane

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// collide runs a and b at the same moment n times over and reports how many
// rounds ended in a state ok rejects. Both goroutines spin on the round
// number, so the two updates start within nanoseconds of each other.
func collide(t *testing.T, n int64, reset, a, b func(), ok func() bool) (lost int) {
	t.Helper()
	if runtime.GOMAXPROCS(0) < 3 {
		t.Skip("needs three CPUs to make two updates collide")
	}
	var turn, done atomic.Int64
	var wg sync.WaitGroup
	run := func(op func()) {
		defer wg.Done()
		for i := int64(1); i <= n; i++ {
			for turn.Load() < i {
			}
			op()
			done.Add(1)
		}
	}
	wg.Add(2)
	go run(a)
	go run(b)
	for i := int64(1); i <= n; i++ {
		reset()
		turn.Store(i)
		for done.Load() < 2*i {
		}
		if !ok() {
			lost++
		}
	}
	wg.Wait()
	return lost
}

// The two directions of a conversation can be on two workers, and both update
// the flow's state word under a shard READ lock (not always the same shard:
// the reverse direction holds the reverse key's). trackTCP used to load the
// word, work out the next TCP state and store it, so anything written in
// between was gone: the other direction's FIN, a reset, the seen-reply mark,
// the sweeper's claim. Here two updates hit one record at the same moment,
// many times over, and every round has to end with both.
func TestFlowTCPStateConcurrentUpdates(t *testing.T) {
	const fin = tcpFlagFIN | tcpFlagACK
	cases := []struct {
		name string
		a, b func(ft *flowTable, f *flowRec, idx uint32)
		want func(st uint32) bool
		what string
	}{
		{
			name: "a FIN from each side",
			a:    func(ft *flowTable, f *flowRec, _ uint32) { ft.trackTCP(f, fin, false) },
			b:    func(ft *flowTable, f *flowRec, _ uint32) { ft.trackTCP(f, fin, true) },
			want: func(st uint32) bool {
				return st&flowStFinFwd != 0 && st&flowStFinRev != 0 && st&7 == flowTCPClosed
			},
			what: "both FINs and the closed state",
		},
		{
			name: "a FIN and the first reply",
			a:    func(ft *flowTable, f *flowRec, _ uint32) { ft.trackTCP(f, fin, false) },
			b:    func(ft *flowTable, f *flowRec, idx uint32) { ft.touch(f, idx, 11, 64, true) },
			want: func(st uint32) bool { return st&flowStFinFwd != 0 && st&flowStSeenReply != 0 },
			what: "the FIN and the seen-reply mark",
		},
		{
			name: "an RST against a FIN",
			a:    func(ft *flowTable, f *flowRec, _ uint32) { ft.trackTCP(f, tcpFlagRST, false) },
			b:    func(ft *flowTable, f *flowRec, _ uint32) { ft.trackTCP(f, fin, true) },
			want: func(st uint32) bool { return st&flowStRST != 0 && st&7 == flowTCPClosed },
			what: "the reset and the closed state",
		},
		{
			name: "a FIN against the sweeper's claim",
			a:    func(ft *flowTable, f *flowRec, _ uint32) { ft.trackTCP(f, fin, true) },
			b:    func(_ *flowTable, f *flowRec, _ uint32) { f.state.Or(flowStDying) },
			want: func(st uint32) bool { return st&flowStDying != 0 },
			what: "the dying mark",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ft := newTestFlowTable(t, 1024)
			idx := mustCreate(t, ft, fk(flowProtoTCP, 1, 2, 1000, 80), 10)
			f := ft.at(idx)
			fresh := f.state.Load()
			const n = 60000
			lost := collide(t, n,
				func() { f.state.Store(fresh) },
				func() { tc.a(ft, f, idx) },
				func() { tc.b(ft, f, idx) },
				func() bool { return tc.want(f.state.Load()) })
			if lost != 0 {
				t.Fatalf("%d of %d rounds lost an update: the record did not hold %s", lost, n, tc.what)
			}
		})
	}
}

// The CGNAT session has the same word and the same two writers: the outbound
// packet on one worker, the return on another.
func TestCGNATTCPStateConcurrentUpdates(t *testing.T) {
	var dp Dataplane
	pkt := func(flags uint8) []byte { return mkTCPFlags(lanHost, wanHost, 1234, 80, flags) }
	finPkt, rstPkt := pkt(0x11), pkt(0x04)
	track := func(se *cgSession, data []byte, fromRemote bool) {
		dp.cgTrackTCP(nil, se, 0, data, EthHeaderLen, IPv4HeaderLen, fromRemote, 0)
	}
	cases := []struct {
		name string
		a, b func(se *cgSession)
		want func(st uint32) bool
		what string
	}{
		{
			name: "a FIN from each side",
			a:    func(se *cgSession) { track(se, finPkt, false) },
			b:    func(se *cgSession) { track(se, finPkt, true) },
			want: func(st uint32) bool {
				return st&cgStateFinFwd != 0 && st&cgStateFinRev != 0 && cgTCPOf(st) == cgTCPClosed
			},
			what: "both FINs and the closed state",
		},
		{
			name: "an RST against a FIN",
			a:    func(se *cgSession) { track(se, rstPkt, true) },
			b:    func(se *cgSession) { track(se, finPkt, false) },
			want: func(st uint32) bool { return st&cgStateRST != 0 && cgTCPOf(st) == cgTCPClosed },
			what: "the reset and the closed state",
		},
		{
			name: "a FIN and the hairpin mark",
			a:    func(se *cgSession) { track(se, finPkt, true) },
			b:    func(se *cgSession) { se.state.Or(cgStateHairpin) },
			want: func(st uint32) bool { return st&cgStateFinRev != 0 && st&cgStateHairpin != 0 },
			what: "the FIN and the hairpin mark",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			se := &cgSession{}
			fresh := cgPackState(protoTCP, cgTCPEstablished, true)
			const n = 60000
			lost := collide(t, n,
				func() { se.state.Store(fresh) },
				func() { tc.a(se) },
				func() { tc.b(se) },
				func() bool { return tc.want(se.state.Load()) })
			if lost != 0 {
				t.Fatalf("%d of %d rounds lost an update: the session did not hold %s", lost, n, tc.what)
			}
		})
	}
}

// Closed is final for a CGNAT session too: a FIN after a reset is recorded and
// leaves the session closed, and only the reset reports the close.
func TestCGNATTCPClosedIsFinal(t *testing.T) {
	var dp Dataplane
	se := &cgSession{}
	se.state.Store(cgPackState(protoTCP, cgTCPEstablished, true))
	track := func(flags uint8, fromRemote bool) bool {
		return dp.cgTrackTCP(nil, se, 0, mkTCPFlags(lanHost, wanHost, 1234, 80, flags),
			EthHeaderLen, IPv4HeaderLen, fromRemote, 0)
	}
	if !track(0x04, true) {
		t.Fatal("a reset did not report the session closed")
	}
	if track(0x11, false) {
		t.Fatal("a FIN after a reset reported the session closed a second time")
	}
	if st := se.state.Load(); cgTCPOf(st) != cgTCPClosed || st&cgStateFinFwd == 0 {
		t.Fatalf("a FIN after a reset left TCP state %d (FIN recorded: %v), want closed and recorded",
			cgTCPOf(st), st&cgStateFinFwd != 0)
	}
}
