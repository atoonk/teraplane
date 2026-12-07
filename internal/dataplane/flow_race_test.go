package dataplane

import (
	"math/rand"
	"runtime"
	"sync"
	"testing"
)

// The CGNAT campaign's central lesson: lifecycle bugs are found by traffic
// SHAPE, not scale. A UDP-only soak at any size was green on a binary whose
// wheel corrupted itself, because the broken path needed a TCP close, a busy
// wheel and a slot collision at the same time (RESULTS-CGNAT-LOADTEST.md).
//
// So this test runs every actor that can touch a record's lifecycle at once —
// creates, both-direction touches, TCP closes that expedite, the datapath
// sweep, the control-plane sweep, and Clear — over mixed protocols, and
// requires Verify() to stay clean throughout and the table to drain to zero
// afterwards. Run it under -race; that is where it earns its keep.
func TestFlowConcurrentLifecycle(t *testing.T) {
	ft := newFlowTable(16384, 1_000_000)
	const (
		workers = 6
		rounds  = 400
	)
	// Two groups, deliberately: `actors` are the finite datapath workers, and
	// `bg` are the sweeper and verifier, which run until told to stop. Putting
	// them in one group deadlocks — the wait cannot finish before stop closes,
	// and stop closes after the wait.
	var actors, bg sync.WaitGroup
	stop := make(chan struct{})

	// Datapath actors: create, touch both directions, and close TCP flows.
	for w := 0; w < workers; w++ {
		actors.Add(1)
		go func(w int) {
			defer actors.Done()
			r := rand.New(rand.NewSource(int64(w) + 1))
			for i := 0; i < rounds; i++ {
				proto := []uint8{flowProtoTCP, flowProtoUDP, flowProtoICMP}[r.Intn(3)]
				now := uint32(i / 8)
				k := makeSessKey(proto,
					0x0a000000|uint32(r.Intn(512)), 0x0b000000|uint32(r.Intn(64)),
					uint16(r.Intn(4096)), uint16(r.Intn(64)), 0)
				idx, rev, sh, ok := ft.lookup(k)
				if !ok {
					if proto == flowProtoTCP {
						idx = ft.create(k, 1, now, tcpFlagSYN, true)
					} else {
						idx = ft.create(k, 1, now, 0, false)
					}
					if idx == idxNil {
						continue
					}
					continue
				}
				f := ft.at(idx)
				ft.touch(f, idx, now, 64, rev)
				closed := false
				if proto == flowProtoTCP {
					// A close on roughly one in eight packets: enough that
					// expedite runs constantly against a busy wheel, which is
					// the collision the CGNAT bug needed.
					switch r.Intn(8) {
					case 0:
						closed = ft.trackTCP(f, tcpFlagRST, rev)
					case 1:
						closed = ft.trackTCP(f, tcpFlagFIN|tcpFlagACK, rev)
					default:
						ft.trackTCP(f, tcpFlagACK, rev)
					}
				}
				ft.release(sh)
				if closed {
					ft.expedite(idx, now, k)
				}
			}
		}(w)
	}

	// Sweepers: the datapath's budgeted pass and the control plane's backstop,
	// both advancing the clock, plus periodic scoped Clears.
	bg.Add(1)
	go func() {
		defer bg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			now := int64(1_000_000 + i/4)
			ft.sweepBudget(now)
			ft.sweepControlPlane(now)
			// Clear walks every (shard, slot) position, so it is an operator
			// action, not a loop body: a handful of them is what the race
			// window needs, and calling it continuously would only measure the
			// walk.
			if i == 50 || i == 150 {
				ft.clear(now, func(f *flowRec) bool { return f.proto() == flowProtoICMP })
			}
			runtime.Gosched()
		}
	}()

	// Verifier: the invariants must hold while all of the above is running,
	// not merely once it is over.
	bg.Add(1)
	go func() {
		defer bg.Done()
		for i := 0; i < 8; i++ {
			select {
			case <-stop:
				return
			default:
			}
			runtime.Gosched()
			// VerifyLive, not Verify: only the shard-local invariants are
			// provable while the table is moving, and asserting the rest here
			// would be asserting on the walk's own timing (flow_verify.go).
			if v := ft.VerifyLive(); len(v) != 0 {
				t.Errorf("invariant broken under concurrency: %s", v[0])
				return
			}
		}
	}()

	actors.Wait() // the datapath workers finish on their own
	close(stop)   // then the sweeper and verifier wind down
	bg.Wait()

	if v := ft.Verify(); len(v) != 0 {
		t.Fatalf("invariants after the run: %d violations, first: %s", len(v), v[0])
	}
	// Everything must drain: walk the clock well past every timeout class.
	for s := int64(0); s < 900; s++ {
		ft.sweepControlPlane(1_000_000 + s)
	}
	if n := ft.active(); n != 0 {
		t.Fatalf("%d flows survived the drain", n)
	}
	if v := ft.Verify(); len(v) != 0 {
		t.Fatalf("invariants after the drain: %s", v[0])
	}
	for name, v := range map[string]int64{
		"tcp": ft.tcpN.Load(), "udp": ft.udpN.Load(),
		"icmp": ft.icmpN.Load(), "other": ft.otherN.Load(),
	} {
		if v != 0 {
			t.Fatalf("%s gauge did not drain to zero: %d", name, v)
		}
	}
}

// Crossing first packets: many workers create the SAME conversation from both
// orientations at once. Exactly one record may win — with replace-semantics
// inserts the loser stayed published-but-unreachable and its eventual claim
// removed the winner's index entries by key, making a live conversation look
// new mid-stream. insertNew is the fix; this is its regression test.
func TestFlowCreateRaceSameTuple(t *testing.T) {
	for round := 0; round < 50; round++ {
		ft := newFlowTable(256, 1_000_000)
		var wg sync.WaitGroup
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				// Even workers see the client's SYN, odd workers the server's
				// reply — the two orientations of one conversation.
				var k sessKey
				if w%2 == 0 {
					k = makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 1234, 443, 0)
				} else {
					k = makeSessKey(flowProtoTCP, 0x0a000002, 0x0a000001, 443, 1234, 0)
				}
				if idx, _, sh, ok := ft.lookup(k); ok {
					ft.touch(ft.at(idx), idx, 5, 64, false)
					ft.release(sh)
					return
				}
				ft.create(k, 1, 5, tcpFlagSYN, true)
			}(w)
		}
		wg.Wait()
		// One winner is the common outcome. ZERO is also legal: when both
		// racers have half-inserted, each sees the other's entry and both back
		// out — the conversation goes untracked for that packet and the next
		// one creates cleanly. What must NEVER happen is two records, or a
		// table Verify can fault.
		n := ft.active()
		if n > 1 {
			t.Fatalf("round %d: %d records for one conversation", round, n)
		}
		if v := ft.Verify(); len(v) != 0 {
			t.Fatalf("round %d: %s", round, v[0])
		}
		if n == 1 {
			// Both orientations must resolve to the single winner.
			fwd := makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 1234, 443, 0)
			i1, _, sh1, ok1 := ft.lookup(fwd)
			if !ok1 {
				t.Fatalf("round %d: forward lookup missed", round)
			}
			ft.release(sh1)
			rev := makeSessKey(flowProtoTCP, 0x0a000002, 0x0a000001, 443, 1234, 0)
			i2, _, sh2, ok2 := ft.lookup(rev)
			if !ok2 || i2 != i1 {
				t.Fatalf("round %d: reverse lookup ok=%v idx=%d, want %d", round, ok2, i2, i1)
			}
			ft.release(sh2)
		}
		// After the dust settles, a single create must succeed — the backout
		// left nothing behind that blocks it.
		if n == 0 {
			if ft.create(makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 1234, 443, 0), 1, 6, tcpFlagSYN, true) == idxNil {
				t.Fatalf("round %d: create after mutual backout refused", round)
			}
			if v := ft.Verify(); len(v) != 0 {
				t.Fatalf("round %d after recreate: %s", round, v[0])
			}
		}
	}
}
