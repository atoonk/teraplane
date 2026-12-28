package dataplane

import (
	"sync"
	"testing"
)

// wheelShard is the timer-wheel shard a session sits in, so a test can expire
// one session with sweepSlot and nothing else.
func wheelShard(se *cgSession) uint32 {
	return (se.keyOf(cgFwd).hash() >> 24) & (cgIndexShards - 1)
}

// An unsolicited packet arrives for an external port at the instant the
// mapping's last session expires. Either order is fine: the packet is admitted
// onto the live mapping, or it finds none. What must not happen is the
// in-between, which is what the two-step lookup produced: a session installed
// from a mapping record that had already been freed and cleared, with inside
// address 0.0.0.0, port 0 and protocol 0.
//
// The window is a few instructions wide. On the old lookup this failed about
// five times in 200,000 tries, so the full count is what makes it a test; the
// short count only checks that the two paths still run against each other.
func TestInboundAcceptRacesLastRelease(t *testing.T) {
	iters := 200000
	if testing.Short() || raceEnabled {
		iters = 20000
	}
	st := newTestStore(t, 1<<12)
	st.SetTimeouts(NATTimeoutSet{UDP: 30})
	const now = 1000
	accepted, bad := 0, 0
	for iter := 0; iter < iters; iter++ {
		inPort := uint16(2000 + iter%500)
		se, _ := st.create(mkReq(protoUDP, lanHost, inPort, wanHost, 53, now))
		if se == nil {
			t.Fatalf("try %d: outbound create failed (%d mappings, %d sessions)", iter, st.mappings.live(), st.Active())
		}
		extAddr, extPort := se.extAddr, se.extPort
		shard, slot := wheelShard(se), se.wheelSlot
		// Move the packet across the sweep's run, a few instructions at a time.
		spin := (iter % 64) * 8

		start := make(chan struct{})
		var wg sync.WaitGroup
		var in *cgSession
		var gotAddr uint32
		var gotPort, gotExt uint16
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			st.sweepSlot(shard, slot, now+31)
		}()
		go func() {
			defer wg.Done()
			<-start
			for k := 0; k < spin; k++ {
			}
			// Seen at now+25, so the sweep at now+31 cannot expire it too.
			s := st.accept(protoUDP, 0xcb008000+uint32(iter&0xffff), 9999, extAddr, extPort, now+25)
			if s != nil {
				in, gotAddr, gotPort, gotExt = s, s.inAddr, s.inPort, s.extPort
			}
		}()
		close(start)
		wg.Wait()

		if in != nil {
			accepted++
			if gotAddr != lanHost || gotPort != inPort || gotExt != extPort {
				bad++
				if bad <= 5 {
					t.Errorf("try %d: inbound session installed for inside %s:%d external port %d, want %s:%d external port %d",
						iter, ip4(gotAddr), gotPort, gotExt, ip4(lanHost), inPort, extPort)
				}
			}
			if in.wheelSlot != cgNil {
				st.sweepSlot(wheelShard(in), in.wheelSlot, now+100)
			}
		}
		if st.Active() != 0 || st.mappings.live() != 0 {
			t.Fatalf("try %d: %d sessions and %d mappings left after everything expired", iter, st.Active(), st.mappings.live())
		}
	}
	if n := st.ports.used()[natExt].Used; n != 0 {
		t.Errorf("%d ports still held with no mapping left", n)
	}
	for _, v := range (&CGStoreHandle{st: st}).verifyAtRest() {
		t.Errorf("verify: %v", v)
	}
	if n := st.subs.live(); n != 0 {
		t.Errorf("%d subscriber records left with nothing to hold them", n)
	}
	t.Logf("%d tries, %d inbound sessions admitted, %d bad", iters, accepted, bad)
}

// The reference an inbound lookup takes can turn out to be the mapping's last:
// its only session expired after the lookup. If the inbound session is then
// refused, releasing that reference frees the mapping and its port, and the
// subscriber's port count has to follow. It did not, on any of the refusal
// paths: the count stayed one too high, which costs the subscriber a port of
// its allowance and keeps its record from ever being freed.
func TestRefusedInboundOnLastReferenceReturnsThePort(t *testing.T) {
	for _, why := range []string{"session quota", "session table full"} {
		t.Run(why, func(t *testing.T) {
			st := newTestStore(t, 1024)
			st.SetTimeouts(NATTimeoutSet{UDP: 30})
			if why == "session quota" {
				st.SetLimits(2, 0)
			}
			a, _ := st.create(mkReq(protoUDP, lanHost, 5000, wanHost, 53, 1000))
			b, _ := st.create(mkReq(protoUDP, lanHost, 5001, wanHost, 53, 1020))
			if a == nil || b == nil {
				t.Fatal("create failed")
			}
			// A stranger's packet finds mapping A and takes its reference ...
			snap, mapIdx, ok := st.mapLookupRef(st.mapRev, mapRevKey(protoUDP, a.extAddr, a.extPort), cgRev)
			if !ok {
				t.Fatal("no mapping for the external port")
			}
			// ... A's only session expires, which leaves that reference the last ...
			if n := st.sweepSlot(wheelShard(a), a.wheelSlot, 1031); n != 1 {
				t.Fatalf("swept %d sessions, want 1", n)
			}
			// ... and the inbound session is refused.
			var held []uint32
			switch why {
			case "session quota":
				if c, _ := st.create(mkReq(protoUDP, lanHost, 5002, wanHost, 53, 1031)); c == nil {
					t.Fatal("third create failed")
				}
			case "session table full":
				for {
					i := st.sessions.alloc()
					if i == cgNil {
						break
					}
					held = append(held, i)
				}
			}
			if _, got := st.createOnMapping(mapIdx, snap, 0xcb008001, 9999, 1031); got == cgSessNew {
				t.Fatal("the inbound session was admitted; the test did not reach the refusal")
			}
			for _, i := range held {
				st.sessions.free(i)
			}

			subIdx, ok := st.subLookup(subKey(lanHost, 0))
			if !ok {
				t.Fatal("no subscriber record")
			}
			if got, want := int(st.subs.at(subIdx).ports.Load()), st.mappings.live(); got != want {
				t.Errorf("the subscriber is charged %d ports and owns %d mappings", got, want)
			}
			for _, v := range (&CGStoreHandle{st: st}).verifyAtRest() {
				t.Errorf("verify: %v", v)
			}
			// With the count right, the record goes when the subscriber does.
			sweepAll(st, 2000)
			if s, m, n := st.Active(), st.mappings.live(), st.subs.live(); s != 0 || m != 0 || n != 0 {
				t.Errorf("after everything expired: %d sessions, %d mappings, %d subscriber records", s, m, n)
			}
		})
	}
}

// A socket's only session expires while the same socket opens a second flow
// and another subscriber opens a socket of its own. The second flow may reuse
// the mapping or build a new one. It must never land on the other subscriber's
// mapping, which is where the two-step lookup could put it: the mapping is
// freed after the probe, its slot is handed to the other socket, and the
// reference taken by slot number succeeds on a mapping that is not this
// socket's. The session is then translated to another subscriber's port.
//
// This needs a free and a whole create inside a gap of a few instructions, so
// it is far rarer than the inbound case: the old lookup failed this about once
// in four million tries. At this count the test is a guard on the invariant,
// not a detector; raise the count by hand to hunt.
func TestOutboundCreateRacesLastRelease(t *testing.T) {
	iters := 200000
	if testing.Short() || raceEnabled {
		iters = 20000
	}
	st := newTestStore(t, 1<<12)
	st.SetTimeouts(NATTimeoutSet{UDP: 30})
	const now = 1000
	created, wrong := 0, 0
	for iter := 0; iter < iters; iter++ {
		inPort := uint16(2000 + iter%500)
		se, _ := st.create(mkReq(protoUDP, lanHost, inPort, wanHost, 53, now))
		if se == nil {
			t.Fatalf("try %d: create failed (%d mappings, %d sessions)", iter, st.mappings.live(), st.Active())
		}
		shard, slot := wheelShard(se), se.wheelSlot
		spin := iter % 64
		other := lanHost + 1 + uint32(iter%7)

		start := make(chan struct{})
		var wg sync.WaitGroup
		var again, theirs *cgSession
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			st.sweepSlot(shard, slot, now+31)
		}()
		go func() {
			defer wg.Done()
			<-start
			for k := 0; k < spin*4; k++ {
			}
			theirs, _ = st.create(mkReq(protoUDP, other, 7000, wanHost, 53, now+25))
		}()
		go func() {
			defer wg.Done()
			<-start
			for k := 0; k < (63-spin)*4; k++ {
			}
			again, _ = st.create(mkReq(protoUDP, lanHost, inPort, wanHost, 54, now+25))
		}()
		close(start)
		wg.Wait()

		// A nil session is a legal outcome: a create that meets a mapping whose
		// last session is on its way out is told to retry, and the next packet
		// of the flow does.
		if theirs == nil {
			t.Fatalf("try %d: the other subscriber's create was refused", iter)
		}
		if again != nil {
			created++
			if m := st.mappings.at(again.mapIdx); again.mapIdx == theirs.mapIdx || m.inAddr != lanHost || m.inPort != inPort || m.extPort != again.extPort {
				wrong++
				if wrong <= 5 {
					t.Errorf("try %d: the session of %s:%d (external port %d) holds the mapping of %s:%d (external port %d)",
						iter, ip4(lanHost), inPort, again.extPort, ip4(m.inAddr), m.inPort, m.extPort)
				}
			}
		}
		for _, x := range []*cgSession{again, theirs} {
			if x != nil && x.wheelSlot != cgNil {
				st.sweepSlot(wheelShard(x), x.wheelSlot, now+100)
			}
		}
		if st.Active() != 0 || st.mappings.live() != 0 {
			t.Fatalf("try %d: %d sessions and %d mappings left after everything expired", iter, st.Active(), st.mappings.live())
		}
	}
	if n := st.ports.used()[natExt].Used; n != 0 {
		t.Errorf("%d ports still held with no mapping left", n)
	}
	for _, v := range (&CGStoreHandle{st: st}).verifyAtRest() {
		t.Errorf("verify: %v", v)
	}
	if n := st.subs.live(); n != 0 {
		t.Errorf("%d subscriber records left with nothing to hold them", n)
	}
	t.Logf("%d tries, %d second flows created, %d on the wrong mapping", iters, created, wrong)
}
