package dataplane

// Subscriber accounting and fairness (M3, docs/DESIGN-CGNAT.md §5).
//
// The property being tested is the one an operator is actually buying: one
// broken or hostile subscriber cannot take the shared pool, and therefore
// cannot take its neighbours offline.

import "testing"

func quotaStore(t *testing.T, maxSessions, maxPorts int32, exts ...uint32) *CGStoreHandle {
	t.Helper()
	if len(exts) == 0 {
		exts = []uint32{natExt}
	}
	h := NewCGStore(65536, wholeRange(exts...), nil)
	h.SetLimits(maxSessions, maxPorts)
	return h
}

// A subscriber's sessions are counted, and the count comes back down when they
// expire — an accounting leak here would slowly lock a subscriber out.
func TestSubscriberSessionAccounting(t *testing.T) {
	h := quotaStore(t, 0, 0)
	st := h.st
	st.SetTimeouts(NATTimeoutSet{UDP: 30})

	for i := 0; i < 10; i++ {
		if se, _ := st.create(mkReq(protoUDP, lanHost, uint16(5000+i), wanHost, 53, 0)); se == nil {
			t.Fatalf("create %d failed", i)
		}
	}
	info, ok := h.Subscriber(lanHost)
	if !ok {
		t.Fatal("subscriber not recorded")
	}
	if info.Sessions != 10 || info.Ports != 10 {
		t.Fatalf("subscriber has %d sessions / %d ports, want 10 / 10", info.Sessions, info.Ports)
	}

	sweepAll(st, 1000)
	info, _ = h.Subscriber(lanHost)
	if info.Sessions != 0 || info.Ports != 0 {
		t.Fatalf("after expiry the subscriber still holds %d sessions / %d ports",
			info.Sessions, info.Ports)
	}
}

// A subscriber that is holding nothing is given back. Without this the table
// only ever grew: a residential CGN sees far more subscribers over a week than
// are ever online at once, and the slab is sized for concurrent sessions, not
// for every address that has ever been seen.
func TestSubscriberRecordIsReclaimed(t *testing.T) {
	h := quotaStore(t, 0, 0)
	st := h.st
	st.SetTimeouts(NATTimeoutSet{UDP: 30})

	const churn = 500
	for i := 0; i < churn; i++ {
		in := lanHost + uint32(i)<<8
		if se, _ := st.create(mkReq(protoUDP, in, 5000, wanHost, 53, 0)); se == nil {
			t.Fatalf("create for subscriber %d failed", i)
		}
		sweepAll(st, uint32(1000+i*1000)) // that subscriber goes quiet and ages out
	}
	if n := st.subs.live(); n != 0 {
		t.Fatalf("%d subscriber records held after %d subscribers came and went: "+
			"the table grows for the life of the process", n, churn)
	}
	if _, total := h.Subscribers(0); total != 0 {
		t.Fatalf("`show nat subscribers` still lists %d subscribers", total)
	}

	// The slots are reusable, not merely accounted as free.
	for i := 0; i < churn; i++ {
		if se, _ := st.create(mkReq(protoUDP, lanHost+uint32(i)<<8, 6000, wanHost, 53, 1<<20)); se == nil {
			t.Fatalf("subscriber %d could not be re-created from reclaimed slots", i)
		}
	}
	if n := st.subs.live(); n != churn {
		t.Fatalf("%d subscribers live after re-creating %d", n, churn)
	}
}

// A subscriber whose last session ends while another flow is starting must not
// be pulled out from under that flow. The reservation taken at acquire time is
// what makes this safe; run it under -race to mean anything.
func TestSubscriberReclaimRacesWithCreate(t *testing.T) {
	h := quotaStore(t, 0, 0)
	st := h.st
	st.SetTimeouts(NATTimeoutSet{UDP: 1})

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 1500; i++ {
			st.create(mkReq(protoUDP, lanHost, uint16(5000+i%64), wanHost, 53, uint32(i)))
		}
	}()
	for i := 0; i < 1500; i++ {
		sweepAll(st, uint32(i*2))
	}
	<-done

	// Whatever survived, the accounting must agree with the sessions that exist.
	live := 0
	st.eachSession(func(uint32, *cgSession) bool { live++; return true })
	counted := 0
	st.eachSubscriber(func(_ uint32, sub *cgSubscriber) bool {
		counted += int(sub.sessions.Load())
		return true
	})
	if counted != live {
		t.Fatalf("subscribers account for %d sessions, the store holds %d: "+
			"a drifting count locks a subscriber out of a quota it is not using", counted, live)
	}
}

// Inbound sessions created by endpoint-independent filtering count against the
// subscriber's quota. They allocate no port and create no mapping, but they do
// consume session slots — so without admission, anyone on the internet could
// spend a subscriber's whole allowance by spraying one live external port, and
// the subscriber's own outbound connections would be the ones refused.
func TestSubscriberLimitAppliesToInboundSessions(t *testing.T) {
	const limit = 8
	h := quotaStore(t, limit, 0)
	st := h.st

	// The subscriber opens one outbound flow, which gives it a live mapping.
	se, _ := st.create(mkReq(protoUDP, lanHost, 5000, wanHost, 53, 0))
	if se == nil {
		t.Fatal("outbound create failed")
	}
	extAddr, extPort := se.extAddr, se.extPort

	// Strangers pour in against that mapping.
	admitted := 0
	for i := 0; i < 200; i++ {
		if _, _, ok := st.acceptInbound(protoUDP, 0xcb008000+uint32(i), 9999, extAddr, extPort, 0); ok {
			admitted++
		}
	}
	if admitted != limit-1 {
		t.Fatalf("endpoint-independent filtering admitted %d inbound sessions against a "+
			"limit of %d (one already spent outbound)", admitted, limit)
	}
	if st.subSessionLimit.Load() == 0 {
		t.Fatal("inbound refusals were not counted against the session limit")
	}
	info, _ := h.Subscriber(lanHost)
	if info.Sessions != limit {
		t.Fatalf("subscriber holds %d sessions, want exactly the limit %d", info.Sessions, limit)
	}
	if info.Ports != 1 {
		t.Fatalf("inbound sessions consumed %d ports; they share the mapping's one", info.Ports)
	}
}

// The session limit stops one subscriber at its cap and says why.
func TestSubscriberSessionLimit(t *testing.T) {
	h := quotaStore(t, 10, 0)
	st := h.st
	created := 0
	for i := 0; i < 50; i++ {
		if se, _ := st.create(mkReq(protoUDP, lanHost, uint16(5000+i), wanHost, 53, 0)); se != nil {
			created++
		}
	}
	if created != 10 {
		t.Fatalf("subscriber opened %d sessions against a limit of 10", created)
	}
	if st.subSessionLimit.Load() == 0 {
		t.Fatal("hitting the session limit was not counted, so nobody could explain the outage")
	}
}

// The port limit governs MAPPINGS, not conversations: a subscriber at its port
// cap can still talk to more remotes on the sockets it already has. Under
// endpoint-independent mapping that is the distinction that matters — a
// browser opening fifty connections from ten sockets needs ten ports.
func TestSubscriberPortLimitCountsSocketsNotConversations(t *testing.T) {
	h := quotaStore(t, 0, 4)
	st := h.st

	// Four inside sockets: allowed.
	for i := 0; i < 4; i++ {
		if se, _ := st.create(mkReq(protoUDP, lanHost, uint16(5000+i), wanHost, 53, 0)); se == nil {
			t.Fatalf("socket %d refused below the port limit", i)
		}
	}
	// A fifth socket needs a fifth port: refused.
	if se, _ := st.create(mkReq(protoUDP, lanHost, 5004, wanHost, 53, 0)); se != nil {
		t.Fatal("a fifth socket was allowed against a limit of 4 ports")
	}
	if st.subPortLimit.Load() == 0 {
		t.Fatal("hitting the port limit was not counted")
	}
	// But more remotes on an EXISTING socket cost no port and are allowed.
	for i := 0; i < 20; i++ {
		if se, _ := st.create(mkReq(protoUDP, lanHost, 5000, wanHost|uint32(i+1), 53, 0)); se == nil {
			t.Fatalf("conversation %d on an existing socket was refused: the port limit is "+
				"counting conversations, not sockets", i)
		}
	}
	info, _ := h.Subscriber(lanHost)
	if info.Ports != 4 {
		t.Fatalf("subscriber holds %d ports, want 4", info.Ports)
	}
	if info.Sessions != 24 {
		t.Fatalf("subscriber has %d sessions, want 24", info.Sessions)
	}
}

// The point of the whole exercise: one subscriber at its limit does not stop
// its neighbours from working.
func TestOneAbusiveSubscriberDoesNotStarveTheRest(t *testing.T) {
	h := quotaStore(t, 100, 100)
	st := h.st
	const abuser = lanHost

	// The abuser opens everything it is allowed and then keeps trying.
	for i := 0; i < 5000; i++ {
		st.create(mkReq(protoUDP, abuser, uint16(1024+i%60000), wanHost, 53, 0))
	}
	info, _ := h.Subscriber(abuser)
	if info.Sessions > 100 {
		t.Fatalf("the abusive subscriber holds %d sessions, past its limit of 100", info.Sessions)
	}

	// Every other subscriber still gets service.
	for host := uint32(1); host <= 50; host++ {
		in := lanHost + host
		for i := 0; i < 10; i++ {
			if se, _ := st.create(mkReq(protoUDP, in, uint16(5000+i), wanHost, 53, 0)); se == nil {
				t.Fatalf("neighbour %d could not open a session while one subscriber was at its cap", host)
			}
		}
	}
	if n := st.subs.live(); n != 51 {
		t.Fatalf("expected 51 subscribers, got %d", n)
	}
}

// Paired pooling is recorded, not recomputed: a subscriber keeps its external
// address across mapping churn, so a remote never sees it change identity.
func TestSubscriberPairingIsSticky(t *testing.T) {
	h := quotaStore(t, 0, 0, natExt, natExt+1, natExt+2, natExt+3)
	st := h.st
	st.SetTimeouts(NATTimeoutSet{UDP: 30})

	se, _ := st.create(mkReq(protoUDP, lanHost, 5000, wanHost, 53, 0))
	first := se.extAddr

	// Let everything expire, then come back.
	sweepAll(st, 1000)
	if h.Active() != 0 {
		t.Fatalf("%d sessions survived", h.Active())
	}
	for i := 0; i < 10; i++ {
		se, _ := st.create(mkReq(protoUDP, lanHost, uint16(6000+i), wanHost, 53, 1000))
		if se == nil {
			t.Fatal("create failed")
		}
		if se.extAddr != first {
			t.Fatalf("subscriber moved from %08x to %08x across a quiet period", first, se.extAddr)
		}
	}
}

// Subscribers are listed busiest first, which is what an operator hunting a
// noisy customer wants to see at the top.
func TestSubscriberListingBusiestFirst(t *testing.T) {
	h := quotaStore(t, 0, 0)
	st := h.st
	for host, n := range map[uint32]int{1: 3, 2: 9, 3: 5} {
		for i := 0; i < n; i++ {
			st.create(mkReq(protoUDP, lanHost+host, uint16(5000+i), wanHost, 53, 0))
		}
	}
	list, total := h.Subscribers(10)
	if total != 3 || len(list) != 3 {
		t.Fatalf("listed %d of %d subscribers, want 3 of 3", len(list), total)
	}
	if list[0].Sessions != 9 || list[2].Sessions != 3 {
		t.Fatalf("not sorted by session count: %v", list)
	}
	// And a limit returns only the top of the list.
	top, total := h.Subscribers(1)
	if len(top) != 1 || top[0].Sessions != 9 || total != 3 {
		t.Fatalf("limit 1: got %v (total %d)", top, total)
	}
}
