package dataplane

// The record the policy table keeps of the later fragments of TCP segments
// between two addresses (OpenFragment): unanswered when it is made, with the
// datagram flows once the fragments have kept coming, an established
// connection's once they have gone both ways.

import (
	"testing"
	"time"
	"unsafe"
)

// TestPolSessionIsTwoCacheLines: the flag that marks a fragment record took
// one of the session's padding bytes; the session is the size it was, and
// its two directions' counters are on different cache lines.
func TestPolSessionIsTwoCacheLines(t *testing.T) {
	var se polSession
	if size := unsafe.Sizeof(se); size != 128 {
		t.Fatalf("a policy session is %d bytes, want 128", size)
	}
	if f, r := unsafe.Offsetof(se.fwd)/64, unsafe.Offsetof(se.rev)/64; f == r {
		t.Fatalf("the two directions' counters are on one cache line (%d)", f)
	}
}

func fragKeys(i uint32) (fk, rk natSessKey) {
	return natSessKey{proto: protoTCP, srcA: i, dstA: 9}, natSessKey{proto: protoTCP, srcA: 9, dstA: i}
}

// TestPolicyFragmentRecordEarnsItsPlace: a fragment record is a session
// nobody answered when it is made, and stays one through the fragments of
// its first quarter second, which do not touch its stamp either: the stamp
// is when it was made, and its age in a full table counts from there. The
// first fragment from the same side a quarter of a second after that, or any
// time later while the record is there, puts it with the datagram flows,
// for good. A fragment back makes it an established connection's record,
// before that or after, and nothing takes it back.
func TestPolicyFragmentRecordEarnsItsPlace(t *testing.T) {
	const t0 = int64(100e9)
	if sessFragmentStreamNs != 250e6 {
		t.Fatalf("fragments have kept coming after %d ns, want a quarter of a second", sessFragmentStreamNs)
	}
	mk := func() (*PolConntrack, *polSession, natSessKey, natSessKey) {
		ct := NewPolConntrack(0, 0)
		fk, rk := fragKeys(1)
		if ct.OpenFragment(1, 9, 0, 1, t0, 60) != PolOpenCreated {
			t.Fatal("no fragment record")
		}
		return ct, ct.session(fk), fk, rk
	}
	want := func(ct *PolConntrack, se *polSession, what string, list uint8, facts uint8, stamp int64) {
		t.Helper()
		st := ct.Stats()
		gauges := map[uint8]int{sessListUnanswered: st.Unanswered, sessListDatagram: st.AnsweredDatagrams}
		if se.list != list || se.facts != facts || se.links.stamp != stamp || !se.laterFragment {
			t.Fatalf("%s: list %d, facts %#x, stamp +%d ms; want list %d, facts %#x, stamp +%d ms", what, se.list, se.facts, (se.links.stamp-t0)/1e6, list, facts, (stamp-t0)/1e6)
		}
		if n, ok := gauges[list]; (ok && n != 1) || st.Active != 1 || st.Created != 1 {
			t.Fatalf("%s: %+v", what, st)
		}
		polCheckTable(t, ct, true)
	}
	ct, se, fk, rk := mk()
	want(ct, se, "made", sessListUnanswered, 0, t0)
	for _, at := range []int64{0, 1, 1e6, 100e6, sessFragmentStreamNs - 1} {
		if ct.seen(fk, t0+at, 60, 0) != polSeenYes {
			t.Fatal("a fragment of the record found no session")
		}
		want(ct, se, "a fragment inside the first quarter second", sessListUnanswered, 0, t0)
	}
	ct.seen(fk, t0+sessFragmentStreamNs, 60, 0)
	want(ct, se, "a fragment a quarter second after the record was made", sessListDatagram, sessFragmentStream, t0+sessFragmentStreamNs)
	// From here it is a datagram flow that talks: where it is until five
	// seconds are over, then at the tail again.
	ct.seen(fk, t0+sessFragmentStreamNs+sessDatagramRefreshNs-1, 60, 0)
	want(ct, se, "a fragment inside five seconds", sessListDatagram, sessFragmentStream, t0+sessFragmentStreamNs)
	ct.seen(fk, t0+sessFragmentStreamNs+sessDatagramRefreshNs, 60, 0)
	want(ct, se, "a fragment after five seconds", sessListDatagram, sessFragmentStream, t0+sessFragmentStreamNs+sessDatagramRefreshNs)
	// A fragment back: an established connection's record.
	ct.seen(rk, t0+20e9, 60, 0)
	want(ct, se, "a fragment back", sessListProtected, sessFragmentStream|sessReply|sessEst, t0+20e9)
	ct.seen(fk, t0+40e9, 60, 0)
	want(ct, se, "fragments after that", sessListProtected, sessFragmentStream|sessReply|sessEst, t0+20e9)

	// The record survived its first second and more: the next fragment
	// still shows that they keep coming.
	ct, se, fk, _ = mk()
	ct.seen(fk, t0+7e9, 60, 0)
	want(ct, se, "the second fragment seven seconds after the first", sessListDatagram, sessFragmentStream, t0+7e9)

	// A fragment back before any second fragment: established at once.
	ct, se, fk, rk = mk()
	ct.seen(rk, t0+1, 60, 0)
	want(ct, se, "a fragment back at once", sessListProtected, sessReply|sessEst, t0+1)
	ct.seen(fk, t0+10e9, 60, 0)
	want(ct, se, "and a forward fragment later", sessListProtected, sessReply|sessEst, t0+1)

	// Through Open, as the node comes when its lookup missed: the same.
	ct, se, _, _ = mk()
	if ct.OpenFragment(1, 9, 0, 1, t0+sessFragmentStreamNs-1, 60) != PolOpenExists {
		t.Fatal("OpenFragment on the record's tuple did not find it")
	}
	want(ct, se, "through Open, inside the quarter second", sessListUnanswered, 0, t0)
	ct.OpenFragment(1, 9, 0, 1, t0+sessFragmentStreamNs, 60)
	want(ct, se, "through Open, a quarter second on", sessListDatagram, sessFragmentStream, t0+sessFragmentStreamNs)

	// A session that is no fragment record is not touched by any of this.
	ct = NewPolConntrack(0, 0)
	ct.Open(protoTCP, 1, 9, 1000, 80, 0, 1, t0, 60, tcpFlagACK)
	k := natSessKey{proto: protoTCP, srcA: 1, dstA: 9, srcP: 1000, dstP: 80}
	ct.seen(k, t0+10e9, 60, tcpFlagACK)
	if se := ct.session(k); se.list != sessListUnanswered || se.facts != 0 || se.links.stamp != t0 {
		t.Fatalf("a connection picked up in mid-stream, one way: %+v", se)
	}
	ct.Open(protoUDP, 2, 9, 1000, 53, 0, 1, t0, 60, 0)
	ku := natSessKey{proto: protoUDP, srcA: 2, dstA: 9, srcP: 1000, dstP: 53}
	ct.seen(ku, t0+10e9, 60, 0)
	if se := ct.session(ku); se.list != sessListUnanswered || se.links.stamp != t0 {
		t.Fatalf("a UDP flow nobody answered: %+v", se)
	}
}

// TestPolicySingleFragmentsDoNotHoldTheTable: one later fragment each from
// many addresses, 500 a second into a table of 4,096 for a minute, with the
// expiry timer ticking and an ordinary connection made every 100 ms beside
// them. Each record is a session nobody answered and makes way after a
// second: nothing is refused. Were a record with the datagram flows from
// its first fragment it would hold its place for thirty seconds, and the
// table would take 136 of them a second.
func TestPolicySingleFragmentsDoNotHoldTheTable(t *testing.T) {
	const limit, rate, seconds = 4096, 500, 60
	ct := NewPolConntrack(0, 0)
	ct.SetLimit(limit)
	refused, refusedTCP := 0, 0
	for ms := 0; ms < seconds*1000; ms++ {
		now := int64(100e9) + int64(ms)*1e6
		if ms%100 == 0 {
			ct.Expire(now, limit, time.Time{})
			src := uint32(1<<24 + ms)
			k := natSessKey{proto: protoTCP, srcA: src, dstA: 9, srcP: 1000, dstP: 80}
			rk := natSessKey{proto: protoTCP, srcA: 9, dstA: src, srcP: 80, dstP: 1000}
			if ct.Open(protoTCP, src, 9, 1000, 80, 0, 1, now, 60, tcpFlagSYN) == PolOpenFull {
				refusedTCP++
			} else {
				ct.seen(rk, now, 60, tcpFlagSYN|tcpFlagACK)
				ct.seen(k, now, 60, tcpFlagACK)
				ct.seen(k, now, 60, tcpFlagFIN|tcpFlagACK)
				ct.seen(rk, now, 60, tcpFlagFIN|tcpFlagACK)
			}
		}
		if ms%(1000/rate) == 0 {
			if ct.OpenFragment(uint32(1+ms), 9, 0, 1, now, 60) == PolOpenFull {
				refused++
			}
		}
	}
	st := ct.Stats()
	if refused != 0 || refusedTCP != 0 || st.Full != 0 || st.AnsweredDatagrams != 0 || st.EvictedUnanswered == 0 {
		t.Fatalf("%d of %d fragment records and %d connections refused: %+v", refused, rate*seconds, refusedTCP, st)
	}
	polCheckTable(t, ct, true)
}

// TestPolicyFragmentPromotionByTwoWorkersIsOneMove: two fragments of one
// record, on two workers, both find it due for the datagram flows. One moves
// it; the other finds it there and moves nothing; both are counted. And when
// the record is removed and another session takes its key between a worker's
// two locks, that worker's fragment has no session: it does not promote the
// new one.
func TestPolicyFragmentPromotionByTwoWorkersIsOneMove(t *testing.T) {
	const t0 = int64(100e9)
	ct := NewPolConntrack(0, 0)
	fk, _ := fragKeys(1)
	ct.OpenFragment(1, 9, 0, 1, t0, 60)
	se := ct.session(fk)
	counted := se.fwd.pkts
	first, second := t0+sessFragmentStreamNs, t0+sessFragmentStreamNs+7
	inside := false
	ct.betweenLocks = func() {
		if !inside {
			inside = true
			if ct.seen(fk, first, 60, 0) != polSeenYes {
				t.Error("the other worker's fragment found no session")
			}
		}
	}
	if ct.seen(fk, second, 60, 0) != polSeenYes || !inside {
		t.Fatalf("the fragment found no session, or took no second lock (%v)", inside)
	}
	if se.list != sessListDatagram || se.links.stamp != first || se.fwd.pkts-counted != 2 {
		t.Fatalf("list %d, stamp +%d ns, %d packets counted: want one move, at the first mover's time, and both packets", se.list, se.links.stamp-t0, se.fwd.pkts-counted)
	}
	polCheckTable(t, ct, true)

	// Removed and replaced between the two locks.
	ct = NewPolConntrack(0, 0)
	ct.OpenFragment(1, 9, 0, 1, t0, 60)
	old := ct.session(fk)
	ct.betweenLocks = func() {
		ct.betweenLocks = nil
		ct.sweep(t0 + 100000e9) // the record expires
		if ct.OpenFragment(1, 9, 0, 1, first, 60) != PolOpenCreated {
			t.Error("no new record on the key")
		}
	}
	if got := ct.seen(fk, second, 60, 0); got != polSeenNo {
		t.Fatalf("a fragment whose record was replaced meanwhile: seen = %d, want no session", got)
	}
	if se := ct.session(fk); se == old || se.list != sessListUnanswered || se.facts != 0 || se.fwd.pkts != 0 || se.links.stamp != first {
		t.Fatalf("the new record: %+v, want it unanswered and untouched by the old record's fragment", se)
	}
	polCheckTable(t, ct, true)
}
