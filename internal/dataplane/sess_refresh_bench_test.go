package dataplane

import "testing"

// The Talk benchmarks: the workers' packets go to answered UDP flows
// themselves, on the session clock, read once per vector as the nodes read
// it. A flow that talks is put at the tail of its list again every
// sessDatagramRefreshNs, by one packet in a write under the shard's lock;
// every other packet of it is a lookup. Run them for longer than three such
// intervals (-benchtime 16000x is sixteen seconds) to see the moves.
//
// Spread: the flows were answered over the five seconds before the run, so
// their moves are spread over every five seconds of it, from its start.
// Together: all were answered in the instant the run starts and fall due
// together, five, ten and fifteen seconds in: the step in the time a vector
// takes, if there is one, is in the p99 and the p99.9, which count every
// vector of the run.
//
// Mix: half the table established TCP connections and half such flows, in a
// full table, with eight packets of every vector of 32 asking for a new
// session and refused.

// talkStamps returns when flow i of n was answered: spread over the refresh
// interval before now, in the order of i, or all at now.
func talkStamps(now int64, spread bool) func(i, n int) int64 {
	return func(i, n int) int64 {
		if !spread {
			return now
		}
		return now - sessTalkSpreadNs + int64(i)*sessTalkSpreadNs/int64(n)
	}
}

// sessTalkSpreadNs is the time the flows of a spread run were answered
// over: the interval after which a talking flow is moved.
const sessTalkSpreadNs = sessDatagramRefreshNs

func benchTalkDNAT(b *testing.B, n int, spread, mix bool) {
	s := NewLBDNATStore()
	at := talkStamps(SessionNowNS(), spread)
	flows := make([]natSessKey, mixedEstablished)
	for i := range flows {
		k := mixedDNATKey(1<<50|i, false)
		k.proto = protoUDP
		s.forward(k, svcVIP, svcPort, 0, at(i, len(flows)))
		s.reverse(k, 0, at(i, len(flows)))
		flows[i] = k
	}
	var conns []natSessKey
	run := mixedRun{workers: n, mix: mixNone, admitted: func() uint64 { return s.Stats().Created }}
	if mix {
		conns = mixedDNATFill(s, mixedEstablished, 0, nil, SessionNowNS())
		s.SetLimit(2 * mixedEstablished)
		run.mix = mix8of32
	}
	clock := busyClock(n)
	fresh := make([]struct {
		n int
		_ [56]byte
	}, n)
	run.packet = func(w, v, p int, opener bool) {
		now := clock(w, v)
		if opener {
			fresh[w].n++
			s.forward(mixedDNATKey((w+1)<<40|fresh[w].n, true), svcVIP, svcPort, tcpFlagSYN, now)
			return
		}
		i := w*7919 + v*mixedVector + p
		if mix && i&2 != 0 {
			k := conns[i%len(conns)]
			if p&1 == 1 {
				s.reverse(k, tcpFlagACK, now)
			} else {
				s.forward(k, svcVIP, svcPort, tcpFlagACK, now)
			}
			return
		}
		k := flows[i%len(flows)]
		if p&1 == 1 {
			s.reverse(k, 0, now)
		} else {
			s.forward(k, svcVIP, svcPort, 0, now)
		}
	}
	before := s.Stats()
	res := benchMixed(b, run)
	st := s.Stats()
	if st.Active != before.Active || st.Created != before.Created || st.Evicted != 0 || st.Expired != 0 || st.Full != res.fresh {
		b.Fatalf("the table changed, or an opener was admitted: %+v, %d openers", st, res.fresh)
	}
}

func benchTalkPol(b *testing.B, n int, spread, mix bool) {
	ct := NewPolConntrack(1<<60, 1<<60)
	at := talkStamps(SessionNowNS(), spread)
	flows := make([]natSessKey, mixedEstablished)
	for i := range flows {
		k := mixedPolKey(1<<50|i, false)
		k.proto = protoUDP
		ct.Open(protoUDP, k.srcA, k.dstA, k.srcP, k.dstP, 0, 1, at(i, len(flows)), 64, 0)
		ct.seen(mixedPolMirror(k), at(i, len(flows)), 64, 0)
		flows[i] = k
	}
	var conns []natSessKey
	run := mixedRun{workers: n, mix: mixNone, admitted: func() uint64 { return ct.Stats().Created }}
	if mix {
		conns = mixedPolFill(ct, mixedEstablished, 0, nil, SessionNowNS())
		ct.SetLimit(2 * mixedEstablished)
		run.mix = mix8of32
	}
	clock := busyClock(n)
	fresh := make([]struct {
		n int
		_ [56]byte
	}, n)
	run.packet = func(w, v, p int, opener bool) {
		now := clock(w, v)
		if opener {
			fresh[w].n++
			k := mixedPolKey((w+1)<<40|fresh[w].n, true)
			if ct.seen(k, now, 64, tcpFlagSYN) != polSeenYes {
				benchPolOpen(ct, k.srcA, k.srcP, now)
			}
			return
		}
		i := w*7919 + v*mixedVector + p
		flags, k := uint8(0), flows[i%len(flows)]
		if mix && i&2 != 0 {
			flags, k = tcpFlagACK, conns[i%len(conns)]
		}
		if p&1 == 1 {
			k = mixedPolMirror(k)
		}
		ct.seen(k, now, 64, flags)
	}
	before := ct.Stats()
	res := benchMixed(b, run)
	st := ct.Stats()
	if st.Active != before.Active || st.Created != before.Created || st.Evicted != 0 || st.Expired != 0 || st.Full != res.fresh {
		b.Fatalf("the table changed, or an opener was admitted: %+v, %d openers", st, res.fresh)
	}
}

func BenchmarkTalkDNATSpread4Workers(b *testing.B)   { benchTalkDNAT(b, 4, true, false) }
func BenchmarkTalkDNATSpread8Workers(b *testing.B)   { benchTalkDNAT(b, 8, true, false) }
func BenchmarkTalkDNATTogether4Workers(b *testing.B) { benchTalkDNAT(b, 4, false, false) }
func BenchmarkTalkDNATTogether8Workers(b *testing.B) { benchTalkDNAT(b, 8, false, false) }
func BenchmarkTalkDNATMix4Workers(b *testing.B)      { benchTalkDNAT(b, 4, true, true) }
func BenchmarkTalkDNATMix8Workers(b *testing.B)      { benchTalkDNAT(b, 8, true, true) }
func BenchmarkTalkPolSpread4Workers(b *testing.B)    { benchTalkPol(b, 4, true, false) }
func BenchmarkTalkPolSpread8Workers(b *testing.B)    { benchTalkPol(b, 8, true, false) }
func BenchmarkTalkPolTogether4Workers(b *testing.B)  { benchTalkPol(b, 4, false, false) }
func BenchmarkTalkPolTogether8Workers(b *testing.B)  { benchTalkPol(b, 8, false, false) }
func BenchmarkTalkPolMix4Workers(b *testing.B)       { benchTalkPol(b, 4, true, true) }
func BenchmarkTalkPolMix8Workers(b *testing.B)       { benchTalkPol(b, 8, true, true) }
