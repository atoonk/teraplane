package dataplane

import "testing"

// What the transitions between classes cost, and what making way costs by
// the class of the session that goes. Each store through the same closures,
// so the numbers of one compare with the other's; a closure call is in every
// one of them.

// classBench is one store for these benchmarks: packets of connection i of a
// protocol, by direction.
type classBench struct {
	name     string
	fwd      func(proto uint8, i int, flags uint8, now int64) bool
	rev      func(proto uint8, i int, flags uint8, now int64) bool
	stats    func() SessTableStats
	setLimit func(n int)
}

func classBenches() []func() classBench {
	return []func() classBench{
		func() classBench {
			s := NewLBDNATStore()
			key := func(proto uint8, i int) natSessKey {
				k := dnatBenchKey(i)
				k.proto = proto
				return k
			}
			return classBench{"DNAT",
				func(proto uint8, i int, flags uint8, now int64) bool {
					return s.forward(key(proto, i), svcVIP, svcPort, flags, now) == lbDNATOK
				},
				func(proto uint8, i int, flags uint8, now int64) bool {
					_, _, ok := s.reverse(key(proto, i), flags, now)
					return ok
				},
				s.Stats, s.SetLimit}
		},
		func() classBench {
			ct := NewPolConntrack(1<<60, 1<<60)
			keys := func(proto uint8, i int) (fk, rk natSessKey) {
				r := benchMix(uint64(i))
				fk = natSessKey{proto: proto, srcA: uint32(r), dstA: 0x0a630001, srcP: uint16(r >> 32), dstP: 80}
				return fk, natSessKey{proto: proto, srcA: fk.dstA, dstA: fk.srcA, srcP: 80, dstP: fk.srcP}
			}
			return classBench{"policy",
				func(proto uint8, i int, flags uint8, now int64) bool {
					fk, _ := keys(proto, i)
					if ct.Seen(fk, now, 64, flags) {
						return true
					}
					return ct.Open(proto, fk.srcA, fk.dstA, fk.srcP, fk.dstP, 0, 1, now, 64, flags) != PolOpenFull
				},
				func(proto uint8, i int, flags uint8, now int64) bool {
					_, rk := keys(proto, i)
					return ct.Seen(rk, now, 64, flags)
				},
				ct.Stats, ct.SetLimit}
		},
	}
}

const classBenchN = 1 << 16

// benchTransition times one packet per connection: before lists the packets
// that bring each of classBenchN connections to where the timed packet finds
// it, pkt is the timed one. The store is made anew, untimed, each time the
// connections are used up.
func benchTransition(b *testing.B, before []classPkt, pkt classPkt) {
	for _, mk := range classBenches() {
		var tb classBench
		b.Run(mk().name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				j := i % classBenchN
				if j == 0 {
					b.StopTimer()
					tb = mk()
					for k := 0; k < classBenchN; k++ {
						for _, p := range before {
							if p.rev {
								tb.rev(protoTCP, k, p.flags, 1)
							} else {
								tb.fwd(protoTCP, k, p.flags, 1)
							}
						}
					}
					b.StartTimer()
				}
				ok := false
				if pkt.rev {
					ok = tb.rev(protoTCP, j, pkt.flags, 2)
				} else {
					ok = tb.fwd(protoTCP, j, pkt.flags, 2)
				}
				if !ok {
					b.Fatal("the packet had no session")
				}
			}
		})
	}
}

// The SYN-ACK: an unanswered session becomes a half-open one.
func BenchmarkSessFirstAnswer(b *testing.B) {
	benchTransition(b, []classPkt{pktSYN}, pktSYNACK)
}

// The ACK that completes the handshake: half-open to established.
func BenchmarkSessHandshakeCompletion(b *testing.B) {
	benchTransition(b, []classPkt{pktSYN, pktSYNACK}, pktACK)
}

// A packet of an established connection, for comparison: no change of class.
func BenchmarkSessEstablishedPacket(b *testing.B) {
	benchTransition(b, []classPkt{pktSYN, pktSYNACK, pktACK}, pktDATA)
}

// The first FIN: a fact more, the session stays where it is.
func BenchmarkSessFirstFIN(b *testing.B) {
	benchTransition(b, []classPkt{pktSYN, pktSYNACK, pktACK}, pktFIN)
}

// The second FIN: the connection is finished.
func BenchmarkSessSecondFIN(b *testing.B) {
	benchTransition(b, []classPkt{pktSYN, pktSYNACK, pktACK, pktFIN}, pktFINr)
}

// A RST on an established connection: finished.
func BenchmarkSessRST(b *testing.B) {
	benchTransition(b, []classPkt{pktSYN, pktSYNACK, pktACK}, pktRST)
}

// A SYN on a finished connection: a new session in its place.
func BenchmarkSessRestart(b *testing.B) {
	benchTransition(b, []classPkt{pktSYN, pktSYNACK, pktACK, pktRST}, pktSYN)
}

// benchEvictClass times a new session in a full table whose sessions are all
// of one class and old enough: every creation removes one of them. fill
// brings connection k into the class at time 0.
func benchEvictClass(b *testing.B, fill func(tb classBench, k int), counted func(SessTableStats) uint64) {
	for _, mk := range classBenches() {
		tb := mk()
		b.Run(tb.name, func(b *testing.B) {
			tb.setLimit(classBenchN)
			for k := 0; k < classBenchN; k++ {
				fill(tb, k)
			}
			before := tb.stats()
			if before.Active != classBenchN {
				b.Fatalf("the table is not full: %+v", before)
			}
			b.ReportAllocs()
			b.ResetTimer()
			admitted := 0
			for i := 0; i < b.N; i++ {
				// The clock moves 40 s over the table's size in new
				// sessions: a session is long past every grace period when
				// its turn comes, and the new ones, unanswered, go in turn.
				if tb.fwd(protoTCP, 1<<30|i, fSYN, 40e9+int64(i)*(int64(40e9)/classBenchN)) {
					admitted++
				}
			}
			b.StopTimer()
			st := tb.stats()
			b.ReportMetric(float64(admitted)/float64(b.N), "admitted/op")
			if b.N <= classBenchN/2 {
				b.ReportMetric(float64(counted(st)-counted(before))/float64(b.N), "of-the-class/op")
			}
		})
	}
}

func BenchmarkSessEvictFinished(b *testing.B) {
	benchEvictClass(b, func(tb classBench, k int) {
		tb.fwd(protoTCP, k, fSYN, 0)
		tb.fwd(protoTCP, k, fRST, 0)
	}, func(st SessTableStats) uint64 { return st.EvictedFinished + st.Expired })
}

func BenchmarkSessEvictUnanswered(b *testing.B) {
	benchEvictClass(b, func(tb classBench, k int) { tb.fwd(protoTCP, k, fSYN, 0) },
		func(st SessTableStats) uint64 { return st.EvictedUnanswered + st.Expired })
}

func BenchmarkSessEvictHalfOpen(b *testing.B) {
	benchEvictClass(b, func(tb classBench, k int) {
		tb.fwd(protoTCP, k, fSYN, 0)
		tb.rev(protoTCP, k, fSYNACK, 0)
	}, func(st SessTableStats) uint64 { return st.EvictedHalfOpen + st.Expired })
}

// Answered UDP flows are found by a sample, four of a shard at a time.
func BenchmarkSessEvictUDP(b *testing.B) {
	benchEvictClass(b, func(tb classBench, k int) {
		tb.fwd(protoUDP, k, 0, 0)
		tb.rev(protoUDP, k, 0, 0)
	}, func(st SessTableStats) uint64 { return st.EvictedDatagrams + st.Expired })
}

// BenchmarkSessSearchFindsNobody: a table full of established connections,
// and a new connection every 20 ms of the clock, past the note the search
// before it left: each one looks at a session for expiry, reads the stamps
// of all three ordered classes, samples UDP flows, and is refused. The
// connections last spoke at busyStamp, after every time the benchmark asks
// with: however long it runs, none of them reaches its idle limit.
func BenchmarkSessSearchFindsNobody(b *testing.B) {
	for _, mk := range classBenches() {
		tb := mk()
		b.Run(tb.name, func(b *testing.B) {
			tb.setLimit(classBenchN)
			for k := 0; k < classBenchN; k++ {
				tb.fwd(protoTCP, k, fSYN, busyStamp)
				tb.rev(protoTCP, k, fSYNACK, busyStamp)
				tb.fwd(protoTCP, k, fACK, busyStamp)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if tb.fwd(protoTCP, 1<<30|i, fSYN, 1e9+int64(i)*2*sessRetryNs) {
					b.Fatal("admitted to a table of established connections")
				}
			}
			b.StopTimer()
			if st := tb.stats(); st.Full < uint64(b.N) || st.Active != classBenchN {
				b.Fatalf("%+v, want at least %d refusals", st, b.N)
			}
		})
	}
}

// BenchmarkSessRefusedByTheNote: the same table, the new connections inside
// the note's time: refused without a search.
func BenchmarkSessRefusedByTheNote(b *testing.B) {
	for _, mk := range classBenches() {
		tb := mk()
		b.Run(tb.name, func(b *testing.B) {
			tb.setLimit(classBenchN)
			for k := 0; k < classBenchN; k++ {
				tb.fwd(protoTCP, k, fSYN, 0)
				tb.rev(protoTCP, k, fSYNACK, 0)
				tb.fwd(protoTCP, k, fACK, 0)
			}
			tb.fwd(protoTCP, 1<<29, fSYN, 1e9) // leaves the note
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if tb.fwd(protoTCP, 1<<30|i, fSYN, 1e9+1) {
					b.Fatal("admitted to a table of established connections")
				}
			}
		})
	}
}
