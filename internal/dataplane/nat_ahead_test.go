package dataplane

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// natAheadRigs are two routers with the same sessions: one sends every packet the
// long path, the other uses the short path too.
type natAheadRigs struct {
	t    *testing.T
	cfg  natCmpConf
	a, b *natCmpRig
	// sweep: the change has claimed sessions, and the sweeper reclaims them at the end.
	sweep bool
}

func newNATAheadRigs(t *testing.T) *natAheadRigs { return natAheadRigsFor(t, natCmpConfs()[0]) }

func natAheadRigsFor(t *testing.T, cfg natCmpConf) *natAheadRigs {
	return &natAheadRigs{t: t, cfg: cfg, a: newNATCmpRig(cfg, nat44Long), b: newNATCmpRig(cfg, Nat44Fn)}
}

// run sends the packets that make returns for each router as one vector, with
// change in between: before the vector for the first router, and between the look
// ahead and the work, by another worker, for the second. It returns how many
// packets took the short path, and how many tried in vain.
func (g *natAheadRigs) run(change func(r *natCmpRig), pkts func(r *natCmpRig) []natCmpPkt) (short, missed uint64) {
	g.t.Helper()
	va, vb := pkts(g.a), pkts(g.b)
	v := g.b.dp.natVec
	s0, m0 := v.short, v.missed
	v.vain = false
	if change != nil {
		o := newNATCmpRig(g.cfg, nat44Long)
		o.share(g.a, g.cfg.nat)
		change(o)
		paused := false
		v.pause = func() {
			paused = true
			o := newNATCmpRig(g.cfg, nat44Long)
			o.share(g.b, g.cfg.nat)
			change(o)
		}
		defer func() {
			v.pause = nil
			if !paused {
				g.t.Fatal("setup: the vector had no packet for the short path")
			}
		}()
	}
	g.a.run(va)
	g.b.run(vb)
	if !slices.Equal(g.a.out, g.b.out) {
		g.t.Fatalf("the packets differ:\n%v\n%v", g.a.out, g.b.out)
	}
	if x, y := g.a.state(), g.b.state(); !slices.Equal(x, y) {
		g.t.Fatalf("the state differs:\n%v\n%v", x, y)
	}
	if g.sweep {
		st := g.b.h.st
		st.eachSession(func(idx uint32, se *cgSession) bool {
			if se.state.Load()&cgStateDying != 0 {
				st.reclaim(idx)
				st.bookDone.Add(1)
			}
			return true
		})
	}
	if bad := g.b.h.verifyAtRest(); len(bad) != 0 {
		g.t.Fatal(bad)
	}
	return v.short - s0, v.missed - m0
}

// natAheadFlow is a conversation of an inside host.
type natAheadFlow struct {
	host         uint32
	sport, dport uint16
	remote       uint32
	proto        uint8
}

func (f natAheadFlow) key() cgKey {
	return cgMakeKey(f.proto, f.host, f.remote, f.sport, f.dport, 0)
}

func (f natAheadFlow) out(flags uint8) natCmpPkt {
	return natCmpPkt{b: natCmpBytes(f.host, f.remote, f.proto, f.sport, f.dport, 20, flags, false, 0, true)}
}

// answer is a packet to the external port that the flow has at this moment.
func (f natAheadFlow) answer(t *testing.T, r *natCmpRig, flags uint8) natCmpPkt {
	t.Helper()
	se, _, sh, ok := r.h.st.find(f.key(), cgFwd)
	if !ok {
		t.Fatal("setup: no session for", f)
	}
	defer release(sh)
	return natCmpPkt{outside: 1, b: natCmpBytes(f.remote, se.extAddr, f.proto, f.dport, se.extPort, 20, flags, false, 0, true)}
}

// open begins the conversation on one router. A TCP one is established after that.
func (f natAheadFlow) open(t *testing.T, r *natCmpRig) {
	r.run([]natCmpPkt{f.out(tcpFlagSYN)})
	r.run([]natCmpPkt{f.answer(t, r, tcpFlagSYN|tcpFlagACK)})
	r.run([]natCmpPkt{f.out(tcpFlagACK)})
}

// open begins the conversations on both routers.
func (g *natAheadRigs) open(flows ...natAheadFlow) {
	for _, f := range flows {
		f.open(g.t, g.a)
		f.open(g.t, g.b)
	}
}

func natAheadPkts(flows ...natAheadFlow) func(*natCmpRig) []natCmpPkt {
	return func(*natCmpRig) (v []natCmpPkt) {
		for _, f := range flows {
			v = append(v, f.out(tcpFlagACK))
		}
		return v
	}
}

func natAheadAnswers(t *testing.T, flows ...natAheadFlow) func(*natCmpRig) []natCmpPkt {
	return func(r *natCmpRig) (v []natCmpPkt) {
		for _, f := range flows {
			v = append(v, f.answer(t, r, tcpFlagACK))
		}
		return v
	}
}

// natAheadPorts returns the ports with which the key of a packet from src to dst has
// this hash. The hash is a chain of steps that can be undone.
func natAheadPorts(t *testing.T, proto uint8, src, dst, hash uint32) (sport, dport uint16) {
	const prime, inverse = 16777619, 899433627
	h := hash ^ hash>>16
	h = (h*inverse ^ uint32(proto)<<24) * inverse
	g := uint32(2166136261)
	g = (g ^ src) * prime
	g = (g ^ dst) * prime
	ports := h ^ g
	sport, dport = uint16(ports>>16), uint16(ports)
	if cgMakeKey(proto, src, dst, sport, dport, 0).hash() != hash {
		t.Fatal("setup: the hash is not as calculated")
	}
	return sport, dport
}

// Another worker changes the sessions between the look ahead and the work. The
// packets go where the long path sends them.
func TestNATShortChangedOnTheWay(t *testing.T) {
	for _, proto := range []uint8{protoUDP, protoTCP} {
		flow := func(i int) natAheadFlow {
			return natAheadFlow{natCmpInIP + uint32(i), uint16(3000 + i), 80, natCmpFar, proto}
		}
		one, two, three := flow(0), flow(1), flow(2)
		other := natAheadFlow{natCmpInIP + 3, 3000, 80, natCmpFar, proto} // with the inside port of one
		end := func(r *natCmpRig, f natAheadFlow) { r.h.Clear(f.host, nil) }
		send := func(r *natCmpRig, q natCmpPkt) { r.run([]natCmpPkt{q}) }
		for _, tc := range []struct {
			name     string
			tcp      bool // for TCP only
			change   func(r *natCmpRig)
			out, ans uint64 // of one, two, one, three: how many take the short path, and of their answers
		}{
			{"nothing", false, func(*natCmpRig) {}, 4, 4},
			// The other flow gets the external port as well, for ports are kept where
			// that is possible. So the answers are its own now.
			{"another flow gets the record", false, func(r *natCmpRig) { end(r, one); other.open(t, r) }, 2, 4},
			{"the flow gets the record again, with another port", false, func(r *natCmpRig) {
				end(r, one)
				other.open(t, r)
				end(r, two)
				one.open(t, r)
			}, 1, 3},
			{"the flow gets another record", false, func(r *natCmpRig) { end(r, two); end(r, one); other.open(t, r); one.open(t, r) }, 1, 3},
			// The first packet opens its session again, in the same place, for the
			// third. An answer opens none, and no TCP session is established by that.
			{"all sessions end", false, func(r *natCmpRig) { r.h.Clear(0, nil) }, map[uint8]uint64{protoUDP: 1, protoTCP: 0}[proto], 0},
			{"a session becomes a hairpin", false, func(r *natCmpRig) {
				se, _, sh, _ := r.h.st.find(two.key(), cgFwd)
				se.state.Or(cgStateHairpin)
				release(sh)
			}, 3, 3},
			{"a sweeper has claimed a session", false, func(r *natCmpRig) {
				_, idx, sh, _ := r.h.st.find(two.key(), cgFwd)
				release(sh)
				r.h.st.claim(idx)
			}, 3, 3},
			{"a FIN", true, func(r *natCmpRig) { send(r, two.out(tcpFlagFIN|tcpFlagACK)) }, 4, 4},
			{"a FIN of the remote", true, func(r *natCmpRig) { send(r, two.answer(t, r, tcpFlagFIN|tcpFlagACK)) }, 4, 4},
			{"a reset", true, func(r *natCmpRig) { send(r, one.answer(t, r, tcpFlagRST)) }, 4, 4},
			{"closed by both", true, func(r *natCmpRig) {
				send(r, two.out(tcpFlagFIN|tcpFlagACK))
				send(r, two.answer(t, r, tcpFlagFIN|tcpFlagACK))
			}, 4, 4},
			{"closed and opened again", true, func(r *natCmpRig) { send(r, one.out(tcpFlagRST)); one.open(t, r) }, 4, 4},
			{"closed, and opened as far as the SYN-ACK", true, func(r *natCmpRig) {
				send(r, one.out(tcpFlagRST))
				send(r, one.out(tcpFlagSYN))
				send(r, one.answer(t, r, tcpFlagSYN|tcpFlagACK))
			}, 3, 2}, // the first packet completes the handshake for the third, an answer does not
			{"closed, opened as far as the SYN-ACK, and reset", true, func(r *natCmpRig) {
				send(r, one.out(tcpFlagRST))
				send(r, one.out(tcpFlagSYN))
				send(r, one.answer(t, r, tcpFlagSYN|tcpFlagACK))
				send(r, one.answer(t, r, tcpFlagRST))
				if se, _, sh, _ := r.h.st.find(one.key(), cgFwd); cgTCPOf(se.state.Load()) != cgTCPClosed || se.state.Load()&cgStateAnsweredFwd == 0 {
					t.Error("setup: the session is not closed with an answered SYN")
				} else {
					release(sh)
				}
			}, 3, 2}, // the same: the late ACK still completes it
		} {
			if tc.tcp && proto != protoTCP {
				continue
			}
			t.Run(fmt.Sprintf("%s, protocol %d", tc.name, proto), func(t *testing.T) {
				for _, answers := range []bool{false, true} {
					g := newNATAheadRigs(t)
					g.sweep = tc.name == "a sweeper has claimed a session"
					g.open(one, two, three)
					want, pkts := tc.out, natAheadPkts(one, two, one, three)
					if answers {
						want, pkts = tc.ans, natAheadAnswers(t, one, two, one, three)
					}
					if short, missed := g.run(tc.change, pkts); short != want || missed != 4-want {
						t.Errorf("answers %v: %d packets took the short path and %d tried in vain, want %d and %d", answers, short, missed, want, 4-want)
					}
				}
			})
		}
	}
}

// The short path does not touch the TCP state. So the packets it takes must change none:
// those without a flag, for a session that is established or was, and has no SYN that
// was answered. An established one ignores a SYN as well. This asks cgNextTCP. That
// natShort takes no others is the business of TestNATShortChangedOnTheWay.
func TestNATShortKeepsTCPState(t *testing.T) {
	const answered = cgStateAnsweredFwd | cgStateAnsweredRev
	n := 0
	for low := range uint32(1 << 13) {
		state := low | protoTCP<<24
		if tcp := cgTCPOf(state); state&answered != 0 || tcp < cgTCPEstablished || tcp > cgTCPClosed {
			continue
		}
		for f := range 256 {
			flags := uint8(f)
			if flags&(tcpFlagFIN|tcpFlagRST) != 0 || flags&tcpFlagSYN != 0 && cgTCPOf(state) != cgTCPEstablished {
				continue
			}
			for _, fromRemote := range []bool{false, true} {
				if next := cgNextTCP(state, flags, fromRemote); next != state {
					t.Fatalf("state %#x, flags %#x, from the remote %v: %#x", state, flags, fromRemote, next)
				}
				n++
			}
		}
	}
	if n == 0 {
		t.Fatal("nothing was tried")
	}
}

// Nine sessions whose search begins at the same slot, so they lie behind each
// other. The look ahead sees eight of them. When the first one goes, the others
// move up, also from the start of the shard to its end.
func TestNATShortSearch(t *testing.T) {
	for _, answers := range []bool{false, true} {
		for _, first := range []uint32{5, 56, 60, 63} { // of 64 slots
			g := newNATAheadRigs(t)
			pkts := natAheadPkts
			if answers {
				pkts = func(f ...natAheadFlow) func(*natCmpRig) []natCmpPkt { return natAheadAnswers(t, f...) }
			}
			var flows []natAheadFlow
			var hashes []uint32
			remote := uint32(0xcb007120)
			for i := range uint32(9) {
				hash := 0x2a<<24 | i<<16 | first
				hashes = append(hashes, hash)
				f := natAheadFlow{host: natCmpInIP + i, remote: natCmpFar, sport: 3000, proto: protoUDP}
				if !answers {
					f.sport, f.dport = natAheadPorts(t, f.proto, f.host, f.remote, hash)
				} else {
					// Here the external port is a part of the hash. A lease gets it.
					ext := uint16(0)
					for ; ext < 1024; remote++ {
						f.remote = remote
						f.dport, ext = natAheadPorts(t, f.proto, remote, natExt, hash)
					}
					for _, r := range []*natCmpRig{g.a, g.b} {
						if p, st := r.h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: f.host, InPort: f.sport, ExtAddr: natExt, PreferPort: ext}); st != CGPinOK || p.ExtPort != ext {
							t.Fatal("setup: lease", st, p.ExtPort)
						}
					}
				}
				flows = append(flows, f)
				g.run(nil, natAheadPkts(f))
			}
			ix := g.b.h.st.index
			if n := len(ix.shards[0x2a].slots); n != 64 {
				t.Fatal("setup: the shard has", n, "slots")
			}
			for i, h := range hashes {
				if hash, _ := ix.slotAt(h, uint32(i)).load(); hash != h {
					t.Fatal("setup: something else lies in the way", answers, first, i)
				}
			}
			if short, missed := g.run(nil, pkts(flows...)); short != 8 || missed != 1 {
				t.Errorf("answers %v, first slot %d: %d packets took the short path and %d tried in vain, want 8 and 1", answers, first, short, missed)
			}
			gone := func(r *natCmpRig) { r.h.Clear(flows[0].host, nil) }
			if short, missed := g.run(gone, pkts(flows[1:]...)); short != 0 || missed != 8 {
				t.Errorf("answers %v, first slot %d, the first one goes: %d packets took the short path and %d tried in vain, want 0 and 8", answers, first, short, missed)
			}
			if short, _ := g.run(nil, pkts(flows[1:]...)); short != 8 {
				t.Errorf("answers %v, first slot %d, after that: %d packets took the short path, want 8", answers, first, short)
			}
		}
	}
}

// Two conversations have the same hash, so only their keys tell them apart.
func TestNATShortSameHash(t *testing.T) {
	g := newNATAheadRigs(t)
	one := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoUDP}
	two := natAheadFlow{host: natCmpInIP + 1, remote: natCmpFar, proto: protoUDP}
	two.sport, two.dport = natAheadPorts(t, two.proto, two.host, two.remote, one.key().hash())
	g.run(nil, natAheadPkts(one))
	if short, missed := g.run(nil, natAheadPkts(two, one)); short != 1 || missed != 1 {
		t.Errorf("the second one is new: %d packets took the short path and %d tried in vain, want 1 and 1", short, missed)
	}
	if short, missed := g.run(nil, natAheadPkts(two, one, two)); short != 1 || missed != 2 {
		t.Errorf("%d packets took the short path and %d tried in vain, want 1 and 2", short, missed)
	}
	// A stranger to the external port of one, with the hash of its answers.
	ans := one.answer(t, g.b, 0)
	hash := cgMakeKey(protoUDP, natCmpFar, natExt, 80, binary.BigEndian.Uint16(ans.b[EthHeaderLen+22:]), 0).hash()
	// A host's packets with that hash: the entry of the answers comes first in the
	// index, and the search has to go on to the entry of the other direction.
	three := natAheadFlow{host: natCmpInIP + 2, remote: natCmpFar, proto: protoUDP}
	three.sport, three.dport = natAheadPorts(t, three.proto, three.host, three.remote, hash)
	g.run(nil, natAheadPkts(three))
	if short, missed := g.run(nil, natAheadPkts(three, one)); short != 2 || missed != 0 {
		t.Errorf("the hash of answers: %d packets took the short path and %d tried in vain, want 2 and 0", short, missed)
	}
	for remote := uint32(0xcc000000); ; remote++ {
		sport, dport := natAheadPorts(t, protoUDP, remote, natExt, hash)
		if dport != binary.BigEndian.Uint16(ans.b[EthHeaderLen+22:]) {
			continue
		}
		for _, r := range []*natCmpRig{g.a, g.b} {
			r.h.SetFiltering(false) // only remotes that the host has sent to
		}
		stranger := natCmpPkt{outside: 1, b: natCmpBytes(remote, natExt, protoUDP, sport, dport, 20, 0, false, 0, true)}
		if short, missed := g.run(nil, func(*natCmpRig) []natCmpPkt { return []natCmpPkt{stranger, ans} }); short != 1 || missed != 1 {
			t.Errorf("a stranger: %d packets took the short path and %d tried in vain, want 1 and 1", short, missed)
		}
		break
	}
}

// Vectors of packets that cannot take the short path do not keep the others from it,
// whatever the order, and are themselves soon left alone.
func TestNATShortAmongOthers(t *testing.T) {
	one := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoTCP}
	data := one.out(tcpFlagACK)
	others := map[string]natCmpPkt{
		"SYN":        one.out(tcpFlagSYN),
		"no session": natAheadFlow{natCmpFar, 80, 5, natExt, protoUDP}.out(0),
		"no role":    {outside: 2, b: data.b},
	}
	q := others["no session"]
	q.outside = 1
	others["no session"] = q
	for name, other := range others {
		// run sends n vectors of size packets; kind says which are data.
		run := func(n, size int, kind func(vector, i int) bool) (sent, short, missed uint64) {
			g := newNATAheadRigs(t)
			g.open(one)
			v := g.b.dp.natVec
			s0, m0 := v.short, v.missed
			for k := range n {
				var pkts []natCmpPkt
				for i := range size {
					if kind(k, i) {
						pkts = append(pkts, data)
						sent++
					} else {
						pkts = append(pkts, other)
					}
				}
				g.b.run(pkts)
			}
			return sent, v.short - s0, v.missed - m0
		}
		for _, size := range []int{16, 64, 256} {
			for others := 1; others <= 5; others++ { // between two vectors of data
				sent, short, _ := run(60, size, func(k, _ int) bool { return k%(others+1) == others })
				if short != sent {
					t.Errorf("%s, vectors of %d, %d between: %d of %d packets took the short path", name, size, others, short, sent)
				}
			}
		}
		for period := 2; period <= 10; period++ { // packets that take turns
			for at := range period {
				sent, short, _ := run(20, 64, func(_, i int) bool { return i%period == at })
				if short < sent*8/10 {
					t.Errorf("%s, one of %d, place %d: %d of %d packets took the short path", name, period, at, short, sent)
				}
			}
		}
		for _, size := range []int{1, 4, 11} { // small vectors after others
			sent, short, _ := run(60, size, func(k, _ int) bool { return k >= 10 })
			if short+natAheadTry < sent {
				t.Errorf("%s, then vectors of %d: %d of %d packets took the short path", name, size, short, sent)
			}
		}
		for _, size := range []int{1, 7, 64} {
			if _, short, missed := run(50, size, func(int, int) bool { return false }); short != 0 || missed > uint64(size) {
				t.Errorf("%s alone, vectors of %d: short %d, tried in vain %d", name, size, short, missed)
			}
		}
	}
}

// A worker does not hold on to rules and sessions that a commit has replaced.
func TestNATShortForgetsOldRules(t *testing.T) {
	g := newNATAheadRigs(t)
	one := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoUDP}
	g.open(one)
	if short, _ := g.run(nil, natAheadPkts(one)); short != 1 {
		t.Fatal("setup: the packet did not take the short path")
	}
	dp := g.b.dp
	for name, c := range map[string]NATConfig{"other rules": g.cfg.nat, "no NAT": {}} {
		dp.natVec.pkts[0].rule = &natMasq{}
		dp.SetNAT(c)
		for i := range dp.natVec.pkts {
			if x := &dp.natVec.pkts[i]; x.rule != nil || x.slot != nil {
				t.Fatalf("%s: entry %d still points to the old ones", name, i)
			}
		}
	}
}

// A sweeper takes a session out of the index after the look ahead has seen it, and
// clears its record while the packet is at work. The packet must not read the
// record, also not if the conversation has begun again in another one, whose entry
// is in the same slot. Only the race detector sees that, so the two do not wait for
// each other.
func TestNATShortReclaimedMeanwhile(t *testing.T) {
	for _, proto := range []uint8{protoUDP, protoTCP} {
		for i := range 4 {
			answers, again := i&1 != 0, i&2 != 0
			g := newNATAheadRigs(t)
			one := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, proto}
			one.open(t, g.b)
			pkts, dir := natAheadPkts(one)(g.b), cgFwd
			if answers {
				pkts, dir = natAheadAnswers(t, one)(g.b), cgRev
			}
			st, dp := g.b.h.st, g.b.dp
			se, idx, sh, _ := st.find(one.key(), cgFwd)
			shard, slot := (one.key().hash()>>24)&(cgIndexShards-1), se.wheelSlot
			// The other record is made now: to allocate it takes the lock under which
			// the old one is freed.
			idx2 := st.sessions.alloc()
			se2 := st.sessions.at(idx2)
			se2.inAddr, se2.remAddr, se2.extAddr, se2.vrf = se.inAddr, se.remAddr, se.extAddr, se.vrf
			se2.inPort, se2.extPort, se2.remPort, se2.retIf = se.inPort, se.extPort, se.remPort, se.retIf
			se2.mapIdx, se2.subIdx, se2.wheelNext, se2.wheelSlot = se.mapIdx, se.subIdx, cgNil, cgNil
			se2.state.Store(se.state.Load())
			key2 := se2.keyOf(dir)
			release(sh)
			var sweeper sync.WaitGroup
			dp.natVec.vain = false
			dp.natVec.pause = func() {
				if dp.natVec.pkts[0].sess&cgSlotIdxMask != idx {
					t.Error("setup: the look ahead has not seen the session")
				}
				sweeper.Go(func() { st.sweepSlotN(shard, slot, 0, ^uint32(0), cgClearSpec{on: true}) })
				// Until the entry is out of its slot. The record is cleared after
				// that, and nothing here waits for it: that would order the two.
				x := &dp.natVec.pkts[0]
				for end := time.Now().Add(10 * time.Second); ; runtime.Gosched() {
					if _, sess := x.slot.load(); sess != x.sess {
						break
					}
					if time.Now().After(end) {
						t.Error("setup: the sweeper did not take the entry out")
						break
					}
				}
				if again {
					st.insert(key2, idx2, dir)
					if hash, sess := x.slot.load(); hash != x.hash || sess&cgSlotIdxMask != idx2 {
						t.Error("setup: the new entry is not in the old one's slot")
					}
				}
			}
			short, missed := dp.natVec.short, dp.natVec.missed
			g.b.run(pkts)
			sweeper.Wait()
			if dp.natVec.short != short || dp.natVec.missed != missed+1 {
				t.Errorf("protocol %d, answers %v, again %v: the packet took the short path", proto, answers, again)
			}
		}
	}
}

// The same a moment later: the packet has been translated and has released the shard, and
// then the sweeper clears the record. Whatever of it is read after the release, the race
// detector reports, though not every time: it remembers only a few reads of a word. The
// sweeper sleeps until the packet is through, for if it waited for it in any other way
// the two would be in order.
func TestNATShortReclaimedAfterwards(t *testing.T) {
	rounds := 1
	if raceEnabled {
		rounds = 40
	}
	for _, proto := range []uint8{protoUDP, protoTCP} {
		for _, answers := range []bool{false, true} {
			g := newNATAheadRigs(t)
			one := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, proto}
			st, v := g.b.h.st, g.b.dp.natVec
			wait := 5 * time.Millisecond
			for done := 0; done < rounds; {
				one.open(t, g.b)
				pkts := natAheadPkts(one)(g.b)
				if answers {
					pkts = natAheadAnswers(t, one)(g.b)
				}
				se, _, sh, _ := st.find(one.key(), cgFwd)
				shard, slot := (one.key().hash()>>24)&(cgIndexShards-1), se.wheelSlot
				release(sh)
				var sweeper sync.WaitGroup
				v.vain = false
				v.pause = func() {
					sweeper.Go(func() {
						time.Sleep(wait)
						st.sweepSlotN(shard, slot, 0, ^uint32(0), cgClearSpec{on: true})
					})
				}
				short := v.short
				g.b.run(pkts)
				sweeper.Wait()
				v.pause = nil
				if v.short == short+1 {
					done++
				} else { // the sweeper was first, and the long path may have made a new session
					if wait *= 2; wait > 10*time.Second {
						t.Fatalf("protocol %d, answers %v: the sweeper is always first", proto, answers)
					}
					g.b.h.Clear(0, nil)
				}
				if n := g.b.h.Active(); n != 0 {
					t.Fatalf("setup: %d sessions are left", n)
				}
			}
		}
	}
}

// Somebody holds the shard and takes the session out: the packet waits for the lock.
func TestNATShortWaitsForTheShard(t *testing.T) {
	g := newNATAheadRigs(t)
	one := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoUDP}
	g.run(nil, natAheadPkts(one))
	st, v := g.b.h.st, g.b.dp.natVec
	v.vain = false
	v.pause = func() {
		k := one.key()
		sh := st.index.shardFor(k.hash())
		sh.mu.Lock()
		go func() {
			time.Sleep(20 * time.Millisecond) // for a packet that does not wait
			sh.remove(k.hash(), v.pkts[0].sess, cgFwd)
			sh.mu.Unlock()
		}()
	}
	short, missed := v.short, v.missed
	g.b.run(natAheadPkts(one)(g.b))
	if v.short != short || v.missed != missed+1 {
		t.Error("translated while somebody else had the shard")
	}
}

// A hash of zero looks like that of an empty slot, which names no session.
func TestNATShortHashOfZero(t *testing.T) {
	g := newNATAheadRigs(t)
	g.run(nil, natAheadPkts(natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoUDP}))
	remote := uint32(0xcb007150)
	sport, dport := natAheadPorts(t, protoUDP, remote, natExt, 0)
	stranger := natCmpPkt{outside: 1, b: natCmpBytes(remote, natExt, protoUDP, sport, dport, 20, 0, false, 0, true)}
	if short, missed := g.run(nil, func(*natCmpRig) []natCmpPkt { return []natCmpPkt{stranger} }); short != 0 || missed != 1 {
		t.Errorf("%d packets took the short path and %d tried in vain, want 0 and 1", short, missed)
	}
	if n := g.b.dp.Panics; n != 0 {
		t.Errorf("%d panics", n)
	}
}

// An interface can be newer than the table of NAT roles.
func TestNATShortNewInterface(t *testing.T) {
	g := newNATAheadRigs(t)
	for _, r := range []*natCmpRig{g.a, g.b} {
		r.dp.natRole = r.dp.natRole[:2]
	}
	pkt := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoUDP}.out(0)
	pkt.outside = 2
	g.run(nil, func(*natCmpRig) []natCmpPkt { return []natCmpPkt{pkt} })
	if n := g.b.dp.Panics; n != 0 {
		t.Errorf("%d panics", n)
	}
}

// Two hosts with one address, each in a table of its own, talk to the same remote
// from the same port. Each keeps its own session and rule on the short path.
func TestNATShortOverlappingAddresses(t *testing.T) {
	for _, proto := range []uint8{protoUDP, protoTCP} {
		dp := admitForwarder()
		nat := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside, 2: natInside}}
		for i, id := range []uint16{0, 2} { // table 0 and table 10
			table := FibID(10 * i)
			dp.V4FibIndex(table)
			dp.BindInterfaceV4Fib(id, table)
			dp.AddNeighborStatic(id, lanHost, [6]byte{2, 2, 2, 2, byte(id), 5})
			dp.AddRouteV4(0x0a000000, 24, lanHost, id)
			nat.Masquerade = append(nat.Masquerade, NATMasqRule{Name: fmt.Sprint("table ", table), Prefix: 0x0a000000, Mask: 0xffffff00,
				ExtAddr: natExt + uint32(i), OutIf: 1, HasOutIf: true, Scoped: true, Table: table})
		}
		nat.SetCGStore(NewCGStore(1024, wholeRange(natExt, natExt+1), nil))
		dp.SetNAT(nat)
		send := func(port uint16, src, dst uint32, sport, dport uint16, flags uint8) (uint32, uint32, uint16, PacketBuffer) {
			t.Helper()
			dp.natVec.vain = false
			o, m := inject(t, dp, port, natCmpBytes(src, dst, proto, sport, dport, 20, flags, false, 0, true))
			if o == nil {
				t.Fatalf("protocol %d: not delivered (drops %v)", proto, dp.Drops)
			}
			from, to, sp, _ := tuple(o)
			return from, to, sp, m
		}
		inside := []uint16{0, 2}
		for i, port := range inside {
			_, _, ext, _ := send(port, lanHost, wanHost, 7000, 53, tcpFlagSYN)
			send(1, wanHost, natExt+uint32(i), 53, ext, tcpFlagSYN|tcpFlagACK)
			send(port, lanHost, wanHost, 7000, 53, tcpFlagACK)
		}
		for i, port := range inside {
			short := dp.natVec.short
			from, _, ext, _ := send(port, lanHost, wanHost, 7000, 53, tcpFlagACK)
			_, to, _, m := send(1, wanHost, natExt+uint32(i), 53, ext, tcpFlagACK)
			if from != natExt+uint32(i) || to != lanHost || m.OutputIf != port {
				t.Errorf("protocol %d, interface %d: it left as %08x, and the answer went to %08x on interface %d", proto, port, from, to, m.OutputIf)
			}
			if n := dp.natVec.short - short; n != 2 {
				t.Errorf("protocol %d, interface %d: %d of 2 packets took the short path", proto, port, n)
			}
		}
	}
}

// A rule that names no outside interface leaves the packet in the table it came in.
func TestNATShortStaysInItsTable(t *testing.T) {
	dp := admitForwarder()
	dp.V4FibIndex(10)
	dp.BindInterfaceV4Fib(2, 10)
	dp.AddNeighborStatic(0, lanHost, [6]byte{2, 2, 2, 2, 2, 5})
	// This table has another way to the remote than table 0, by interface 0.
	dp.AddRouteV4MultiLabelsIn(10, wanHost&^0xff, 24, []uint32{lanHost}, []uint16{0}, make([][]uint32, 1), []uint16{1})
	nat := NATConfig{Roles: map[uint16]uint8{1: natOutside, 2: natInside}, Masquerade: admitMasq}
	nat.SetCGStore(NewCGStore(1024, wholeRange(natExt), nil))
	dp.SetNAT(nat)
	for short := range uint64(2) { // the first packet opens the session
		o, m := inject(t, dp, 2, mkUDPPol(0x0a000009, wanHost, 7000, 53))
		if o == nil {
			t.Fatalf("not delivered (drops %v)", dp.Drops)
		}
		if src, _, _, _ := tuple(o); src != natExt || m.OutputIf != 0 || dp.natVec.short != short {
			t.Errorf("it left as %08x by interface %d, short path %d", src, m.OutputIf, dp.natVec.short)
		}
	}
}

// Which packets of a live conversation try the short path. Both paths would do the
// same with some of the others, but those rarely find a session that suits.
func TestNATShortWhoTries(t *testing.T) {
	udp := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoUDP}
	tcp := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoTCP}
	pkt := func(proto, flags uint8, options bool, frag uint16, gso bool) natCmpPkt {
		return natCmpPkt{b: natCmpBytes(natCmpInIP, natCmpFar, proto, 3000, 80, 100, flags, options, frag, true), gso: gso}
	}
	from := func(outside uint16, src, dst uint32, proto uint8, sport, dport uint16) natCmpPkt {
		return natCmpPkt{outside: outside, b: natCmpBytes(src, dst, proto, sport, dport, 20, tcpFlagACK, false, 0, true)}
	}
	// cut leaves n bytes from the IPv4 header on.
	cut := func(q natCmpPkt, n int) natCmpPkt {
		h := q.b[EthHeaderLen : EthHeaderLen+n]
		binary.BigEndian.PutUint16(h[2:], uint16(n))
		h[10], h[11] = 0, 0
		binary.BigEndian.PutUint16(h[10:], ChecksumIPv4(h[:IPv4HeaderLen]))
		return natCmpPkt{b: q.b[:EthHeaderLen+n]}
	}
	confs := natCmpConfs()
	static := confs[slices.IndexFunc(confs, func(c natCmpConf) bool { return c.name == "static rules" })]
	for _, tc := range []struct {
		name  string
		p     natCmpPkt
		short uint64
	}{
		{"UDP", pkt(protoUDP, 0, false, 0, false), 1},
		{"UDP without a checksum", natCmpPkt{b: natCmpBytes(natCmpInIP, natCmpFar, protoUDP, 3000, 80, 100, 0, false, 0, false)}, 1},
		{"UDP, header cut off", cut(pkt(protoUDP, 0, false, 0, false), 27), 0},
		{"UDP super-frame", pkt(protoUDP, 0, false, 0, true), 0},
		{"UDP, options", pkt(protoUDP, 0, true, 0, false), 0},
		{"UDP, first fragment", pkt(protoUDP, 0, false, 0x2000, false), 0},
		{"UDP, later fragment", pkt(protoUDP, 0, false, 3, false), 0},
		{"UDP, may not be fragmented", pkt(protoUDP, 0, false, 0x4000, false), 1},
		{"TCP", pkt(protoTCP, tcpFlagACK, false, 0, false), 1},
		{"TCP, header cut off", cut(pkt(protoTCP, tcpFlagACK, false, 0, false), 39), 0},
		{"TCP super-frame", pkt(protoTCP, tcpFlagACK, false, 0, true), 1},
		{"SYN", pkt(protoTCP, tcpFlagSYN, false, 0, false), 0},
		{"FIN", pkt(protoTCP, tcpFlagFIN|tcpFlagACK, false, 0, false), 0},
		{"RST", pkt(protoTCP, tcpFlagRST, false, 0, false), 0},
		{"ICMP", pkt(protoICMP, 0, false, 0, false), 0},
		{"GRE", pkt(47, 0, false, 0, false), 0},
		{"to the router", from(0, natCmpInIP, routerIP, protoUDP, 3000, 80), 0},
		{"to an external address", from(0, natCmpInIP, natExt, protoUDP, 3000, 80), 0},
		{"static, from the host of a port forward", from(0, 0x0a000003, natCmpFar, protoUDP, 3003, 80), 0},
		{"static, to a forwarded port", from(1, natCmpFar, natExt, protoUDP, 80, 53), 0},
		{"static, from a pinned host", from(0, 0x0a000004, natCmpFar, protoUDP, 3000, 80), 0},
		{"static, to the address of a pinned host", from(0, natCmpInIP, natExt+9, protoUDP, 3000, 80), 0},
		{"static, none applies", pkt(protoUDP, 0, false, 0, false), 1},
	} {
		g := newNATAheadRigs(t)
		if strings.HasPrefix(tc.name, "static, ") {
			g = natAheadRigsFor(t, static)
		}
		g.open(udp, tcp)
		if short, missed := g.run(nil, func(*natCmpRig) []natCmpPkt { return []natCmpPkt{tc.p} }); short != tc.short || missed != 0 {
			t.Errorf("%s: %d took the short path and %d tried in vain, want %d and 0", tc.name, short, missed, tc.short)
		}
	}
}

// While the short path is of no use every natAheadTry-th packet is tried, wherever the
// vectors begin and end: a live packet is found in these places and in no others.
func TestNATShortTriesEveryEleventh(t *testing.T) {
	g := newNATAheadRigs(t)
	one := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoUDP}
	g.open(one)
	live, other := one.out(0), natAheadFlow{natCmpFar, 80, 5, natExt, protoUDP}.out(0)
	other.outside = 1
	v := g.b.dp.natVec
	for _, size := range []int{1, 4, 7, 11, 16, 64} {
		for place := range 100 {
			v.vain, v.skip = true, 0
			short := v.short
			for begin := 0; begin <= place; begin += size {
				pkts := slices.Repeat([]natCmpPkt{other}, size)
				if place < begin+size {
					pkts[place-begin] = live
				}
				g.b.run(pkts)
			}
			if found := v.short != short; found != (place%natAheadTry == 0) {
				t.Errorf("vectors of %d: the live packet in place %d is found: %v", size, place, found)
			}
		}
	}
}

// A packet from outside to an address that is not an external one does not try. Nor
// does its session help a host that no rule covers any more.
func TestNATShortFromOutside(t *testing.T) {
	g := newNATAheadRigs(t)
	one := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoUDP}
	g.run(nil, natAheadPkts(one))
	plain := natCmpPkt{outside: 1, b: natCmpBytes(natCmpFar, lanHost, protoUDP, 80, 3000, 20, 0, false, 0, true)}
	if short, missed := g.run(nil, func(*natCmpRig) []natCmpPkt { return []natCmpPkt{plain} }); short+missed != 0 {
		t.Errorf("not to an external address: short %d, tried in vain %d", short, missed)
	}
	ans := natAheadAnswers(t, one)
	if short, _ := g.run(nil, ans); short != 1 {
		t.Error("the answer did not take the short path")
	}
	rules := g.cfg.nat
	rules.Masquerade = []NATMasqRule{{Name: "others", Prefix: 0x0a000080, Mask: 0xffffff80, ExtAddr: natExt}}
	for _, r := range []*natCmpRig{g.a, g.b} {
		c := rules
		c.SetCGStore(r.h)
		r.dp.SetNAT(c)
	}
	if short, missed := g.run(nil, ans); short != 0 || missed != 1 || g.b.dp.Nat.StaleReturn != 1 {
		t.Errorf("no rule covers the host: short %d, tried in vain %d, counted as stale %d", short, missed, g.b.dp.Nat.StaleReturn)
	}
}

// An inside host in a table of its own has a session with a port of the external
// address. Later that port goes to another host, which sends to the first one. Now
// two sessions fit a packet of the first host to that port, and it is an answer to
// the second host. Their keys differ in the table only.
func TestNATShortToExternal(t *testing.T) {
	const table = 8
	cfg := natCmpConfs()[0]
	cfg.own = true
	a, b := newNATCmpRig(cfg, nat44Long), newNATCmpRig(cfg, Nat44Fn)
	const port, other = 2000, natCmpInIP + 1
	pkt := func(src, dst uint32, sport, dport uint16) natCmpPkt {
		return natCmpPkt{b: natCmpBytes(src, dst, protoUDP, sport, dport, 20, 0, false, 0, true)}
	}
	both := func(q natCmpPkt) {
		t.Helper()
		b.dp.natVec.vain = false
		a.run([]natCmpPkt{q})
		b.run([]natCmpPkt{q})
		if !slices.Equal(a.out, b.out) || !slices.Equal(a.state(), b.state()) {
			t.Fatalf("the routers differ:\n%v\n%v\n%v\n%v", a.out, b.out, a.state(), b.state())
		}
	}
	both(pkt(natCmpInIP, natExt, 3000, port))
	for _, r := range []*natCmpRig{a, b} {
		if p, st := r.h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: other, InPort: 3001, VRF: table, ExtAddr: natExt, PreferPort: port}); st != CGPinOK || p.ExtPort != port {
			t.Fatal("setup: lease", st, p.ExtPort)
		}
	}
	both(pkt(other, natCmpInIP, 3001, 3000))
	if n := b.h.Active(); n != 2 {
		t.Fatal("setup:", n, "sessions")
	}
	both(pkt(natCmpInIP, natExt, 3000, port))
	// b.out: as NAT left it, and as it was sent.
	if _, dst, _, dport := tuple(natAheadSent(t, b)); dst != other || dport != 3001 {
		t.Fatalf("the answer goes to %x:%d", dst, dport)
	}
}

// natAheadSent is the last packet that r has sent.
func natAheadSent(t *testing.T, r *natCmpRig) []byte {
	s := r.out[len(r.out)-1]
	b, err := hex.DecodeString(s[strings.LastIndexByte(s, ' ')+1:])
	if err != nil || !strings.HasPrefix(s, "sent ") {
		t.Fatalf("nothing was sent: %v", r.out)
	}
	return b
}

// Three workers, the sweeper and an operator at once, with sessions that end all the
// time. Each packet says which inside socket it is from, and the remote host sends
// it back: it has to arrive at that socket, and of each vector as many as were sent (it is
// not told which one is missing). While a socket is in use it keeps its external address and
// port. NAT_SOAK_SECONDS makes it run longer.
func TestNATShortSoak(t *testing.T) {
	secs := 1
	if s, err := strconv.Atoi(os.Getenv("NAT_SOAK_SECONDS")); err == nil {
		secs = s
	}
	const name = EthHeaderLen + IPv4HeaderLen + 20 // where a packet says whose it is
	for _, cfg := range natCmpConfs() {
		if cfg.vlan || cfg.vrf || cfg.own || cfg.acl != nil || cfg.twin || cfg.name == "rules change" {
			continue
		}
		if len(cfg.nat.PortForward) > 0 { // the others are for ports that sessions hold
			cfg.nat.PortForward = cfg.nat.PortForward[:1]
		}
		t.Run(cfg.name, func(t *testing.T) {
			first := newNATCmpRig(cfg, Nat44Fn)
			h := first.h
			h.st.epoch = time.Now().UnixNano()
			h.SetTimeouts(NATTimeoutSet{TCPEstablished: 2, TCPTransitory: 2, TCPClosed: 1, UDP: 2, ICMP: 1})
			began := time.Now()
			end := began.Add(time.Duration(secs) * time.Second)
			var gen atomic.Uint64 // counts when a clear begins, and when it ends
			var short, missed, home, kept, back atomic.Uint64
			const fresh = 500 * time.Millisecond // nothing ends so soon after a packet
			// What the external address and port of an inside socket were, by its protocol,
			// address and port.
			type outside struct {
				addr uint32
				port uint16
				sent time.Time
				gen  uint64
			}
			little := func() bool {
				return short.Load() < 1000 || missed.Load() == 0 || home.Load() < 1000 || kept.Load() < 1000 || back.Load() < 1000
			}
			var seenMu sync.Mutex
			seen := map[string]outside{}
			var bad atomic.Pointer[string]
			fail := func(what string, b []byte) {
				s := fmt.Sprintf("%s: %x", what, b)
				bad.CompareAndSwap(nil, &s)
			}
			var wg, operator sync.WaitGroup
			for w := range 3 {
				r := newNATCmpRig(cfg, Nat44Fn)
				r.share(first, cfg.nat)
				dp := r.dp
				type echo struct {
					b    []byte
					sent time.Time
				}
				var echoes []echo
				now, nowGen := time.Now(), uint64(0)
				arrived := 0
				dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
					ip := b[EthHeaderLen:]
					if ChecksumIPv4(ip[:IPv4HeaderLen]) != 0 || !natAheadL4Valid(ip) {
						fail("a wrong checksum", b)
					}
					if m.OutputIf == 1 {
						if a := binary.BigEndian.Uint32(ip[12:]); a-natExt > 1 && a != natExt+9 {
							fail("not translated", b)
						}
						who := string(ip[9:10]) + string(b[name:name+6])
						is := outside{binary.BigEndian.Uint32(ip[12:]), binary.BigEndian.Uint16(ip[20:]), now, nowGen}
						seenMu.Lock()
						was, ok := seen[who]
						if !ok || !was.sent.After(now) {
							seen[who] = is
						}
						seenMu.Unlock()
						if ok && was.gen == nowGen && nowGen%2 == 0 && gen.Load() == nowGen && time.Since(was.sent) < fresh {
							kept.Add(1)
							if was.addr != is.addr || was.port != is.port {
								fail(fmt.Sprintf("another external port than %x:%d", was.addr, was.port), b)
							}
						}
						flags := uint8(tcpFlagACK)
						if ip[9] == protoTCP && ip[33]&tcpFlagSYN != 0 {
							flags |= tcpFlagSYN
						}
						e := natCmpBytes(binary.BigEndian.Uint32(ip[16:]), binary.BigEndian.Uint32(ip[12:]), ip[9], binary.BigEndian.Uint16(ip[22:]),
							binary.BigEndian.Uint16(ip[20:]), 40, flags, false, 0, true)
						copy(e[name:name+16], b[name:name+16])
						natAheadL4Sum(e)
						echoes = append(echoes, echo{e, now})
						return
					}
					arrived++
					// The echo of a packet from this vector or the one before.
					if binary.BigEndian.Uint32(b[name:]) != binary.BigEndian.Uint32(ip[16:]) || binary.BigEndian.Uint16(b[name+4:]) != binary.BigEndian.Uint16(ip[22:]) {
						// Unless a clear has run since: then the port may have a new owner.
						if g := binary.BigEndian.Uint64(b[name+8:]); g%2 == 0 && gen.Load() == g {
							fail("at the wrong host", b)
						}
					} else {
						home.Add(1)
					}
				}
				wg.Go(func() {
					rng := rand.New(rand.NewSource(int64(w)))
					// A machine with much else to do gets more time.
					for i := 0; time.Now().Before(end) || little() && time.Now().Before(end.Add(time.Minute)); i++ {
						now, nowGen = time.Now(), gen.Load()
						if i%500 == 499 { // a commit: a rule for some other address comes or goes
							c := cfg.nat
							if i%1000 == 999 {
								c.Static = append(slices.Clone(c.Static), NATStaticRule{Name: "other", External: natExt + 20, Internal: natCmpInIP + 100})
							}
							c.SetCGStore(h)
							dp.SetNAT(c)
						}
						var v []natCmpPkt
						current := true // no clear has run since the packets that are answered
						for _, e := range echoes {
							// A late one may meet the next owner of its port.
							if now.Sub(e.sent) < fresh && rng.Intn(3) > 0 {
								v = append(v, natCmpPkt{outside: 1, b: e.b})
								current = current && binary.BigEndian.Uint64(e.b[name+8:]) == nowGen
							}
						}
						echoes, arrived = echoes[:0], 0
						answers := len(v)
						// Old flows fall idle and end, new ones come.
						base := 2000 + int(now.Sub(began).Milliseconds()/250*8)%40000
						for range 32 {
							host, sp := natCmpInIP+uint32(rng.Intn(6)), uint16(base+rng.Intn(8))
							pr, flags := uint8(protoUDP), uint8(0)
							if rng.Intn(3) == 0 {
								pr, flags = protoTCP, []uint8{2, 0x10, 0x10, 0x18, 0x11, 4}[rng.Intn(6)]
							}
							b := natCmpBytes(host, natCmpFar, pr, sp, 80, 40, flags, false, 0, true)
							binary.BigEndian.PutUint32(b[name:], host)
							binary.BigEndian.PutUint16(b[name+4:], sp)
							binary.BigEndian.PutUint64(b[name+8:], nowGen)
							natAheadL4Sum(b)
							v = append(v, natCmpPkt{b: b})
						}
						s, m := dp.natVec.short, dp.natVec.missed
						r.runFrame(v)
						short.Add(dp.natVec.short - s)
						missed.Add(dp.natVec.missed - m)
						r.out = r.out[:0]
						if current && nowGen%2 == 0 && gen.Load() == nowGen && time.Since(now) < fresh {
							back.Add(uint64(answers))
							if arrived != answers {
								fail(fmt.Sprintf("%d of %d answers arrived", arrived, answers), nil)
							}
						}
					}
				})
			}
			stop := make(chan struct{})
			operator.Go(func() {
				for i := 1; ; i++ {
					select {
					case <-stop:
						return
					case <-time.After(200 * time.Microsecond):
					}
					if i%400 == 0 {
						gen.Add(1)
						h.Clear(natCmpInIP+uint32(i/400%6), nil)
						gen.Add(1)
					}
					if i%50 == 0 {
						h.SweepSessions()
						h.SweepBlocks()
					}
					if cfg.name == "PCP leases" && i%700 == 0 {
						gen.Add(1)
						first.lease()
						gen.Add(1)
					}
				}
			})
			wg.Wait()
			close(stop)
			operator.Wait()
			if s := bad.Load(); s != nil {
				t.Error(*s)
			}
			if v := h.verifyAtRest(); len(v) != 0 {
				t.Error(v)
			}
			// Everything falls idle and ends.
			h.st.epoch -= int64(time.Hour)
			for i := 0; i < 5000 && h.Active() > 0; i++ {
				h.st.epoch -= int64(time.Second)
				h.SweepSessions()
			}
			if used, _ := h.st.index.stats(); h.Active() != 0 || used != 0 {
				t.Errorf("%d sessions and %d index entries are left", h.Active(), used)
			}
			if v := h.verifyAtRest(); len(v) != 0 {
				t.Error("at the end:", v)
			}
			t.Logf("short path %d, tried in vain %d, home %d, same port %d, answers counted %d, sessions made %d, expired %d", short.Load(), missed.Load(), home.Load(), kept.Load(), back.Load(), h.st.created.Load(), h.st.expired.Load())
			if little() {
				t.Error("too little came through")
			}
		})
	}
}

// natAheadL4Sum gives the packet its UDP or TCP checksum.
func natAheadL4Sum(b []byte) {
	h := b[EthHeaderLen:]
	at := IPv4HeaderLen + 6
	if h[9] == protoTCP {
		at = IPv4HeaderLen + 16
	}
	h[at], h[at+1] = 0, 0
	binary.BigEndian.PutUint16(h[at:], natCmpL4Sum(h, IPv4HeaderLen))
}

// natAheadL4Valid reports whether the checksum of the packet h is right.
func natAheadL4Valid(h []byte) bool {
	c := slices.Concat(make([]byte, EthHeaderLen), h)
	natAheadL4Sum(c)
	return slices.Equal(c[EthHeaderLen:], h)
}
