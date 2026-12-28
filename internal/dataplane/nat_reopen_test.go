package dataplane

import (
	"encoding/binary"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// reopenPkts are the packets of these tests: "in" is from the inside host,
// "out" from the remote.
var reopenPkts = map[string]uint8{
	"syn": tcpFlagSYN, "synack": tcpFlagSYN | tcpFlagACK, "ack": tcpFlagACK, "fin": tcpFlagFIN | tcpFlagACK, "rst": tcpFlagRST,
	"rstack": tcpFlagRST | tcpFlagACK, "data": tcpFlagPSH | tcpFlagACK, "synfin": tcpFlagSYN | tcpFlagFIN, "synrst": tcpFlagSYN | tcpFlagRST,
	"synackfin": tcpFlagSYN | tcpFlagACK | tcpFlagFIN, "synackrst": tcpFlagSYN | tcpFlagACK | tcpFlagRST,
	"barefin": tcpFlagFIN,
	"synecn":  tcpFlagSYN | 0xc0, // ECN and CWR: an ordinary opening SYN too
}

func reopenPkt(t *testing.T, s string) (flags uint8, fromRemote bool) {
	side, name, _ := strings.Cut(s, ":")
	flags, ok := reopenPkts[name]
	if !ok || side != "in" && side != "out" {
		t.Fatalf("setup: packet %q", s)
	}
	return flags, side == "out"
}

const (
	reopenReset = "in:syn out:synack in:ack in:rst"
	reopenFins  = "in:syn out:synack in:ack in:fin out:fin in:ack"
	reopenHalf  = "in:syn out:synack in:ack in:fin out:ack"
)

// What a session is after each sequence of packets, in the want column. "?in"
// after the state: the inside host has sent an opening SYN. "!in": the remote has
// answered it, and the host's ACK is still to come. "?out" and "!out" are the same
// for the remote's SYN.
var reopenCases = []struct {
	name, packets, want string
}{
	// closed, and what does not open it
	{"reset", reopenReset, "reset"},
	{"both FINs", reopenFins, "closed"},
	{"a reset again", reopenReset + " in:rst out:rst", "reset"},
	{"a FIN after a reset", reopenReset + " out:fin", "reset"},
	{"a FIN again", reopenFins + " in:fin out:fin out:ack", "closed"},
	{"late data", reopenFins + " in:data out:data in:ack out:ack", "closed"},
	{"a SYN-ACK that nobody asked for", reopenReset + " out:synack in:synack in:ack", "reset"},
	{"no opening SYN: with FIN", reopenReset + " in:synfin out:synack in:ack", "reset"},
	{"no opening SYN: with RST", reopenReset + " in:synrst out:synack in:ack", "reset"},

	// the inside host opens again
	{"opened after a reset", reopenReset + " in:syn", "syn-sent?in"},
	{"opened after both FINs", reopenFins + " in:syn", "syn-sent?in"},
	{"opened with ECN", reopenFins + " in:synecn out:synack in:ack", "established"},
	{"closed a second time", reopenReset + " in:syn out:synack in:ack in:fin", "closing"},
	{"closed a second time by both", reopenReset + " in:syn out:synack in:ack in:fin out:fin", "closed"},
	{"opened a third time", reopenReset + " in:syn out:synack in:ack in:rst in:syn out:synack in:ack", "established"},
	{"late FIN", reopenReset + " in:syn out:fin in:fin", "syn-sent?in"},
	{"late FIN, then the handshake", reopenReset + " in:syn out:fin out:synack in:ack", "established"},
	{"refused, and tried again", reopenFins + " in:syn out:rstack in:syn", "syn-sent?in"},

	// the remote opens again
	{"the remote asks", reopenFins + " out:syn", "closed?out"},
	{"the remote asks, late packets", reopenReset + " out:syn out:syn out:ack out:data in:ack out:fin", "reset?out"},
	{"the remote is answered", reopenFins + " out:syn in:synack", "syn-sent?out!out"},
	{"the remote is refused", reopenFins + " out:syn in:rstack", "reset?out"},

	// half closed
	{"half closed", reopenHalf, "closing"},
	{"half closed, a late SYN", reopenHalf + " in:syn", "closing?in"},
	{"half closed, a late SYN and a challenge ACK", reopenHalf + " in:syn out:ack out:data in:ack", "closing?in"},
	{"half closed, a late SYN and the last FIN", reopenHalf + " in:syn out:ack out:data out:fin", "closed?in"},
	{"half closed, a SYN from outside", reopenHalf + " out:syn out:fin", "closed?out"},
	{"half closed, answered", reopenHalf + " in:syn out:synack", "syn-sent?in!in"},
	{"half closed, opened again", reopenHalf + " in:syn out:synack in:ack", "established"},
	{"half closed, opened again, then one FIN", reopenHalf + " in:syn out:synack in:ack out:fin", "closing"},
	{"half closed by the remote, opened by it", "in:syn out:synack in:ack out:fin out:syn in:synack out:ack", "established"},
	{"half closed, challenged, reset, opened", reopenHalf + " in:syn out:ack in:rst in:syn out:synack in:ack", "established"},
	{"half closed, no SYN", reopenHalf + " out:synack in:ack", "closing"},

	// a live connection
	{"SYNs on a live connection", "in:syn out:synack in:ack in:syn out:syn out:synack in:synack in:ack", "established"},
	{"a live connection is reset", "in:syn out:synack in:ack out:rst in:ack out:ack", "reset"},

	// picked up in the middle: no SYN was seen
	{"picked up", "in:data", "syn-sent"},
	{"picked up, answered", "in:data out:ack", "established"},
	{"picked up at a SYN-ACK", "in:data out:synack", "established"},
	{"picked up at a FIN", "in:fin", "closing"},
	{"picked up, both FINs", "in:fin out:fin", "closed"},
	{"picked up, then a SYN", "in:data in:syn out:ack", "syn-sent?in"},
}

// The handshake, after each of reopenBefore. It begins with the SYN of the side
// that asks: "o" is that side and "r" the other one.
var reopenHandshakes = []struct {
	name, packets, want string
}{
	{"answered", "o:syn r:synack", "syn-sent?o!o"},
	{"complete", "o:syn r:synack o:ack", "established"},
	{"complete with data", "o:syn r:synack o:data", "established"},
	{"SYN and SYN-ACK sent twice", "o:syn o:syn r:synack o:syn r:synack o:ack r:synack", "established"},
	{"a repeated SYN crosses the SYN-ACK", "o:syn r:synack o:syn o:ack", "established"},
	{"no completion: ACK or data of the other side", "o:syn r:synack r:ack r:data", "syn-sent?o!o"},
	{"no completion: a SYN-ACK of its own", "o:syn r:synack o:synack", "syn-sent?o!o"},
	{"no completion: before the answer", "o:syn r:ack r:data o:ack o:data", "?o"},
	{"no answer: with FIN", "o:syn r:synackfin o:ack", "?o"},
	{"no answer: with RST", "o:syn r:synackrst o:ack", "reset?o"},
	{"no answer: its own SYN-ACK", "o:syn o:synack o:ack", "?o"},

	// A host that is connecting resets a late packet of the old connection, and
	// goes on connecting.
	{"its reset before the answer", "o:syn r:data o:rst r:synack o:ack", "established"},
	{"its reset after the answer", "o:syn r:data r:synack o:rst o:ack", "established"},
	{"its resets before and after", "o:syn o:rst o:rst r:synack o:rst o:rst o:data", "established"},
	{"late reset before the answer", "o:syn r:rst r:synack o:ack", "established"},
	{"late reset after the answer", "o:syn r:synack r:rst o:ack", "established"},
	{"reset, not answered", "o:syn o:rst", "reset?o"},
	{"reset, answered", "o:syn o:rst r:synack", "syn-sent?o!o"},
	{"answered, then refused", "o:syn r:synack o:rst", "reset?o!o"},
	{"refused, the SYN-ACK comes again", "o:syn r:synack o:rst r:synack", "syn-sent?o!o"},
	{"refused again, and an ACK without an answer", "o:syn r:synack o:rst o:syn o:ack r:ack", "?o"},
	{"refused, then opened", "o:syn r:synack o:rst o:syn r:synack o:ack", "established"},

	// FINs of the new connection
	{"a FIN after the answer", "o:syn r:synack r:data r:fin", "syn-sent?o!o"},
	{"a FIN after the answer, then the ACK", "o:syn r:synack r:data r:fin o:ack", "closing"},
	{"the same with the SYN-ACK again", "o:syn r:synack r:fin r:synack o:ack", "closing"},
	{"the ACK has a FIN", "o:syn r:synack o:fin", "closing"},
	{"both have a FIN", "o:syn r:synack r:fin o:fin", "closed"},
	{"a FIN without ACK completes nothing", "o:syn r:synack o:barefin", "syn-sent?o!o"},

	// both ask
	{"both ask", "o:syn r:syn", "?o?r"},
	{"both ask, one answers", "o:syn r:syn r:synack", "syn-sent?o?r!o"},
	{"both ask, one answers, complete", "o:syn r:syn r:synack o:ack", "established"},
	{"both ask, the other answers, complete", "o:syn r:syn o:synack r:ack", "established"},
	{"both ask, one answers, its own ACK", "o:syn r:syn r:synack r:ack", "syn-sent?o?r!o"},
	{"both ask, both answer", "o:syn r:syn r:synack o:synack", "established"},
	{"both ask, both answer, the other first", "o:syn r:syn o:synack r:synack", "established"},
	{"both ask, a reset, both answer", "o:syn r:syn o:rst r:synack o:synack", "established"},
	{"both ask, a reset, only the answered one goes on", "o:syn r:syn r:synack o:rst r:syn o:ack", "established"},
	{"both ask and answer, a FIN between", "o:syn r:syn r:synack r:fin o:synack", "closing"},
}

var reopenBefore = []struct{ name, packets string }{
	{"a new session", ""}, {"after a reset", reopenReset + " "}, {"after both FINs", reopenFins + " "},
	{"after the remote's reset", "in:syn out:synack in:ack out:rst "},
}

// allReopenCases are the two tables together, the second one after each kind of
// old session and for both directions.
func allReopenCases() (all []struct{ name, packets, want string }) {
	all = append(all, reopenCases...)
	for _, before := range reopenBefore {
		for _, side := range [][2]string{{"in", "out"}, {"out", "in"}} {
			if before.packets == "" && side[0] == "out" {
				continue // a remote opens no new session here
			}
			sides := strings.NewReplacer("o:", side[0]+":", "r:", side[1]+":", "?o", "?"+side[0], "?r", "?"+side[1], "!o", "!"+side[0], "!r", "!"+side[1])
			for _, tc := range reopenHandshakes {
				want := sides.Replace(tc.want)
				if want == "?in?out" || want == "?out?in" || strings.HasPrefix(want, "?") {
					// Nothing but the SYN counts here. One from the remote
					// leaves the session as it was.
					state := "syn-sent"
					if !strings.Contains(want, "?in") {
						state = map[bool]string{true: "closed", false: "reset"}[strings.HasPrefix(before.packets, reopenFins)]
						if strings.Contains(tc.packets, ":rst") {
							state = "reset"
						}
					}
					want = state + want
				}
				want = strings.Replace(want, "?out?in", "?in?out", 1)
				all = append(all, struct{ name, packets, want string }{
					before.name + ", " + side[0] + " asks: " + tc.name, before.packets + sides.Replace(tc.packets), want})
			}
		}
	}
	return all
}

func reopenState(st uint32) string {
	s := cgTCPStateName(st)
	if st&cgStateAskFwd != 0 {
		s += "?in"
	}
	if st&cgStateAskRev != 0 {
		s += "?out"
	}
	if st&cgStateAnsweredFwd != 0 {
		s += "!in"
	}
	if st&cgStateAnsweredRev != 0 {
		s += "!out"
	}
	return s
}

func TestReopenStates(t *testing.T) {
	// Bits of others, which have to stay.
	for _, others := range []uint32{cgStateHasPort, cgStateHasPort | cgStateHairpin | 1<<20} {
		for _, tc := range allReopenCases() {
			st := uint32(protoTCP)<<cgStateProtoShift | cgTCPSynSent | others
			for _, s := range strings.Fields(tc.packets) {
				flags, fromRemote := reopenPkt(t, s)
				if dying := cgNextTCP(st|cgStateDying, flags, fromRemote); dying != st|cgStateDying {
					t.Fatalf("%s: %s changes a session that is being removed", tc.name, s)
				}
				st = cgNextTCP(st, flags, fromRemote)
				if st&(others|cgStateProtoMask) != others|protoTCP<<cgStateProtoShift {
					t.Fatalf("%s: %s changed other bits: %08x", tc.name, s, st)
				}
				asked, answered := st>>9&3, st>>11&3
				if answered&^asked != 0 {
					t.Fatalf("%s: %s: an answer without a SYN: %08x", tc.name, s, st)
				}
				var none uint32 // what it must not have
				switch cgTCPOf(st) {
				case cgTCPEstablished:
					none = cgStateFinFwd | cgStateFinRev | cgStateRST | 0xf<<9
				case cgTCPSynSent:
					none = cgStateRST
					if answered == 0 {
						none |= cgStateFinFwd | cgStateFinRev
					}
				case cgTCPClosing:
					none = 3 << 11
				}
				if st&none != 0 {
					t.Fatalf("%s: %s: something of the old connection is left: %08x", tc.name, s, st)
				}
			}
			if got := reopenState(st); got != tc.want {
				t.Errorf("%s (%s): %s, want %s", tc.name, tc.packets, got, tc.want)
			}
		}
	}
}

// reopenRig is a router whose clock the test moves.
type reopenRig struct {
	t       *testing.T
	h       *CGStoreHandle
	dp      *Dataplane
	host    uint32
	extAddr uint32
	ext     uint16 // the external port the host's last packet had
	out     bool   // the last packet left the router
}

const reopenRemotePort = 80

func newReopenRig(t *testing.T, h *CGStoreHandle, rule NATMasqRule) *reopenRig {
	cfg := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside}, Masquerade: []NATMasqRule{rule}}
	cfg.SetCGStore(h)
	r := &reopenRig{t: t, h: h, dp: natRig(t, cfg), host: lanHost}
	r.dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		r.out = true
		if m.OutputIf == 1 {
			r.extAddr, _, r.ext, _ = tuple(b)
		}
	}
	r.pass(1000)
	return r
}

func reopenMasq() NATMasqRule {
	return NATMasqRule{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}
}

// pass lets seconds go by.
func (r *reopenRig) pass(sec int) {
	for range sec {
		r.h.st.epoch -= int64(time.Second)
		r.h.SweepSessions()
	}
}

func (r *reopenRig) send(packets string) {
	r.t.Helper()
	for _, s := range strings.Fields(packets) {
		flags, fromRemote := reopenPkt(r.t, s)
		r.out = false
		if fromRemote {
			soakInject(r.dp, 1, withTCPFlags(mkTCP(wanHost, r.extAddr, reopenRemotePort, r.ext), flags))
		} else {
			soakInject(r.dp, 0, withTCPFlags(mkTCP(r.host, wanHost, 3000, reopenRemotePort), flags))
		}
		if !r.out {
			r.t.Fatalf("%s: %s was dropped or not delivered (%v)", packets, s, r.dp.Drops)
		}
	}
}

// state is the state of the host's session, or "" if there is none.
func (r *reopenRig) state() string {
	idx, ok := r.h.st.lookup(cgMakeKey(protoTCP, r.host, wanHost, 3000, reopenRemotePort, 0), cgFwd)
	if !ok {
		return ""
	}
	return reopenState(r.h.st.sessions.at(idx).state.Load())
}

func (r *reopenRig) check() {
	r.t.Helper()
	if v := r.h.verifyAtRest(); len(v) != 0 {
		r.t.Fatal(v)
	}
}

// The same sequences as packets through the router: the same state, whether the
// packets come one after the other or with seconds between them.
func TestReopenThroughTheRouter(t *testing.T) {
	for _, tc := range allReopenCases() {
		r := newReopenRig(t, NewCGStore(64, wholeRange(natExt), nil), reopenMasq())
		for i, s := range strings.Fields(tc.packets) {
			if i > 0 {
				r.pass(i % 4)
			}
			r.send(s)
		}
		if got := r.state(); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
		if created, expired, _, _ := r.h.Counters(); created != 1 || expired != 0 || r.h.Active() != 1 {
			t.Errorf("%s: %d sessions created, %d expired, %d there", tc.name, created, expired, r.h.Active())
		}
		r.check()
	}
}

// How long the session lives when nothing is sent any more: never shorter than
// its timeout, and one that is closed not much longer. The wheel can come to an
// open one as late as its revisit interval.
func TestReopenIdleTime(t *testing.T) {
	to := NewCGStore(64, wholeRange(natExt), nil).Timeouts()
	if to.TCPClosed >= 30 || to.TCPTransitory < 100 || to.TCPEstablished <= to.TCPTransitory {
		t.Fatalf("setup: the default timeouts have changed: %+v", to)
	}
	for _, tc := range []struct {
		name, packets string
		idle          uint32
	}{
		{"reset", reopenReset, to.TCPClosed},
		{"both FINs", reopenFins, to.TCPClosed},
		{"opened again after a reset", reopenReset + " in:syn out:synack in:ack", to.TCPEstablished},
		{"opened again after both FINs", reopenFins + " in:syn out:synack in:ack", to.TCPEstablished},
		{"opened again by the remote", reopenFins + " out:syn in:synack out:ack", to.TCPEstablished},
		{"opened again, no answer yet", reopenReset + " in:syn", to.TCPTransitory},
		{"opened again, the last ACK missing", reopenReset + " in:syn out:synack", to.TCPTransitory},
		{"opened again by the remote, the last ACK missing", reopenReset + " out:syn in:synack", to.TCPTransitory},
		{"opened again and refused", reopenReset + " in:syn out:rstack", to.TCPClosed},
		{"answered and refused", reopenReset + " in:syn out:synack in:rst", to.TCPClosed},
		{"the remote asks, no answer", reopenReset + " out:syn", to.TCPClosed},
		{"the remote is answered and refuses", reopenReset + " out:syn in:synack out:rst", to.TCPClosed},
		{"opened again and closed", reopenFins + " in:syn out:synack in:ack in:fin out:fin", to.TCPClosed},
		{"reset, and completed after that", reopenFins + " in:syn out:synack in:rst in:ack", to.TCPEstablished},
		{"half closed", reopenHalf, to.TCPTransitory},
		{"half closed, a late SYN", reopenHalf + " in:syn out:ack", to.TCPTransitory},
		{"half closed, opened again", reopenHalf + " in:syn out:synack in:ack", to.TCPEstablished},
	} {
		for _, wait := range []int{0, 1, 5, 9} { // between the old connection and the new one
			r := newReopenRig(t, NewCGStore(64, wholeRange(natExt), nil), reopenMasq())
			old := reopenReset
			for _, o := range []string{reopenFins, reopenHalf} {
				if strings.HasPrefix(tc.packets, o) {
					old = o
				}
			}
			r.send(old)
			r.pass(wait)
			r.send(strings.TrimPrefix(tc.packets, old))
			if tc.packets == old {
				r.send("in:ack")
			}
			lived := uint32(0)
			for r.state() != "" && lived < 2000 {
				r.pass(1)
				lived++
			}
			late := uint32(cgRevisitSec) + cgTickSec
			if tc.idle == to.TCPClosed {
				late = 2 * cgTickSec
			}
			if lived < tc.idle || lived > tc.idle+late {
				t.Errorf("%s, after %d s: gone after %d s without a packet, the timeout is %d", tc.name, wait, lived, tc.idle)
			}
			r.check()
			if r.h.Active() != 0 || r.h.st.mappings.live() != 0 {
				t.Errorf("%s: something is left", tc.name)
			}
		}
	}
}

// A connection that is opened again from the same port, and then idle for longer
// than a closed session is kept: it is still there, at the same external port,
// and nothing was created or logged for it. This is what the change is for.
func TestReopenedConnectionLives(t *testing.T) {
	det := func(ports uint32) *CGStoreHandle {
		h := NewCGStore(64, wholeRange(natExt), nil)
		if err := h.SetDeterministic(DetSpec{From: []NATExtRange{{Lo: lanHost, Hi: lanHost + 3}}, Addrs: []uint32{natExt},
			PortLo: 1024, PortHi: 1024 + uint16(4*ports) - 1, BlocksPerAddr: 4, PortsPerSub: ports}); err != nil {
			t.Fatal(err)
		}
		return h
	}
	dynamic := func() *CGStoreHandle { return NewCGStore(64, wholeRange(natExt), nil) }
	for _, tc := range []struct {
		name  string
		store func() *CGStoreHandle
		setup func(r *reopenRig)
	}{
		{"dynamic", dynamic, func(*reopenRig) {}},
		{"address-dependent filtering", dynamic, func(r *reopenRig) { r.h.SetFiltering(false) }},
		{"one session allowed", dynamic, func(r *reopenRig) { r.h.SetLimits(1, 1) }},
		{"deterministic, one port", func() *CGStoreHandle { return det(1) }, func(*reopenRig) {}},
		{"port blocks", dynamic, func(r *reopenRig) { r.h.SetPortBlocks(64, 60, 64, nil) }},
		{"PCP", dynamic, func(r *reopenRig) {
			if _, st := r.h.PinMapping(CGPinReq{Proto: protoTCP, InAddr: lanHost, InPort: 3000, ExtAddr: natExt, PreferPort: 4000}); st != CGPinOK {
				t.Fatal("setup: pin", st)
			}
		}},
	} {
		for _, end := range []string{reopenReset, "in:syn out:synack in:ack out:rst", reopenFins, "in:syn out:synack in:ack out:fin in:fin"} {
			for _, open := range []string{"in:syn out:synack in:ack", "out:syn in:synack out:ack",
				"in:syn out:data in:rst out:synack in:ack", "in:syn out:data out:synack in:rst in:ack"} {
				r := newReopenRig(t, tc.store(), reopenMasq())
				tc.setup(r)
				r.send(end)
				addr, port := r.extAddr, r.ext
				r.h.EnableNATLogging(64)
				r.pass(2)
				r.send(open)
				r.pass(120)
				if r.state() != "established" {
					t.Fatalf("%s: %s, then %s, then 120 s idle: %q", tc.name, end, open, r.state())
				}
				r.send("out:data in:data")
				if r.extAddr != addr || r.ext != port {
					t.Fatalf("%s: now at %08x:%d, was at %08x:%d", tc.name, r.extAddr, r.ext, addr, port)
				}
				if created, expired, _, _ := r.h.Counters(); created != 1 || expired != 0 {
					t.Fatalf("%s: %d sessions created, %d expired", tc.name, created, expired)
				}
				if n := r.h.DrainNATLog(make([]NATLogEvent, 8)); n != 0 {
					t.Fatalf("%s: %d records logged", tc.name, n)
				}
				r.check()
			}
		}
	}
}

// An opening SYN from outside opens nothing by itself: it does not keep a closed
// session beyond the closed timeout, and one from another remote is judged as
// before: refused where the filtering depends on the address.
func TestReopenAdmitsNobody(t *testing.T) {
	r := newReopenRig(t, NewCGStore(64, wholeRange(natExt), nil), reopenMasq())
	r.h.SetFiltering(false)
	r.send(reopenReset + " out:syn")
	r.out = false
	soakInject(r.dp, 1, withTCPFlags(mkTCP(wanHost+1, natExt, reopenRemotePort, r.ext), tcpFlagSYN))
	if created, _, _, _ := r.h.Counters(); r.out || created != 1 || r.h.Active() != 1 {
		t.Fatalf("another remote: delivered %v, %d sessions", r.out, r.h.Active())
	}
	r.pass(40)
	if r.state() != "" || r.h.st.mappings.live() != 0 {
		t.Fatalf("the session is still there: %q", r.state())
	}
	r.out = false
	soakInject(r.dp, 1, withTCPFlags(mkTCP(wanHost, natExt, reopenRemotePort, r.ext), tcpFlagSYN))
	if r.out || r.h.Active() != 0 {
		t.Fatal("the remote opened a session")
	}
}

// A remote host opens a connection to a port that a PCP lease holds, and that has
// had none before. The lease keeps the port when the session has gone.
func TestReopenFreshFromOutside(t *testing.T) {
	to := NewCGStore(64, wholeRange(natExt), nil).Timeouts()
	for _, tc := range []struct {
		packets, want string
		idle          uint32
	}{
		{"out:syn", "syn-sent?out", to.TCPTransitory},
		{"out:syn in:synack", "syn-sent?out!out", to.TCPTransitory},
		{"out:syn in:synack out:ack", "established", to.TCPEstablished},
		{"out:syn in:synack out:rst", "reset?out!out", to.TCPClosed},
		{"out:syn in:synack out:rst out:ack", "established", to.TCPEstablished},
		{"out:syn in:synack in:rst out:ack", "established", to.TCPEstablished},
	} {
		h := NewCGStore(64, wholeRange(natExt), nil)
		r := newReopenRig(t, h, reopenMasq())
		pin, st := h.PinMapping(CGPinReq{Proto: protoTCP, InAddr: lanHost, InPort: 3000, ExtAddr: natExt})
		if st != CGPinOK || h.Active() != 0 {
			t.Fatalf("setup: lease %v, %d sessions", st, h.Active())
		}
		r.extAddr, r.ext = natExt, pin.ExtPort
		r.send(tc.packets)
		if got := r.state(); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.packets, got, tc.want)
		}
		r.pass(int(tc.idle) - 2)
		if got := r.state(); got != tc.want {
			t.Errorf("%s: %q after %d s, want %s", tc.packets, got, tc.idle-2, tc.want)
		}
		r.pass(cgRevisitSec + 2*cgTickSec)
		m, ok := h.st.mappingByExternal(protoTCP, natExt, pin.ExtPort)
		if h.Active() != 0 || !ok || m.inAddr != lanHost || m.inPort != 3000 {
			t.Errorf("%s: at the end %d sessions, mapping %+v %v", tc.packets, h.Active(), m, ok)
		}
		r.check()
	}
}

// The SYN can carry data (TCP Fast Open), and so can the ACK that completes the
// handshake. The data goes through unchanged, under a right checksum.
func TestReopenWithData(t *testing.T) {
	packet := func(src, dst uint32, sport, dport uint16, flags uint8, data string) []byte {
		p := append(mkTCP(src, dst, sport, dport), data...)
		ip := p[EthHeaderLen:]
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
		ip[10], ip[11] = 0, 0
		binary.BigEndian.PutUint16(ip[10:], ChecksumIPv4(ip[:IPv4HeaderLen]))
		return withTCPFlags(p, flags)
	}
	for _, before := range reopenBefore {
		r := newReopenRig(t, NewCGStore(64, wholeRange(natExt), nil), reopenMasq())
		var out []byte
		note := r.dp.TxHook
		r.dp.TxHook = func(id BufferID, m *PacketBuffer, b []byte) {
			note(id, m, b)
			out = slices.Clone(b)
		}
		r.send(before.packets)
		for _, step := range []struct {
			flags  uint8
			remote bool
			data   string
			state  string
		}{
			{tcpFlagSYN, false, "early data", "syn-sent?in"},
			{tcpFlagSYN | tcpFlagACK, true, "the early answer", "syn-sent?in!in"},
			{tcpFlagACK, false, "more", "established"},
		} {
			out = nil
			if step.remote {
				soakInject(r.dp, 1, packet(wanHost, r.extAddr, reopenRemotePort, r.ext, step.flags, step.data))
			} else {
				soakInject(r.dp, 0, packet(lanHost, wanHost, 3000, reopenRemotePort, step.flags, step.data))
			}
			want := packet(natExt, wanHost, r.ext, reopenRemotePort, step.flags, step.data)
			if step.remote {
				want = packet(wanHost, lanHost, reopenRemotePort, 3000, step.flags, step.data)
			}
			if out == nil {
				t.Fatalf("%s: %q was dropped: %v", before.name, step.data, r.dp.Drops)
			}
			// The router has counted down the time to live.
			got := out[EthHeaderLen:]
			if ChecksumIPv4(got[:IPv4HeaderLen]) != 0 {
				t.Errorf("%s: %q: wrong header checksum", before.name, step.data)
			}
			if string(got[12:]) != string(want[EthHeaderLen+12:]) {
				t.Errorf("%s: %q:\n%x, want\n%x", before.name, step.data, got[12:], want[EthHeaderLen+12:])
			}
			if r.state() != step.state {
				t.Errorf("%s: %q: %s, want %s", before.name, step.data, r.state(), step.state)
			}
		}
		r.check()
	}
}

// Two inside hosts, one of which uses the other's public address. The session is
// the asking host's, so its answers come from inside too.
func TestReopenHairpin(t *testing.T) {
	dp, h := hairpinRig(t)
	send := func(src, dst uint32, sport, dport uint16, flags uint8) (uint16, uint16) {
		out, _ := natInject(t, dp, 0, withTCPFlags(mkTCP(src, dst, sport, dport), flags))
		if out == nil {
			t.Fatalf("dropped: %v", dp.Drops)
		}
		_, _, sp, dp := tuple(out)
		return sp, dp
	}
	connect := func() uint16 {
		ext, _ := send(hpClient, hpVIP, 5000, 80, tcpFlagSYN)
		send(hpServer, hpVIP, 80, ext, tcpFlagSYN|tcpFlagACK)
		send(hpClient, hpVIP, 5000, 80, tcpFlagACK)
		return ext
	}
	ext := connect()
	send(hpServer, hpVIP, 80, ext, tcpFlagRST)
	if n := h.st.expedited.Load(); n != 1 {
		t.Fatalf("setup: %d sessions closed", n)
	}
	if again := connect(); again != ext {
		t.Fatalf("port %d, was %d", again, ext)
	}
	for range 120 {
		h.st.epoch -= int64(time.Second)
		h.SweepSessions()
	}
	if created, _, _, _ := h.Counters(); created != 1 || h.Active() != 1 {
		t.Fatalf("%d sessions created, %d there", created, h.Active())
	}
	if _, dport := send(hpServer, hpVIP, 80, ext, tcpFlagACK); dport != 5000 {
		t.Fatalf("the answer goes to port %d", dport)
	}
}

// The session closes, and before the closing worker can move its timer another
// worker opens it again: the timer is not moved, and the new connection lives. If
// the timer was moved first, and the wheel has come to the session, it lives too.
func TestReopenBeforeAndAfterExpedite(t *testing.T) {
	for _, tc := range []struct{ name, first, reset, rest string }{
		{"a new connection", "in:syn out:synack in:ack", "out:rst", "in:syn out:synack in:ack"},
		{"the last ACK of a connection", reopenReset + " in:syn out:data out:synack", "in:rst", "in:ack"},
	} {
		for _, before := range []bool{true, false} {
			r := newReopenRig(t, NewCGStore(64, wholeRange(natExt), nil), reopenMasq())
			r.send(tc.first)
			se, moved := r.h.st.sessions.at(liveIndices(r.h.st)[0]), r.h.st.expedited.Load()
			slot := se.wheelSlot
			// The slot that expedite files it in, by the clock of this moment.
			soon := func() uint32 {
				return (r.h.st.nowSec(time.Now().UnixNano())/cgTickSec + 1) & cgWheelMask
			}
			want := soon()
			if before {
				testHookExpediteWindow = func() {
					for _, s := range strings.Fields(tc.rest) {
						flags, fromRemote := reopenPkt(t, s)
						p := mkTCPFlags(lanHost, wanHost, 3000, reopenRemotePort, flags)
						(&Dataplane{}).cgTrackTCP(r.h.st, se, 0, p, EthHeaderLen, IPv4HeaderLen, fromRemote, 0)
					}
				}
			}
			r.send(tc.reset)
			testHookExpediteWindow = nil
			if before && (r.h.st.expedited.Load() != moved || se.wheelSlot != slot) {
				t.Fatalf("%s: the timer was moved", tc.name)
			}
			if !before {
				if se.wheelSlot != want && se.wheelSlot != soon() {
					t.Fatalf("%s: setup: the timer is in slot %d, want %d", tc.name, se.wheelSlot, want)
				}
				if se.wheelSlot != slot && r.h.st.expedited.Load() != moved+1 {
					t.Fatalf("%s: setup: the timer was moved and not counted", tc.name)
				}
				r.pass(9) // the wheel comes to it once
				r.send(tc.rest)
			}
			r.pass(120)
			if r.state() != "established" {
				t.Fatalf("%s, before %v: after 120 s: %q", tc.name, before, r.state())
			}
			r.check()
		}
	}
}

// Two workers have a packet each of one connection at the same moment: the SYN or
// the SYN-ACK, and a reset or a FIN of the old connection. Whatever the order, no
// update is lost, and the rest of the handshake ends in an established session.
func TestReopenRaceOfTwoWorkers(t *testing.T) {
	var dp Dataplane
	se := &cgSession{}
	track := func(se *cgSession, s string) {
		flags, fromRemote := reopenPkt(t, s)
		dp.cgTrackTCP(nil, se, 0, mkTCPFlags(lanHost, wanHost, 1234, 80, flags), EthHeaderLen, IPv4HeaderLen, fromRemote, 0)
	}
	for _, tc := range []struct{ before, a, b, then, want string }{
		{"", "in:syn", "out:rst", "out:synack in:ack", "established"},
		{"", "in:syn", "out:fin", "out:synack in:ack", "established"},
		{"", "in:syn", "out:syn", "", "syn-sent?in?out"},
		{"", "in:syn", "out:syn", "in:synack out:ack", "established"},
		{"in:syn", "out:synack", "in:rst", "in:ack", "established"},
		{"in:syn", "out:synack", "out:rst", "in:ack", "established"},
		{"in:syn", "out:synack", "out:fin", "out:synack in:ack in:fin out:fin", "closed"},
		{"out:syn", "in:synack", "out:rst", "out:ack", "established"},
		{"out:syn", "in:synack", "in:rst", "out:ack", "established"},
		{"in:syn out:syn", "in:synack", "out:synack", "", "established"},
	} {
		all := func(packets string) {
			for _, s := range strings.Fields(packets) {
				track(se, s)
			}
		}
		got := ""
		lost := collide(t, 20000, func() {
			se.state.Store(cgPackState(protoTCP, cgTCPClosed, true) | cgStateRST | cgStateFinFwd)
			all(tc.before)
		}, func() { track(se, tc.a) }, func() { track(se, tc.b) }, func() bool {
			all(tc.then)
			state := reopenState(se.state.Load())
			if state != tc.want {
				got = state
			}
			return state == tc.want
		})
		if lost != 0 {
			t.Errorf("%s: %s with %s, then %q: %d rounds ended wrong, for example in %s, want %s", tc.before, tc.a, tc.b, tc.then, lost, got, tc.want)
		}
	}
}

// Four workers close connections and open them again from the same ports, while
// the clock runs and sessions are swept and cleared.
func TestReopenSoak(t *testing.T) {
	h := NewCGStore(256, wholeRange(natExt), nil)
	h.SetTimeouts(NATTimeoutSet{TCPClosed: 1, TCPTransitory: 1, TCPEstablished: 1})
	var stop atomic.Bool
	var wg sync.WaitGroup
	var reopened atomic.Int64
	// look reads a session's record and state, under the shard's lock.
	look := func(k cgKey) (idx, tcp uint32, ok bool) {
		se, idx, sh, ok := h.st.find(k, cgFwd)
		if ok {
			tcp = cgTCPOf(se.state.Load())
		}
		release(sh)
		return idx, tcp, ok
	}
	for w := range 4 {
		cfg := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside}, Masquerade: []NATMasqRule{reopenMasq()}}
		cfg.SetCGStore(h)
		dp := natRig(t, cfg)
		ext := uint16(0)
		dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
			if m.OutputIf == 1 {
				_, _, ext, _ = tuple(b)
			}
		}
		wg.Go(func() {
			for i := w; !stop.Load(); i++ {
				host := 0x0a000001 + uint32(i%8)
				in := func(flags uint8) {
					soakInject(dp, 0, withTCPFlags(mkTCP(host, wanHost, 3000, reopenRemotePort), flags))
				}
				back := func(flags uint8) {
					soakInject(dp, 1, withTCPFlags(mkTCP(wanHost, natExt, reopenRemotePort, ext), flags))
				}
				in(tcpFlagSYN)
				back(tcpFlagSYN | tcpFlagACK)
				in(tcpFlagACK)
				if i%3 == 0 {
					back(tcpFlagRST)
				} else {
					in(tcpFlagFIN | tcpFlagACK)
					back(tcpFlagFIN | tcpFlagACK)
				}
				// The clock and other workers can end the session in between.
				key := cgMakeKey(protoTCP, host, wanHost, 3000, reopenRemotePort, 0)
				idx, was, closed := look(key)
				in(tcpFlagSYN)
				back(tcpFlagSYN | tcpFlagACK)
				in(tcpFlagACK)
				if again, is, ok := look(key); closed && ok && again == idx && was == cgTCPClosed && is == cgTCPEstablished {
					reopened.Add(1)
				}
			}
		})
	}
	until := time.Now().Add(2 * time.Second)
	for i := 0; time.Now().Before(until); i++ {
		h.SweepSessions()
		if i%50 == 0 {
			h.Clear(0x0a000001+uint32(i/50%8), nil)
		}
	}
	stop.Store(true)
	wg.Wait()
	if v := h.verifyAtRest(); len(v) != 0 {
		t.Fatal(v)
	}
	if n := reopened.Load(); n < 100 {
		t.Fatalf("only %d closed sessions were seen established again", n)
	}
	h.Clear(0, nil)
	if v := h.verifyAtRest(); len(v) != 0 || h.Active() != 0 || h.st.mappings.live() != 0 {
		t.Fatal(v, h.Active(), h.st.mappings.live())
	}
}
