package dataplane

// Randomised operation sequences against the CGNAT store, with Verify() after
// every single step.
//
// The point of this file is to find the NEXT expedite without being told where
// to look. That defect needed three things at once: a TCP close, a busy wheel,
// and a slot collision. No hand-written test had that combination, which is why
// a 60-minute soak and a six-case pressure suite both passed on it. A generator
// that shuffles the operation alphabet finds combinations nobody thought to
// write down.
//
// Deliberately NOT a full reference implementation of the store. Duplicating
// its exact timeout and port-allocation semantics in a model would mean
// maintaining the same logic twice, and the second copy would be wrong in ways
// that produce false failures. Instead this checks the STRUCTURAL invariants,
// which are the ones that hold no matter what the policy is, and the arithmetic
// relations that can never legitimately break:
//
//	Verify() is empty after every operation
//	Active() is in [0, created], and never wraps
//	expired <= created
//	no protocol gauge is ever negative
//	when everything drains, everything drains: sessions, mappings, subscribers
//
// A failing sequence is shrunk to a minimal one and printed as a reproducer.

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type opKind int

const (
	opTCPNew opKind = iota
	opTCPFin        // second FIN: reaches expedite
	opTCPRst        // reaches expedite
	opUDP
	opICMP
	opTouch // refresh an existing flow
	opSweep
	opSweepBurst
	opClearAll
	opClearSub
	opNumKinds
)

func (k opKind) String() string {
	return [...]string{"tcp-new", "tcp-fin", "tcp-rst", "udp", "icmp", "touch",
		"sweep", "sweep-burst", "clear-all", "clear-sub"}[k]
}

// op is one step. Every field is data, so a failing sequence can be printed and
// replayed exactly.
type op struct {
	kind opKind
	sub  uint8  // which of the subscriber addresses
	port uint16 // source port
	adv  uint16 // seconds the clock advances on a sweep
}

func (o op) String() string {
	return fmt.Sprintf("{%s sub=%d port=%d adv=%d}", o.kind, o.sub, o.port, o.adv)
}

func genOps(rng *rand.Rand, n int) []op {
	ops := make([]op, n)
	for i := range ops {
		ops[i] = op{
			kind: opKind(rng.Intn(int(opNumKinds))),
			sub:  uint8(rng.Intn(8)),
			// A small port space on purpose: collisions, reuse and rapid
			// re-creation of the same five-tuple are where the interesting
			// lifetime bugs live.
			port: uint16(3000 + rng.Intn(24)),
			adv:  uint16(rng.Intn(40)),
		}
	}
	return ops
}

// runOps replays a sequence and returns the first problem it finds, or "".
func runOps(t *testing.T, ops []op) string {
	t.Helper()
	h := NewCGStore(1<<13, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	st := h.st
	now := uint32(1000)
	// The store's own clock, by which the packets are stamped, reads what the sweeps
	// and the resets are given. A reset files its session by the session's deadline,
	// so with packets stamped at second 0 and a sweep at 1000 every session is
	// overdue, is where the sweep comes next already, and no reset moves any.
	clock := func() { st.epoch = time.Now().UnixNano() - int64(now)*int64(time.Second) }
	clock()

	fail := func(i int, format string, args ...any) string {
		return fmt.Sprintf("step %d %v: %s", i, ops[i], fmt.Sprintf(format, args...))
	}

	for i, o := range ops {
		src := uint32(0x0a000001 + uint32(o.sub))
		switch o.kind {
		case opTCPNew, opTouch:
			soakInject(dp, 0, mkL4(src, wanHost, protoTCP, o.port, 80))
		case opUDP:
			soakInject(dp, 0, mkL4(src, wanHost, protoUDP, o.port, 80))
		case opICMP:
			soakInject(dp, 0, mkL4(src, wanHost, protoICMP, o.port, 0))
		case opTCPFin, opTCPRst:
			// Get the flow established first, then reach expedite through the
			// store directly: the packet path needs a specific TCP state
			// machine walk to get there, and this exercises the same entry
			// point without depending on that walk.
			soakInject(dp, 0, mkL4(src, wanHost, protoTCP, o.port, 80))
			if live := liveIndices(st); len(live) > 0 {
				closeAndExpedite(st, live[int(o.port)%len(live)], now)
			}
		case opSweep:
			now += uint32(o.adv)
			clock()
			h.SweepSessionsAt(now)
		case opSweepBurst:
			for k := 0; k < 8; k++ {
				now += uint32(o.adv)/8 + 1
				clock()
				h.SweepSessionsAt(now)
			}
		case opClearAll:
			h.Clear(0, nil)
		case opClearSub:
			h.Clear(src, nil)
		}

		if v := h.verifyAtRest(); len(v) != 0 {
			var b strings.Builder
			for j, x := range v {
				if j == 4 {
					fmt.Fprintf(&b, "; ... and %d more", len(v)-4)
					break
				}
				if j > 0 {
					b.WriteString("; ")
				}
				b.WriteString(x.String())
			}
			return fail(i, "Verify() reports %d violations: %s", len(v), b.String())
		}

		created, expired, _, _ := h.Counters()
		if a := st.Active(); a < 0 || uint64(a) > created {
			return fail(i, "sessActive %d outside [0, created=%d]", a, created)
		}
		if expired > created {
			return fail(i, "sessExpired %d exceeds sessCreated %d", expired, created)
		}
		for name, g := range map[string]int64{
			"tcp": st.tcpN.Load(), "udp": st.udpN.Load(),
			"icmp": st.icmpN.Load(), "other": st.otherN.Load(),
		} {
			if g < 0 {
				return fail(i, "%s gauge went negative (%d)", name, g)
			}
		}
	}

	// Everything must drain, and the store must still agree with itself after.
	settle(h, now+1, 100000)
	if a := st.Active(); a != 0 {
		return fmt.Sprintf("after draining: %d sessions remain", a)
	}
	if m := st.mappings.live(); m != 0 {
		return fmt.Sprintf("after draining: %d mappings remain", m)
	}
	if s := st.subs.live(); s != 0 {
		return fmt.Sprintf("after draining: %d subscribers remain", s)
	}
	if v := h.verifyAtRest(); len(v) != 0 {
		return fmt.Sprintf("after draining: Verify() reports %d violations, first: %s",
			len(v), v[0])
	}
	return ""
}

// shrink cuts a failing sequence down to something a human can read. Greedy
// single-element removal, repeated until nothing more can go: enough to turn a
// 300-step sequence into the handful of steps that actually matter.
func shrink(t *testing.T, ops []op) []op {
	t.Helper()
	best := ops
	for progress := true; progress; {
		progress = false
		for i := 0; i < len(best); i++ {
			cand := make([]op, 0, len(best)-1)
			cand = append(cand, best[:i]...)
			cand = append(cand, best[i+1:]...)
			if len(cand) == 0 {
				continue
			}
			if runOps(t, cand) != "" {
				best = cand
				progress = true
				break
			}
		}
	}
	return best
}

func TestCGNATModelRandomSequences(t *testing.T) {
	// 200 sequences is the every-change budget. A deeper campaign is the same
	// test with a bigger number: CGNAT_SEQS=5000 go test -run TestCGNATModel...
	// Seeds are consecutive from 1, so a wider run is a strict superset of a
	// narrower one and a failing seed is reproducible on its own.
	sequences := int64(200)
	if raceEnabled {
		// This is a single-goroutine model check: it builds a store, replays
		// ops, and asserts invariants, so the race detector has nothing here
		// to inspect. It does cost about 20x, which put the full budget at
		// ~27 minutes and meant `go test -race ./internal/dataplane` never
		// finished — the package had no race signal at all. A few sequences
		// keep the code path exercised under the detector (so concurrency
		// added here later is still seen) without hiding every other test
		// behind it. The full budget still runs on every non-race run.
		sequences = 3
	}
	if v := os.Getenv("CGNAT_SEQS"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			sequences = n
		}
	}
	const steps = 120
	for seed := int64(1); seed <= sequences; seed++ {
		ops := genOps(rand.New(rand.NewSource(seed)), steps)
		if why := runOps(t, ops); why != "" {
			min := shrink(t, ops)
			t.Errorf("seed %d: %s", seed, why)
			t.Errorf("shrunk to %d steps:", len(min))
			for _, o := range min {
				t.Errorf("  %v", o)
			}
			t.FailNow()
		}
	}
}

// The acceptance test for the generator itself. It is easy to write a property
// tester that never fails; this asserts the alphabet is rich enough to reach
// the defect we already know about, by checking that expedite is exercised at
// all and that a store which has been through a sequence is not trivially
// empty. If this ever passes vacuously, the sequences above prove nothing.
func TestCGNATModelSequencesActuallyExerciseTheStore(t *testing.T) {
	h := NewCGStore(1<<13, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	st := h.st

	before := st.expedited.Load()
	now := uint32(1000)
	// One clock for the packets and the sweeps, as in runOps.
	clock := func() { st.epoch = time.Now().UnixNano() - int64(now)*int64(time.Second) }
	clock()
	peak := 0
	for _, o := range genOps(rand.New(rand.NewSource(7)), 400) {
		src := uint32(0x0a000001 + uint32(o.sub))
		switch o.kind {
		case opSweep, opSweepBurst:
			now += uint32(o.adv)
			clock()
			h.SweepSessionsAt(now)
		case opClearAll:
			h.Clear(0, nil)
		case opClearSub:
			h.Clear(src, nil)
		case opTCPFin, opTCPRst:
			soakInject(dp, 0, mkL4(src, wanHost, protoTCP, o.port, 80))
			if live := liveIndices(st); len(live) > 0 {
				closeAndExpedite(st, live[0], now)
			}
		default:
			soakInject(dp, 0, mkL4(src, wanHost, protoUDP, o.port, 80))
		}
		if a := st.Active(); a > peak {
			peak = a
		}
	}
	if st.expedited.Load() == before {
		t.Error("no sequence ever reached expedite: the alphabet cannot find the class " +
			"of bug this file exists for")
	}
	if peak == 0 {
		t.Error("the sequences never created a session; they prove nothing")
	}
	t.Logf("peak active %d, expedites %d", peak, st.expedited.Load()-before)
}
