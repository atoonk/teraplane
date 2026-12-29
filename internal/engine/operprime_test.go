package engine

import (
	"github.com/atoonk/teraplane/internal/wire"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// What is asked for while a's link waits out its up hold (operprime.go): the
// next hops on a of every route that may use it, each once, and nothing else.
const primeText = `interfaces {
    a { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64; }
    b { driver afpacket; address 10.0.1.1/24; address 2001:db8:1::1/64; }
}
routing { table main {
    route 203.0.113.0/24 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }
    route 2001:db8:100::/48 { next-hop 2001:db8::2; next-hop 2001:db8:1::2 distance 30; }
    route 192.0.2.0/24 { next-hop 10.0.0.2; next-hop 10.0.0.4; }
    route 198.18.5.0/24 { next-hop 10.0.0.2; }
    route 198.18.6.0/24 { next-hop 10.0.1.9; }
    route 0.0.0.0/0 { next-hop 10.0.1.2; }
} }`

// primeView is a view of the links with a down and the ones in hold in their
// up hold with the stamp given: what the runner publishes.
func primeView(lost map[string]uint64, hold map[string]uint64, down ...string) func() func(config.LogicalIf) runner.OperLink {
	return func() func(config.LogicalIf) runner.OperLink {
		return func(lif config.LogicalIf) runner.OperLink {
			_, in := hold[lif.Device]
			return runner.OperLink{
				Eligible: !in && !slices.Contains(down, lif.Device),
				LossRev:  lost[lif.Device],
				PrimeRev: hold[lif.Device],
			}
		}
	}
}

// primeSet gives the engine a view as the runner's bell would, and syncs.
func (g *acRig) primeSet(view func() func(config.LogicalIf) runner.OperLink) {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	g.e.operLinksOf = view
	g.e.operSyncLocked(g.e.active.Load().Effective)
}

func (g *acRig) primeHops(lif config.LogicalIf) []string {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	j := g.e.primeJobs[lif]
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]string, len(j.hops))
	for i, a := range j.hops {
		out[i] = a.String()
	}
	slices.Sort(out)
	return out
}

// primeWait waits until every job's goroutine has sent the first questions
// it had (they are sent once the sync that made them has released e.mu), or
// has stopped.
func (g *acRig) primeWait() {
	vrWait(g.t, "the first questions sent", func() bool {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		for _, j := range g.e.primeJobs {
			j.mu.Lock()
			pending := j.running && j.asked < len(j.hops)
			j.mu.Unlock()
			if pending {
				return false
			}
		}
		return true
	})
}

// primeStats is the worker's priming counters once the first questions are
// sent (primeWait).
func (g *acRig) primeStats() (s dataplane.PrimeStats, primed int) {
	g.primeWait()
	g.r.Exec(func(dp *dataplane.Dataplane) { s, primed = dp.Prime, dp.PrimedOn(0) })
	return s, primed
}

// The targets: every leg of the ECMP route, the floating route's primary,
// the IPv6 one, a BGP next hop on a's subnet once for its thousand prefixes,
// and a link-local next hop scoped to a. Never a next hop on b, a BGP prefix,
// a recursive next hop off a's subnets, or a's own address.
func TestPrimeTargets(t *testing.T) {
	g := acBoot(t, primeText)
	e := g.e
	a := config.LogicalIf{Device: "a"}
	e.mu.Lock()
	e.rib.RegisterSource("bgp", 20)
	for i := range 1000 {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, byte(i >> 8), byte(i), 0}), 24)
		nh := netip.MustParseAddr("10.0.0.3")
		if i%2 == 1 {
			nh = netip.MustParseAddr("198.18.5.77") // recursive, through 198.18.5.0/24
		}
		if _, err := e.rib.Set(rib.Entry{Table: "main", Prefix: p, NextHop: nh, Source: "bgp", Distance: 20}); err != nil {
			e.mu.Unlock()
			t.Fatal(err)
		}
	}
	// A route whose next hop is a's own address names nothing to ask.
	e.rib.Set(rib.Entry{Table: "main", Prefix: netip.MustParsePrefix("100.200.0.0/16"), NextHop: netip.MustParseAddr("10.0.0.1"), Source: "bgp", Distance: 20})
	e.mu.Unlock()
	if err := e.RegisterEphemeral("scoped", 20, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.EphemeralApplyTable("scoped", "main", []EphemeralRoute{{Prefix: netip.MustParsePrefix("2001:db8:55::/48"),
		NextHop: netip.MustParseAddr("fe80::9"), NextHopIf: a}}); err != nil {
		t.Fatal(err)
	}

	g.primeSet(primeView(map[string]uint64{"a": 1}, nil, "a")) // lost
	if hops := g.primeHops(a); hops != nil {
		t.Fatalf("down, no hold: asking for %v", hops)
	}
	g.primeSet(primeView(map[string]uint64{"a": 1}, map[string]uint64{"a": 5})) // in its up hold
	want := []string{"10.0.0.2", "10.0.0.3", "10.0.0.4", "2001:db8::2", "fe80::9"}
	if hops := g.primeHops(a); !slices.Equal(hops, want) {
		t.Fatalf("asked for %v, want %v", hops, want)
	}
	if hops := g.primeHops(config.LogicalIf{Device: "b"}); hops != nil {
		t.Errorf("b, which is up, is asked for: %v", hops)
	}
	s, primed := g.primeStats()
	if s.Created != 5 || s.Probes != 5 || primed != 5 {
		t.Errorf("the worker: created %d, probes %d, primed %d; want 5 of each", s.Created, s.Probes, primed)
	}
	// And no route came back early.
	g.operWant(t, "198.18.5.0/24", "")
	g.operWant(t, "10.0.0.0/24", "")
}

// The questions go to the workers with e.mu free: the sync that starts the
// asking makes the job and its goroutine sends the first questions once the
// sync has released the lock.
func TestPrimeFirstAskWithoutTheEngineLock(t *testing.T) {
	g := acBoot(t, primeText)
	var asks, held atomic.Int32
	f := func(e *Engine) {
		if e != g.e {
			return // a goroutine of another test's engine
		}
		if g.e.mu.TryLock() {
			g.e.mu.Unlock()
		} else {
			held.Add(1)
		}
		asks.Add(1)
	}
	primeTestAsk.Store(&f)
	t.Cleanup(func() { primeTestAsk.Store(nil) })
	// primeSet, with the lock kept a while after the sync: long enough for
	// a goroutine that did not wait for it to ask.
	g.e.mu.Lock()
	g.e.operLinksOf = primeView(map[string]uint64{"a": 1}, map[string]uint64{"a": 5})
	g.e.operSyncLocked(g.e.active.Load().Effective)
	time.Sleep(50 * time.Millisecond)
	g.e.mu.Unlock()
	vrWait(t, "the first questions", func() bool { return asks.Load() > 0 })
	if n := held.Load(); n != 0 {
		t.Fatalf("%d of %d questions sent with e.mu held", n, asks.Load())
	}
	if s, _ := g.primeStats(); s.Created != 3 { // 10.0.0.2, 10.0.0.4, 2001:db8::2
		t.Fatalf("created %d entries, want 3", s.Created)
	}
}

// A static route configured while a is down is asked for in the hold that
// follows: what is asked is what the routes need when the hold begins.
func TestPrimeTargetsConfiguredWhileDown(t *testing.T) {
	g := acBoot(t, primeText)
	a := config.LogicalIf{Device: "a"}
	g.primeSet(primeView(map[string]uint64{"a": 1}, nil, "a"))
	text := primeText[:len(primeText)-4] + "    route 198.18.7.0/24 { next-hop 10.0.0.77; }\n} }"
	if err := g.commit(text); err != nil {
		t.Fatal(err)
	}
	g.primeSet(primeView(map[string]uint64{"a": 1}, map[string]uint64{"a": 5}))
	if hops := g.primeHops(a); !slices.Contains(hops, "10.0.0.77") {
		t.Fatalf("asked for %v, want the next hop configured while a was down among them", hops)
	}
}

// The asking ends with the hold (in routing again, or lost again), with a new
// stamp starts anew, and stops when the interface leaves its table or one of
// its subnets goes. What is unanswered is asked for again at the retries; an
// answer stops them.
func TestPrimeJobLifecycle(t *testing.T) {
	was := primeRetries
	primeRetries = []time.Duration{60 * time.Millisecond, 120 * time.Millisecond} // past the probe gap of 50 ms
	t.Cleanup(func() { primeRetries = was })
	g := acBoot(t, primeText)
	a := config.LogicalIf{Device: "a"}
	lost := map[string]uint64{"a": 1}
	job := func() *primeJob {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		return g.e.primeJobs[a]
	}
	stopped := func(j *primeJob) bool {
		select {
		case <-j.stop:
			return true
		default:
			return false
		}
	}

	// Nothing answers: the retries ask again, twice.
	g.primeSet(primeView(lost, map[string]uint64{"a": 5}))
	j := job()
	if j == nil {
		t.Fatal("no asking in the hold")
	}
	n := len(j.hops)
	vrWait(t, "both retries asked", func() bool { s, _ := g.primeStats(); return s.Probes == uint64(3*n) })
	time.Sleep(150 * time.Millisecond)
	if s, _ := g.primeStats(); s.Probes != uint64(3*n) {
		t.Fatalf("probes %d, want %d: the first questions and two retries, no more", s.Probes, 3*n)
	}

	// The same stamp in the next sync is the same asking.
	g.primeSet(primeView(lost, map[string]uint64{"a": 5}))
	if job() != j || stopped(j) {
		t.Fatal("a sync with the same hold started the asking again")
	}
	// Lost in the hold: the stamp is gone, and so is the asking.
	g.primeSet(primeView(lost, nil, "a"))
	if job() != nil || !stopped(j) {
		t.Fatal("the asking outlived the hold")
	}
	// A new hold asks anew.
	g.primeSet(primeView(lost, map[string]uint64{"a": 6}))
	if j = job(); j == nil || j.rev != 6 {
		t.Fatalf("a new hold: %+v", j)
	}
	// Back in routing: over.
	g.primeSet(primeView(lost, nil))
	if job() != nil || !stopped(j) {
		t.Fatal("the asking outlived the return to routing")
	}

	// An address removed in the hold ends it, and the next sync of the links
	// asks for the hold anew with what is left.
	g.primeSet(primeView(lost, map[string]uint64{"a": 7}))
	j = job()
	text := strings.Replace(strings.Replace(primeText, " address 2001:db8::1/64;", "", 1),
		"    route 2001:db8:100::/48 { next-hop 2001:db8::2; next-hop 2001:db8:1::2 distance 30; }\n", "", 1)
	if err := g.commit(text); err != nil {
		t.Fatal(err)
	}
	if !stopped(j) {
		t.Fatal("the asking outlived a's IPv6 subnet")
	}
	g.primeSet(primeView(lost, map[string]uint64{"a": 7}))
	if nj := job(); nj == nil || nj.rev != 7 || slices.ContainsFunc(nj.hops, netip.Addr.Is6) {
		t.Fatalf("after the address went: %+v, want the same hold asked for anew, IPv4 only", nj)
	}

	// An answer stops the retries.
	g.primeSet(primeView(lost, nil))
	before, _ := g.primeStats()
	g.primeSet(primeView(map[string]uint64{"a": 2}, nil, "a")) // lost again: forgets what was learned
	g.primeSet(primeView(map[string]uint64{"a": 2}, map[string]uint64{"a": 8}))
	j = job()
	g.primeWait()
	g.r.Exec(func(dp *dataplane.Dataplane) {
		for _, h := range j.hops {
			b := h.As4()
			dp.AddNeighborStatic(0, uint32(b[0])<<24|uint32(b[1])<<16|uint32(b[2])<<8|uint32(b[3]), [6]byte{2, 0, 0, 0, 0, 9})
		}
	})
	time.Sleep(200 * time.Millisecond)
	after, _ := g.primeStats()
	if got := after.Probes - before.Probes; got != uint64(len(j.hops)) {
		t.Errorf("%d questions for %d next hops answered at once, want one each and no retry", got, len(j.hops))
	}

	// Another runner (a port restart): the asking for the one it replaced is over.
	other, stop := runner.NewTestRunner(dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2}))
	t.Cleanup(stop)
	cur := g.e.run.Swap(other)
	g.primeSet(primeView(map[string]uint64{"a": 2}, map[string]uint64{"a": 8}))
	if !stopped(j) {
		t.Error("the asking outlived its runner")
	}
	g.e.run.Store(cur)
}

// A retry looks at the links itself: a hold that ended before the engine
// synced again (the link back in routing, or lost again) is not asked for,
// nor one whose link took a new loss stamp in it (the engine's next sync
// asks for it anew).
func TestPrimeRetryStopsWhenTheHoldEnds(t *testing.T) {
	was := primeRetries
	primeRetries = []time.Duration{60 * time.Millisecond, 120 * time.Millisecond}
	t.Cleanup(func() { primeRetries = was })
	for _, tc := range []struct {
		name string
		over func() func(config.LogicalIf) runner.OperLink
	}{
		{"lost again", primeView(map[string]uint64{"a": 1}, nil, "a")},
		{"a new stamp in the hold", primeView(map[string]uint64{"a": 2}, map[string]uint64{"a": 5})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := acBoot(t, primeText)
			var cur atomic.Pointer[func() func(config.LogicalIf) runner.OperLink]
			hold := primeView(map[string]uint64{"a": 1}, map[string]uint64{"a": 5})
			cur.Store(&hold)
			g.primeSet(func() func(config.LogicalIf) runner.OperLink { return (*cur.Load())() })
			first, _ := g.primeStats()
			if first.Probes == 0 {
				t.Fatal("rig: nothing asked in the hold")
			}
			cur.Store(&tc.over) // and the engine has not synced
			time.Sleep(200 * time.Millisecond)
			if s, _ := g.primeStats(); s.Probes != first.Probes {
				t.Errorf("probes %d after the hold ended, want %d: no retry", s.Probes, first.Probes)
			}
		})
	}
}

// A next hop configured while the hold goes on is asked for at the next sync
// of the links in that hold, beside what was asked already, and is retried
// like the rest.
func TestPrimeTargetsAddedInTheHold(t *testing.T) {
	g := acBoot(t, primeText)
	a := config.LogicalIf{Device: "a"}
	lost := map[string]uint64{"a": 1}
	hold := map[string]uint64{"a": 5}
	g.primeSet(primeView(lost, hold))
	before := g.primeHops(a)
	text := strings.Replace(primeText, "route 198.18.5.0/24 { next-hop 10.0.0.2; }", "route 198.18.5.0/24 { next-hop 10.0.0.77; }", 1)
	if err := g.commit(text); err != nil {
		t.Fatal(err)
	}
	g.primeSet(primeView(lost, hold))
	hops := g.primeHops(a)
	if !slices.Contains(hops, "10.0.0.77") {
		t.Fatalf("asked for %v, want the next hop configured in the hold among them", hops)
	}
	for _, h := range before {
		if !slices.Contains(hops, h) {
			t.Fatalf("asked for %v: %s, asked before, is gone", hops, h)
		}
	}
	if s, _ := g.primeStats(); s.Created != uint64(len(hops)) {
		t.Fatalf("%d entries made for %d next hops: the new one was not asked for", s.Created, len(hops))
	}
}

// The questions are paced per port, its VLAN units together: a trunk whose
// hundred units are all in their hold, each with dataplane.MaxPrimedPerIf
// next hops, is never sent more than primePortBudget questions in a window
// of primePaceEvery, and every next hop is still asked for, three times in
// all, within the time the number of questions bounds. Another port is not
// held up by the trunk: its next hops go out at once.
func TestPrimePacedPerPort(t *testing.T) {
	var (
		pace  primePacer
		now   = time.Unix(1_700_000_000, 0)
		t0    = now
		sent  = map[string]map[time.Time]int{} // port -> window -> questions
		asks  = map[config.LogicalIf]map[netip.Addr]int{}
		first = map[config.LogicalIf]time.Time{} // when the last of its first questions left
		jobs  []*primeJob
	)
	job := func(lif config.LogicalIf, n int) {
		j := &primeJob{lif: lif, retries: primeRetries, pace: &pace, wake: make(chan struct{}, 1)}
		asks[lif] = map[netip.Addr]int{}
		j.ask = func(hops []netip.Addr, create bool) int {
			w := now.Truncate(primePaceEvery)
			if sent[lif.Device] == nil {
				sent[lif.Device] = map[time.Time]int{}
			}
			sent[lif.Device][w] += len(hops)
			if create {
				first[lif] = now
			}
			for _, h := range hops {
				asks[lif][h]++
			}
			return len(hops) // nothing answers
		}
		var hops []netip.Addr
		for i := range n {
			hops = append(hops, netip.AddrFrom4([4]byte{10, byte(lif.VLAN), byte(i >> 8), byte(i)}))
		}
		j.add(hops)
		jobs = append(jobs, j)
	}
	const units = 100
	for v := 1; v <= units; v++ {
		job(config.LogicalIf{Device: "trunk", VLAN: wire.VLAN(v)}, dataplane.MaxPrimedPerIf)
	}
	other := config.LogicalIf{Device: "b"}
	job(other, 10)
	total := units * dataplane.MaxPrimedPerIf
	bound := t0.Add(time.Duration((3*total+primePortBudget-1)/primePortBudget) * primePaceEvery)
	// Each job is stepped when it says it is next due, as primeAgain does.
	due := make([]time.Time, len(jobs))
	for i := range due {
		due[i] = t0
	}
	for now.Before(bound.Add(time.Second)) {
		for i, j := range jobs {
			if due[i].IsZero() || due[i].After(now) {
				continue
			}
			next, more := j.step(now)
			if !more {
				next = time.Time{}
			} else if !next.After(now) {
				t.Fatalf("%v: next due at %v, not after now %v", j.lif, next.Sub(t0), now.Sub(t0))
			}
			due[i] = next
		}
		now = now.Add(10 * time.Millisecond)
	}
	for w, n := range sent["trunk"] {
		if n > primePortBudget {
			t.Fatalf("the trunk was sent %d questions in the window at %v, past its budget %d", n, w.Sub(t0), primePortBudget)
		}
	}
	for lif, m := range asks {
		want := dataplane.MaxPrimedPerIf
		if lif == other {
			want = 10
		}
		if len(m) != want {
			t.Fatalf("%v: %d next hops asked for, want %d", lif, len(m), want)
		}
		for h, n := range m {
			if n != 3 {
				t.Fatalf("%v: %s asked %d times, want 3: once and two retries", lif, h, n)
			}
		}
		if first[lif].After(bound) {
			t.Fatalf("%v: its first questions done at %v, past the bound %v", lif, first[lif].Sub(t0), bound.Sub(t0))
		}
	}
	if !first[other].Equal(t0) {
		t.Fatalf("port b's next hops first asked at %v: held up by the trunk", first[other].Sub(t0))
	}
}

// The engine's side of a loss in an up hold (review 9d54a5f8, TestJobHold):
// the gateway learned in the first hold is forgotten by the second loss's
// stamp, which the runner gives though the port was not eligible in between
// (runner TestOperLossInTheUpHold), and the route does not come back on the
// old MAC.
func TestOperPrimeLossInTheHold(t *testing.T) {
	g := acBoot(t, primeText)
	lost := map[string]uint64{"a": 1}
	g.primeSet(primeView(lost, nil, "a"))
	g.primeSet(primeView(lost, map[string]uint64{"a": 1}))
	g.r.Exec(func(dp *dataplane.Dataplane) {
		dp.ApplyNeighborEvent(dataplane.NeighborEvent{IfID: 0, IP4: 0x0a000002, MAC: [6]byte{2, 1, 2, 3, 4, 5},
			State: dataplane.NeighborReachable, Expires: time.Now().Add(time.Minute), LossRev: dp.LossApplied(0)})
	})
	lost = map[string]uint64{"a": 2} // lost again in the hold
	g.primeSet(primeView(lost, nil, "a"))
	g.primeSet(primeView(lost, map[string]uint64{"a": 2}))
	g.primeSet(primeView(lost, nil))
	g.r.Exec(func(dp *dataplane.Dataplane) {
		if l := dp.ExplainLookup4(0, 0xcb007101); l.Resolved {
			t.Errorf("route back on the MAC learned before the second loss: %x", l.NeighborMAC)
		}
	})
}

// A loss within operLossCoalesce of the one before is stamped at the end of
// that window (runner operStampLocked), which may fall in the hold that
// followed it, after the gateway answered there. The workers forget the
// answer when they apply the stamp, and the asking that took it must begin
// again: the hold goes on with nothing asked, and the route would come back
// at its end unresolved. The asking is the hold's and the stamp's.
func TestOperPrimeAgainAfterADeferredStamp(t *testing.T) {
	g := acBoot(t, primeText)
	a := config.LogicalIf{Device: "a"}
	job := func() *primeJob {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		return g.e.primeJobs[a]
	}
	g.primeSet(primeView(map[string]uint64{"a": 1}, nil, "a"))
	g.primeSet(primeView(map[string]uint64{"a": 1}, map[string]uint64{"a": 4})) // the second hold
	first := job()
	if first == nil {
		t.Fatal("no asking in the hold")
	}
	g.r.Exec(func(dp *dataplane.Dataplane) {
		dp.ApplyNeighborEvent(dataplane.NeighborEvent{IfID: 0, IP4: 0x0a000002, MAC: [6]byte{2, 1, 2, 3, 4, 5},
			State: dataplane.NeighborReachable, Expires: time.Now().Add(time.Minute), LossRev: dp.LossApplied(0)})
	})
	// The second loss's stamp, in the same hold.
	g.primeSet(primeView(map[string]uint64{"a": 2}, map[string]uint64{"a": 4}))
	j := job()
	if j == nil || j == first || j.loss != 2 {
		t.Fatalf("the asking did not begin again with the new stamp: %+v (was %p)", j, first)
	}
	select {
	case <-first.stop:
	default:
		t.Fatal("the asking of the old stamp goes on")
	}
	if !slices.Contains(g.primeHops(a), "10.0.0.2") {
		t.Fatalf("asked for %v, want the forgotten gateway 10.0.0.2", g.primeHops(a))
	}
	g.primeWait() // the new asking's first questions go out after the sync
	var pending bool
	g.r.Exec(func(dp *dataplane.Dataplane) {
		pending = dp.PrimeNeighbors(0, []uint32{0x0a000002}, nil, false, false) == 1
	})
	if !pending {
		t.Fatal("the forgotten gateway has no entry waiting for an answer")
	}
	// The same stamp again is the same asking.
	g.primeSet(primeView(map[string]uint64{"a": 2}, map[string]uint64{"a": 4}))
	if job() != j {
		t.Fatal("a sync with the same hold and stamp started the asking again")
	}
}

// A commit or a route batch that names a new gateway on a while it is in its
// hold has it asked for in the hold, with no further change of the links to
// bring it in: a link that settles in its hold has none.
func TestPrimeTargetsAddedInTheHoldWithoutALinkEvent(t *testing.T) {
	g := acBoot(t, primeText)
	a := config.LogicalIf{Device: "a"}
	g.primeSet(primeView(map[string]uint64{"a": 1}, map[string]uint64{"a": 5}))
	asked := func(want string) {
		t.Helper()
		hops := g.primeHops(a)
		if !slices.Contains(hops, want) {
			t.Fatalf("asked for %v, want %s among them", hops, want)
		}
		if s, _ := g.primeStats(); s.Created != uint64(len(hops)) {
			t.Fatalf("%d entries made for %d next hops: %s was not asked for", s.Created, len(hops), want)
		}
	}
	text := strings.Replace(primeText, "route 198.18.5.0/24 { next-hop 10.0.0.2; }", "route 198.18.5.0/24 { next-hop 10.0.0.77; }", 1)
	if err := g.commit(text); err != nil {
		t.Fatal(err)
	}
	asked("10.0.0.77")

	if err := g.e.RegisterEphemeral("api", 20, 0); err != nil {
		t.Fatal(err)
	}
	r := EphemeralRoute{Table: "main", Prefix: netip.MustParsePrefix("198.18.7.0/24"), NextHop: netip.MustParseAddr("10.0.0.88")}
	if err := g.e.EphemeralApply("api", []EphemeralRoute{r}, false); err != nil {
		t.Fatal(err)
	}
	asked("10.0.0.88")

	// A hold that is over in the current view is not asked for again,
	// though the links fed last still show it.
	g.e.mu.Lock()
	g.e.operLinksOf = primeView(map[string]uint64{"a": 1}, nil)
	g.e.mu.Unlock()
	r.Prefix, r.NextHop = netip.MustParsePrefix("198.18.8.0/24"), netip.MustParseAddr("10.0.0.99")
	if err := g.e.EphemeralApply("api", []EphemeralRoute{r}, false); err != nil {
		t.Fatal(err)
	}
	if hops := g.primeHops(a); slices.Contains(hops, "10.0.0.99") {
		t.Fatalf("asked for %v after the hold was over", hops)
	}
}

// A question the asking had begun to send when its hold ended sends nothing:
// the job's goroutine is past its look at the hold (primeLive) and on its way
// to the workers when a sync ends the job. Ended by a loss, whose cleanup on
// the workers the question would follow and outlive; by a commit that moved
// a's subnet, whose old next hop is no longer a's (and that drops the route,
// so that no new hold asks for anything and every request counted is the
// old job's); and by the link coming back, which needs no asking. Before, the question went out all the same:
// the entry was made and the ARP request sent for a hold that was over.
func TestPrimeEndedJobSendsNothing(t *testing.T) {
	for _, end := range []string{"loss", "subnet", "up"} {
		t.Run(end, func(t *testing.T) {
			const text = `interfaces {
    a { driver afpacket; address 10.0.0.1/24; }
    b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main {
    route 198.18.5.0/24 { next-hop 10.0.0.2; }
} }`
			g := acBoot(t, text)
			start, release := make(chan struct{}), make(chan struct{})
			var first atomic.Bool
			f := func(e *Engine) {
				if e == g.e && first.CompareAndSwap(false, true) {
					close(start)
					<-release // paused on its way to the workers
				}
			}
			primeTestAsk.Store(&f)
			t.Cleanup(func() { primeTestAsk.Store(nil) })
			var once sync.Once
			free := func() { once.Do(func() { close(release) }) }
			t.Cleanup(free)

			g.primeSet(primeView(map[string]uint64{"a": 1}, map[string]uint64{"a": 5}))
			select {
			case <-start:
			case <-time.After(5 * time.Second):
				t.Fatal("the hold asked for nothing")
			}
			g.e.mu.Lock()
			j := g.e.primeJobs[config.LogicalIf{Device: "a"}]
			g.e.mu.Unlock()
			switch end {
			case "loss":
				g.primeSet(primeView(map[string]uint64{"a": 2}, nil, "a"))
			case "subnet":
				moved := strings.Replace(text, "10.0.0.1/24", "10.8.0.1/24", 1)
				moved = strings.Replace(moved, "route 198.18.5.0/24 { next-hop 10.0.0.2; }", "", 1)
				if err := g.commit(moved); err != nil {
					t.Fatal(err)
				}
			case "up":
				g.primeSet(primeView(map[string]uint64{"a": 1}, nil))
			}
			select {
			case <-j.stop:
			default:
				t.Fatal("the job was not ended")
			}
			var before uint64
			g.r.Exec(func(dp *dataplane.Dataplane) { before = dp.Arp.RequestsSent })
			free()
			vrWait(t, "the ended job's goroutine", func() bool {
				j.mu.Lock()
				defer j.mu.Unlock()
				return !j.running
			})
			g.r.Exec(func(dp *dataplane.Dataplane) {
				if late := dp.Arp.RequestsSent - before; late != 0 {
					t.Errorf("the ended job sent %d ARP requests", late)
				}
				if n := dp.PrimedOn(0); n != 0 {
					t.Errorf("the ended job made %d entries", n)
				}
				// Back up, a's route resolves its next hop itself; lost or
				// moved, nothing may know 10.0.0.2 on a.
				if _, ok := dp.LookupNeighbor(0, 0x0a000002); ok && end != "up" {
					t.Error("an entry for 10.0.0.2 outlived the end of the hold")
				}
			})
		})
	}
}

// The same for a question that reaches the workers right after they applied
// the loss: the job is ended before they are given the links, so the
// question finds it ended. Ended after, a question let through in between
// remade the entry the loss had just cleaned up and asked for it again, for
// a link that was down.
func TestPrimeEndedBeforeTheWorkersHaveTheLoss(t *testing.T) {
	g := acBoot(t, primeText)
	start, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	f := func(e *Engine) {
		if e == g.e && first.CompareAndSwap(false, true) {
			close(start)
			<-release
		}
	}
	primeTestAsk.Store(&f)
	t.Cleanup(func() { primeTestAsk.Store(nil) })
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)

	g.primeSet(primeView(map[string]uint64{"a": 1}, map[string]uint64{"a": 5}))
	select {
	case <-start:
	case <-time.After(5 * time.Second):
		t.Fatal("the hold asked for nothing")
	}
	var before uint64
	g.r.Exec(func(dp *dataplane.Dataplane) { before = dp.Arp.RequestsSent })
	// Once the workers have forgotten what a learned, the paused question
	// goes on, and is given every chance to reach them before the sync
	// returns.
	h := func(e *Engine) {
		if e != g.e {
			return
		}
		free()
		deadline := time.Now().Add(300 * time.Millisecond)
		for time.Now().Before(deadline) {
			var made bool
			g.r.Exec(func(dp *dataplane.Dataplane) { made = dp.PrimedOn(0) > 0 })
			if made {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	reconciledTestHook.Store(&h)
	g.primeSet(primeView(map[string]uint64{"a": 2}, nil, "a"))
	reconciledTestHook.Store(nil)
	g.r.Exec(func(dp *dataplane.Dataplane) {
		if late := dp.Arp.RequestsSent - before; late != 0 {
			t.Errorf("%d ARP requests sent after the loss", late)
		}
		if n := dp.PrimedOn(0); n != 0 {
			t.Errorf("%d entries made after the loss", n)
		}
	})
}
