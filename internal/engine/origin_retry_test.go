package engine

import (
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
)

// fastRetry makes the origin retry fast for one test.
func fastRetry(t *testing.T, min, max time.Duration) {
	a, b := originRetryMin, originRetryMax
	originRetryMin, originRetryMax = min, max
	t.Cleanup(func() { originRetryMin, originRetryMax = a, b })
}

// logLines captures g's BGP log and returns a reader of the lines with msg.
func logLines(g *acRig) func(msg string) []string {
	var mu sync.Mutex
	var buf strings.Builder
	g.e.mu.Lock()
	g.e.bgpLog = slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), nil))
	g.e.mu.Unlock()
	return func(msg string) []string {
		mu.Lock()
		defer mu.Unlock()
		var out []string
		for _, l := range strings.Split(buf.String(), "\n") {
			if strings.Contains(l, msg) {
				out = append(out, l)
			}
		}
		return out
	}
}

// The commit that removes the last `redistribute` leaves the speaker with
// nothing to originate; the speaker refuses the withdrawal. The retry goes
// on, with nothing redistributed, until the peer is told.
func TestOriginRetryOutlivesTheLastRedistribute(t *testing.T) {
	fastRetry(t, 50*time.Millisecond, 200*time.Millisecond)
	text := exportText(exportOpts{follow: true})
	x := newExportPeer(t, text)
	x.settle(t, "before", true)
	var allow atomic.Bool
	x.g.e.mu.Lock()
	sp := x.g.e.bgpMgrs["main"]
	x.g.e.originateHook = func(_ string, rs []bgp.Route) error {
		if !allow.Load() {
			return errors.New("injected: the speaker refused the path")
		}
		return sp.SetOriginated(rs)
	}
	x.g.e.mu.Unlock()
	if err := x.g.commit(strings.Replace(text, "redistribute static;", "", 1)); err != nil {
		t.Fatal(err)
	}
	if !x.has(exportAgg) {
		t.Fatal("the aggregate left the peer while the speaker refused: the injection did nothing")
	}
	allow.Store(true)
	for end := time.Now().Add(5 * time.Second); x.has(exportAgg); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			x.g.e.mu.Lock()
			stale := len(x.g.e.originStale)
			x.g.e.mu.Unlock()
			t.Fatalf("the peer still has %s with no redistribute left and a speaker that takes the withdrawal (%d table(s) stale)", exportAgg, stale)
		}
	}
}

// A speaker that refuses every origination is retried by one timer, backing
// off: the attempts do not pile up with the checks that ran meanwhile, the
// refusal is logged once per step, not per attempt, and a refused change is
// not logged as made. The first origination it takes is logged as the change,
// and the backoff starts again.
func TestOriginRefusalBacksOff(t *testing.T) {
	fastRetry(t, 50*time.Millisecond, 200*time.Millisecond)
	g := acBoot(t, `interfaces {
    a { driver afpacket; address 10.0.0.1/24; }
    b { driver afpacket; address 10.0.1.1/24; }
}
routing { bgp { local-as 64500; router-id 10.0.1.1; redistribute connected; neighbor 10.0.1.2 { peer-as 65010; } } }`)
	lines := logLines(g)
	o := newOriginRig(t, g)
	o.want(t, "10.0.0.0/24", "10.0.1.0/24")
	calls := func() int { o.mu.Lock(); defer o.mu.Unlock(); return o.calls }
	o.mu.Lock()
	o.fail = 1 << 30
	o.mu.Unlock()
	g.operSet(config.LogicalIf{Device: "a"})
	for range 20 { // checks rung by other changes meanwhile
		time.Sleep(10 * time.Millisecond)
		g.e.requestOriginCheck()
	}
	time.Sleep(300 * time.Millisecond) // the backoff reaches its ceiling
	c0, r0 := calls(), len(lines("origination refused"))
	time.Sleep(time.Second)
	c1, r1 := calls(), len(lines("origination refused"))
	if c1-c0 > 1000/200+2 {
		t.Fatalf("%d attempts in one second at a 200 ms ceiling: the retries pile up", c1-c0)
	}
	if c1-c0 < 2 {
		t.Fatalf("%d attempts in one second: the retry stopped", c1-c0)
	}
	if r1-r0 > c1-c0 {
		t.Fatalf("%d refusal lines for %d attempts", r1-r0, c1-c0)
	}
	if n := len(lines("refused")); n > c1 {
		t.Fatalf("logged %d refusals for %d attempts in all", n, c1)
	}
	if ch := lines("originated routes changed"); len(ch) != 1 {
		t.Fatalf("a refused change was logged as made: %q", ch)
	}
	o.mu.Lock()
	o.fail = 0
	o.mu.Unlock()
	o.want(t, "10.0.1.0/24")
	if ch := lines("originated routes changed"); len(ch) != 2 || !strings.Contains(ch[1], "withdrawn=[10.0.0.0/24]") {
		t.Fatalf("the change the speaker took: %q", ch)
	}
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	if g.e.originRetry != nil || g.e.originBackoff != 0 || len(g.e.originStale) != 0 {
		t.Fatalf("after the speaker took it: retry %v, backoff %v, stale %v", g.e.originRetry != nil, g.e.originBackoff, g.e.originStale)
	}
}

// While a refused origination waits for its retry, a check rung by another
// change that leaves the routes to hand the same does not try again before
// the backoff says so; one that changes them tries at once.
func TestOriginRetryHonoursTheBackoff(t *testing.T) {
	fastRetry(t, 2*time.Second, 2*time.Second)
	g := acBoot(t, `interfaces {
    a { driver afpacket; address 10.0.0.1/24; }
    b { driver afpacket; address 10.0.1.1/24; address 10.0.2.1/24; }
}
routing { bgp { local-as 64500; router-id 10.0.1.1; redistribute connected; neighbor 10.0.1.2 { peer-as 65010; } } }`)
	o := newOriginRig(t, g)
	o.want(t, "10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24")
	calls := func() int { o.mu.Lock(); defer o.mu.Unlock(); return o.calls }
	o.mu.Lock()
	o.fail = 1 << 30
	o.mu.Unlock()
	g.operSet(config.LogicalIf{Device: "a"})
	for end := time.Now().Add(time.Second); calls() < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the change was never tried")
		}
	}
	c0 := calls()
	for range 10 { // other changes ring the check; the routes to hand are the same
		g.e.requestOriginCheck()
		time.Sleep(10 * time.Millisecond)
	}
	if n := calls() - c0; n != 0 {
		t.Fatalf("%d attempts within the backoff with nothing new to hand", n)
	}
	// What is to be handed changes: tried at once, not after the backoff.
	start := time.Now()
	g.operSet(config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"})
	for calls() == c0 {
		if time.Since(start) > time.Second {
			t.Fatal("a changed set waited for the backoff")
		}
		time.Sleep(time.Millisecond)
	}
}

// A retry that fired while the lock was held, and was replaced meanwhile,
// does not clear the retry that replaced it.
func TestOriginRetryKeepsItsReplacement(t *testing.T) {
	g := acBoot(t, `interfaces { a { driver afpacket; address 10.0.0.1/24; } b { driver afpacket; } }`)
	e := g.e
	e.mu.Lock()
	fastRetry(t, time.Millisecond, time.Millisecond)
	e.originRetryLocked("main", errors.New("first"))
	time.Sleep(50 * time.Millisecond)       // it fires, and waits for the lock
	e.originRetry, e.originBackoff = nil, 0 // the speaker took the routes
	fastRetry(t, time.Hour, time.Hour)
	e.originRetryLocked("main", errors.New("second"))
	second := e.originRetry
	e.mu.Unlock()
	time.Sleep(50 * time.Millisecond) // the first one's callback runs
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.originRetry != second {
		t.Fatal("the retry that fired late cleared the one that replaced it")
	}
	second.Stop()
}

// Two tables whose speakers refuse share the one retry. Every due retry
// tries both: the first one refused again sets the next retry, and the
// second is not taken for a check rung inside the backoff.
func TestOriginRetryTriesEveryStaleTable(t *testing.T) {
	g := acBoot(t, `interfaces { a { driver afpacket; address 10.0.0.1/24; } b { driver afpacket; table blue; address 10.0.1.1/24; } }
routing { table main { } table blue { } bgp { local-as 65000; router-id 10.0.0.1; neighbor 10.0.0.2 { peer-as 65002; } neighbor 10.0.1.2 { peer-as 65003; table blue; } } }`)
	e := g.e
	e.mu.Lock()
	defer func() {
		e.bgpMgrs = nil
		if e.originRetry != nil {
			e.originRetry.Stop()
		}
		e.mu.Unlock()
	}()
	if len(bgpPlan(e.active.Load().Effective)) != 2 {
		t.Fatal("the fixture has not two speakers")
	}
	e.bgpMgrs = map[string]*bgp.Manager{"main": {}, "blue": {}} // never called: the hook stands in
	calls := map[string]int{}
	e.originateHook = func(table string, _ []bgp.Route) error {
		calls[table]++
		return errors.New("injected: refused")
	}
	for tbl, m := range e.bgpMgrs {
		_ = e.setOriginatedLocked(tbl, m, nil)
	}
	for range 10 { // the retry is due: its timer fired
		e.originRetry.Stop()
		e.originRetry = nil
		e.originCheckLocked(e.active.Load().Effective)
	}
	if calls["main"] != 11 || calls["blue"] != 11 {
		t.Fatalf("each table tried %v times in 10 due retries and the first, want 11 each", calls)
	}
}
