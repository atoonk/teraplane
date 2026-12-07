package rib

import (
	"fmt"
	"math/rand"
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

var (
	lifA = config.LogicalIf{Device: "eth0"}
	lifB = config.LogicalIf{Device: "eth1"}
	lifC = config.LogicalIf{Device: "eth2"}
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }

// baseRIB: two connected subnets, as the engine's SyncConnected would set.
func baseRIB(t *testing.T) *RIB {
	t.Helper()
	r := New()
	ops := r.SyncConnected([]Entry{
		{Table: "main", Prefix: pfx("10.1.0.0/24"), Source: SourceConnected, If: lifA},
		{Table: "main", Prefix: pfx("10.1.0.1/32"), Source: SourceLocal, If: lifA},
		{Table: "main", Prefix: pfx("10.2.0.0/24"), Source: SourceConnected, If: lifB},
		{Table: "main", Prefix: pfx("10.2.0.1/32"), Source: SourceLocal, If: lifB},
	})
	if len(ops) != 0 {
		t.Fatalf("mirrors produced FIB ops: %v", ops)
	}
	return r
}

func setOK(t *testing.T, r *RIB, e Entry) []Op {
	t.Helper()
	ops, err := r.Set(e)
	if err != nil {
		t.Fatal(err)
	}
	return ops
}

// TestStaticLifecycle: set → one add op; idempotent set → none; modify →
// replace; delete → delete op.
func TestStaticLifecycle(t *testing.T) {
	r := baseRIB(t)
	e := Entry{Table: "main", Prefix: pfx("10.9.0.0/16"), NextHop: ip("10.1.0.7"), Source: SourceStatic}

	ops := setOK(t, r, e)
	if len(ops) != 1 || !ops[0].Add || ops[0].If != lifA || ops[0].NextHop != ip("10.1.0.7") {
		t.Fatalf("add ops: %v", ops)
	}
	if ops = setOK(t, r, e); len(ops) != 0 {
		t.Fatalf("idempotent set produced ops: %v", ops)
	}
	e.NextHop = ip("10.2.0.7")
	ops = setOK(t, r, e)
	if len(ops) != 1 || !ops[0].Add || ops[0].If != lifB {
		t.Fatalf("modify ops: %v", ops)
	}
	ops = r.Delete("main", e.Prefix, SourceStatic)
	if len(ops) != 1 || ops[0].Add {
		t.Fatalf("delete ops: %v", ops)
	}
	if ops = r.Delete("main", e.Prefix, SourceStatic); len(ops) != 0 {
		t.Fatalf("double delete produced ops: %v", ops)
	}
}

// TestShadowingAndFallback: lower distance wins; withdraw falls back;
// statuses and reasons explain it.
func TestShadowingAndFallback(t *testing.T) {
	r := baseRIB(t)
	r.RegisterSource("agent", 10)
	p := pfx("10.9.0.0/16")

	ops := setOK(t, r, Entry{Table: "main", Prefix: p, NextHop: ip("10.2.0.9"), Source: "agent"})
	if len(ops) != 1 || ops[0].NextHop != ip("10.2.0.9") {
		t.Fatalf("agent install: %v", ops)
	}
	// static (distance 1) takes over
	ops = setOK(t, r, Entry{Table: "main", Prefix: p, NextHop: ip("10.1.0.7"), Source: SourceStatic})
	if len(ops) != 1 || !ops[0].Add || ops[0].Source != SourceStatic {
		t.Fatalf("static takeover: %v", ops)
	}
	m, ok := r.Lookup("main", ip("10.9.1.1"))
	if !ok || m.Best.Source != SourceStatic {
		t.Fatalf("lookup best: %+v", m)
	}
	var agent *Entry
	for i := range m.Candidates {
		if m.Candidates[i].Source == "agent" {
			agent = &m.Candidates[i]
		}
	}
	if agent == nil || agent.Status != StatusShadowed || agent.ShadowedBy != SourceStatic ||
		agent.Reason == "" {
		t.Fatalf("shadowed candidate not explained: %+v", agent)
	}
	// withdraw static → agent resumes
	ops = r.Delete("main", p, SourceStatic)
	if len(ops) != 1 || !ops[0].Add || ops[0].Source != "agent" {
		t.Fatalf("fallback: %v", ops)
	}
}

// TestConnectedShadowsStatic: a static equal to a connected prefix must
// not be installed (it would clobber the glean adjacency in the FIB).
func TestConnectedShadowsStatic(t *testing.T) {
	r := baseRIB(t)
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("10.1.0.0/24"),
		NextHop: ip("10.2.0.9"), Source: SourceStatic})
	if len(ops) != 0 {
		t.Fatalf("static over connected produced FIB ops: %v", ops)
	}
	m, _ := r.Lookup("main", ip("10.1.0.50"))
	if m.Best.Source != SourceConnected {
		t.Fatalf("connected should win: %+v", m.Best)
	}
	// remove the address (connected mirror gone) → static takes over
	ops = r.SyncConnected([]Entry{
		{Table: "main", Prefix: pfx("10.2.0.0/24"), Source: SourceConnected, If: lifB},
		{Table: "main", Prefix: pfx("10.2.0.1/32"), Source: SourceLocal, If: lifB},
	})
	found := false
	for _, o := range ops {
		if o.Add && o.Prefix == pfx("10.1.0.0/24") && o.Source == SourceStatic {
			found = true
		}
	}
	if !found {
		t.Fatalf("static did not take over after connected withdrawal: %v", ops)
	}
}

// TestUnresolvedParking: a dynamic route with an off-subnet next hop
// parks with a reason, activates when the subnet appears, and parks
// again (with a FIB delete) when it goes.
func TestUnresolvedParking(t *testing.T) {
	r := baseRIB(t)
	r.RegisterSource("agent", 10)
	p := pfx("10.9.0.0/16")

	ops := setOK(t, r, Entry{Table: "main", Prefix: p, NextHop: ip("172.16.0.1"), Source: "agent"})
	if len(ops) != 0 {
		t.Fatalf("unresolved produced ops: %v", ops)
	}
	all := r.Candidates("main")
	var e *Entry
	for i := range all {
		if all[i].Prefix == p {
			e = &all[i]
		}
	}
	if e == nil || e.Status != StatusUnresolved || e.Reason == "" {
		t.Fatalf("parked entry not explained: %+v", e)
	}
	if _, ok := r.Lookup("main", ip("10.9.1.1")); ok {
		t.Fatal("unresolved route matched a lookup")
	}

	// the resolving subnet appears → route activates
	mirrors := []Entry{
		{Table: "main", Prefix: pfx("10.1.0.0/24"), Source: SourceConnected, If: lifA},
		{Table: "main", Prefix: pfx("10.1.0.1/32"), Source: SourceLocal, If: lifA},
		{Table: "main", Prefix: pfx("10.2.0.0/24"), Source: SourceConnected, If: lifB},
		{Table: "main", Prefix: pfx("10.2.0.1/32"), Source: SourceLocal, If: lifB},
		{Table: "main", Prefix: pfx("172.16.0.0/24"), Source: SourceConnected, If: lifB},
	}
	ops = r.SyncConnected(mirrors)
	found := false
	for _, o := range ops {
		if o.Add && o.Prefix == p && o.If == lifB {
			found = true
		}
	}
	if !found {
		t.Fatalf("route did not activate on resolution: %v", ops)
	}
	// and back
	ops = r.SyncConnected(mirrors[:4])
	found = false
	for _, o := range ops {
		if !o.Add && o.Prefix == p {
			found = true
		}
	}
	if !found {
		t.Fatalf("route did not withdraw on unresolve: %v", ops)
	}
}

// TestIncumbentStability: an equal-cost newcomer never displaces the
// installed route.
func TestIncumbentStability(t *testing.T) {
	r := baseRIB(t)
	r.RegisterSource("zeta", 10)
	r.RegisterSource("alpha", 10) // lexically before zeta
	p := pfx("10.9.0.0/16")

	setOK(t, r, Entry{Table: "main", Prefix: p, NextHop: ip("10.1.0.7"), Source: "zeta"})
	ops := setOK(t, r, Entry{Table: "main", Prefix: p, NextHop: ip("10.2.0.9"), Source: "alpha"})
	if len(ops) != 0 {
		t.Fatalf("equal-cost newcomer displaced incumbent: %v", ops)
	}
	m, _ := r.Lookup("main", ip("10.9.0.1"))
	if m.Best.Source != "zeta" {
		t.Fatalf("incumbent lost: %+v", m.Best)
	}
	// but when the incumbent withdraws, the newcomer wins
	ops = r.Delete("main", p, "zeta")
	if len(ops) != 1 || !ops[0].Add || ops[0].Source != "alpha" {
		t.Fatalf("fallback to newcomer: %v", ops)
	}
}

// TestFlushAndSync: FlushSource withdraws everything; SyncSource diffs
// declaratively.
func TestFlushAndSync(t *testing.T) {
	r := baseRIB(t)
	r.RegisterSource("agent", 10)
	mk := func(p, nh string) Entry {
		return Entry{Table: "main", Prefix: pfx(p), NextHop: ip(nh), Source: "agent"}
	}
	setOK(t, r, mk("10.8.0.0/16", "10.1.0.7"))
	setOK(t, r, mk("10.9.0.0/16", "10.1.0.7"))

	// declarative sync: keep 10.9 (new NH), drop 10.8, add 10.7
	ops, err := r.SyncSource("agent", []Entry{
		mk("10.9.0.0/16", "10.2.0.9"), mk("10.7.0.0/16", "10.1.0.7")})
	if err != nil {
		t.Fatal(err)
	}
	adds, dels := 0, 0
	for _, o := range ops {
		if o.Add {
			adds++
		} else {
			dels++
		}
	}
	if adds != 2 || dels != 1 {
		t.Fatalf("sync ops: %v", ops)
	}

	ops = r.FlushSource("agent")
	if len(ops) != 2 {
		t.Fatalf("flush ops: %v", ops)
	}
	for _, o := range ops {
		if o.Add {
			t.Fatalf("flush produced an add: %v", ops)
		}
	}
}

// TestLookupExplainsInactiveLonger: a longer prefix that cannot win is
// reported, not silently skipped.
func TestLookupExplainsInactiveLonger(t *testing.T) {
	r := baseRIB(t)
	r.RegisterSource("agent", 10)
	setOK(t, r, Entry{Table: "main", Prefix: pfx("10.9.0.0/16"), NextHop: ip("10.1.0.7"), Source: SourceStatic})
	// longer prefix, unresolvable
	setOK(t, r, Entry{Table: "main", Prefix: pfx("10.9.1.0/24"), NextHop: ip("172.16.0.1"), Source: "agent"})

	m, ok := r.Lookup("main", ip("10.9.1.5"))
	if !ok || m.Prefix != pfx("10.9.0.0/16") {
		t.Fatalf("lookup: %+v", m)
	}
	if len(m.InactiveLonger) != 1 || m.InactiveLonger[0] != pfx("10.9.1.0/24") {
		t.Fatalf("inactive longer prefixes not explained: %+v", m)
	}
}

// TestReinstall: ReinstallOps reproduces the installed set exactly.
func TestReinstall(t *testing.T) {
	r := baseRIB(t)
	r.RegisterSource("agent", 10)
	setOK(t, r, Entry{Table: "main", Prefix: pfx("10.9.0.0/16"), NextHop: ip("10.1.0.7"), Source: SourceStatic})
	setOK(t, r, Entry{Table: "main", Prefix: pfx("10.8.0.0/16"), NextHop: ip("10.2.0.9"), Source: "agent"})
	ops := r.ReinstallOps()
	if len(ops) != 2 {
		t.Fatalf("reinstall: %v", ops)
	}
	for _, o := range ops {
		if !o.Add {
			t.Fatalf("reinstall emitted delete: %v", ops)
		}
	}
}

// TestRecursiveResolution: a route via a next hop that is only reachable
// through another route resolves through it — and the FIB gets the
// on-link immediate next hop, not the configured one.
func TestRecursiveResolution(t *testing.T) {
	r := baseRIB(t)
	r.RegisterSource("bgp", 20)

	// static: 192.0.2.0/24 via 10.1.0.7 (connected on lifA)
	setOK(t, r, Entry{Table: "main", Prefix: pfx("192.0.2.0/24"),
		NextHop: ip("10.1.0.7"), Source: SourceStatic})
	// bgp: 203.0.113.0/24 via 192.0.2.1 — recursive through the static
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("203.0.113.0/24"),
		NextHop: ip("192.0.2.1"), Source: "bgp"})
	var got *Op
	for i := range ops {
		if ops[i].Prefix == pfx("203.0.113.0/24") && ops[i].Add {
			got = &ops[i]
		}
	}
	if got == nil || got.NextHop != ip("10.1.0.7") || got.If != lifA {
		t.Fatalf("recursive FIB op wrong: %v", ops)
	}
	// explain: the entry shows configured NH, immediate NH, and resolver
	m, ok := r.Lookup("main", ip("203.0.113.9"))
	if !ok || m.Best.NextHop != ip("192.0.2.1") ||
		m.Best.Immediate != ip("10.1.0.7") || m.Best.ViaPrefix != pfx("192.0.2.0/24") {
		t.Fatalf("recursive explain wrong: %+v", m.Best)
	}

	// mid-chain change: the resolving static moves to lifB — the
	// recursive route must follow
	ops = setOK(t, r, Entry{Table: "main", Prefix: pfx("192.0.2.0/24"),
		NextHop: ip("10.2.0.9"), Source: SourceStatic})
	followed := false
	for _, o := range ops {
		if o.Add && o.Prefix == pfx("203.0.113.0/24") && o.NextHop == ip("10.2.0.9") && o.If == lifB {
			followed = true
		}
	}
	if !followed {
		t.Fatalf("recursive route did not follow its resolver: %v", ops)
	}

	// resolver withdrawn → recursive route unresolves and withdraws
	ops = r.Delete("main", pfx("192.0.2.0/24"), SourceStatic)
	withdrawn := false
	for _, o := range ops {
		if !o.Add && o.Prefix == pfx("203.0.113.0/24") {
			withdrawn = true
		}
	}
	if !withdrawn {
		t.Fatalf("recursive route survived its resolver: %v", ops)
	}
}

// pathSetOf extracts the resolved path set of the add op for a prefix, as a
// comparable (nexthop,if,weight) multiset key.
func pathSetOf(ops []Op, p netip.Prefix) []Path {
	for i := range ops {
		if ops[i].Add && ops[i].Prefix == p {
			return ops[i].Paths
		}
	}
	return nil
}

func samePathSet(a, b []Path) bool {
	if len(a) != len(b) {
		return false
	}
	// Path holds a label slice, so it is not a map key; fingerprint it.
	type key struct {
		nh  netip.Addr
		iff string
		w   uint16
		lbl string
	}
	fp := func(p Path) key {
		return key{p.NextHop, fmt.Sprintf("%s.%d", p.If.Device, p.If.VLAN), p.Weight, labelFP(p.Labels)}
	}
	seen := map[key]int{}
	for _, p := range a {
		seen[fp(p)]++
	}
	for _, p := range b {
		seen[fp(p)]--
	}
	for _, n := range seen {
		if n != 0 {
			return false
		}
	}
	return true
}

// TestRecursiveECMP: a route recursing through a MULTIPATH underlay inherits the
// whole path set, forwards identically to the equivalent direct multipath, and
// composes weights (outer × inner) through the recursion.
func TestRecursiveECMP(t *testing.T) {
	r := baseRIB(t)
	r.RegisterSource("bgp", 20)

	// underlay IGP: 10.9.0.0/16 is equal-cost ECMP over both connected links.
	setOK(t, r, Entry{Table: "main", Prefix: pfx("10.9.0.0/16"),
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7")}, Source: SourceStatic})
	// recursive: bgp 203.0.113.0/24 via 10.9.0.1 (inside the ECMP underlay).
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("203.0.113.0/24"),
		NextHop: ip("10.9.0.1"), Source: "bgp"})
	rec := pathSetOf(ops, pfx("203.0.113.0/24"))
	if len(rec) != 2 {
		t.Fatalf("recursive route did not inherit the 2-path underlay: %v", rec)
	}
	// differential: a DIRECT multipath over the same two on-link hops.
	dops := setOK(t, r, Entry{Table: "main", Prefix: pfx("198.51.100.0/24"),
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7")}, Source: SourceStatic})
	direct := pathSetOf(dops, pfx("198.51.100.0/24"))
	if !samePathSet(rec, direct) {
		t.Fatalf("recursive ECMP != equivalent direct multipath:\n recursive %v\n direct    %v", rec, direct)
	}

	// weighted underlay: 10.8.0.0/16 via 10.1.0.7 weight 1, 10.2.0.7 weight 3.
	setOK(t, r, Entry{Table: "main", Prefix: pfx("10.8.0.0/16"),
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7")}, Weights: []uint16{1, 3}, Source: SourceStatic})
	wops := setOK(t, r, Entry{Table: "main", Prefix: pfx("203.0.114.0/24"),
		NextHop: ip("10.8.0.1"), Source: "bgp"})
	wrec := pathSetOf(wops, pfx("203.0.114.0/24"))
	wByIf := map[config.LogicalIf]uint16{}
	for _, p := range wrec {
		wByIf[p.If] = p.Weight
	}
	if wByIf[lifA] != 1 || wByIf[lifB] != 3 {
		t.Fatalf("recursive route lost the underlay weights: %v (want lifA=1 lifB=3)", wrec)
	}

	// underlay member change propagates to the recursive route: drop to one link.
	ops = setOK(t, r, Entry{Table: "main", Prefix: pfx("10.9.0.0/16"),
		NextHop: ip("10.1.0.7"), Source: SourceStatic})
	if p := pathSetOf(ops, pfx("203.0.113.0/24")); len(p) != 1 || p[0].If != lifA {
		t.Fatalf("recursive route did not follow underlay shrink to 1 path: %v", ops)
	}
}

// TestRecursiveChainAndLoop: chains of depth 3 converge; mutual loops
// never install (least fixpoint cannot bootstrap them), including after
// their original resolution disappears.
func TestRecursiveChainAndLoop(t *testing.T) {
	r := baseRIB(t)
	r.RegisterSource("bgp", 20)
	// chain: C via B-space, B via A-space, A via connected
	setOK(t, r, Entry{Table: "main", Prefix: pfx("198.18.0.0/16"),
		NextHop: ip("10.1.0.7"), Source: SourceStatic}) // A
	setOK(t, r, Entry{Table: "main", Prefix: pfx("198.19.0.0/16"),
		NextHop: ip("198.18.0.1"), Source: "bgp"}) // B via A
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("203.0.113.0/24"),
		NextHop: ip("198.19.0.1"), Source: "bgp"}) // C via B
	found := false
	for _, o := range ops {
		if o.Add && o.Prefix == pfx("203.0.113.0/24") && o.NextHop == ip("10.1.0.7") {
			found = true
		}
	}
	if !found {
		t.Fatalf("depth-3 chain did not converge to the on-link hop: %v", ops)
	}

	// loop: X via Y-space, Y via X-space — with no external resolution,
	// neither may ever install
	r2 := baseRIB(t)
	r2.RegisterSource("bgp", 20)
	setOK(t, r2, Entry{Table: "main", Prefix: pfx("198.18.0.0/16"),
		NextHop: ip("198.19.0.1"), Source: "bgp"})
	ops = setOK(t, r2, Entry{Table: "main", Prefix: pfx("198.19.0.0/16"),
		NextHop: ip("198.18.0.1"), Source: "bgp"})
	for _, o := range ops {
		if o.Add {
			t.Fatalf("mutual loop installed: %v", ops)
		}
	}
	// the stale-loop trap: give the loop a real resolver, then remove it —
	// the pair must NOT keep each other alive
	setOK(t, r2, Entry{Table: "main", Prefix: pfx("198.18.0.0/15"),
		NextHop: ip("10.1.0.7"), Source: SourceStatic}) // covers both NHs
	ops = r2.Delete("main", pfx("198.18.0.0/15"), SourceStatic)
	stillInstalled := 0
	for _, e := range r2.Candidates("main") {
		if e.Source == "bgp" && e.Status == StatusActive {
			stillInstalled++
		}
	}
	if stillInstalled != 0 {
		t.Fatalf("stale mutual loop self-sustained after resolver removal:\n%+v", r2.Candidates("main"))
	}
	dels := 0
	for _, o := range ops {
		if !o.Add {
			dels++
		}
	}
	if dels != 3 { // the resolver itself + both loop members
		t.Fatalf("expected 3 withdrawals, got: %v", ops)
	}
}

// TestDifferential: random source ops vs a brute-force reference — the
// installed FIB view (tracked by applying deltas) must always equal the
// reference selection, and lookups must agree.
func TestDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(41))
	r := New()
	sources := []string{SourceStatic, "a", "b", "c"}
	r.RegisterSource("a", 5)
	r.RegisterSource("b", 10)
	r.RegisterSource("c", 10)
	dist := map[string]uint8{SourceStatic: 1, "a": 5, "b": 10, "c": 10}

	prefixes := []netip.Prefix{
		pfx("10.0.0.0/8"), pfx("10.9.0.0/16"), pfx("10.9.1.0/24"),
		pfx("10.8.0.0/16"), pfx("192.168.0.0/16"),
	}
	hops := []netip.Addr{ip("10.1.0.7"), ip("10.2.0.9"), ip("172.16.0.1"), ip("192.168.1.1")}
	connectedSets := [][]Entry{
		{{Table: "main", Prefix: pfx("10.1.0.0/24"), Source: SourceConnected, If: lifA}},
		{{Table: "main", Prefix: pfx("10.1.0.0/24"), Source: SourceConnected, If: lifA},
			{Table: "main", Prefix: pfx("10.2.0.0/24"), Source: SourceConnected, If: lifB}},
		{{Table: "main", Prefix: pfx("10.2.0.0/24"), Source: SourceConnected, If: lifB},
			{Table: "main", Prefix: pfx("192.168.1.0/24"), Source: SourceConnected, If: lifA}},
	}
	connected := connectedSets[0]
	r.SyncConnected(connected)

	// reference: candidate map + brute-force selection
	type key struct {
		p netip.Prefix
		s string
	}
	ref := map[key]netip.Addr{}
	resolves := func(nh netip.Addr) (config.LogicalIf, bool) {
		best := netip.Prefix{}
		var lif config.LogicalIf
		for _, c := range connected {
			if c.Prefix.Contains(nh) && (!best.IsValid() || c.Prefix.Bits() > best.Bits()) {
				best, lif = c.Prefix, c.If
			}
		}
		return lif, best.IsValid()
	}
	// fib = what deltas built up
	fib := map[netip.Prefix]Op{}
	apply := func(ops []Op) {
		for _, o := range ops {
			if o.Add {
				fib[o.Prefix] = o
			} else {
				delete(fib, o.Prefix)
			}
		}
	}

	check := func(step int) {
		t.Helper()
		// reference: least-fixpoint selection with recursive resolution —
		// a candidate resolves if its next hop is on a connected subnet or
		// covered by another prefix that is itself installed (never its
		// own). Iterate from empty until stable; loops never bootstrap.
		// (Incumbent-stability is ignored: only distance-dominance and
		// membership are checked, which are incumbent-independent.)
		refBest := map[netip.Prefix]int{} // installed prefix → best distance
		for pass := 0; pass < 16; pass++ {
			changed := false
			for _, p := range prefixes {
				connEq := false
				for _, c := range connected {
					if c.Prefix == p {
						connEq = true
					}
				}
				bestDist := -1
				for _, s := range sources {
					nh, ok := ref[key{p, s}]
					if !ok {
						continue
					}
					res := false
					if _, direct := resolves(nh); direct {
						res = true
					} else {
						for q := range refBest {
							if q != p && q.Contains(nh) {
								res = true
							}
						}
					}
					if !res {
						continue
					}
					if bestDist == -1 || int(dist[s]) < bestDist {
						bestDist = int(dist[s])
					}
				}
				_, was := refBest[p]
				want := bestDist != -1 && !connEq
				switch {
				case want && (!was || refBest[p] != bestDist):
					refBest[p] = bestDist
					changed = true
				case !want && was:
					delete(refBest, p)
					changed = true
				}
			}
			if !changed {
				break
			}
		}
		for _, p := range prefixes {
			got, has := fib[p]
			bestDist, want := refBest[p]
			switch {
			case !want:
				if has {
					t.Fatalf("step %d: %s should not be installed: %v", step, p, got)
				}
			default:
				if !has {
					t.Fatalf("step %d: %s missing from FIB (best dist %d)", step, p, bestDist)
				}
				if int(dist[got.Source]) != bestDist {
					t.Fatalf("step %d: %s installed from %s (dist %d), best is %d",
						step, p, got.Source, dist[got.Source], bestDist)
				}
			}
		}
	}

	for step := 0; step < 5000; step++ {
		switch rng.Intn(10) {
		case 0, 1, 2, 3, 4: // set
			s := sources[rng.Intn(len(sources))]
			p := prefixes[rng.Intn(len(prefixes))]
			nh := hops[rng.Intn(len(hops))]
			apply(setOK(t, r, Entry{Table: "main", Prefix: p, NextHop: nh, Source: s}))
			ref[key{p, s}] = nh
		case 5, 6, 7: // delete
			s := sources[rng.Intn(len(sources))]
			p := prefixes[rng.Intn(len(prefixes))]
			apply(r.Delete("main", p, s))
			delete(ref, key{p, s})
		case 8: // connected flap
			connected = connectedSets[rng.Intn(len(connectedSets))]
			apply(r.SyncConnected(connected))
		case 9: // source flush
			s := sources[1+rng.Intn(len(sources)-1)]
			apply(r.FlushSource(s))
			for k := range ref {
				if k.s == s {
					delete(ref, k)
				}
			}
		}
		check(step)
	}
}

// TestMultipathResolveAndProgram: an ECMP static resolves each next hop and
// emits ONE op carrying the full path set; a partially-resolvable set installs
// only the resolvable paths; a fully-unresolvable set parks the route.
func TestMultipathResolveAndProgram(t *testing.T) {
	r := baseRIB(t) // 10.1.0.0/24 via lifA, 10.2.0.0/24 via lifB
	e := Entry{Table: "main", Prefix: pfx("10.9.0.0/16"), Source: SourceStatic,
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7")}}
	ops := setOK(t, r, e)
	if len(ops) != 1 || !ops[0].Add || len(ops[0].Paths) != 2 {
		t.Fatalf("multipath add: want 1 op with 2 paths, got %v", ops)
	}
	// paths carry the resolved on-link hop + egress interface.
	gotIf := map[config.LogicalIf]netip.Addr{}
	for _, p := range ops[0].Paths {
		gotIf[p.If] = p.NextHop
	}
	if gotIf[lifA] != ip("10.1.0.7") || gotIf[lifB] != ip("10.2.0.7") {
		t.Fatalf("paths mis-resolved: %+v", ops[0].Paths)
	}

	// idempotent re-set: no op.
	if ops := setOK(t, r, e); len(ops) != 0 {
		t.Fatalf("idempotent multipath set produced ops: %v", ops)
	}

	// partial: one next hop is off-subnet -> only the resolvable path installs.
	e.NextHops = []netip.Addr{ip("10.1.0.7"), ip("192.168.0.1")}
	ops = setOK(t, r, e)
	if len(ops) != 1 || len(ops[0].Paths) != 1 || ops[0].Paths[0].If != lifA {
		t.Fatalf("partial multipath: want 1 path via lifA, got %v", ops)
	}

	// fully unresolvable -> route withdrawn (delete op), status unresolved.
	e.NextHops = []netip.Addr{ip("192.168.0.1"), ip("192.168.0.2")}
	ops = setOK(t, r, e)
	if len(ops) != 1 || ops[0].Add {
		t.Fatalf("unresolvable multipath: want a delete, got %v", ops)
	}
}

// TestMultipathWithdrawPath: shrinking the next-hop set reprograms the route
// with the smaller path set (one add op reflecting the change).
func TestMultipathWithdrawPath(t *testing.T) {
	r := baseRIB(t)
	// add a third connected subnet so we can have 3 paths.
	r.SyncConnected([]Entry{
		{Table: "main", Prefix: pfx("10.1.0.0/24"), Source: SourceConnected, If: lifA},
		{Table: "main", Prefix: pfx("10.2.0.0/24"), Source: SourceConnected, If: lifB},
		{Table: "main", Prefix: pfx("10.3.0.0/24"), Source: SourceConnected, If: lifC},
	})
	e := Entry{Table: "main", Prefix: pfx("10.9.0.0/16"), Source: SourceStatic,
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7"), ip("10.3.0.7")}}
	if ops := setOK(t, r, e); len(ops[0].Paths) != 3 {
		t.Fatalf("want 3 paths, got %v", ops)
	}
	// withdraw the third path.
	e.NextHops = []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7")}
	ops := setOK(t, r, e)
	if len(ops) != 1 || !ops[0].Add || len(ops[0].Paths) != 2 {
		t.Fatalf("withdraw one path: want 1 op with 2 paths, got %v", ops)
	}
	for _, p := range ops[0].Paths {
		if p.If == lifC {
			t.Fatalf("withdrawn path via lifC still present: %v", ops[0].Paths)
		}
	}
}

// pathSet returns the {If->NextHop} of an op's paths for order-independent checks.
func pathSet(o Op) map[config.LogicalIf]netip.Addr {
	m := map[config.LogicalIf]netip.Addr{}
	for _, p := range o.Paths {
		m[p.If] = p.NextHop
	}
	return m
}

func findAdd(ops []Op, pfx string) *Op {
	p := pfx2(pfx)
	for i := range ops {
		if ops[i].Add && ops[i].Prefix == p {
			return &ops[i]
		}
	}
	return nil
}

func pfx2(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// base3 gives three connected subnets (lifA/B/C) for building ECMP resolvers.
func base3(t *testing.T) *RIB {
	t.Helper()
	r := New()
	r.SyncConnected([]Entry{
		{Table: "main", Prefix: pfx("10.1.0.0/24"), Source: SourceConnected, If: lifA},
		{Table: "main", Prefix: pfx("10.2.0.0/24"), Source: SourceConnected, If: lifB},
		{Table: "main", Prefix: pfx("10.3.0.0/24"), Source: SourceConnected, If: lifC},
	})
	return r
}

// TestRecursiveMultipathInheritance: a route recursing through an ECMP route
// inherits the FULL resolved path set, not just the first path.
func TestRecursiveMultipathInheritance(t *testing.T) {
	r := base3(t)
	// base ECMP: 172.16.0.0/16 via three on-link hops.
	setOK(t, r, Entry{Table: "main", Prefix: pfx("172.16.0.0/16"), Source: SourceStatic,
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7"), ip("10.3.0.7")}})
	// recursive: 8.0.0.0/8 via 172.16.5.5 (covered by the ECMP route).
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("8.0.0.0/8"), Source: SourceStatic,
		NextHop: ip("172.16.5.5")})
	add := findAdd(ops, "8.0.0.0/8")
	if add == nil || len(add.Paths) != 3 {
		t.Fatalf("recursive route did not inherit 3 paths: %v", ops)
	}
	got := pathSet(*add)
	if got[lifA] != ip("10.1.0.7") || got[lifB] != ip("10.2.0.7") || got[lifC] != ip("10.3.0.7") {
		t.Fatalf("inherited paths wrong: %+v", add.Paths)
	}
}

// TestRecursiveMultipathNested: two levels of recursion inherit through to the
// base ECMP set.
func TestRecursiveMultipathNested(t *testing.T) {
	r := base3(t)
	setOK(t, r, Entry{Table: "main", Prefix: pfx("172.16.0.0/16"), Source: SourceStatic,
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7")}})
	setOK(t, r, Entry{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceStatic,
		NextHop: ip("172.16.5.5")}) // level 1 recursion -> inherits 2 paths
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("8.0.0.0/8"), Source: SourceStatic,
		NextHop: ip("192.0.2.9")}) // level 2 recursion -> through the /24
	add := findAdd(ops, "8.0.0.0/8")
	if add == nil || len(add.Paths) != 2 {
		t.Fatalf("nested recursion did not inherit 2 paths: %v", ops)
	}
}

// TestRecursiveMultipathWithdrawal: shrinking the base ECMP set shrinks every
// recursive dependent's set (fixpoint propagation).
func TestRecursiveMultipathWithdrawal(t *testing.T) {
	r := base3(t)
	setOK(t, r, Entry{Table: "main", Prefix: pfx("172.16.0.0/16"), Source: SourceStatic,
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7"), ip("10.3.0.7")}})
	setOK(t, r, Entry{Table: "main", Prefix: pfx("8.0.0.0/8"), Source: SourceStatic,
		NextHop: ip("172.16.5.5")})
	// withdraw one base path.
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("172.16.0.0/16"), Source: SourceStatic,
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7")}})
	// BOTH the base and the recursive dependent must reprogram to 2 paths.
	if add := findAdd(ops, "172.16.0.0/16"); add == nil || len(add.Paths) != 2 {
		t.Fatalf("base route not reprogrammed to 2 paths: %v", ops)
	}
	rec := findAdd(ops, "8.0.0.0/8")
	if rec == nil || len(rec.Paths) != 2 {
		t.Fatalf("recursive dependent did not shrink to 2 paths: %v", ops)
	}
	if s := pathSet(*rec); s[lifC].IsValid() {
		t.Fatalf("withdrawn path via lifC still inherited: %+v", rec.Paths)
	}
}

// TestRecursiveMultipathPartial: when the base ECMP has an unresolvable member,
// recursive dependents inherit only the resolvable subset.
func TestRecursiveMultipathPartial(t *testing.T) {
	r := base3(t)
	setOK(t, r, Entry{Table: "main", Prefix: pfx("172.16.0.0/16"), Source: SourceStatic,
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("192.168.9.9")}}) // second is off-subnet
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("8.0.0.0/8"), Source: SourceStatic,
		NextHop: ip("172.16.5.5")})
	add := findAdd(ops, "8.0.0.0/8")
	if add == nil || len(add.Paths) != 1 || add.Paths[0].If != lifA {
		t.Fatalf("partial recursion did not inherit only the resolvable path: %v", ops)
	}
}

// TestRecursiveMultipathLoopSafe: a mutually-recursive pair never installs, and
// does not corrupt an unrelated ECMP route (loop detection preserved).
func TestRecursiveMultipathLoopSafe(t *testing.T) {
	r := base3(t)
	setOK(t, r, Entry{Table: "main", Prefix: pfx("172.16.0.0/16"), Source: SourceStatic,
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.2.0.7")}})
	// A via B, B via A — neither can bootstrap.
	setOK(t, r, Entry{Table: "main", Prefix: pfx("20.0.0.0/8"), Source: SourceStatic, NextHop: ip("30.0.0.1")})
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("30.0.0.0/8"), Source: SourceStatic, NextHop: ip("20.0.0.1")})
	if findAdd(ops, "20.0.0.0/8") != nil || findAdd(ops, "30.0.0.0/8") != nil {
		t.Fatalf("a mutually-recursive loop installed: %v", ops)
	}
	// the healthy ECMP route is untouched.
	m, ok := r.Lookup("main", ip("172.16.1.1"))
	if !ok || len(m.Best.Paths) != 2 {
		t.Fatalf("unrelated ECMP route corrupted by the loop: %+v", m.Best)
	}
}

// TestLabelledRoutes: label stacks ride Entry per next hop, survive
// resolution onto the installed paths, keep differently-labelled paths from
// merging in the dedup, compose OUTSIDE-first through recursion, and count
// toward set-idempotence.
func TestLabelledRoutes(t *testing.T) {
	r := baseRIB(t)

	// single-path labelled route: the stack lands on the resolved path
	ops := setOK(t, r, Entry{Table: "main", Prefix: pfx("198.18.0.0/16"), Source: SourceStatic,
		NextHop: ip("10.1.0.7"), Labels: [][]uint32{{16001}}})
	add := findAdd(ops, "198.18.0.0/16")
	if add == nil || len(add.Paths) != 1 || labelFP(add.Paths[0].Labels) != labelFP([]uint32{16001}) {
		t.Fatalf("labelled path not installed: %v", ops)
	}
	// idempotent re-set with the same labels: no ops
	if ops = setOK(t, r, Entry{Table: "main", Prefix: pfx("198.18.0.0/16"), Source: SourceStatic,
		NextHop: ip("10.1.0.7"), Labels: [][]uint32{{16001}}}); len(ops) != 0 {
		t.Fatalf("idempotent labelled set produced ops: %v", ops)
	}
	// a LABEL-ONLY change must reprogram (this was the whole point of
	// including labels in the idempotence check)
	ops = setOK(t, r, Entry{Table: "main", Prefix: pfx("198.18.0.0/16"), Source: SourceStatic,
		NextHop: ip("10.1.0.7"), Labels: [][]uint32{{16002}}})
	add = findAdd(ops, "198.18.0.0/16")
	if add == nil || labelFP(add.Paths[0].Labels) != labelFP([]uint32{16002}) {
		t.Fatalf("label change did not reprogram: %v", ops)
	}

	// ECMP with the SAME next hop but different stacks: both paths survive
	// (the label fingerprint is part of the dedup key)
	ops = setOK(t, r, Entry{Table: "main", Prefix: pfx("198.19.0.0/16"), Source: SourceStatic,
		NextHops: []netip.Addr{ip("10.1.0.7"), ip("10.1.0.7")},
		Labels:   [][]uint32{{100}, {200}}})
	add = findAdd(ops, "198.19.0.0/16")
	if add == nil || len(add.Paths) != 2 {
		t.Fatalf("differently-labelled paths merged: %v", ops)
	}

	// recursion: a labelled (service) route resolving through a labelled
	// (transport) route composes transport OUTSIDE service, outermost first
	setOK(t, r, Entry{Table: "main", Prefix: pfx("172.16.0.0/16"), Source: SourceStatic,
		NextHop: ip("10.2.0.7"), Labels: [][]uint32{{17000}}})
	ops = setOK(t, r, Entry{Table: "main", Prefix: pfx("203.0.113.0/24"), Source: SourceStatic,
		NextHop: ip("172.16.5.5"), Labels: [][]uint32{{24001}}})
	add = findAdd(ops, "203.0.113.0/24")
	if add == nil || len(add.Paths) != 1 ||
		labelFP(add.Paths[0].Labels) != labelFP([]uint32{17000, 24001}) {
		t.Fatalf("recursive label composition wrong: %+v", add)
	}
	// and the transport route's own installed paths are NOT corrupted by the
	// composition (the copy-on-compose rule)
	m, ok := r.Lookup("main", ip("172.16.1.1"))
	if !ok || labelFP(m.Best.Paths[0].Labels) != labelFP([]uint32{17000}) {
		t.Fatalf("transport route's labels corrupted: %+v", m.Best)
	}
}
