package runner

// Intent-Based Forwarding, control plane (docs/DESIGN-IBF.md): config text ->
// resolved member ids and eligibility -> the program a worker receives.
//
// The property under test that is easy to lose and expensive to lose is
// member-id STABILITY: a flow records the id of the member it was assigned, so
// re-numbering members because a sibling changed would move every flow in the
// group. Everything else here is the admin/health model, which is two
// independent facts and one derived state.

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

const fwdTestConf = `
interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; forwarding-policy p; }
    wan0 { driver afpacket; address 192.0.2.2/30; }
    wan1 { driver afpacket; address 198.51.100.2/30; }
}
routing { table main { } }
forwarding {
    group isp {
        member a { next-hop 192.0.2.1; weight 3; }
        member b { next-hop 198.51.100.1; weight 1; }
    }
    policy p {
        term nl { destination 203.0.113.0/24; forward isp; }
        term rest { forward fib; }
    }
}
`

// fwdTestRunner builds a runner with the interface map a config implies, then
// caches the config the way program() does.
func fwdTestRunner(t *testing.T, text string) (*Runner, *config.Config) {
	t.Helper()
	cfg, err := config.Parse("test", text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	eff := cfg.Effective()
	if err := config.Validate(eff); err != nil {
		t.Fatalf("validate: %v", err)
	}
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{
		{Device: "lan0"}: 0,
		{Device: "wan0"}: 1,
		{Device: "wan1"}: 2,
		{Device: "wan2"}: 3,
	}}
	r.fwdCfg = eff
	return r, eff
}

func fwdMemberByID(g dataplane.FwdGroupSpec, id uint16) (dataplane.FwdMemberSpec, bool) {
	for _, m := range g.Members {
		if m.ID == id {
			return m, true
		}
	}
	return dataplane.FwdMemberSpec{}, false
}

func TestForwardingConfigResolves(t *testing.T) {
	r, _ := fwdTestRunner(t, fwdTestConf)
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.Groups) != 1 || len(fc.Groups[0].Members) != 2 {
		t.Fatalf("expected one group of two members, got %+v", fc.Groups)
	}
	// Members resolve to the interface their next-hop is on-link at, in the
	// GROUP's table.
	byIf := map[uint16]dataplane.FwdMemberSpec{}
	for _, m := range fc.Groups[0].Members {
		byIf[m.IfID] = m
	}
	if a, ok := byIf[1]; !ok || a.NextHop != be32(mustAddr(t, "192.0.2.1")) || a.Weight != 3 {
		t.Fatalf("member a resolved wrong: %+v", byIf)
	}
	if b, ok := byIf[2]; !ok || b.Weight != 1 {
		t.Fatalf("member b resolved wrong: %+v", byIf)
	}
	for _, m := range fc.Groups[0].Members {
		if !m.Live || !m.Eligible {
			t.Fatalf("a healthy member must be live and eligible: %+v", m)
		}
	}
	if len(fc.Policies) != 1 {
		t.Fatalf("policy did not resolve: %+v", fc.Policies)
	}
	// The operator's terms follow the implicit connected-prefix exemptions
	// (TestForwardingConnectedPrefixesAreExempt covers those).
	p := fc.Policies[0]
	first := 0
	for first < len(p.Rules) && strings.HasPrefix(p.Rules[first].Name, "(") {
		first++
	}
	if len(p.Rules)-first != 2 {
		t.Fatalf("expected two operator terms, got %+v", p.Rules[first:])
	}
	// term nl -> group 0, term rest -> fib
	if p.Groups[first] != 0 || p.Groups[first+1] != -1 {
		t.Fatalf("term actions wrong: %v", p.Groups[first:])
	}
	if fc.Attach[0] != "p" || fc.MaxIf != 0 {
		t.Fatalf("attachment wrong: %+v maxif=%d", fc.Attach, fc.MaxIf)
	}
}

// The property the whole design leans on: an id belongs to a member identity,
// not to its position, its weight, or its siblings.
func TestForwardingMemberIDsAreStable(t *testing.T) {
	r, _ := fwdTestRunner(t, fwdTestConf)
	first, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]uint16{}
	for _, m := range first.Groups[0].Members {
		switch m.IfID {
		case 1:
			ids["a"] = m.ID
		case 2:
			ids["b"] = m.ID
		}
	}
	if ids["a"] == ids["b"] || ids["a"] < dataplane.FwdMemberBase {
		t.Fatalf("bad ids: %+v", ids)
	}

	reapply := func(text string) dataplane.FwdConfig {
		t.Helper()
		cfg, err := config.Parse("test", text)
		if err != nil {
			t.Fatal(err)
		}
		r.fwdCfg = cfg.Effective()
		fc, err := r.forwardingConfigFor()
		if err != nil {
			t.Fatal(err)
		}
		return fc
	}

	t.Run("weight change keeps ids", func(t *testing.T) {
		fc := reapply(replaceOnce(fwdTestConf, "weight 3;", "weight 9;"))
		m, ok := fwdMemberByID(fc.Groups[0], ids["a"])
		if !ok || m.Weight != 9 {
			t.Fatalf("member a should keep id %d with the new weight: %+v", ids["a"], fc.Groups[0].Members)
		}
		if _, ok := fwdMemberByID(fc.Groups[0], ids["b"]); !ok {
			t.Fatal("member b's id changed because a sibling's weight did")
		}
	})

	t.Run("adding a member keeps ids", func(t *testing.T) {
		fc := reapply(replaceOnce(fwdTestConf,
			"member b { next-hop 198.51.100.1; weight 1; }",
			"member b { next-hop 198.51.100.1; weight 1; } member c { next-hop 192.0.2.1; }"))
		for name, id := range ids {
			if _, ok := fwdMemberByID(fc.Groups[0], id); !ok {
				t.Fatalf("member %s lost its id when a member was added", name)
			}
		}
		if len(fc.Groups[0].Members) != 3 {
			t.Fatalf("the new member is missing: %+v", fc.Groups[0].Members)
		}
	})

	t.Run("removing a member keeps the others", func(t *testing.T) {
		fc := reapply(replaceOnce(fwdTestConf, "member b { next-hop 198.51.100.1; weight 1; }", ""))
		if _, ok := fwdMemberByID(fc.Groups[0], ids["a"]); !ok {
			t.Fatal("member a lost its id when b was removed")
		}
		if _, ok := fwdMemberByID(fc.Groups[0], ids["b"]); ok {
			t.Fatal("the removed member is still in the program")
		}
	})

	t.Run("retargeting a member is a new identity", func(t *testing.T) {
		fc := reapply(replaceOnce(fwdTestConf, "member a { next-hop 192.0.2.1; weight 3; }",
			"member a { next-hop 198.51.100.1; weight 3; }"))
		if _, ok := fwdMemberByID(fc.Groups[0], ids["a"]); ok {
			t.Fatal("a member that points somewhere else must not keep its id: its flows have to re-decide")
		}
	})

	// A member that LEAVES the config and comes back is a new member: while it
	// was gone, any flow pinned to it had to re-decide, so handing back the old
	// id would claim a continuity that did not happen. (It is also what keeps
	// the id space from filling with corpses: identities the config no longer
	// names are pruned.)
	t.Run("a member that left and returned is a new member", func(t *testing.T) {
		fc := reapply(fwdTestConf)
		if len(fc.Groups[0].Members) != 2 {
			t.Fatalf("both members should be back: %+v", fc.Groups[0].Members)
		}
		for name, id := range ids {
			if _, ok := fwdMemberByID(fc.Groups[0], id); ok {
				t.Fatalf("member %s kept its id across a removal", name)
			}
		}
	})

	// The contract that matters: an id is stable while the member exists
	// CONTINUOUSLY, however much churns around it.
	t.Run("ids are stable while the member stays", func(t *testing.T) {
		base := reapply(fwdTestConf)
		var aID uint16
		for _, m := range base.Groups[0].Members {
			if m.IfID == 1 {
				aID = m.ID
			}
		}
		for _, edit := range []string{
			strings.Replace(fwdTestConf, "weight 3;", "weight 7;", 1),
			strings.Replace(fwdTestConf, "member b { next-hop 198.51.100.1; weight 1; }", "", 1),
			strings.Replace(fwdTestConf, "term rest { forward fib; }", "", 1),
			fwdTestConf,
		} {
			fc := reapply(edit)
			if _, ok := fwdMemberByID(fc.Groups[0], aID); !ok {
				t.Fatalf("member a lost id %d across an edit that did not touch it", aID)
			}
		}
	})
}

// Admin and health are independent facts; the effective state is derived.
func TestForwardingEffectiveState(t *testing.T) {
	cases := []struct {
		admin  FwdAdmin
		health FwdHealth
		want   FwdState
	}{
		{FwdAdminEnabled, FwdHealthy, FwdStateActive},
		{FwdAdminEnabled, FwdDegraded, FwdStateDegraded},
		{FwdAdminEnabled, FwdDown, FwdStateDown},
		{FwdAdminDrain, FwdHealthy, FwdStateDraining},
		{FwdAdminDrain, FwdDegraded, FwdStateDraining},
		{FwdAdminDrain, FwdDown, FwdStateDown},
		{FwdAdminDisabled, FwdHealthy, FwdStateDown},
		{FwdAdminDisabled, FwdDown, FwdStateDown},
	}
	for _, tc := range cases {
		got := FwdMemberRuntime{Admin: tc.admin, Health: tc.health}.Effective()
		if got != tc.want {
			t.Fatalf("admin=%d health=%d -> %s, want %s", tc.admin, tc.health, got, tc.want)
		}
	}
}

// Drain keeps a member usable by its own flows and closed to new ones; down
// takes both away; degraded keeps it and cuts its share.
func TestForwardingRuntimeStateShapesTheProgram(t *testing.T) {
	r, _ := fwdTestRunner(t, fwdTestConf)
	set := func(rt FwdMemberRuntime) dataplane.FwdMemberSpec {
		t.Helper()
		r.fwdRuntime = map[FwdMemberRef]FwdMemberRuntime{{Group: "isp", Member: "a"}: rt}
		fc, err := r.forwardingConfigFor()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range fc.Groups[0].Members {
			if m.IfID == 1 {
				return m
			}
		}
		t.Fatal("member a vanished")
		return dataplane.FwdMemberSpec{}
	}
	if m := set(FwdMemberRuntime{Admin: FwdAdminDrain}); !m.Live || m.Eligible {
		t.Fatalf("drained: want live and ineligible, got live=%v eligible=%v", m.Live, m.Eligible)
	}
	if m := set(FwdMemberRuntime{Admin: FwdAdminDisabled}); m.Live || m.Eligible {
		t.Fatalf("disabled: want neither, got live=%v eligible=%v", m.Live, m.Eligible)
	}
	if m := set(FwdMemberRuntime{Health: FwdDown}); m.Live || m.Eligible {
		t.Fatalf("down: want neither, got live=%v eligible=%v", m.Live, m.Eligible)
	}
	// degraded keeps the member and cuts its weight to the group's percentage
	// against the healthy member: 25% of 3 is 0.75 against b's 1, which is 3:4.
	if m := set(FwdMemberRuntime{Health: FwdDegraded}); !m.Live || !m.Eligible || m.Weight != 3 {
		t.Fatalf("degraded: want live, eligible, weight 3 (of 3:4); got %+v", m)
	}
	if m := set(FwdMemberRuntime{}); m.Weight != 3 {
		t.Fatalf("healthy member must keep its configured weight, got %d", m.Weight)
	}
}

// degraded-weight is a percentage of the member's share against the healthy
// members, whatever the configured weights are. Cutting each weight on its own
// and flooring at one made 3 at 25% a third and left a weight of 1 uncut.
func TestForwardingDegradedWeightIsARatio(t *testing.T) {
	conf := func(pct string, wa, wb, wc int) string {
		return fmt.Sprintf(`
interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; forwarding-policy p; }
    wan0 { driver afpacket; address 192.0.2.2/24; address 198.51.100.2/24; address 203.0.113.2/24; }
}
routing { table main { } }
forwarding {
    group isp {
        %s
        member a { next-hop 192.0.2.1; weight %d; }
        member b { next-hop 198.51.100.1; weight %d; }
        member c { next-hop 203.0.113.1; weight %d; }
    }
    policy p { term rest { forward isp; } }
}
`, pct, wa, wb, wc)
	}
	ref := func(m string) FwdMemberRef { return FwdMemberRef{Group: "isp", Member: m} }
	cases := []struct {
		name       string
		pct        string
		wa, wb, wc int
		rt         map[FwdMemberRef]FwdMemberRuntime
		// want is the exact a:b:c ratio among the members that take new flows;
		// 0 marks a member that takes none.
		want [3]int
	}{
		{"3/2/1, a degraded at the default 25", "", 3, 2, 1,
			map[FwdMemberRef]FwdMemberRuntime{ref("a"): {Health: FwdDegraded}}, [3]int{3, 8, 4}},
		{"3/2/1, a degraded and b draining", "", 3, 2, 1,
			map[FwdMemberRef]FwdMemberRuntime{ref("a"): {Health: FwdDegraded}, ref("b"): {Admin: FwdAdminDrain}},
			[3]int{3, 0, 4}},
		{"equal weights of one, a degraded at 50", "degraded-weight 50;", 1, 1, 1,
			map[FwdMemberRef]FwdMemberRuntime{ref("a"): {Health: FwdDegraded}}, [3]int{1, 2, 2}},
		{"every member degraded keeps the configured ratio", "", 3, 2, 1,
			map[FwdMemberRef]FwdMemberRuntime{ref("a"): {Health: FwdDegraded}, ref("b"): {Health: FwdDegraded},
				ref("c"): {Health: FwdDegraded}}, [3]int{3, 2, 1}},
		{"nobody degraded keeps the configured weights", "", 3, 2, 1, nil, [3]int{3, 2, 1}},
		{"the largest weights still fit the field", "degraded-weight 1;", 65535, 65535, 65535,
			map[FwdMemberRef]FwdMemberRuntime{ref("a"): {Health: FwdDegraded}}, [3]int{1, 100, 100}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.Parse("test", conf(tc.pct, tc.wa, tc.wb, tc.wc))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			eff := cfg.Effective()
			if err := config.Validate(eff); err != nil {
				t.Fatalf("validate: %v", err)
			}
			r := &Runner{IfIDs: map[config.LogicalIf]uint16{{Device: "lan0"}: 0, {Device: "wan0"}: 1}}
			r.fwdCfg = eff
			r.fwdRuntime = tc.rt
			fc, err := r.forwardingConfigFor()
			if err != nil {
				t.Fatal(err)
			}
			if len(fc.Groups) != 1 || len(fc.Groups[0].Members) != 3 {
				t.Fatalf("expected one group of three members, got %+v", fc.Groups)
			}
			// Members are emitted in name order: a, b, c.
			var got [3]int
			for i, m := range fc.Groups[0].Members {
				if m.Eligible {
					got[i] = int(m.Weight)
				}
			}
			if got != tc.want {
				t.Fatalf("weights a:b:c = %v, want %v", got, tc.want)
			}
		})
	}
}

// A config `drain` is a floor: the runtime cannot un-drain it.
func TestForwardingConfigDrainIsAFloor(t *testing.T) {
	r, _ := fwdTestRunner(t, replaceOnce(fwdTestConf,
		"member a { next-hop 192.0.2.1; weight 3; }",
		"member a { next-hop 192.0.2.1; weight 3; drain; }"))
	r.fwdRuntime = map[FwdMemberRef]FwdMemberRuntime{
		{Group: "isp", Member: "a"}: {Admin: FwdAdminEnabled},
	}
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range fc.Groups[0].Members {
		if m.IfID == 1 && m.Eligible {
			t.Fatal("a config-drained member must not be made eligible by runtime state")
		}
	}
}

// A member whose next-hop no longer resolves (its interface went away) simply
// has no path: it drops out of the program rather than resolving to something
// arbitrary.
func TestForwardingUnresolvableMemberIsDropped(t *testing.T) {
	r, _ := fwdTestRunner(t, fwdTestConf)
	delete(r.IfIDs, config.LogicalIf{Device: "wan1"})
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.Groups[0].Members) != 1 {
		t.Fatalf("expected only the resolvable member, got %+v", fc.Groups[0].Members)
	}
}

func TestForwardingUnconfiguredIsEmpty(t *testing.T) {
	r := &Runner{}
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	if !fc.Empty() {
		t.Fatalf("no config must produce no program: %+v", fc)
	}
}

// A host sends link-local and multicast packets unasked (MLD reports, router
// solicitations, mDNS). No member can carry them, and a `match any` term used
// to count each as a flow and the group as a fallback, or as a drop under
// `fallback drop`: counters that moved on a router forwarding nothing. They are
// exempt like the connected prefixes, ahead of every operator term.
func TestForwardingLinkLocalAndMulticastAreExempt(t *testing.T) {
	r, _ := fwdTestRunner(t, fwdTestConf)
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	p := fc.Policies[0]
	want := map[string]int{"224.0.0.0/4": 4, "255.255.255.255/32": 4, "fe80::/10": 6, "ff00::/8": 6}
	operator := false
	for i, rs := range p.Rules {
		if !strings.HasPrefix(rs.Name, "(") {
			operator = true
			continue
		}
		if operator {
			t.Errorf("%s comes after an operator term, which can take its packets first", rs.Name)
		}
		pfx, ok := strings.CutPrefix(rs.Name, "(not forwarded ")
		if !ok {
			continue
		}
		pfx = strings.TrimSuffix(pfx, ")")
		fam, known := want[pfx]
		if !known {
			t.Errorf("unexpected exemption %s", rs.Name)
			continue
		}
		delete(want, pfx)
		if p.Groups[i] != -1 {
			t.Errorf("%s must forward to fib, got group %d", rs.Name, p.Groups[i])
		}
		if int(rs.Family) != fam {
			t.Errorf("%s is family %d, want %d", rs.Name, rs.Family, fam)
		}
		want6 := netip.MustParsePrefix(pfx)
		if fam == 6 && (rs.Dst6 != want6.Addr().As16() || rs.DstMask6 != mask128Bits(want6.Bits())) {
			t.Errorf("%s matches %x/%x", rs.Name, rs.Dst6, rs.DstMask6)
		}
		if fam == 4 && (rs.DstNet != be32(want6.Addr()) || rs.DstMask != mask32(want6.Bits())) {
			t.Errorf("%s matches %08x/%08x", rs.Name, rs.DstNet, rs.DstMask)
		}
	}
	if len(want) != 0 {
		t.Errorf("not exempted: %v", want)
	}
}

func replaceOnce(s, old, new string) string {
	if !strings.Contains(s, old) {
		panic("fixture does not contain " + old)
	}
	return strings.Replace(s, old, new, 1)
}

// The published page promises that destinations on a connected subnet of the
// ingress table are routed normally, so a policy written for internet egress
// does not also steer LAN-to-LAN traffic out of an upstream. The compiler
// prepends those exemptions, ahead of every operator term.
func TestForwardingConnectedPrefixesAreExempt(t *testing.T) {
	r, _ := fwdTestRunner(t, fwdTestConf)
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.Policies) != 1 {
		t.Fatalf("expected one policy, got %d", len(fc.Policies))
	}
	p := fc.Policies[0]
	// lan0 10.0.0.1/24, wan0 192.0.2.2/30, wan1 198.51.100.2/30 are all in main,
	// which is where the policy is attached.
	want := map[string]bool{"10.0.0.0/24": true, "192.0.2.0/30": true, "198.51.100.0/30": true}
	got := 0
	for i, rs := range p.Rules {
		if !strings.HasPrefix(rs.Name, "(connected ") {
			break // the exemptions must all come first
		}
		got++
		if p.Groups[i] != -1 {
			t.Errorf("%s must forward to fib, got group %d", rs.Name, p.Groups[i])
		}
		for pfx := range want {
			if strings.Contains(rs.Name, pfx) {
				delete(want, pfx)
				break
			}
		}
	}
	if got == 0 {
		t.Fatal("no connected exemptions were prepended")
	}
	if len(want) != 0 {
		t.Fatalf("these connected prefixes were not exempted: %v", want)
	}
	// The operator's own terms still follow, in order, after the fixed
	// exemptions (TestForwardingLinkLocalAndMulticastAreExempt).
	for got < len(p.Rules) && strings.HasPrefix(p.Rules[got].Name, "(not forwarded ") {
		got++
	}
	if len(p.Rules) != got+2 || p.Rules[got].Name != "nl" || p.Rules[got+1].Name != "rest" {
		t.Fatalf("operator terms did not follow the exemptions: %d rules, %d exemptions", len(p.Rules), got)
	}
}

// A policy attached only in a VRF exempts THAT table's connected prefixes, not
// another table's.
func TestForwardingConnectedExemptionIsPerTable(t *testing.T) {
	text := `interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; table red; forwarding-policy p; }
    wan0 { driver afpacket; address 192.0.2.2/30; table blue; }
}
routing { table red { } table blue { } }
forwarding {
    group g { table blue; member a { next-hop 192.0.2.1; } }
    policy p { term rest { forward g; } }
}`
	r, _ := fwdTestRunner(t, text)
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	for _, rs := range fc.Policies[0].Rules {
		if strings.Contains(rs.Name, "192.0.2.0/30") {
			t.Fatal("a connected prefix from another table must not be exempted")
		}
	}
	if !strings.Contains(fc.Policies[0].Rules[0].Name, "10.0.0.0/24") {
		t.Fatalf("the ingress table's own prefix must be exempted, got %q", fc.Policies[0].Rules[0].Name)
	}
}

// TestFwdMatchSummaryShowsApplication: a term steering an application must SAY
// so on the one screen an operator checks. It rendered "any" — the same string
// the catch-all term below it renders — which makes a configured feature look
// unconfigured.
func TestFwdMatchSummaryShowsApplication(t *testing.T) {
	got := fwdMatchSummary(config.ACLMatch{Application: []string{"netflix"}})
	if got != "app netflix" {
		t.Fatalf("match summary = %q, want %q", got, "app netflix")
	}
	got = fwdMatchSummary(config.ACLMatch{Protocol: "tcp", Application: []string{"netflix", "youtube"}})
	if got != "proto tcp app netflix,youtube" {
		t.Fatalf("match summary = %q", got)
	}
}
