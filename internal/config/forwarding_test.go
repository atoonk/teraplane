package config

import (
	"errors"
	"strings"
	"testing"
)

// fwdBase is the interface/routing context a forwarding fragment needs: a LAN
// side, two upstreams on different connected subnets, and a tunnel.
const fwdBase = `
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; }
    wan0 { driver afxdp; address 192.0.2.2/30; }
    wan1 { driver afxdp; address 198.51.100.2/30; }
    wan6 { driver afxdp; address 2001:db8:1::2/64; }
    wg0  { driver wireguard; address 10.9.0.1/30;
           wireguard { private-key "EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA="; listen-address 192.0.2.2; listen-port 51820; } }
}
routing { table main { route 0.0.0.0/0 { next-hop 192.0.2.1; } } }
`

func parseValidate(t *testing.T, text string) error {
	t.Helper()
	cfg, err := Parse("test", text)
	if err != nil {
		return err
	}
	return Validate(cfg.Effective())
}

// problems returns every validation problem, not just the first: several of
// these cases legitimately report more than one.
func problems(err error) string {
	var ve *ValidationError
	if errors.As(err, &ve) {
		return strings.Join(ve.Problems, "\n")
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestForwardingValidConfigs(t *testing.T) {
	cases := map[string]string{
		"weighted group": `forwarding {
    group isp-all {
        member a { next-hop 192.0.2.1; weight 50; }
        member b { next-hop 198.51.100.1; weight 30; }
    }
    policy p { term rest { forward isp-all; } }
}` + fwdBase,
		"tunnel member": `forwarding {
    group hq { member wg { interface wg0; } }
    policy p { term all { forward hq; } }
}` + fwdBase,
		"fib term and drain": `forwarding {
    group g { fallback drop; degraded-weight 10;
              member a { next-hop 192.0.2.1; drain; }
              member b { next-hop 198.51.100.1; } }
    policy p {
        term local { destination 10.0.0.0/8; forward fib; }
        term rest  { forward g; }
    }
}` + fwdBase,
		"v6 member": `forwarding {
    group g6 { member a { next-hop 2001:db8:1::1; } }
    policy p { term v6 { family inet6; forward g6; } }
}` + fwdBase,
		"attached policy": `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term rest { forward g; } }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy p; }
    wan0 { driver afxdp; address 192.0.2.2/30; }
}
routing { table main { } }`,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if err := parseValidate(t, text); err != nil {
				t.Fatalf("expected valid, got: %v", err)
			}
		})
	}
}

func TestForwardingRejects(t *testing.T) {
	cases := []struct {
		name, text, want string
	}{
		{"unknown group", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { forward nope; } }
}` + fwdBase, "unknown group"},
		{"off-link next-hop", `forwarding {
    group g { member a { next-hop 203.0.113.9; } }
    policy p { term t { forward g; } }
}` + fwdBase, "not on any connected subnet"},
		{"non-tunnel interface member", `forwarding {
    group g { member a { interface wan0; } }
    policy p { term t { forward g; } }
}` + fwdBase, "not a GRE or wireguard tunnel"},
		{"both targets", `forwarding {
    group g { member a { next-hop 192.0.2.1; interface wg0; } }
    policy p { term t { forward g; } }
}` + fwdBase, "mutually exclusive"},
		{"no target", `forwarding {
    group g { member a { weight 5; } }
    policy p { term t { forward g; } }
}` + fwdBase, "needs next-hop"},
		{"duplicate target", `forwarding {
    group g { member a { next-hop 192.0.2.1; } member b { next-hop 192.0.2.1; } }
    policy p { term t { forward g; } }
}` + fwdBase, "already member"},
		{"empty group", `forwarding {
    group g { }
    policy p { term t { forward g; } }
}` + fwdBase, "at least one active member"},
		{"all members inactive", `forwarding {
    group g { inactive: member a { next-hop 192.0.2.1; } }
    policy p { term t { forward g; } }
}` + fwdBase, "at least one active member"},
		{"missing table", `forwarding {
    group g { table red; member a { next-hop 192.0.2.1; } }
    policy p { term t { forward g; } }
}` + fwdBase, "does not exist"},
		{"state term", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { state established; forward g; } }
}` + fwdBase, "cannot be matched in a forwarding policy"},
		// `application` is legal now (it binds late, docs/DESIGN-IBF.md) but it
		// still depends on the classification that answers it.
		{"application term without dpi", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { application youtube; forward g; } }
}` + fwdBase, "requires system dpi { enable; }"},
		{"packet-length term", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { packet-length 0-100; forward g; } }
}` + fwdBase, "cannot be matched in a forwarding policy"},
		{"tcp-flags term", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { protocol tcp; tcp-flags syn; forward g; } }
}` + fwdBase, "cannot be matched in a forwarding policy"},
		{"fragment term", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { fragment yes; forward g; } }
}` + fwdBase, "cannot be matched in a forwarding policy"},
		{"icmp-type term", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { protocol icmp; icmp-type 8; forward g; } }
}` + fwdBase, "cannot be matched in a forwarding policy"},
		{"ports without proto", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { destination-port 443; forward g; } }
}` + fwdBase, "requires protocol tcp or udp"},
		{"country without geoip", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { destination-country nl; forward g; } }
}` + fwdBase, "requires system geoip"},
		{"v6 term over v4 group", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { family inet6; forward g; } }
}` + fwdBase, "no IPv6 member"},
		{"unattached unknown policy", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { forward g; } }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy other; }
    wan0 { driver afxdp; address 192.0.2.2/30; }
}
routing { table main { } }`, "is not defined"},
		{"empty policy", `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { }
}` + fwdBase, "at least one term"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := parseValidate(t, tc.text)
			if err == nil {
				t.Fatalf("expected an error containing %q, got none", tc.want)
			}
			if !strings.Contains(problems(err), tc.want) {
				t.Fatalf("errors %q do not contain %q", problems(err), tc.want)
			}
		})
	}
}

// A group resolves its members in its OWN table, not the ingress interface's.
func TestForwardingGroupResolvesInItsOwnTable(t *testing.T) {
	text := `interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; table red; forwarding-policy p; }
    wan0 { driver afxdp; address 192.0.2.2/30; table blue; }
}
routing { table red { } table blue { } }
forwarding {
    group g { table blue; member a { next-hop 192.0.2.1; } }
    policy p { term t { forward g; } }
}`
	if err := parseValidate(t, text); err != nil {
		t.Fatalf("cross-table forward should be legal (it is the point of a policy): %v", err)
	}
	// The same member without the table statement resolves in main, where the
	// next-hop is not connected.
	bad := strings.Replace(text, "table blue; member a", "member a", 1)
	err := parseValidate(t, bad)
	if err == nil || !strings.Contains(problems(err), "not on any connected subnet") {
		t.Fatalf("expected main-table resolution failure, got: %v", err)
	}
}

func TestForwardingNeedsFlows(t *testing.T) {
	with := `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { forward g; } }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy p; }
    wan0 { driver afxdp; address 192.0.2.2/30; }
}
routing { table main { } }`
	cfg, err := Parse("t", with)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Effective().ForwardingNeedsFlows() {
		t.Fatal("an attached policy must require the flow table")
	}
	// Defined but not attached: nothing to remember, no flow table needed.
	off := strings.Replace(with, " forwarding-policy p;", "", 1)
	cfg2, err := Parse("t", off)
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.Effective().ForwardingNeedsFlows() {
		t.Fatal("an unattached policy must not turn the flow table on")
	}
}

// Editing a candidate must never reach through into the active config.
func TestForwardingCloneIsDeep(t *testing.T) {
	cfg, err := Parse("t", `forwarding {
    group g { member a { next-hop 192.0.2.1; weight 4; } }
    policy p { term t { destination-country nl; forward g; } }
}`+fwdBase)
	if err != nil {
		t.Fatal(err)
	}
	cl := cfg.Clone()
	cl.Forwarding.Groups["g"].Members["a"].Weight = 99
	cl.Forwarding.Policies["p"].Terms[0].DstCountry[0] = "de"
	cl.Forwarding.Policies["p"].Terms[0].Forward = "other"
	if got := cfg.Forwarding.Groups["g"].Members["a"].Weight; got != 4 {
		t.Fatalf("clone aliased member weight: %d", got)
	}
	if got := cfg.Forwarding.Policies["p"].Terms[0].DstCountry[0]; got != "nl" {
		t.Fatalf("clone aliased term country: %s", got)
	}
	if got := cfg.Forwarding.Policies["p"].Terms[0].Forward; got != "g" {
		t.Fatalf("clone aliased term forward: %s", got)
	}
}

// The set-path grammar must reach the same model the text grammar does.
func TestForwardingSetPaths(t *testing.T) {
	cfg := New()
	lines := []string{
		"set forwarding group isp-all table main",
		"set forwarding group isp-all degraded-weight 40",
		"set forwarding group isp-all fallback drop",
		"set forwarding group isp-all member a next-hop 192.0.2.1",
		"set forwarding group isp-all member a weight 50",
		"set forwarding group isp-all member b next-hop 198.51.100.1",
		"set forwarding group isp-all member b drain",
		"set forwarding group isp-all member wg interface wg0",
		"set forwarding policy p term nl destination-country nl",
		"set forwarding policy p term nl forward isp-all",
		"set forwarding policy p term rest forward fib",
		"set interfaces lan0 forwarding-policy p",
	}
	for _, l := range lines {
		if err := ApplySet(cfg, l); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
	}
	g := cfg.Forwarding.Groups["isp-all"]
	if g == nil || g.Table != "main" || g.DegradedWeight != 40 || g.Fallback != "drop" {
		t.Fatalf("group not built: %+v", g)
	}
	if len(g.Members) != 3 || g.Members["a"].Weight != 50 || !g.Members["b"].Drain ||
		g.Members["wg"].Interface != "wg0" || g.Members["a"].NextHop.String() != "192.0.2.1" {
		t.Fatalf("members not built: %+v", g.Members)
	}
	pl := cfg.Forwarding.Policies["p"]
	if pl == nil || len(pl.Terms) != 2 || pl.Terms[0].Name != "nl" ||
		pl.Terms[0].Forward != "isp-all" || pl.Terms[1].Forward != "fib" {
		t.Fatalf("policy not built: %+v", pl)
	}
	if cfg.Interfaces["lan0"].ForwardingPolicy != "p" {
		t.Fatalf("attach not set")
	}

	// deactivate/activate a member, then delete pieces back out.
	if err := ApplySet(cfg, "deactivate forwarding group isp-all member b"); err != nil {
		t.Fatal(err)
	}
	if !g.Members["b"].Inactive {
		t.Fatal("deactivate did not mark the member inactive")
	}
	if err := ApplySet(cfg, "activate forwarding group isp-all member b"); err != nil {
		t.Fatal(err)
	}
	if g.Members["b"].Inactive {
		t.Fatal("activate did not clear inactive")
	}
	for _, l := range []string{
		"delete forwarding group isp-all member b drain",
		"delete forwarding group isp-all member wg",
		"delete forwarding policy p term rest",
		"delete interfaces lan0 forwarding-policy",
	} {
		if err := ApplySet(cfg, l); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
	}
	if g.Members["b"].Drain || len(g.Members) != 2 || len(pl.Terms) != 1 ||
		cfg.Interfaces["lan0"].ForwardingPolicy != "" {
		t.Fatalf("deletes did not take: %+v %+v", g.Members, pl.Terms)
	}

	// The text form of what we built must round-trip through the parser.
	text := Print(cfg)
	back, err := Parse("t", text)
	if err != nil {
		t.Fatalf("re-parse of printed set-path config: %v", err)
	}
	if Print(back) != text {
		t.Fatalf("round-trip differs:\n%s\n---\n%s", text, Print(back))
	}
}

// Which forwarding edits are live and which need a port restart: the whole
// point of the design is that changing weights or members never disturbs
// traffic, and only the flow table coming up can restart a port.
func TestForwardingDiffRestartVsLive(t *testing.T) {
	base := func(t *testing.T, text string) *Config {
		t.Helper()
		cfg, err := Parse("t", text)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Effective()
	}
	withPolicy := `forwarding {
    group g { member a { next-hop 192.0.2.1; weight 1; } member b { next-hop 198.51.100.1; } }
    policy p { term t { forward g; } }
}
system { flows { enable; } }
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; ingress-acl [ f ]; forwarding-policy p; }
    wan0 { driver afxdp; address 192.0.2.2/30; }
    wan1 { driver afxdp; address 198.51.100.2/30; }
}
acl { filter f { term any { action permit; } } }
routing { table main { } }`

	find := func(cs []Change, k Kind) *Change {
		for i := range cs {
			if cs[i].Kind == k {
				return &cs[i]
			}
		}
		return nil
	}

	t.Run("weight change is live", func(t *testing.T) {
		old := base(t, withPolicy)
		new := base(t, strings.Replace(withPolicy, "weight 1;", "weight 9;", 1))
		c := find(Diff(old, new), KindForwarding)
		if c == nil {
			t.Fatal("no forwarding change emitted")
		}
		if c.PortRestart {
			t.Fatal("a weight change must not restart a port")
		}
	})

	t.Run("member add is live", func(t *testing.T) {
		old := base(t, withPolicy)
		new := base(t, strings.Replace(withPolicy,
			"member b { next-hop 198.51.100.1; }",
			"member b { next-hop 198.51.100.1; } member c { next-hop 192.0.2.1; }", 1))
		// (member c reuses a resolvable next-hop; the duplicate-target rule is
		// validation's business, not the diff's.)
		c := find(Diff(old, new), KindForwarding)
		if c == nil || c.PortRestart {
			t.Fatalf("adding a member must be live, got %+v", c)
		}
	})

	t.Run("new term is live", func(t *testing.T) {
		old := base(t, withPolicy)
		new := base(t, strings.Replace(withPolicy,
			"term t { forward g; }", "term u { destination 203.0.113.0/24; forward fib; } term t { forward g; }", 1))
		c := find(Diff(old, new), KindForwarding)
		if c == nil || c.PortRestart {
			t.Fatalf("editing policy terms must be live, got %+v", c)
		}
	})

	t.Run("first attach on a router with no flow table is live", func(t *testing.T) {
		// A policy's decisions are stored on flow records. The push that
		// carries the first policy builds the flow table and hands it to the
		// workers; the one that removes the last takes it away.
		noACL := strings.Replace(withPolicy, "ingress-acl [ f ]; ", "", 1)
		noACL = strings.Replace(noACL, "system { flows { enable; } }", "", 1)
		old := base(t, strings.Replace(noACL, " forwarding-policy p;", "", 1))
		new := base(t, noACL)
		if old.FlowTableNeeded() || !new.FlowTableNeeded() {
			t.Fatal("the fixture no longer brings the flow table up with the policy")
		}
		c := find(Diff(old, new), KindForwarding)
		if c == nil || c.PortRestart || c.RestartWhy != "" {
			t.Fatalf("the first policy must be live, got %+v", c)
		}
		c = find(Diff(new, old), KindForwarding)
		if c == nil || c.PortRestart || c.RestartWhy != "" {
			t.Fatalf("removing the last policy must be live, got %+v", c)
		}
	})

	t.Run("first attach where an unattached stateful filter built the table is live", func(t *testing.T) {
		// The flow table exists (a filter term asks for connection state) and
		// nothing is attached anywhere, so the classify node is off its arc.
		// The first policy switches it on with the program: no restart.
		noACL := strings.Replace(withPolicy, "ingress-acl [ f ]; ", "", 1)
		noACL = strings.Replace(noACL, "system { flows { enable; } }", "", 1)
		noACL = strings.Replace(noACL, "term any { action permit; }", "term any { state established; action permit; }", 1)
		old := base(t, strings.Replace(noACL, " forwarding-policy p;", "", 1))
		new := base(t, noACL)
		if !old.FlowTableNeeded() {
			t.Fatal("the fixture no longer builds a flow table without the policy")
		}
		c := find(Diff(old, new), KindForwarding)
		if c == nil || c.PortRestart {
			t.Fatalf("with the flow table present the first attach must be live, got %+v", c)
		}
	})

	t.Run("first attach under system flows is live", func(t *testing.T) {
		// `system flows` built the flow table already, so nothing has to
		// restart for a policy to store its decisions.
		noACL := strings.Replace(withPolicy, "ingress-acl [ f ]; ", "", 1)
		old := base(t, strings.Replace(noACL, " forwarding-policy p;", "", 1))
		new := base(t, noACL)
		c := find(Diff(old, new), KindForwarding)
		if c == nil || c.PortRestart {
			t.Fatalf("with the flow table present the attach must be live, got %+v", c)
		}
	})

	t.Run("attach with an ingress acl already there is live", func(t *testing.T) {
		old := base(t, strings.Replace(withPolicy, " forwarding-policy p;", "", 1))
		new := base(t, withPolicy)
		c := find(Diff(old, new), KindForwarding)
		if c == nil || c.PortRestart {
			t.Fatalf("the node already exists, so this must be live, got %+v", c)
		}
	})

	t.Run("attach that turns the flow table on is live", func(t *testing.T) {
		noFlows := strings.Replace(withPolicy, "system { flows { enable; } }\n", "", 1)
		old := base(t, strings.Replace(noFlows, " forwarding-policy p;", "", 1))
		new := base(t, noFlows)
		if old.FlowTableNeeded() || !new.FlowTableNeeded() {
			t.Fatal("the fixture no longer brings the flow table up with the policy")
		}
		c := find(Diff(old, new), KindForwarding)
		if c == nil || c.PortRestart {
			t.Fatalf("the flow table coming up must not restart the port, got %+v", c)
		}
	})

	t.Run("no change emits nothing", func(t *testing.T) {
		old, new := base(t, withPolicy), base(t, withPolicy)
		if c := find(Diff(old, new), KindForwarding); c != nil {
			t.Fatalf("identical configs must not diff: %+v", c)
		}
	})
}

// `inactive:` belongs to a forwarding group's member. A bond uses the same
// keyword and its binder ignores the flag, so allowing it there would parse
// cleanly and silently keep the member in the bundle.
func TestInactiveMemberIsScopedToForwardingGroups(t *testing.T) {
	ok := `forwarding {
    group g { inactive: member a { next-hop 192.0.2.1; } member b { next-hop 198.51.100.1; } }
    policy p { term t { forward g; } }
}` + fwdBase
	if err := parseValidate(t, ok); err != nil {
		t.Fatalf("inactive: on a group member must be accepted: %v", err)
	}
	bond := `interfaces {
    bond0 { driver bond; bond { inactive: member wan0; member wan1; } address 10.1.0.1/24; }
    wan0 { driver afxdp; }
    wan1 { driver afxdp; }
}
routing { table main { } }`
	_, err := Parse("t", bond)
	if err == nil {
		t.Fatal("inactive: on a bond member must still be refused: the bond binder ignores it")
	}
	if !strings.Contains(err.Error(), "inactive:") {
		t.Fatalf("expected an inactive: diagnostic, got %v", err)
	}
}

// --- application steering (late binding) ---------------------------------------

// appBase is the interface/routing context an application-steered policy needs:
// classification on, two uplinks, and one of them behind NAT.
const appBase = `
system { flows { enable; } dpi { enable; } }
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy egress; }
    pri0 { driver afxdp; address 198.51.100.1/24; }
    chp0 { driver afxdp; address 203.0.113.1/24; }
    nat0 { driver afxdp; address 192.0.2.1/24; nat outside; }
}
routing { table main { } }
`

// withClassifier pretends this binary carries nDPI, so the application rules can
// be tested on a build without it. The dependency itself has its own test.
func withClassifier(t *testing.T) {
	t.Helper()
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return true }
	t.Cleanup(func() { ClassifierAvailable = orig })
}

// TestForwardingApplicationTermAccepted: the motivating example, verbatim.
func TestForwardingApplicationTermAccepted(t *testing.T) {
	withClassifier(t)
	text := `forwarding {
    group cheap-transit { member isp-c { next-hop 203.0.113.2; } }
    group primary       { member isp-a { next-hop 198.51.100.2; } }
    policy egress {
        term netflix { application netflix; forward cheap-transit; }
        term rest    { forward primary; }
    }
}` + appBase
	if err := parseValidate(t, text); err != nil {
		t.Fatalf("the motivating example must be a legal config:\n%s", problems(err))
	}
	// And it round-trips, so an operator who pastes it and then edits it
	// through the API gets their own file back.
	cfg, err := Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	back, err := Parse("t2", Print(cfg))
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if Print(back) != Print(cfg) {
		t.Fatalf("the application term did not round-trip:\n%s", Print(cfg))
	}
	if got := cfg.Forwarding.Policies["egress"].Terms[0].Application; len(got) != 1 || got[0] != "netflix" {
		t.Fatalf("application did not survive the parse: %v", got)
	}
}

// TestForwardingApplicationNATGuard: the four cases the rule has to get right.
//
// An application term moves a flow between egresses mid-life BY DESIGN, so a
// NATed egress under one is not bad luck, it is a broken flow every time the
// term does its job. An ordinary group is a different case entirely: its
// members only move when one dies, which is rare and already a failure — so
// that one warns (Warnings) rather than refusing.
func TestForwardingApplicationNATGuard(t *testing.T) {
	withClassifier(t)
	appToNAT := `forwarding {
    group natted { member isp-n { next-hop 192.0.2.2; } }
    group primary { member isp-a { next-hop 198.51.100.2; } }
    policy egress {
        term netflix { application netflix; forward natted; }
        term rest    { forward primary; }
    }
}` + appBase
	err := parseValidate(t, appToNAT)
	if err == nil {
		t.Fatal("an application term steering into a NATed egress must be refused")
	}
	for _, want := range []string{"nat outside", "isp-n", "netflix", "mid-life"} {
		if !strings.Contains(problems(err), want) {
			t.Errorf("the refusal does not mention %q:\n%s", want, problems(err))
		}
	}

	appToClean := `forwarding {
    group cheap-transit { member isp-c { next-hop 203.0.113.2; } }
    group primary       { member isp-a { next-hop 198.51.100.2; } }
    policy egress {
        term netflix { application netflix; forward cheap-transit; }
        term rest    { forward primary; }
    }
}` + appBase
	if err := parseValidate(t, appToClean); err != nil {
		t.Fatalf("an application term into a non-NAT group is legal:\n%s", problems(err))
	}

	// Ordinary IBF into the same NATed group: accepted, and warned about.
	ordinary := `forwarding {
    group natted { member isp-n { next-hop 192.0.2.2; } }
    policy egress { term rest { forward natted; } }
}` + appBase
	if err := parseValidate(t, ordinary); err != nil {
		t.Fatalf("ordinary forwarding into a NATed egress stays legal:\n%s", problems(err))
	}
	cfg, err := Parse("t", ordinary)
	if err != nil {
		t.Fatal(err)
	}
	warns := Warnings(cfg.Effective())
	found := false
	for _, w := range warns {
		if strings.Contains(w, "nat outside") && strings.Contains(w, "isp-n") {
			found = true
		}
	}
	if !found {
		t.Fatalf("a NATed member should warn (the design doc has promised this since v1): %v", warns)
	}

	// And an unrelated NAT configuration does not trip the guard at all: the
	// NATed interface is nobody's forwarding member here.
	unrelated := `forwarding {
    group cheap-transit { member isp-c { next-hop 203.0.113.2; } }
    policy egress { term netflix { application netflix; forward cheap-transit; } }
}` + appBase
	if err := parseValidate(t, unrelated); err != nil {
		t.Fatalf("a NAT interface that is not a member must not trip the guard:\n%s", problems(err))
	}
	if w := Warnings(mustParse(t, unrelated).Effective()); len(w) != 0 {
		t.Fatalf("a NAT interface that is not a member must not warn: %v", w)
	}
}

func mustParse(t *testing.T, text string) *Config {
	t.Helper()
	cfg, err := Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
