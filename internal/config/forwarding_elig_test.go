package config

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// BGP-aware per-destination eligibility, config surface (F2).
//
// The rule these tests encode: a member is gated only when its group opts in AND
// the member is bound to the BGP paths that make it eligible. Everything refused
// here is refused because the alternative is a member that silently carries
// nothing, or one that silently escapes the gate it was meant to be under.

// fwdEligBase adds a BGP block to fwdBase: eligibility needs a source of
// per-peer route provenance, and today that is the embedded speaker.
const fwdEligBase = fwdBase + `
routing {
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 192.0.2.1    { peer-as 64501; import all-in; }
        neighbor 198.51.100.1 { peer-as 64502; import all-in; }
    }
}
`

func TestEligibilityValidConfigs(t *testing.T) {
	cases := map[string]string{
		// The common case: nothing repeated. Both members' next-hops are the
		// addresses their peers' paths carry as NEXT_HOP.
		"inferred binding": `forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; weight 50; }
        member isp-b { next-hop 198.51.100.1; weight 30; }
    }
    policy p { term rest { forward internet; } }
}` + fwdEligBase,
		// The explicit form, for a member whose forwarding next-hop is not the
		// identity of the paths (route server, multihop, next-hop-self).
		"explicit binding": `forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; bgp-neighbor 198.51.100.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdEligBase,
		// Off by default: a group without the keyword is untouched by F2, and
		// needs no BGP at all.
		"not opted in": `forwarding {
    group internet {
        member isp-a { next-hop 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdBase,
		// A tunnel member is fine in a group that has not opted in.
		"tunnel member without eligibility": `forwarding {
    group viavpn {
        member hq { interface wg0; }
    }
    policy p { term rest { forward viavpn; } }
}` + fwdBase,
		// And fine WITH eligibility once it is bound explicitly.
		"tunnel member bound explicitly": `forwarding {
    group viavpn {
        bgp-eligibility;
        member hq { interface wg0; bgp-neighbor 192.0.2.1; }
    }
    policy p { term rest { forward viavpn; } }
}` + fwdEligBase,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if err := parseValidate(t, text); err != nil {
				t.Fatalf("should be valid:\n%s", problems(err))
			}
		})
	}
}

func TestEligibilityRejectedConfigs(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{
			// The trap this exists to close: the operator wrote a binding
			// expecting the member to be gated, and it would have done nothing.
			"bgp-neighbor without bgp-eligibility",
			`forwarding {
    group internet {
        member isp-a { next-hop 192.0.2.1; bgp-neighbor 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdEligBase,
			"has no effect without `bgp-eligibility`",
		},
		{
			"bgp-neighbor that is not a configured peer",
			`forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; bgp-neighbor 203.0.113.9; }
    }
    policy p { term rest { forward internet; } }
}` + fwdEligBase,
			"is not a configured BGP neighbor",
		},
		{
			// A tunnel has no next-hop, so there is nothing for the inference to
			// match a path's NEXT_HOP against.
			"tunnel member with no binding to infer from",
			`forwarding {
    group viavpn {
        bgp-eligibility;
        member hq { interface wg0; }
    }
    policy p { term rest { forward viavpn; } }
}` + fwdEligBase,
			"needs an explicit `bgp-neighbor <addr>`",
		},
		{
			// Without a provenance source the gate could never engage, so the
			// keyword would be a lie.
			"bgp-eligibility with no BGP at all",
			`forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdBase,
			"needs a source of per-peer route provenance for table main",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := parseValidate(t, tc.text)
			if err == nil {
				t.Fatal("expected a validation error")
			}
			if !strings.Contains(problems(err), tc.want) {
				t.Fatalf("error does not mention %q:\n%s", tc.want, problems(err))
			}
		})
	}
}

// TestEligibilityTargetBudget: the dataplane holds the bound-target set as a
// bitmask in a 31-bit trie leaf, so the mask IS the leaf. Exceeding it must be a
// commit error naming the table, not a truncation nobody notices.
func TestEligibilityTargetBudget(t *testing.T) {
	var members strings.Builder
	// 31 distinct next-hops on one connected subnet, which is the budget exactly.
	for i := 1; i <= EligMaxTargets; i++ {
		fmt.Fprintf(&members, "        member m%d { next-hop 10.0.0.%d; }\n", i, 100+i)
	}
	at := func(extra string) string {
		return `forwarding {
    group internet {
        bgp-eligibility;
` + members.String() + extra + `    }
    policy p { term rest { forward internet; } }
}` + fwdEligBase
	}
	if err := parseValidate(t, at("")); err != nil {
		t.Fatalf("%d targets is the budget and must be accepted:\n%s", EligMaxTargets, problems(err))
	}
	err := parseValidate(t, at("        member over { next-hop 10.0.0.200; }\n"))
	if err == nil {
		t.Fatalf("%d targets exceeds the budget and must be refused", EligMaxTargets+1)
	}
	if p := problems(err); !strings.Contains(p, "table main") || !strings.Contains(p, "bgp-eligibility targets") {
		t.Fatalf("error should name the table and the budget:\n%s", p)
	}
}

// TestEligibilityTargetsAreSharedByNextHop: two members pointing at one next-hop
// are one target, because eligibility is a property of the path's identity, not
// of how many groups reference it. This is what makes the 31-target budget
// generous rather than tight.
func TestEligibilityTargetsAreSharedByNextHop(t *testing.T) {
	var members strings.Builder
	for i := 1; i <= EligMaxTargets; i++ {
		fmt.Fprintf(&members, "        member m%d { next-hop 10.0.0.%d; }\n", i, 100+i)
	}
	text := `forwarding {
    group internet {
        bgp-eligibility;
` + members.String() + `    }
    group second {
        bgp-eligibility;
        member same { next-hop 10.0.0.101; }
    }
    policy p { term rest { forward internet; } }
}` + fwdEligBase
	if err := parseValidate(t, text); err != nil {
		t.Fatalf("a second group reusing an existing next-hop adds no target:\n%s", problems(err))
	}
}

// TestEligBoundTarget pins the binding rule itself, which validation and the
// runner both call so the two cannot disagree about which members are gated.
//
// Note what it resolves TO: an address, always. A name is an operator-facing
// label on a peer, not a second kind of identity, and nothing downstream should
// have to know which form was written.
func TestEligBoundTarget(t *testing.T) {
	nh := netip.MustParseAddr("192.0.2.1")
	peer := netip.MustParseAddr("203.0.113.9")
	cfg := &Config{Routing: Routing{BGP: &BGPConfig{Neighbors: map[netip.Addr]*BGPNeighbor{
		peer: {Name: "transit-b", PeerAS: 64502},
	}}}}
	cases := []struct {
		name  string
		m     ForwardingMember
		want  netip.Addr
		bound bool
	}{
		{"next-hop only, inferred", ForwardingMember{NextHop: nh}, nh, true},
		{"explicit address wins over next-hop", ForwardingMember{NextHop: nh, BGPNeighbor: peer}, peer, true},
		{"explicit address alone", ForwardingMember{BGPNeighbor: peer}, peer, true},
		{"explicit NAME resolves to the peer's address",
			ForwardingMember{NextHop: nh, BGPNeighborName: "transit-b"}, peer, true},
		// An unresolvable name must not quietly fall back to inferring from the
		// next-hop: that would gate the member on the wrong peer's routes.
		{"unknown name does not fall back to the next-hop",
			ForwardingMember{NextHop: nh, BGPNeighborName: "nope"}, netip.Addr{}, false},
		{"tunnel member is unbound", ForwardingMember{Interface: "wg0"}, netip.Addr{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, bound := EligBoundTarget(cfg, &tc.m)
			if bound != tc.bound || got != tc.want {
				t.Fatalf("EligBoundTarget = (%v, %v), want (%v, %v)", got, bound, tc.want, tc.bound)
			}
		})
	}
}

// TestEligibilityRoundTrips: the new statements must survive print → parse, or a
// commit would quietly drop them from the saved config.
func TestEligibilityRoundTrips(t *testing.T) {
	text := `forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; weight 50; bgp-neighbor 198.51.100.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdEligBase
	cfg, err := Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	out := Print(cfg)
	again, err := Parse("t2", out)
	if err != nil {
		t.Fatalf("reparse failed: %v\n%s", err, out)
	}
	g := again.Forwarding.Groups["internet"]
	if g == nil || !g.BGPEligibility {
		t.Fatalf("bgp-eligibility did not survive the round trip:\n%s", out)
	}
	if m := g.Members["isp-a"]; m == nil || m.BGPNeighbor.String() != "198.51.100.1" {
		t.Fatalf("bgp-neighbor did not survive the round trip:\n%s", out)
	}
}

// TestEligibilitySetPaths: every statement needs a `set`/`delete` form, because
// that is how an operator edits a running router.
func TestEligibilitySetPaths(t *testing.T) {
	cfg, err := Parse("t", `forwarding {
    group internet {
        member isp-a { next-hop 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}`+fwdEligBase)
	if err != nil {
		t.Fatal(err)
	}
	must := func(line string) {
		t.Helper()
		if err := ApplySetLines(cfg, line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	must("set forwarding group internet bgp-eligibility")
	must("set forwarding group internet member isp-a bgp-neighbor 198.51.100.1")
	g := cfg.Forwarding.Groups["internet"]
	if !g.BGPEligibility {
		t.Fatal("set bgp-eligibility had no effect")
	}
	if g.Members["isp-a"].BGPNeighbor.String() != "198.51.100.1" {
		t.Fatal("set bgp-neighbor had no effect")
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("the result should be a valid config:\n%s", problems(err))
	}

	must("delete forwarding group internet member isp-a bgp-neighbor")
	must("delete forwarding group internet bgp-eligibility")
	if g.BGPEligibility || g.Members["isp-a"].BGPNeighbor.IsValid() {
		t.Fatal("delete did not clear the eligibility statements")
	}
}

// --- named BGP neighbours -------------------------------------------------------
//
// A name is an operator-facing label on a peer. The ADDRESS stays the canonical
// identity everywhere internally, and nothing about forwarding changes: next-hop
// still says where packets go, bgp-neighbor still says whose routes make the
// member eligible to send them there.

const fwdNamedBase = fwdBase + `
routing {
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 192.0.2.1    { name transit-a; peer-as 64501; import all-in; }
        neighbor 198.51.100.1 { name transit-b; peer-as 64502; import all-in; }
    }
}
`

func TestNeighborNameValidConfigs(t *testing.T) {
	cases := map[string]string{
		"member binds a peer by name": `forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; bgp-neighbor transit-b; }
    }
    policy p { term rest { forward internet; } }
}` + fwdNamedBase,
		// The address form keeps working, unchanged.
		"member binds the same peer by address": `forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; bgp-neighbor 198.51.100.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdNamedBase,
		// Names are optional; an unnamed peer is still perfectly usable.
		"names are optional": `forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdEligBase,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if err := parseValidate(t, text); err != nil {
				t.Fatalf("should be valid:\n%s", problems(err))
			}
		})
	}
}

func TestNeighborNameRejectedConfigs(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{
			// The rename/removal dependency: a member still points at a name
			// nothing answers to.
			"member names a peer that does not exist",
			`forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; bgp-neighbor transit-z; }
    }
    policy p { term rest { forward internet; } }
}` + fwdNamedBase,
			`names no configured BGP neighbor`,
		},
		{
			// Ambiguous: resolving it either way would gate the member on the
			// wrong peer's routes.
			"two peers share a name",
			`forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdBase + `
routing {
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 192.0.2.1    { name transit; peer-as 64501; import all-in; }
        neighbor 198.51.100.1 { name transit; peer-as 64502; import all-in; }
    }
}
`,
			"must be unique",
		},
		{
			// A reference is read as an address first, so such a name could
			// never be reached.
			"a name that looks like an address",
			`forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdBase + `
routing {
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        neighbor 192.0.2.1 { name 10.9.9.9; peer-as 64501; }
    }
}
`,
			"must not look like addresses",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := parseValidate(t, tc.text)
			if err == nil {
				t.Fatal("expected a validation error")
			}
			if !strings.Contains(problems(err), tc.want) {
				t.Fatalf("error does not mention %q:\n%s", tc.want, problems(err))
			}
		})
	}
}

// TestNeighborNameRoundTrips: both forms must survive print → parse, and a
// member written with a name must come back as a name rather than being
// silently rewritten to the address it resolves to.
func TestNeighborNameRoundTrips(t *testing.T) {
	text := `forwarding {
    group internet {
        bgp-eligibility;
        member by-name { next-hop 192.0.2.1; bgp-neighbor transit-b; }
        member by-addr { next-hop 198.51.100.1; bgp-neighbor 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}` + fwdNamedBase
	cfg, err := Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	out := Print(cfg)
	again, err := Parse("t2", out)
	if err != nil {
		t.Fatalf("reparse failed: %v\n%s", err, out)
	}
	if nb := again.Routing.BGP.Neighbors[netip.MustParseAddr("198.51.100.1")]; nb == nil || nb.Name != "transit-b" {
		t.Fatalf("the neighbor name did not survive:\n%s", out)
	}
	g := again.Forwarding.Groups["internet"]
	if m := g.Members["by-name"]; m == nil || m.BGPNeighborName != "transit-b" || m.BGPNeighbor.IsValid() {
		t.Fatalf("a name-bound member came back as %+v; it must stay a name:\n%s", m, out)
	}
	if m := g.Members["by-addr"]; m == nil || m.BGPNeighbor.String() != "192.0.2.1" || m.BGPNeighborName != "" {
		t.Fatalf("an address-bound member came back as %+v:\n%s", m, out)
	}
}

// TestNeighborNameSetPaths: both forms, and deleting either.
func TestNeighborNameSetPaths(t *testing.T) {
	cfg, err := Parse("t", `forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}`+fwdNamedBase)
	if err != nil {
		t.Fatal(err)
	}
	must := func(line string) {
		t.Helper()
		if err := ApplySetLines(cfg, line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	m := cfg.Forwarding.Groups["internet"].Members["isp-a"]
	must("set forwarding group internet member isp-a bgp-neighbor transit-b")
	if m.BGPNeighborName != "transit-b" || m.BGPNeighbor.IsValid() {
		t.Fatalf("set by name gave %+v", m)
	}
	// Setting the address form must clear the name, not leave both.
	must("set forwarding group internet member isp-a bgp-neighbor 192.0.2.1")
	if m.BGPNeighbor.String() != "192.0.2.1" || m.BGPNeighborName != "" {
		t.Fatalf("set by address gave %+v; the two forms are exclusive", m)
	}
	must("delete forwarding group internet member isp-a bgp-neighbor")
	if m.BGPNeighbor.IsValid() || m.BGPNeighborName != "" {
		t.Fatalf("delete left %+v", m)
	}
	must("set routing bgp neighbor 192.0.2.1 name transit-a2")
	if cfg.Routing.BGP.Neighbors[netip.MustParseAddr("192.0.2.1")].Name != "transit-a2" {
		t.Fatal("set routing bgp neighbor name had no effect")
	}
}

// TestNeighborNameDoesNotChangeForwarding: the guarantee that keeps the two
// concepts separate. A member bound to a peer by name still forwards through
// its own next-hop, and naming a peer changes nothing about inference.
func TestNeighborNameDoesNotChangeForwarding(t *testing.T) {
	cfg, err := Parse("t", `forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; bgp-neighbor transit-b; }
    }
    policy p { term rest { forward internet; } }
}`+fwdNamedBase)
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.Effective()
	if err := Validate(eff); err != nil {
		t.Fatalf("%s", problems(err))
	}
	m := eff.Forwarding.Groups["internet"].Members["isp-a"]
	if m.NextHop.String() != "192.0.2.1" {
		t.Fatalf("next-hop = %v; binding a peer by name must not touch it", m.NextHop)
	}
	// Eligibility follows transit-b (198.51.100.1), NOT the next-hop.
	got, bound := EligBoundTarget(eff, m)
	if !bound || got.String() != "198.51.100.1" {
		t.Fatalf("eligibility binds to (%v, %v), want 198.51.100.1: the explicit "+
			"binding must win over the inferred next-hop", got, bound)
	}
}

// --- the BMP receiver's config surface ------------------------------------------
//
// BMP lives under `routing`, not under `forwarding`: it is a control-plane
// facility that happens to have Intent-Based Forwarding as its first consumer,
// not a property of a forwarding group.

const bmpBase = fwdBase + `
routing {
    bmp {
        listen "[::]:11019";
        allow 198.51.100.0/24;
        table main;
    }
}
`

func TestBMPConfig(t *testing.T) {
	good := `forwarding {
    group internet {
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; }
    }
    policy p { term rest { forward internet; } }
}` + bmpBase
	if err := parseValidate(t, good); err != nil {
		t.Fatalf("a BMP-fed group should be valid:\n%s", problems(err))
	}
	// A BMP feed satisfies the provenance requirement on its own: a router
	// running FRR has no embedded speaker at all.
	cfg, err := Parse("t", good)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Routing.BMP == nil || cfg.Routing.BMP.Listen != "[::]:11019" {
		t.Fatalf("bmp block did not parse: %+v", cfg.Routing.BMP)
	}
	// Round-trip.
	again, err := Parse("t2", Print(cfg))
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if again.Routing.BMP == nil || again.Routing.BMP.Listen != "[::]:11019" {
		t.Fatalf("the bmp block did not survive print/parse:\n%s", Print(cfg))
	}
}

func TestBMPRejectedConfigs(t *testing.T) {
	cases := []struct{ name, text, want string }{
		{"no listen address", `forwarding {
    group internet { bgp-eligibility; member isp-a { next-hop 192.0.2.1; } }
    policy p { term rest { forward internet; } }
}` + fwdBase + "\nrouting { bmp { table main; } }\n", "needs a listen address"},
		{"listen is not host:port", `forwarding {
    group internet { bgp-eligibility; member isp-a { next-hop 192.0.2.1; } }
    policy p { term rest { forward internet; } }
}` + fwdBase + "\nrouting { bmp { listen \"11019\"; } }\n", "must be host:port"},
		{"a feed for a table nothing consumes", `forwarding {
    group internet { member isp-a { next-hop 192.0.2.1; } }
    policy p { term rest { forward internet; } }
}` + bmpBase, "supplies provenance nothing consumes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := parseValidate(t, tc.text)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(problems(err), tc.want) {
				t.Fatalf("error does not mention %q:\n%s", tc.want, problems(err))
			}
		})
	}
}

// TestBMPRequiresAnAllowListOffLoopback pins the rule that a network input
// which decides forwarding may not accept arbitrary senders. BMP has no
// authentication: the source address is the only credential there is.
func TestBMPRequiresAnAllowListOffLoopback(t *testing.T) {
	bmpCfg := func(listen, allow string) string {
		a := ""
		if allow != "" {
			a = "        allow " + allow + ";\n"
		}
		return `routing {
    table main { }
    bmp {
        listen "` + listen + `";
` + a + `    }
}` + fwdBase + "\n"
	}
	cases := []struct {
		name, listen, allow string
		wantErr             string
	}{
		{"wildcard with no allow list", "[::]:11019", "", "no `allow` list"},
		{"public address with no allow list", "198.51.100.1:11019", "", "no `allow` list"},
		{"loopback needs none", "127.0.0.1:11019", "", ""},
		{"ipv6 loopback needs none", "[::1]:11019", "", ""},
		{"an allow list makes it legal", "[::]:11019", "198.51.100.0/24", ""},
		{"a bare address is a host route", "198.51.100.1:11019", "198.51.100.2", ""},
		{"a malformed entry is refused", "127.0.0.1:11019", "not-an-address", "not an address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse("t", bmpCfg(tc.listen, tc.allow))
			if err != nil {
				if tc.wantErr != "" && strings.Contains(err.Error(), tc.wantErr) {
					return // refused at parse, which is just as good
				}
				t.Fatalf("parse: %v", err)
			}
			err = Validate(cfg)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("should be valid: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("should be refused (%s)", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

// TestBMPAllowSurvivesCloneAndRoundTrip: the allow list is a slice on a struct
// that Clone copies by value, and a feed's access control silently reverting on
// the next candidate edit is exactly the failure this catches.
func TestBMPAllowSurvivesCloneAndRoundTrip(t *testing.T) {
	src := `routing {
    table main { }
    bmp { listen "198.51.100.1:11019"; allow 198.51.100.2/32; allow 203.0.113.0/24; }
}` + fwdBase + "\n"
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	clone := cfg.Clone()
	if got := len(clone.Routing.BMP.Allow); got != 2 {
		t.Fatalf("clone carries %d allow entries, want 2", got)
	}
	// Mutating the clone must not reach the original.
	clone.Routing.BMP.Allow[0] = "0.0.0.0/0"
	if cfg.Routing.BMP.Allow[0] != "198.51.100.2/32" {
		t.Fatalf("the clone aliases the original's allow list: %v", cfg.Routing.BMP.Allow)
	}
	again, err := Parse("t2", Print(clone))
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if len(again.Routing.BMP.Allow) != 2 {
		t.Fatalf("the printer dropped the allow list: %v", again.Routing.BMP.Allow)
	}
}

// TestEligUnknownNeighborNameIsNotATunnelError: an unresolvable `bgp-neighbor`
// name made EligBoundTarget report the member as unbound, which tripped the
// TUNNEL branch -- so an operator who renamed a peer was told to read about
// tunnel members, on a member with a perfectly good next-hop. The real message
// sorts second alphabetically, so the CLI showed only the wrong one.
func TestEligUnknownNeighborNameIsNotATunnelError(t *testing.T) {
	src := `routing {
    table main { }
    bgp {
        local-as 65000; router-id 10.0.0.1;
        neighbor 198.51.100.2 { peer-as 64501; name transit-a; }
    }
}` + fwdBase + `
forwarding {
    group upstreams {
        bgp-eligibility;
        member a { next-hop 198.51.100.2; bgp-neighbor nosuch; }
    }
    policy p { term t { forward upstreams; } }
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = Validate(cfg)
	if err == nil {
		t.Fatal("an unknown bgp-neighbor name must be refused")
	}
	if strings.Contains(err.Error(), "tunnel member") {
		t.Errorf("the member has a next-hop and is not a tunnel, but the error talks "+
			"about tunnels:\n  %v", err)
	}
	if !strings.Contains(err.Error(), "nosuch") {
		t.Errorf("the error does not name the neighbor that could not be found:\n  %v", err)
	}
}

// TestEligRefusesTwoProvenanceSourcesForOneTable: the embedded speaker and a
// BMP feed each publish a COMPLETE eligibility table for the table they serve,
// so configuring both for one table makes forwarding follow whichever wrote
// last -- alternating, with both sources behaving correctly and no command able
// to explain it.
func TestEligRefusesTwoProvenanceSourcesForOneTable(t *testing.T) {
	both := `routing {
    table main { }
    bgp {
        local-as 65000; router-id 10.0.0.1;
        filter all { permit 0.0.0.0/0 orlonger; }
        neighbor 198.51.100.2 { peer-as 64501; import all; }
    }
    bmp { listen "127.0.0.1:11019"; table main; }
}` + fwdBase + `
forwarding {
    group upstreams {
        bgp-eligibility;
        member a { next-hop 198.51.100.2; }
    }
    policy p { term t { forward upstreams; } }
}
`
	cfg, err := Parse("t", both)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = Validate(cfg)
	if err == nil {
		t.Fatal("a table with both a speaker and a BMP feed must be refused")
	}
	if !strings.Contains(err.Error(), "overwrite each other") {
		t.Errorf("the error does not explain the conflict:\n  %v", err)
	}
}
