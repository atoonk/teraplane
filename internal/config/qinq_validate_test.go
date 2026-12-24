package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/wire"
)

// problems validates c at commit and at boot, and returns what both say.
func boothAndCommit(t *testing.T, c *Config) (commit, boot string) {
	t.Helper()
	if err := Validate(c); err != nil {
		commit = strings.Join(err.(*ValidationError).Problems, "\n")
	}
	if _, err := ValidateBoot(c); err != nil {
		boot = strings.Join(err.(*ValidationError).Problems, "\n")
	}
	return commit, boot
}

func TestQinQRefusals(t *testing.T) {
	pair := "service-vlan 100 { vlan 20 { address 192.0.2.1/24; %s } }"
	for _, c := range []struct{ name, ifaces, want string }{
		{"driver", "vh0 { driver vhostuser; mac 02:00:00:00:00:01; vhost-user { socket /tmp/s; } " + fmt.Sprintf(pair, "") + " }",
			"interface vh0 service-vlan 100: a service-vlan needs driver afpacket or afxdp (or a bond of such members), not vhostuser"},
		{"bridge-domain", "wan0 { driver afpacket; service-vlan 100 { vlan 20 { bridge-domain bd1; } } } ",
			"interface wan0.100.20: bridge-domain is not supported on a double-tagged unit yet"},
		{"linux-cp", "wan0 { driver afpacket; " + fmt.Sprintf(pair, "linux-cp on;") + " }",
			"interface wan0.100.20: linux-cp is not supported on a double-tagged unit yet"},
		{"name collision", "wan0 { driver afpacket; " + fmt.Sprintf(pair, "") + " } wan0.100 { driver afpacket; vlan 20 { address 192.0.3.1/24; } }",
			"interface wan0.100.20: the name wan0.100.20 would also name vlan 20 of interface wan0.100"},
		{"name collision, the port has no such vlan", "wan0 { driver afpacket; " + fmt.Sprintf(pair, "") + " } wan0.100 { driver afpacket; }",
			"interface wan0.100.20: the name wan0.100.20 would also name vlan 20 of interface wan0.100"},
		{"802.1q collision", "wan0 { driver afpacket; vlan 300 { address 198.51.100.1/24; } service-vlan 300 { protocol 802.1q; vlan 10 { address 192.0.2.1/24; } } }",
			"interface wan0: vlan 300 and service-vlan 300 (protocol 802.1q) both take frames tagged 802.1Q 300"},
		{"bond with a vhostuser member", "e0 { driver afpacket; } e1 { driver vhostuser; mac 02:00:00:00:00:02; vhost-user { socket /tmp/s; } } bond0 { bond { member e0; member e1; } " + fmt.Sprintf(pair, "") + " }",
			"interface bond0 service-vlan 100: a service-vlan needs driver afpacket or afxdp (or a bond of such members), but member e1 is vhostuser"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := Parse("t", "interfaces { "+c.ifaces+" } routing { table main { } } bridge-domains { bd1 { } }")
			if err != nil {
				t.Fatalf("fixture does not parse: %v", err)
			}
			commit, boot := boothAndCommit(t, cfg)
			for where, got := range map[string]string{"commit": commit, "boot": boot} {
				if !strings.Contains(got, c.want) {
					t.Errorf("%s: problems\n%s\nwant one containing %q", where, got, c.want)
				}
			}
		})
	}

	// A pair whose service-vlan is not configured only exists in a config built
	// outside the parser (the JSON API): it is a pair on the default protocol.
	cfg := mustParse(t, "interfaces { wan0 { driver afpacket; service-vlan 100 { vlan 20 { address 192.0.2.1/24; } } } } routing { table main { } }")
	delete(cfg.Interfaces["wan0"].ServiceVLANs, 100)
	if commit, boot := boothAndCommit(t, cfg); commit != "" || boot != "" {
		t.Errorf("a pair with no container was refused: %q %q", commit, boot)
	}
	// An irb has no tags to hold a second one, whatever way the pair got there.
	irb := mustParse(t, "interfaces { irb { unit 0 { address 192.0.2.1/24; } } } routing { table main { } }")
	irb.Interfaces["irb"].VLANs[wire.Stacked(100, 20)] = &Subinterface{}
	if commit, _ := boothAndCommit(t, irb); !strings.Contains(commit, "interface irb.100.20: an irb unit has no tags, so it has no second one") {
		t.Errorf("irb: %q", commit)
	}

	// The count: one more than the bound, whatever port they are on.
	over := &Config{Interfaces: map[string]*Interface{"wan0": {Driver: "afpacket", VLANs: map[wire.VLAN]*Subinterface{}}}}
	for n := 0; n <= MaxStackedUnits; n++ { // one more than the bound
		s, cc := uint16(1+n/1000), uint16(1+n%1000)
		over.Interfaces["wan0"].VLANs[wire.Stacked(s, cc)] = &Subinterface{}
	}
	commit, boot := boothAndCommit(t, over)
	for where, got := range map[string]string{"commit": commit, "boot": boot} {
		if want := fmt.Sprintf("%d double-tagged units configured, at most %d", MaxStackedUnits+1, MaxStackedUnits); !strings.Contains(got, want) {
			t.Errorf("%s: problems %q, want %q", where, got, want)
		}
	}
	over.Interfaces["wan0"].VLANs = map[wire.VLAN]*Subinterface{}
	for n := 0; n < MaxStackedUnits; n++ { // exactly the bound
		s, cc := uint16(1+n/1000), uint16(1+n%1000)
		over.Interfaces["wan0"].VLANs[wire.Stacked(s, cc)] = &Subinterface{}
	}
	if commit, _ := boothAndCommit(t, over); strings.Contains(commit, "double-tagged units configured") {
		t.Errorf("the bound itself was refused: %s", commit)
	}
}

// What the neighbouring features accept on a pair is what they accept on a
// single-tag unit, and where they would differ the pair is the stricter.
func TestQinQNeighbours(t *testing.T) {
	const base = `
interfaces {
    wan0 { driver afpacket; mtu 1500;
        vlan 100 { address 198.51.100.1/24; mtu 1400; }
        service-vlan 100 {
            vlan 20 { address 192.0.2.1/24; address 2001:db8:20::1/64; address fe80::1/64;
                nat inside; ingress-acl [ in ]; tcp-mss mtu;
                vrrp 1 { address 192.0.2.254; }
            }
            vlan 50 { dhcp; }
            vlan 30 { address 192.0.3.1/24; address fe80::1/64; table red; }
            vlan 40 { address 192.0.4.1/24; follow-placeholder }
        }
    }
}
`
	good := strings.Replace(base, "follow-placeholder", "vrrp 2 { address 192.0.4.254; follow wan0.100.20 vrrp 1; }", 1)
	tail := `
routing { table main { route 203.0.113.0/24 { next-hop 192.0.2.9; bfd; } } table red { }
    bgp { local-as 65001; router-id 1.1.1.1; neighbor 192.0.2.2 { peer-as 65000; bfd; } } }
mpls { interface wan0.100.20; }
acl { filter in { default-action permit; } }
`
	c, err := Parse("t", good+tail)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatalf("neighbours on a pair were refused: %v", err)
	}
	lif, err := ResolveNextHop(c, "main", mustAddr("192.0.2.9"))
	if err != nil || lif.VLAN != wire.Stacked(100, 20) || lif.Device != "wan0" {
		t.Fatalf("ResolveNextHop = %+v, %v; want wan0 100.20", lif, err)
	}
	if lif, err := ResolveNextHop(c, "main", mustAddr("192.0.2.2")); err != nil || lif.Name() != "wan0.100.20" {
		t.Fatalf("BGP neighbour resolves to %+v, %v", lif, err)
	}

	for name, mut := range map[string]struct{ from, to, want string }{
		"address twice across the tags": {"address 192.0.3.1/24;", "address 192.0.2.1/24;", "duplicate address 192.0.2.1/24"},
		"mtu above the port":            {"vlan 20 { address 192.0.2.1/24;", "vlan 20 { mtu 1600; address 192.0.2.1/24;", "mtu 1600 exceeds the parent's mtu 1500"},
		"v6 under the minimum":          {"vlan 20 { address 192.0.2.1/24;", "vlan 20 { mtu 1200; address 192.0.2.1/24;", "below the IPv6 minimum 1280"},
		"unknown table":                 {"table red;", "table nope;", `table "nope" does not exist`},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := Parse("t", strings.Replace(good+tail, mut.from, mut.to, 1))
			if err != nil {
				t.Fatal(err)
			}
			err = Validate(c.Effective())
			if err == nil || !strings.Contains(err.Error()+fmt.Sprint(err.(*ValidationError).Problems), mut.want) {
				t.Fatalf("Validate = %v, want it to say %q", err, mut.want)
			}
		})
	}
}

// afxdp reads both tags once the card's tag offloads are off, which it sees to
// when it opens a port that has a pair: a pair is accepted on an afxdp port,
// on a bond of afxdp members and on a bond that mixes them with afpacket.
func TestQinQAcceptedOnAFXDP(t *testing.T) {
	pair := "service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }"
	for name, ifaces := range map[string]string{
		"port":        "wan0 { driver afxdp; " + pair + " }",
		"bond":        "e0 { driver afxdp; } e1 { driver afxdp; } bond0 { bond { member e0; member e1; } " + pair + " }",
		"mixed bond":  "e0 { driver afpacket; } e1 { driver afxdp; } bond0 { bond { member e0; member e1; } " + pair + " }",
		"802.1q port": "wan0 { driver afxdp; service-vlan 300 { protocol 802.1q; vlan 10 { address 192.0.2.1/24; } } }",
	} {
		cfg, err := Parse("t", "interfaces { "+ifaces+" } routing { table main { } }")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := Validate(cfg); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

func TestQinQDiff(t *testing.T) {
	const base = `
interfaces { wan0 { driver afpacket; mtu 1500;
    vlan 100 { address 198.51.100.1/24; mtu 1400; }
    service-vlan 100 { vlan 20 { address 192.0.2.1/24; } vlan 30 { address 192.0.3.1/24; mtu 1300; } }
} }
routing { table main { } }
`
	old := mustParse(t, base)
	paths := func(a, b *Config) (out []string, restart bool) {
		for _, ch := range Diff(a.Effective(), b.Effective()) {
			out = append(out, fmt.Sprintf("%s %s", ch.Verb, ch.Path))
			restart = restart || ch.PortRestart
		}
		return out, restart
	}
	edit := func(from, to string) *Config { return mustParse(t, strings.Replace(base, from, to, 1)) }

	if got, restart := paths(old, edit("vlan 30 {", "vlan 31 { address 192.0.5.1/24; } vlan 30 {")); len(got) != 1 || restart ||
		!strings.Contains(got[0], "vlan wan0.100.31") {
		t.Errorf("adding a pair = %v (restart %v), want the one change", got, restart)
	}
	// vlan 100 and service-vlan 100 share a number and nothing else
	if got, _ := paths(old, edit("mtu 1400;", "mtu 1350;")); len(got) != 1 || !strings.Contains(got[0], "wan0 vlan 100") || strings.Contains(got[0], "100.") {
		t.Errorf("the mtu of vlan 100 = %v, want that unit only", got)
	}
	if got, _ := paths(old, edit("mtu 1500;", "mtu 1450;")); !sameSet(got, "modify mtu wan0", "modify mtu wan0 vlan 100.20") {
		t.Errorf("the port's mtu is the pair's, the one with its own mtu and vlan 100 keep theirs: %v", got)
	}
	if got, _ := paths(old, edit("mtu 1300;", "mtu 1200;")); len(got) != 1 || !strings.Contains(got[0], "wan0 vlan 100.30") {
		t.Errorf("a pair's own mtu = %v, want that unit only", got)
	}
	del, _ := paths(old, mustParse(t, "interfaces { wan0 { driver afpacket; mtu 1500; } } routing { table main { } }"))
	if len(del) != 3 {
		t.Errorf("deleting everything = %v, want one deletion per unit", del)
	}
	if got, _ := paths(old, edit("service-vlan 100 {", "inactive: service-vlan 100 {")); len(got) != 2 {
		t.Errorf("deactivating the service-vlan = %v, want its two pairs out and vlan 100 kept", got)
	}
	if got, _ := paths(old, edit("vlan 100 {", "inactive: vlan 100 {")); len(got) != 1 {
		t.Errorf("deactivating vlan 100 = %v, want that unit out and the pairs kept", got)
	}
	if got, _ := paths(old, mustParse(t, strings.Replace(base, "service-vlan 100 { vlan 20 { address 192.0.2.1/24; } vlan 30 { address 192.0.3.1/24; mtu 1300; } }", "", 1))); len(got) != 2 {
		t.Errorf("deleting the service-vlan = %v, want one deletion per pair", got)
	}
	// nothing to the dataplane: a comment, an empty container, the default spelled out
	for _, to := range []string{"# the customers\n    service-vlan 100 {", "service-vlan 100 { protocol 802.1ad;"} {
		if got, restart := paths(old, edit("service-vlan 100 {", to)); len(got) != 0 || restart {
			t.Errorf("%q = %v (restart %v), want nothing", to, got, restart)
		}
	}
	if got, restart := paths(old, edit("vlan 100 {", "service-vlan 7 { }\n    vlan 100 {")); len(got) != 0 || restart {
		t.Errorf("an empty service-vlan = %v (restart %v), want nothing", got, restart)
	}
	// the protocol is part of how a pair is named on the wire: with a pair, the
	// ports are reopened, as the pair keeps its name and the diff would not see it
	if got, restart := paths(old, edit("service-vlan 100 {", "service-vlan 100 { protocol 802.1q;")); !restart {
		t.Errorf("protocol changed under pairs = %v (restart %v), want a port restart", got, restart)
	} else {
		for _, ch := range Diff(old.Effective(), edit("service-vlan 100 {", "service-vlan 100 { protocol 802.1q;").Effective()) {
			if ch.PortRestart && !strings.Contains(ch.RestartWhy, "service-vlan protocol") {
				t.Errorf("restart reason %q", ch.RestartWhy)
			}
		}
	}
	noPairs := strings.Replace(base, "vlan 20 { address 192.0.2.1/24; } vlan 30 { address 192.0.3.1/24; mtu 1300; }", "", 1)
	if got, restart := paths(mustParse(t, noPairs), mustParse(t, strings.Replace(noPairs, "service-vlan 100 {", "service-vlan 100 { protocol 802.1q;", 1))); len(got) != 0 || restart {
		t.Errorf("protocol with no pair = %v (restart %v), want nothing", got, restart)
	}
	// a pair that only one side has is an add or a remove, not a pair that keeps its name
	fresh := strings.Replace(noPairs, "service-vlan 100 {", "service-vlan 100 { protocol 802.1q; vlan 40 { address 192.0.4.1/24; }", 1)
	if got, restart := paths(mustParse(t, noPairs), mustParse(t, fresh)); len(got) != 1 || restart {
		t.Errorf("a first pair under a new protocol = %v (restart %v), want one addition", got, restart)
	}
	if got, restart := paths(old, edit("service-vlan 100 { vlan 20 { address 192.0.2.1/24; } vlan 30 { address 192.0.3.1/24; mtu 1300; }", "service-vlan 100 { protocol 802.1q; vlan 31 { address 192.0.3.1/24; }")); restart {
		t.Errorf("pairs swapped under a new protocol = %v, want no restart (none of them is kept)", got)
	}
}

func sameSet(got []string, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	have := map[string]bool{}
	for _, g := range got {
		have[g] = true
	}
	for _, w := range want {
		if !have[w] {
			return false
		}
	}
	return true
}

// A VLAN is a uint32 now: a verb that formats it as a number prints 1310820
// for 100.20. No message, summary or path may carry that.
func TestQinQNeverPrintsTheKey(t *testing.T) {
	key := fmt.Sprint(uint32(wire.Stacked(100, 20)))
	const base = `
interfaces { wan0 { driver afpacket; mtu 1500;
    vlan 100 { address 198.51.100.1/24; }
    service-vlan 100 { vlan 20 { address 192.0.2.1/24; nat inside; ingress-acl [ in ]; vrrp 1 { address 192.0.2.254; } } vlan 50 { dhcp; } }
} }
routing { table main { } bgp { local-as 1; router-id 1.1.1.1; neighbor 192.0.2.2 { peer-as 2; bfd; } } }
mpls { interface wan0.100.20; }
acl { filter in { default-action permit; } }
`
	c := mustParse(t, base)
	var seen []string
	seen = append(seen, Print(c))
	b, _ := json.Marshal(c)
	seen = append(seen, string(b))
	empty := mustParse(t, "interfaces { wan0 { driver afpacket; mtu 1500; } } routing { table main { } }")
	for _, pair := range [][2]*Config{{empty, c}, {c, empty}, {c, mustParse(t, strings.Replace(base, "address 192.0.2.1/24;", "address 192.0.2.9/24; mtu 1400;", 1))}} {
		for _, ch := range Diff(pair[0].Effective(), pair[1].Effective()) {
			j, _ := json.Marshal(ch)
			seen = append(seen, ch.Path, ch.Old, ch.New, string(j))
		}
	}
	// every refusal a pair can earn
	bad := mustParse(t, strings.Replace(base, "driver afpacket;", "driver vhostuser; mac 02:00:00:00:00:01; vhost-user { socket /tmp/s; }", 1))
	if err := Validate(bad); err != nil {
		seen = append(seen, err.(*ValidationError).Problems...)
	}
	bad = mustParse(t, strings.Replace(base, "vlan 20 {", "vlan 20 { mtu 9000; table nope; bridge-domain nope; linux-cp on;", 1))
	if err := Validate(bad); err != nil {
		seen = append(seen, err.(*ValidationError).Problems...)
	}
	if err := ApplySet(c, "set interfaces wan0 service-vlan 100 vlan 7 vlan 8"); err != nil {
		seen = append(seen, err.Error())
	}
	if err := ApplySet(c, "delete interfaces wan0 service-vlan 100 vlan 99"); err != nil {
		seen = append(seen, err.Error())
	}
	if len(seen) < 12 {
		t.Fatalf("only %d texts collected: the test is not looking at enough", len(seen))
	}
	for _, s := range seen {
		if strings.Contains(s, key) {
			t.Errorf("a text carries the key %s: %s", key, s)
		}
	}
}

func TestPoolBufSizeStacked(t *testing.T) {
	const one = "interfaces { wan0 { driver afpacket; mtu 1966; vlan 100 { address 192.0.2.1/24; } } } routing { table main { } }"
	const two = "interfaces { wan0 { driver afpacket; mtu 1966; service-vlan 100 { vlan 20 { address 192.0.3.1/24; } } } } routing { table main { } }"
	if got := PoolBufSize(mustParse(t, one)); got != PoolBufSizeDefault {
		t.Errorf("mtu 1966 behind one tag: %d, want %d", got, PoolBufSizeDefault)
	}
	if got := PoolBufSize(mustParse(t, two)); got != PoolBufSizeMid {
		t.Errorf("mtu 1966 behind two tags: %d, want %d", got, PoolBufSizeMid)
	}
	if got := PoolBufSizeFor(MaxMTU + 4); got != PoolBufSizeJumbo {
		t.Errorf("MaxMTU plus the second tag no longer fits the jumbo tier: %d", got)
	}
}

// A configuration with no pair prints, diffs and serializes exactly as it did
// before pairs existed: the golden file is what the code before them made of
// the same corpus.
func TestNoQinQNoChange(t *testing.T) {
	got := noQinQSnapshot(t)
	if out := os.Getenv("QINQ_GOLDEN_OUT"); out != "" {
		if err := os.WriteFile(out, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile("testdata/noqinq_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("the output for a config without pairs changed (diff the golden file against QINQ_GOLDEN_OUT=...)")
	}
}

// Pairs sort by outer tag, then inner, the way the printer and SortedVIDs
// order them; the raw number would put them all after the plain units.
func TestLogicalIfCompareOrdersPairsByOuterTag(t *testing.T) {
	lifs := []LogicalIf{
		{"b", 1}, {"a", wire.Stacked(200, 10)}, {"a", 101}, {"a", wire.Stacked(100, 30)},
		{"a", 100}, {"a", wire.Stacked(100, 20)},
	}
	slices.SortFunc(lifs, LogicalIf.Compare)
	var got []string
	for _, l := range lifs {
		got = append(got, l.Name())
	}
	if want := "a.100 a.100.20 a.100.30 a.101 a.200.10 b.1"; strings.Join(got, " ") != want {
		t.Fatalf("order %s, want %s", strings.Join(got, " "), want)
	}
}

// A pair goes with its service-vlan's deactivation in the full tree as it does
// in Effective, and vlan 100 of the same number is not touched by it.
func TestUnitInactiveFollowsTheServiceVLAN(t *testing.T) {
	const body = "vlan 100 { address 198.51.100.1/24; } %sservice-vlan 100 { vlan 20 { address 192.0.2.1/24; } %svlan 30 { address 192.0.3.1/24; } }"
	pair20, pair30 := wire.Stacked(100, 20), wire.Stacked(100, 30)
	for _, c := range []struct {
		name, text    string
		out, p20, p30 bool
	}{
		{"all active", fmt.Sprintf(body, "", ""), false, false, false},
		{"service-vlan inactive", fmt.Sprintf(body, "inactive: ", ""), false, true, true},
		{"one pair inactive", fmt.Sprintf(body, "", "inactive: "), false, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := mustParse(t, "interfaces { wan0 { driver afpacket; "+c.text+" } } routing { table main { } }")
			ifc := cfg.Interfaces["wan0"]
			if got := ifc.UnitInactive(100); got != c.out {
				t.Errorf("vlan 100: %v, want %v", got, c.out)
			}
			if got := ifc.UnitInactive(pair20); got != c.p20 {
				t.Errorf("100.20: %v, want %v", got, c.p20)
			}
			if got := ifc.UnitInactive(pair30); got != c.p30 {
				t.Errorf("100.30: %v, want %v", got, c.p30)
			}
			eff := cfg.Effective().Interfaces["wan0"]
			for _, v := range []wire.VLAN{100, pair20, pair30} {
				if _, there := eff.VLANs[v]; there == ifc.UnitInactive(v) {
					t.Errorf("%s: Effective has it = %v, UnitInactive = %v", v, there, ifc.UnitInactive(v))
				}
			}
		})
	}
}

// A reference is a port, a unit, or a pair; "+5" and "-0" are numbers to Atoi
// and not unit numbers.
func TestResolveIfRefIsStrict(t *testing.T) {
	cfg := mustParse(t, "interfaces { eth0 { driver afpacket; vlan 5 { address 192.0.2.1/24; } service-vlan 100 { vlan 20 { address 192.0.3.1/24; } } } } routing { table main { } }")
	for ref, want := range map[string]struct {
		lif LogicalIf
		sub bool
	}{
		"eth0":        {LogicalIf{Device: "eth0"}, false},
		"eth0.5":      {LogicalIf{Device: "eth0", VLAN: 5}, true},
		"eth0.100.20": {LogicalIf{Device: "eth0", VLAN: wire.Stacked(100, 20)}, true},
		"eth0.+5":     {LogicalIf{Device: "eth0.+5"}, false},
		"eth0.-0":     {LogicalIf{Device: "eth0.-0"}, false},
		"eth0.5x":     {LogicalIf{Device: "eth0.5x"}, false},
		"eth0.70000":  {LogicalIf{Device: "eth0.70000"}, false},
		// a pair is two canonical numbers, as ParseVLAN reads it: these are
		// unit 20 or 5 of a port that is not there, and the caller says so
		"eth0.0100.20": {LogicalIf{Device: "eth0.0100", VLAN: 20}, true},
		"eth0.100.020": {LogicalIf{Device: "eth0.100", VLAN: 20}, true},
	} {
		if lif, sub := ResolveIfRef(cfg, ref); lif != want.lif || sub != want.sub {
			t.Errorf("%q: %+v %v, want %+v %v", ref, lif, sub, want.lif, want.sub)
		}
	}
}

// The readers that take the full tree (the engine hands the runner the
// effective one) see a pair under a deactivated service-vlan as gone: the
// leader a follower takes its state from, the subnet a following virtual
// router brings, and the bridge-domain links of a unit.
func TestFullTreeReadersSkipAPairUnderAnInactiveServiceVLAN(t *testing.T) {
	const leaderOnPair = `interfaces {
    wan0 { driver afpacket; %sservice-vlan 100 { vlan 20 { address 10.100.1.2/24; vrrp 11 { address 10.100.1.1; } } } }
    eth1 { driver afpacket; address 10.255.0.2/24; vrrp 20 { address 192.168.0.1/24; follow wan0.100.20 vrrp 11; } }
}
routing { table main { } }`
	const followerOnPair = `interfaces {
    eth1 { driver afpacket; address 10.255.0.2/24; vrrp 10 { address 10.255.0.1; } }
    wan0 { driver afpacket; %sservice-vlan 100 { vlan 20 { address 10.100.1.2/24; vrrp 20 { address 192.168.0.1/24; follow eth1 vrrp 10; } } } }
}
routing { table main { } }`
	for _, inactive := range []bool{false, true} {
		t.Run(fmt.Sprintf("outer inactive=%v", inactive), func(t *testing.T) {
			c := mustParse(t, fmt.Sprintf(leaderOnPair, ""))
			if inactive {
				c = mustParse(t, strings.Replace(fmt.Sprintf(leaderOnPair, ""), "service-vlan 100 {", "inactive: service-vlan 100 {", 1))
			}
			if g, _, _ := VRRPAt(c, "wan0.100.20", 11); (g == nil) != inactive {
				t.Errorf("VRRPAt(wan0.100.20): nil=%v, want %v", g == nil, inactive)
			}
			_, _, _, ok := c.Interfaces["eth1"].VRRP[20].Leader(c, false)
			if ok == inactive {
				t.Errorf("Leader ok=%v, want %v", ok, !inactive)
			}
			f := mustParse(t, fmt.Sprintf(followerOnPair, ""))
			if inactive {
				f = mustParse(t, strings.Replace(fmt.Sprintf(followerOnPair, ""), "service-vlan 100 {", "inactive: service-vlan 100 {", 1))
			}
			lif, err := resolveOnLink(f, netip.MustParseAddr("192.168.0.9"), "")
			if inactive && err == nil {
				t.Errorf("resolveOnLink found %s under a deactivated outer unit", lif.Name())
			}
			if !inactive && (err != nil || lif.Name() != "wan0.100.20") {
				t.Errorf("resolveOnLink = %v, %v, want wan0.100.20", lif.Name(), err)
			}
		})
	}
}

// 802.1ad takes frames tagged 0x88a8 and a vlan those tagged 0x8100: the same
// number on both is two interfaces. With protocol 802.1q they would be one,
// whichever of the two is added last, and either one deactivated lifts it.
func TestQinQCollisionRules(t *testing.T) {
	const msg = "vlan 300 and service-vlan 300 (protocol 802.1q) both take frames tagged 802.1Q 300"
	const base = "interfaces { wan0 { driver afpacket; vlan 300 { address 198.51.100.1/24; } service-vlan 300 { %svlan 10 { address 192.0.2.1/24; } } } } routing { table main { } }"
	for _, c := range []struct {
		name, protocol string
		mut            func(*Interface)
		refused        bool
	}{
		{"802.1ad beside a vlan", "", nil, false},
		{"802.1q beside a vlan", "protocol 802.1q;", nil, true},
		{"802.1q, vlan inactive", "protocol 802.1q;", func(i *Interface) { i.VLANs[300].Inactive = true }, false},
		{"802.1q, service-vlan inactive", "protocol 802.1q;", func(i *Interface) { i.ServiceVLANs[300].Inactive = true }, false},
		{"802.1q, port inactive", "protocol 802.1q;", func(i *Interface) { i.Inactive = true }, false},
		{"802.1q, another vlan", "protocol 802.1q;", func(i *Interface) { i.VLANs[301] = i.VLANs[300]; delete(i.VLANs, 300) }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := mustParse(t, fmt.Sprintf(base, c.protocol))
			if c.mut != nil {
				c.mut(cfg.Interfaces["wan0"])
			}
			commit, boot := boothAndCommit(t, cfg)
			for where, got := range map[string]string{"commit": commit, "boot": boot} {
				if has := strings.Contains(got, msg); has != c.refused {
					t.Errorf("%s: refused=%v, want %v: %q", where, has, c.refused, got)
				}
			}
		})
	}
	// adding one to the other through `set`, in both orders
	for _, order := range [][2]string{
		{"set interfaces wan0 vlan 300 address 198.51.100.1/24", "set interfaces wan0 service-vlan 300 protocol 802.1q"},
		{"set interfaces wan0 service-vlan 300 protocol 802.1q", "set interfaces wan0 vlan 300 address 198.51.100.1/24"},
	} {
		cfg := mustParse(t, "interfaces { wan0 { driver afpacket; service-vlan 300 { vlan 10 { address 192.0.2.1/24; } } } } routing { table main { } }")
		if order[0][len("set interfaces wan0 "):][:4] == "vlan" {
			cfg = mustParse(t, "interfaces { wan0 { driver afpacket; } } routing { table main { } }")
			ApplySet(cfg, "set interfaces wan0 service-vlan 300 vlan 10 address 192.0.2.1/24")
		}
		for _, line := range order {
			if err := ApplySet(cfg, line); err != nil {
				t.Fatal(err)
			}
		}
		if commit, _ := boothAndCommit(t, cfg); !strings.Contains(commit, msg) {
			t.Errorf("%v: not refused: %q", order, commit)
		}
	}
}

// The warning about outputs that permit established connections only names a
// pair as the operator wrote it, and does not read one under a service-vlan
// that is deactivated.
func TestFilterWarningNamesAPair(t *testing.T) {
	const cfg = `
acl { filter est { term e { state established; action permit; } default-action deny; } filter both { term e { state [ new established ]; action permit; } default-action deny; } }
interfaces {
    eth1 { driver afpacket; address 192.0.2.1/24; ingress-acl both; }
    eth2 { driver afpacket; %sservice-vlan 100 { vlan 20 { address 198.51.100.1/24; egress-acl est; } } }
}
routing { table main { } }`
	c := mustParse(t, fmt.Sprintf(cfg, ""))
	want := "outputs that permit established connections only: eth2 vlan 100.20 (egress-acl est): " +
		"expected for a return-only interface; a connection meant to open through it " +
		"needs an output term that permits `state new`"
	if got := EstablishedOnlyNote(c); got != want {
		t.Fatalf("%q, want %q", got, want)
	}
	c = mustParse(t, fmt.Sprintf(cfg, "inactive: "))
	if got := EstablishedOnlyNote(c); got != "" {
		t.Fatalf("a deactivated service-vlan is read: %q", got)
	}
}

// A service-vlan with no pair in it is refused where a pair would be: the
// container is what the driver, the bond member and the device kind are held
// against, so the refusal does not wait for the first pair.
func TestQinQEmptyContainerRefusals(t *testing.T) {
	const sv = "service-vlan 100 { } "
	const wg = `wireguard { private-key "EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA="; listen-address 192.0.2.1; listen-port 51820; }`
	for _, c := range []struct{ name, ifaces, want string }{
		{"vhostuser", "vh0 { driver vhostuser; mac 02:00:00:00:00:01; vhost-user { socket /tmp/s; } " + sv + "}",
			"interface vh0 service-vlan 100: a service-vlan needs driver afpacket or afxdp (or a bond of such members), not vhostuser"},
		{"bond with a vhostuser member", "e0 { driver afpacket; } e1 { driver vhostuser; mac 02:00:00:00:00:02; vhost-user { socket /tmp/s; } } bond0 { bond { member e0; member e1; } " + sv + "}",
			"interface bond0 service-vlan 100: a service-vlan needs driver afpacket or afxdp (or a bond of such members), but member e1 is vhostuser"},
		{"loopback", "loop0 { loopback { peer loop1; } " + sv + "} loop1 { loopback { peer loop0; } }",
			"interface loop0: a loopback interface takes no driver, bridge, or subinterfaces"},
		{"tunnel", "e0 { driver afpacket; address 10.0.0.1/24; } gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; } " + sv + "}",
			"interface gre0: a tunnel interface takes no driver, bridge, or subinterfaces"},
		{"wireguard", "wg0 { driver wireguard; " + wg + " " + sv + "}",
			"takes no bridge, subinterfaces, mac, or queues"},
		{"tailscale", "ts0 { driver tailscale; tailscale { hostname gw; auth-key-file /etc/teraplane/ts0.authkey; } " + sv + "}",
			"interface ts0: a tailscale interface takes no bridge, subinterfaces, mac, or queues"},
		{"bond member", "e0 { driver afpacket; " + sv + "} bond0 { bond { member e0; } }",
			"interface bond0: bond member \"e0\" must not carry its own address, mac, mtu, tcp-mss, table, bridge, nat, acl, or subinterfaces"},
		{"bridged bond", "e0 { driver afpacket; } bond0 { bond { member e0; } bridge-domain bd1; " + sv + "}",
			"interface bond0: a bridged bond takes no subinterfaces"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := Parse("t", "interfaces { "+c.ifaces+" } routing { table main { } } bridge-domains { bd1 { } }")
			if err != nil {
				t.Fatalf("fixture does not parse: %v", err)
			}
			commit, boot := boothAndCommit(t, cfg)
			for where, got := range map[string]string{"commit": commit, "boot": boot} {
				if !strings.Contains(got, c.want) {
					t.Errorf("%s: problems\n%s\nwant one containing %q", where, got, c.want)
				}
			}
		})
	}
	// and an empty container on a port that reads two tags is still fine
	ok := mustParse(t, "interfaces { wan0 { driver afpacket; "+sv+"} } routing { table main { } }")
	if commit, boot := boothAndCommit(t, ok); commit != "" || boot != "" {
		t.Errorf("an empty service-vlan on afpacket was refused: %q %q", commit, boot)
	}
}
