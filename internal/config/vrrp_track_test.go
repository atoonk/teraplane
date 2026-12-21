package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// trackConf is a router with a LAN side (eth0), an uplink (eth3), a bond and
// two interfaces whose link cannot be read.
func trackConf(group, extra string) string {
	return `system { hostname t; }
interfaces {
    eth0 { driver afpacket; address 192.0.2.2/24; vrrp 7 { address 192.0.2.1; ` + group + ` } ` + extra + ` }
    eth1 { driver afpacket; }
    eth2 { driver afpacket; }
    eth3 { driver afxdp; address 198.51.100.2/24; }
    bond0 { bond { member eth1; member eth2; } address 10.9.0.2/24; }
    mem0 { driver memif; mac 02:00:00:00:00:99; memif { socket /run/m.sock; id 0; role master; } address 10.8.0.2/24; }
    lo1 { loopback { peer lo2; } }
    lo2 { loopback { peer lo1; } }
}
routing { table main { } }`
}

func TestVRRPTrackParse(t *testing.T) {
	c := mustParse(t, trackConf(`priority 200; track eth3; track bond0 decrement 120;`, ``))
	if err := Validate(c); err != nil {
		t.Fatalf("does not validate: %v", err)
	}
	g := c.Interfaces["eth0"].VRRP[7]
	want := []VRRPTrack{{Interface: "eth3"}, {Interface: "bond0", Decrement: 120}}
	if !reflect.DeepEqual(g.Tracks, want) {
		t.Fatalf("tracks: got %+v, want %+v", g.Tracks, want)
	}
	// Printed in the configured order, after the knobs, and it reads back.
	text := Print(c)
	if printed := `        vrrp 7 {
            address 192.0.2.1;
            priority 200;
            track eth3;
            track bond0 decrement 120;
        }
`; !strings.Contains(text, printed) {
		t.Fatalf("want this inside:\n%s\ngot:\n%s", printed, text)
	}
	back, err := Parse("printed", text)
	if err != nil {
		t.Fatalf("the printed config does not parse: %v", err)
	}
	if !reflect.DeepEqual(back.Interfaces["eth0"].VRRP, c.Interfaces["eth0"].VRRP) || Print(back) != text {
		t.Fatalf("print and parse changed the group: %s", dump(back.Interfaces["eth0"].VRRP))
	}
	// JSON, the REST API's form.
	js, _ := json.Marshal(c)
	if !strings.Contains(string(js), `"track":[{"interface":"eth3"},{"interface":"bond0","decrement":120}]`) {
		t.Fatalf("JSON form: %s", js)
	}
	var fromJSON Config
	if err := json.Unmarshal(js, &fromJSON); err != nil || !reflect.DeepEqual(fromJSON.Interfaces["eth0"].VRRP, c.Interfaces["eth0"].VRRP) {
		t.Fatalf("JSON round trip (%v): %s", err, js)
	}
	// A group that tracks nothing prints no track and marshals none.
	plain := mustParse(t, trackConf(``, ``))
	if js, _ := json.Marshal(plain.Interfaces["eth0"].VRRP[7]); strings.Contains(Print(plain), "track") || strings.Contains(string(js), "track") {
		t.Fatalf("a group without tracks shows one: %s", js)
	}
	// On a VLAN, too.
	sub := mustParse(t, trackConf(``, `vlan 9 { address 203.0.113.2/24; vrrp 8 { address 203.0.113.1; track eth3 decrement 1; } }`))
	if err := Validate(sub); err != nil {
		t.Fatalf("a track on a VLAN's group: %v", err)
	}
	if got := sub.Interfaces["eth0"].VLANs[9].VRRP[8].Tracks; !reflect.DeepEqual(got, []VRRPTrack{{Interface: "eth3", Decrement: 1}}) {
		t.Fatalf("VLAN tracks: %+v", got)
	}
}

func TestVRRPTrackParseRefusals(t *testing.T) {
	for group, want := range map[string]string{
		`track;`:                              "expected track <interface>",
		`track eth3 eth1;`:                    "expected track <interface>",
		`track eth3 decrement;`:               "expected track <interface>",
		`track eth3 priority 5;`:              "expected track <interface>",
		`track eth3 decrement 5 6;`:           "expected track <interface>",
		`track eth3 decrement 0;`:             `bad vrrp track decrement "0" (1-254)`,
		`track eth3 decrement 255;`:           `bad vrrp track decrement "255" (1-254)`,
		`track eth3 decrement -4;`:            `bad vrrp track decrement "-4" (1-254)`,
		`track eth3 decrement lots;`:          `bad vrrp track decrement "lots" (1-254)`,
		`track eth3; track eth3;`:             "duplicate vrrp track eth3",
		`track eth3; track eth3 decrement 5;`: "duplicate vrrp track eth3",
		`track eth3 { decrement 5; }`:         `unknown vrrp block "track"`,
	} {
		_, err := Parse("t", trackConf(group, ``))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n   got %v\n  want an error with %q", group, err, want)
		}
	}
	// The two ends of the range.
	c := mustParse(t, trackConf(`track eth3 decrement 1; track bond0 decrement 254;`, ``))
	if got := c.Interfaces["eth0"].VRRP[7].Tracks; got[0].Decrement != 1 || got[1].Decrement != 254 {
		t.Errorf("decrement 1 and 254: %+v", got)
	}
}

func TestVRRPTrackValidate(t *testing.T) {
	for _, tc := range []struct{ group, extra, want string }{
		{`track eth3;`, ``, ""},
		{`track bond0;`, ``, ""},
		{`track eth3 decrement 254; track bond0;`, ``, ""},
		{`track eth0;`, ``, "interface eth0 vrrp 7 track eth0: that is the interface the virtual router is on"},
		{`track eth9;`, ``, "interface eth0 vrrp 7 track eth9: no such interface"},
		{`track eth0.9;`, `vlan 9 { address 203.0.113.2/24; }`, "interface eth0 vrrp 7 track eth0.9: no such interface"},
		{`track eth1;`, ``, "interface eth0 vrrp 7 track eth1: it is a member of bond bond0; track the bond"},
		{`track mem0;`, ``, ""}, // a memif is up while its peer is connected
		{`track lo1;`, ``, "interface eth0 vrrp 7 track lo1: that interface has no link state to follow"},
		// the group of a VLAN follows its parent's link already
		{``, `vlan 9 { address 203.0.113.2/24; vrrp 8 { address 203.0.113.1; track eth0; } }`,
			"interface eth0 vlan 9 vrrp 8 track eth0: that is the interface the virtual router is on"},
		{`address 192.0.2.9; track eth3;`, ``, ""},
	} {
		c, err := Parse("t", trackConf(tc.group, tc.extra))
		if err != nil {
			t.Errorf("%s %s\n   does not parse: %v", tc.group, tc.extra, err)
			continue
		}
		err = Validate(c)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s %s\n   refused: %v", tc.group, tc.extra, err)
		case tc.want != "" && !strings.Contains(problems(err), tc.want):
			t.Errorf("%s %s\n   got %v\n  want an error with %q", tc.group, tc.extra, problems(err), tc.want)
		}
	}
	// The address owner has nothing a tracked interface could change.
	owner := mustParse(t, strings.Replace(trackConf(`track eth3;`, ``), "vrrp 7 { address 192.0.2.1;", "vrrp 7 { address 192.0.2.2;", 1))
	if err := Validate(owner); !strings.Contains(problems(err), "interface eth0 vrrp 7: the address owner keeps its addresses and its priority of 255 whatever another interface does; remove `track`") {
		t.Errorf("a track on the address owner: %v", problems(err))
	}
	// A deactivated interface is not in the effective config: tracking it is
	// refused, and with a message that says so.
	off := mustParse(t, trackConf(`track eth3;`, ``))
	off.Interfaces["eth3"].Inactive = true
	for what, c := range map[string]*Config{"as written": off, "effective": off.Effective()} {
		if err := Validate(c); !strings.Contains(problems(err), "track eth3: no such interface, or it is deactivated") {
			t.Errorf("a track of a deactivated interface (%s): %v", what, problems(err))
		}
	}
	// A DPDK port on a kernel netdev has a link to read, and so has one on a
	// PCI device (its PMD) or on a virtual device over a kernel interface; a
	// virtual device with nothing under it has not.
	for dev, want := range map[string]string{
		"eth7":                           "",
		"0000:03:00.0":                   "",
		`"net_af_packet0,iface=vx-peer"`: "",
		"net_null0":                      "track eth3: that interface has no link state to follow",
	} {
		c := mustParse(t, strings.Replace(trackConf(`track eth3;`, ``),
			"eth3 { driver afxdp;", "eth3 { driver dpdk; dpdk { device "+dev+"; }", 1))
		err := Validate(c)
		if (want == "") != (err == nil) || (want != "" && !strings.Contains(problems(err), want)) {
			t.Errorf("track of a dpdk port on %s: got %v, want %q", dev, problems(err), want)
		}
	}
	// What only JSON can express.
	for want, edit := range map[string]func(g *VRRPGroup){
		"track eth3: decrement 255 out of range (1-254)": func(g *VRRPGroup) { g.Tracks = []VRRPTrack{{Interface: "eth3", Decrement: 255}} },
		"track eth3: decrement -1 out of range (1-254)":  func(g *VRRPGroup) { g.Tracks = []VRRPTrack{{Interface: "eth3", Decrement: -1}} },
		"track eth3: tracked twice":                      func(g *VRRPGroup) { g.Tracks = []VRRPTrack{{Interface: "eth3"}, {Interface: "eth3", Decrement: 5}} },
		"tracks more than 16 interfaces": func(g *VRRPGroup) {
			for i := 0; i <= VRRPMaxTracks; i++ {
				g.Tracks = append(g.Tracks, VRRPTrack{Interface: "eth3"})
			}
		},
	} {
		c := mustParse(t, trackConf(``, ``))
		edit(c.Interfaces["eth0"].VRRP[7])
		if err := Validate(c); !strings.Contains(problems(err), want) {
			t.Errorf("got %v, want an error with %q", problems(err), want)
		}
	}
}

// TestVRRPTrackDiff: a track is one live vrrp change, and so is whatever
// decides where the tracked interface's link is read.
func TestVRRPTrackDiff(t *testing.T) {
	base := mustParse(t, trackConf(`track eth3;`, ``))
	if d := Diff(base, mustParse(t, trackConf(`track eth3;`, ``))); len(d) != 0 {
		t.Fatalf("no change, yet: %+v", d)
	}
	for _, group := range []string{
		``,
		`track eth3 decrement 10;`,
		`track bond0;`,
		`track eth3; track bond0;`,
		`track eth3; track bond0 decrement 10;`,
	} {
		next := mustParse(t, trackConf(group, ``))
		if err := Validate(next); err != nil {
			t.Fatalf("%q does not validate: %v", group, err)
		}
		for dir, d := range map[string][]Change{"forward": Diff(base, next), "back": Diff(next, base)} {
			if len(d) != 1 || d[0].Kind != KindVRRP || d[0].Verb != Modify || d[0].PortRestart {
				t.Errorf("track eth3 -> %q (%s): want one live vrrp modify, got %+v", group, dir, d)
			}
		}
	}
	// The order of two tracks is a change as well: with two that are down,
	// the first is the one the router names.
	a := mustParse(t, trackConf(`track eth3; track bond0;`, ``))
	b := mustParse(t, trackConf(`track bond0; track eth3;`, ``))
	if d := Diff(a, b); len(d) != 1 || d[0].Kind != KindVRRP {
		t.Errorf("reordered tracks: %+v", d)
	}
	// The tracked interface moves to a driver whose link is read elsewhere:
	// the virtual routers have to hear of it.
	moved := mustParse(t, strings.Replace(trackConf(`track eth3;`, ``),
		"eth3 { driver afxdp;", "eth3 { driver dpdk; dpdk { device net_null0; }", 1))
	found := false
	for _, c := range Diff(base, moved) {
		found = found || c.Kind == KindVRRP
	}
	if !found {
		t.Errorf("the tracked interface lost its readable link and that is no vrrp change: %+v", Diff(base, moved))
	}
	// A change of the tracked interface that leaves its link where it was is
	// none.
	addr := mustParse(t, strings.Replace(trackConf(`track eth3;`, ``), "address 198.51.100.2/24;", "address 198.51.100.3/24;", 1))
	for _, c := range Diff(base, addr) {
		if c.Kind == KindVRRP {
			t.Errorf("an address on the tracked interface is a vrrp change: %+v", c)
		}
	}
}

func TestVRRPTrackClone(t *testing.T) {
	c := mustParse(t, trackConf(`track eth3; track bond0 decrement 9;`, ``))
	cl := c.Clone()
	if !reflect.DeepEqual(cl.Interfaces["eth0"], c.Interfaces["eth0"]) {
		t.Fatal("the clone differs")
	}
	before := Print(c)
	g := cl.Interfaces["eth0"].VRRP[7]
	g.Tracks[0].Interface = "bond0"
	g.Tracks[1].Decrement = 77
	g.Tracks = append(g.Tracks[:1], VRRPTrack{Interface: "eth9"})
	if Print(c) != before {
		t.Fatalf("editing the clone changed the original:\n%s", Print(c))
	}
	if cl := mustParse(t, trackConf(``, ``)).Clone(); cl.Interfaces["eth0"].VRRP[7].Tracks != nil {
		t.Fatal("the clone of a group with no tracks has a non-nil list")
	}
}

func TestVRRPTrackSetPath(t *testing.T) {
	cfg := mustParse(t, trackConf(``, ``))
	running := cfg.Clone()
	g := func() *VRRPGroup { return cfg.Interfaces["eth0"].VRRP[7] }
	tracks := func(want ...VRRPTrack) func() bool {
		return func() bool { return reflect.DeepEqual(g().Tracks, want) }
	}
	step := func(line string, ok func() bool) {
		t.Helper()
		if err := ApplySet(cfg, line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if !ok() {
			t.Fatalf("%s: left %s", line, dump(g()))
		}
	}
	step("set interfaces eth0 vrrp 7 track eth3", tracks(VRRPTrack{Interface: "eth3"}))
	step("set interfaces eth0 vrrp 7 track bond0 decrement 50", tracks(VRRPTrack{Interface: "eth3"}, VRRPTrack{Interface: "bond0", Decrement: 50}))
	// Set again: replaced where it is, not added twice.
	step("set interfaces eth0 vrrp 7 track eth3 decrement 20", tracks(VRRPTrack{Interface: "eth3", Decrement: 20}, VRRPTrack{Interface: "bond0", Decrement: 50}))
	step("set interfaces eth0 vrrp 7 track bond0", tracks(VRRPTrack{Interface: "eth3", Decrement: 20}, VRRPTrack{Interface: "bond0"}))
	if len(running.Interfaces["eth0"].VRRP[7].Tracks) != 0 {
		t.Fatal("an edit of the candidate reached the config it was cloned from")
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("the edited candidate does not validate: %v", err)
	}
	for _, bad := range []string{
		"set interfaces eth0 vrrp 7 track",
		"set interfaces eth0 vrrp 7 track eth3 decrement",
		"set interfaces eth0 vrrp 7 track eth3 decrement 0",
		"set interfaces eth0 vrrp 7 track eth3 decrement 255",
		"set interfaces eth0 vrrp 7 track eth3 down",
		"set interfaces eth0 vrrp 7 track eth3 decrement 5 6",
		"delete interfaces eth0 vrrp 7 track eth9",
		"delete interfaces eth0 vrrp 7 track eth3 decrement",
		"delete interfaces eth0 vrrp 7 track eth3 decrement 20",
		"deactivate interfaces eth0 vrrp 7 track eth3",
	} {
		snap := Print(cfg)
		if err := ApplySet(cfg, bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
		if Print(cfg) != snap {
			t.Errorf("the refused %q changed the config:\n%s", bad, Print(cfg))
		}
	}
	// A refused first statement of a new group leaves no group behind.
	if err := ApplySet(cfg, "set interfaces eth0 vrrp 9 track eth3 decrement 900"); err == nil || cfg.Interfaces["eth0"].VRRP[9] != nil {
		t.Errorf("a refused track made group 9 (%v)", err)
	}
	// A delete makes a list of its own: whoever holds the old one keeps it.
	held := g().Tracks
	step("delete interfaces eth0 vrrp 7 track eth3", tracks(VRRPTrack{Interface: "bond0"}))
	if !reflect.DeepEqual(held, []VRRPTrack{{Interface: "eth3", Decrement: 20}, {Interface: "bond0"}}) {
		t.Fatalf("the delete wrote into the list it replaced: %+v", held)
	}
	step("set interfaces eth0 vrrp 7 track eth3", tracks(VRRPTrack{Interface: "bond0"}, VRRPTrack{Interface: "eth3"}))
	step("delete interfaces eth0 vrrp 7 track", func() bool { return g().Tracks == nil && len(g().Addrs) == 1 })
	// Deleting what is not set is no error, as for the other knobs.
	step("delete interfaces eth0 vrrp 7 track", func() bool { return g().Tracks == nil })
	// On a VLAN.
	step("set interfaces eth0 vlan 9 address 203.0.113.2/24", func() bool { return true })
	step("set interfaces eth0 vlan 9 vrrp 8 address 203.0.113.1", func() bool { return true })
	step("set interfaces eth0 vlan 9 vrrp 8 track eth3 decrement 3", func() bool {
		return reflect.DeepEqual(cfg.Interfaces["eth0"].VLANs[9].VRRP[8].Tracks, []VRRPTrack{{Interface: "eth3", Decrement: 3}})
	})
	// The smallest decrement is a decrement, in print too.
	step("set interfaces eth0 vrrp 7 track eth3 decrement 1", tracks(VRRPTrack{Interface: "eth3", Decrement: 1}))
	if out := Print(cfg); !strings.Contains(out, "track eth3 decrement 1;\n") || !strings.Contains(out, "track eth3 decrement 3;\n") {
		t.Fatalf("printed:\n%s", out)
	}
	back, err := Parse("t", Print(cfg))
	if err != nil {
		t.Fatalf("the edited config does not read back: %v\n%s", err, Print(cfg))
	}
	if !reflect.DeepEqual(back.Interfaces["eth0"].VRRP[7].Tracks, g().Tracks) {
		t.Fatalf("read back as %+v", back.Interfaces["eth0"].VRRP[7].Tracks)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("the edited config does not validate: %v", err)
	}
}

// LinkAt is LinkOf, and the port itself for one whose link the dataplane
// reads: memif, vhost-user, dpdk on PCI or over a kernel interface.
func TestLinkAt(t *testing.T) {
	c := mustParse(t, trackConf(``, ``))
	c.Interfaces["vh0"] = &Interface{Driver: "vhostuser"}
	c.Interfaces["pci0"] = &Interface{Driver: "dpdk", DPDK: &DPDKConfig{Device: "0000:03:00.0"}}
	c.Interfaces["vdev0"] = &Interface{Driver: "dpdk", DPDK: &DPDKConfig{Device: "net_af_xdp0", DevArgs: "iface=eth9"}}
	c.Interfaces["null0"] = &Interface{Driver: "dpdk", DPDK: &DPDKConfig{Device: "net_null0"}}
	c.Interfaces["eth8"] = &Interface{Driver: "dpdk"}
	for name, want := range map[string]Link{
		"eth0":  {Netdev: "eth0"},
		"bond0": {Bond: "bond0"},
		"mem0":  {Port: "mem0"},
		"vh0":   {Port: "vh0"},
		"pci0":  {Port: "pci0"},
		"vdev0": {Port: "vdev0"},
		"eth8":  {Netdev: "eth8"},
		"null0": {},
		"lo1":   {},
		"nope":  {},
	} {
		if got := LinkAt(c, name); got != want {
			t.Errorf("LinkAt(%s) = %+v, want %+v", name, got, want)
		}
	}
}

func TestLinkOf(t *testing.T) {
	c := mustParse(t, trackConf(``, ``))
	for name, want := range map[string][2]string{
		"eth0":  {"", "eth0"},
		"eth3":  {"", "eth3"},
		"eth1":  {"", "eth1"},
		"bond0": {"bond0", ""},
		"mem0":  {"", ""},
		"lo1":   {"", ""},
		"nope":  {"", ""},
	} {
		if bond, netdev := LinkOf(c, name); bond != want[0] || netdev != want[1] {
			t.Errorf("LinkOf(%s) = %q, %q; want %q, %q", name, bond, netdev, want[0], want[1])
		}
	}
}
