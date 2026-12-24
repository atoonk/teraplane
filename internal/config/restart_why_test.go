package config

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// restartShape is one config in the matrix TestEveryPortRestartSaysWhy diffs
// pairwise. Each field is a fragment; the zero value is a plain two-port
// router.
type restartShape struct {
	name   string
	sys    string // inside system { }
	lan    string // extra statements on lan0
	wan    string // extra statements on wan0
	driver string // lan0 driver; "" = afpacket
	extra  string // extra top-level blocks
	third  bool   // a third port exists
}

func (s restartShape) text() string {
	drv := s.driver
	if drv == "" {
		drv = "afpacket"
	}
	var b strings.Builder
	b.WriteString("system { hostname t; " + s.sys + " }\ninterfaces {\n")
	if !strings.Contains(s.lan, "vlan ") {
		s.lan = "address 10.0.0.1/24; " + s.lan
	}
	b.WriteString("    lan0 { driver " + drv + "; " + s.lan + " }\n")
	b.WriteString("    wan0 { driver afpacket; address 203.0.113.1/30; " + s.wan + " }\n")
	if s.third {
		b.WriteString("    dmz0 { driver afpacket; address 192.0.2.1/24; }\n")
	}
	b.WriteString("}\nrouting { table main { } }\n" + s.extra + "\n")
	return b.String()
}

// TestEveryPortRestartSaysWhy: a change that reopens the ports names its
// reason, and a change that does not has none. The plan line is built from
// the reason, so a restart site that forgets it prints a bare
// "(port restart)" again: the U3 finding this closes. The matrix is diffed
// in both directions between every pair, so a reason is also required of
// combinations nobody wrote a case for.
func TestEveryPortRestartSaysWhy(t *testing.T) {
	shapes := restartShapes
	cfgs := make([]*Config, len(shapes))
	for i, s := range shapes {
		c, err := Parse("t", s.text())
		if err != nil {
			t.Fatalf("%s: %v\n%s", s.name, err, s.text())
		}
		cfgs[i] = c.Effective()
	}
	seen := map[string]int{}
	restarts, live := 0, 0
	for i := range cfgs {
		for j := range cfgs {
			if i == j {
				continue
			}
			for _, c := range Diff(cfgs[i], cfgs[j]) {
				switch {
				case c.PortRestart && c.RestartWhy == "":
					t.Errorf("%s -> %s: %s %s restarts the ports and does not say why",
						shapes[i].name, shapes[j].name, c.Kind, c.Path)
				case !c.PortRestart && c.RestartWhy != "":
					t.Errorf("%s -> %s: %s %s is live but carries the reason %q",
						shapes[i].name, shapes[j].name, c.Kind, c.Path, c.RestartWhy)
				}
				if c.PortRestart {
					restarts++
					seen[c.RestartWhy]++
				} else {
					live++
				}
			}
		}
	}
	// The matrix has to reach every restart site, or the check above passes
	// by not looking.
	for _, want := range []string{
		"new port", "port removed", "port driver changed",
		"first VLAN on an afxdp port",
		"classification turned on", "classification turned off",
		"flow table resized", "flow export turned on", "flow export turned off", "flow export queue resized",
		"classification settings changed",
		"DPDK environment settings",
	} {
		if seen[want] == 0 {
			t.Errorf("no pair in the matrix produced the reason %q", want)
		}
	}
	if restarts == 0 || live == 0 {
		t.Fatalf("matrix is one-sided: %d restarting changes, %d live", restarts, live)
	}
	if t.Failed() || testing.Verbose() {
		var names []string
		for w, n := range seen {
			names = append(names, fmt.Sprintf("%s x%d", w, n))
		}
		sort.Strings(names)
		t.Logf("%d restarting changes, %d live; reasons seen:\n  %s", restarts, live, strings.Join(names, "\n  "))
	}
}

// The first and the last filter of a direction are live, and so are the first
// term that matches on flow state, the first forwarding policy, flow tracking
// itself, the first NAT rule and the first load-balancer VIP of a family: the
// feature nodes are always in the graph and are switched onto their arcs with
// the program, and the flow table is built for the first config that needs it
// and handed to the running workers. Pinned by
// name against the same matrix, in both directions, so a restart creeping
// back into any of them fails here rather than as eight seconds of dark link
// on a 10GBASE-T port.
func TestFirstAndLastFilterAreLive(t *testing.T) {
	const fwd = `forwarding { group g { member a { next-hop 203.0.113.2; } } policy p { term t { forward g; } } }`
	shapes := map[string]restartShape{}
	for _, s := range restartShapes {
		shapes[s.name] = s
	}
	shapes["flows and forwarding policy"] = restartShape{sys: "flows { enable; }", lan: "forwarding-policy p;", extra: fwd}
	cfg := func(name string) *Config {
		s, ok := shapes[name]
		if !ok {
			t.Fatalf("no shape %q in the matrix", name)
		}
		return mustParse(t, s.text())
	}
	for _, pair := range [][2]string{
		{"plain", "ingress filter"},
		{"plain", "egress filter"},
		{"plain", "both filters"},
		{"ingress filter", "both filters"},
		{"egress filter", "both filters"},
		{"ingress filter", "egress filter"},
		{"flows", "flows and ingress filter"},
		{"flows", "flows and forwarding policy"},
		// The flow table comes up, or goes, under running ports.
		{"plain", "stateful filter"},
		{"ingress filter", "stateful filter"},
		{"plain", "forwarding policy"},
		{"ingress filter", "forwarding policy"},
		{"plain", "flows"},
		{"plain", "flow timeouts only"},
		{"ingress filter", "flows and ingress filter"},
		{"plain", "flows and forwarding policy"},
		{"stateful filter", "flows and forwarding policy"},
		// nat44 and the balancer nodes go on the arc and come off it the
		// same way.
		{"plain", "nat"},
		{"ingress filter", "nat"},
		{"plain", "vip"},
		{"plain", "vip v6"},
		{"plain", "vip v4+v6"},
		{"vip", "vip v4+v6"},
		{"vip", "vip v6"},
		{"nat", "vip"},
		{"flows", "nat"},
	} {
		for _, dir := range [][2]string{{pair[0], pair[1]}, {pair[1], pair[0]}} {
			cs := Diff(cfg(dir[0]), cfg(dir[1]))
			if len(cs) == 0 {
				t.Errorf("%s -> %s: no change at all", dir[0], dir[1])
			}
			for _, c := range cs {
				if c.PortRestart {
					t.Errorf("%s -> %s: %s %s restarts the ports (%s)", dir[0], dir[1], c.Kind, c.Path, c.RestartWhy)
				}
			}
		}
	}
	// What a flow table still costs a restart for: a new size while it is in
	// use. Both ways, since either is a rebuild under the flows it holds.
	for _, tc := range []struct{ from, to, why string }{
		{"flows", "flows resized", "flow table resized"},
		{"flows resized", "flows", "flow table resized"},
		{"plain", "flows resized", ""}, // no table before: built at its size
		{"flows resized", "plain", ""}, // no table after
	} {
		why := ""
		for _, c := range Diff(cfg(tc.from), cfg(tc.to)) {
			if c.PortRestart {
				why = c.RestartWhy
			}
		}
		if why != tc.why {
			t.Errorf("%s -> %s: restart reason %q, want %q", tc.from, tc.to, why, tc.why)
		}
	}
}

// TestRenderPlanRestartNote: the plan line of a restarting change carries the
// reason from the diff and the cost the engine measured, and degrades to the
// old bare note when neither is known.
func TestRenderPlanRestartNote(t *testing.T) {
	line := func(c Change) string {
		t.Helper()
		plan := RenderPlan([]Change{c})
		for _, l := range strings.Split(plan, "\n") {
			if strings.Contains(l, c.Path) {
				return l
			}
		}
		t.Fatalf("no line for %s in:\n%s", c.Path, plan)
		return ""
	}
	base := Change{Kind: KindNAT, Verb: Add, Path: "nat", New: "1 rule"}
	if l := line(base); strings.Contains(l, "port restart") {
		t.Errorf("a live change mentions a restart: %q", l)
	}
	c := base
	c.PortRestart = true
	if l := line(c); !strings.HasSuffix(l, "(port restart)") {
		t.Errorf("no reason, no cost: %q", l)
	}
	c.RestartWhy = "new port"
	if l := line(c); !strings.HasSuffix(l, "(port restart: new port)") {
		t.Errorf("reason only: %q", l)
	}
	c.RestartCost = "all ports, 1200 flows, 40 NAT sessions"
	if l := line(c); !strings.HasSuffix(l, "(port restart: new port; all ports, 1200 flows, 40 NAT sessions)") {
		t.Errorf("reason and cost: %q", l)
	}
	c.RestartWhy = ""
	if l := line(c); !strings.HasSuffix(l, "(port restart: all ports, 1200 flows, 40 NAT sessions)") {
		t.Errorf("cost only: %q", l)
	}
	// A real diff: the reason reaches the rendered plan without the engine.
	old := mustParse(t, restartShape{}.text())
	new := mustParse(t, restartShape{third: true}.text())
	if plan := RenderPlan(Diff(old, new)); !strings.Contains(plan, "(port restart: new port)") {
		t.Errorf("plan of a new port:\n%s", plan)
	}
}

// restartShapes is the matrix: one config per graph-affecting feature, and a
// second or third variant where the diff tells first from later.
var restartShapes = func() []restartShape {
	const (
		filter  = `acl { filter f { term any { action permit; } } }`
		sfilter = `acl { filter f { term keep { state established; action permit; } default-action deny; } }`
		natB    = `nat { static-nat pin-5 { internal 10.0.0.5; external 198.51.100.5; } }`
		fwd     = `forwarding { group g { member a { next-hop 203.0.113.2; } } policy p { term t { forward g; } } }`
		vip4    = `loadbalancer { vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; } }`
		vip46   = `loadbalancer { vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; } vip w6 { address 2001:db8:ff::1; protocol tcp; port 80; } }`
		vip6    = `loadbalancer { vip w6 { address 2001:db8:ff::1; protocol tcp; port 80; } }`
	)
	return []restartShape{
		{name: "plain"},
		{name: "third port", third: true},
		{name: "mtu", lan: "mtu 9000;"},
		{name: "afxdp", driver: "afxdp"},
		{name: "afxdp vlan", driver: "afxdp", lan: "vlan 100 { address 10.0.0.1/24; }"},
		{name: "afxdp two vlans", driver: "afxdp", lan: "vlan 100 { address 10.0.0.1/24; } vlan 200 { address 10.0.2.1/24; }"},
		{name: "nat", lan: "nat inside;", wan: "nat outside;", extra: natB},
		{name: "ingress filter", lan: "ingress-acl [ f ];", extra: filter},
		{name: "egress filter", wan: "egress-acl [ f ];", extra: filter},
		{name: "both filters", lan: "ingress-acl [ f ];", wan: "egress-acl [ f ];", extra: filter},
		{name: "stateful filter", lan: "ingress-acl [ f ];", extra: sfilter},
		{name: "forwarding policy", lan: "forwarding-policy p;", extra: fwd},
		{name: "flows", sys: "flows { enable; }"},
		{name: "flows resized", sys: "flows { enable; max-flows 2000000; }"},
		{name: "flows export", sys: "flows { enable; export { collector 198.51.100.9; } }"},
		{name: "flows export queue", sys: "flows { enable; export { collector 198.51.100.9; queue-depth 65536; } }"},
		{name: "dpi", sys: "dpi { enable; }"},
		{name: "dpi tuned", sys: "dpi { enable; packet-budget 8; }"},
		{name: "flows and dpi", sys: "flows { enable; } dpi { enable; }"},
		{name: "flow timeouts only", sys: "flows { udp 30; }"},
		{name: "flows and ingress filter", sys: "flows { enable; }", lan: "ingress-acl [ f ];", extra: filter},
		{name: "dpdk env", sys: "dpdk { hugepages off; memory 256; }"},
		{name: "dpdk env 2", sys: "dpdk { hugepages off; memory 512; }"},
		{name: "vip", extra: vip4},
		{name: "vip v4+v6", extra: vip46},
		{name: "vip v6", extra: vip6},
	}
}()

// A changed port names the attributes that changed. The plan line's summary
// shows only some of them, so without the name a linux-cp edit read
// "driver=afpacket -> driver=afpacket (port restart)".
func TestPortAttrsWhyNamesTheAttribute(t *testing.T) {
	base := func() *Config {
		return &Config{Interfaces: map[string]*Interface{"eth0": {Driver: "afpacket"}}}
	}
	cases := []struct {
		name string
		edit func(*Interface)
		want string
	}{
		{"linux-cp added", func(i *Interface) { i.LinuxCP = &LinuxCPConfig{} }, "port linux-cp changed"},
		{"queues", func(i *Interface) { i.Queues = 4 }, "port queues changed"},
		{"driver and queues", func(i *Interface) { i.Driver = "afxdp"; i.Queues = 4 }, "port driver, queues changed"},
		{"cores", func(i *Interface) { i.Cores = []int{2, 3} }, "port cores changed"},
		{"mac", func(i *Interface) { i.Mac = "02:00:00:00:00:01" }, "port mac changed"},
		{"vlan linux-cp", func(i *Interface) {
			i.VLANs = map[wire.VLAN]*Subinterface{10: {LinuxCP: &LinuxCPConfig{}}}
		}, "port vlan linux-cp changed"},
	}
	for _, tc := range cases {
		a, b := base(), base()
		tc.edit(b.Interfaces["eth0"])
		var got []string
		for _, c := range Diff(a, b) {
			if c.Kind == KindPort {
				if !c.PortRestart {
					t.Errorf("%s: the port change is not a restart", tc.name)
				}
				got = append(got, c.RestartWhy)
			}
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: reasons %q, want [%q]", tc.name, got, tc.want)
		}
	}
}

// Every field PortAttrs carries has a name in portAttrsWhy. A field added to
// PortAttrs without one would fall back to "port attributes changed", which
// is the unhelpful line this replaced.
func TestPortAttrsWhyNamesEveryAttribute(t *testing.T) {
	typ := reflect.TypeOf(Interface{})
	carried := 0
	for f := 0; f < typ.NumField(); f++ {
		var a, b Interface
		fv := reflect.ValueOf(&b).Elem().Field(f)
		switch fv.Kind() {
		case reflect.String:
			fv.SetString("x")
		case reflect.Bool:
			fv.SetBool(true)
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			fv.SetInt(1)
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			fv.SetUint(1)
		case reflect.Pointer:
			fv.Set(reflect.New(fv.Type().Elem()))
		case reflect.Slice:
			fv.Set(reflect.MakeSlice(fv.Type(), 1, 1))
		case reflect.Map:
			if typ.Field(f).Name == "VLANs" {
				b.VLANs = map[wire.VLAN]*Subinterface{10: {LinuxCP: &LinuxCPConfig{}}}
			} else {
				fv.Set(reflect.MakeMap(fv.Type()))
			}
		default:
			continue
		}
		pa, pb := a.PortAttrs(), b.PortAttrs()
		if reflect.DeepEqual(pa, pb) {
			continue // not a port attribute
		}
		carried++
		if why := portAttrsWhy(pa, pb); why == "port attributes changed" {
			t.Errorf("Interface.%s is in PortAttrs and has no name in portAttrsWhy", typ.Field(f).Name)
		}
	}
	// 13 today: Driver, Queues, ZeroCopy, Generic, Cores, Memif, Vhost, DPDK,
	// Tailscale, Wireguard, Mac, LinuxCP, VLANs. Fewer means the probe above
	// stopped reaching them and the check passes by not looking.
	if carried < 13 {
		t.Fatalf("only %d port attributes were reached, want at least 13", carried)
	}
}
