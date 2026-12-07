package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// The `system flows` block parses, validates, and round-trips through the
// canonical printer — the convention every config feature is held to.
func TestFlowsConfigRoundTrip(t *testing.T) {
	src := `system {
    flows {
        enable;
        max-flows 500000;
        tcp-established 1200;
        udp 120;
    }
}
interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; }
}
routing {
    table main {
    }
}
`
	c, err := Parse("test.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	f := c.System.Flows
	if f == nil || !f.Enable {
		t.Fatal("flows block not bound")
	}
	if f.MaxFlows != 500000 || f.TCPEstablished != 1200 || f.UDP != 120 {
		t.Fatalf("bound %+v", f)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	out := Print(c)
	c2, err := Parse("reprint.conf", out)
	if err != nil {
		t.Fatalf("reparse printed config: %v\n%s", err, out)
	}
	g := c2.System.Flows
	if g == nil || *g != *f {
		t.Fatalf("round trip changed the block:\n%+v\n%+v\n%s", f, g, out)
	}
}

func TestFlowsConfigRejectsBadValues(t *testing.T) {
	cases := map[string]string{
		"absurd capacity": `system { flows { enable; max-flows 999999999; } }`,
		"absurd timeout":  `system { flows { enable; udp 999999; } }`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := Parse("t.conf", body+"\nrouting { table main { } }\n")
			if err != nil {
				return // rejected at parse: also fine
			}
			if err := Validate(c); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestFlowsUnknownStatementRejected(t *testing.T) {
	_, err := Parse("t.conf", "system { flows { enable; nonsense 5; } }\n")
	if err == nil {
		t.Fatal("unknown flows statement accepted")
	}
}

// The `state` term qualifier (docs/DESIGN-DPI.md M2) parses, validates, and
// round-trips — including the single-value and list forms.
func TestACLStateRoundTrip(t *testing.T) {
	src := `acl {
    filter fw {
        term allow-web-out {
            protocol tcp;
            destination-port 443;
            state new;
            action permit;
        }
        term allow-return {
            state established;
            action permit;
        }
        term drop-stray {
            state [ invalid new ];
            action deny;
        }
        default-action deny;
    }
}
interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ fw ]; }
}
routing {
    table main {
    }
}
`
	c, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	terms := c.ACL["fw"].Terms
	if len(terms) != 3 {
		t.Fatalf("%d terms", len(terms))
	}
	if got := terms[0].State; len(got) != 1 || got[0] != "new" {
		t.Fatalf("term 0 state = %v", got)
	}
	if got := terms[2].State; len(got) != 2 || got[0] != "invalid" || got[1] != "new" {
		t.Fatalf("term 2 state = %v", got)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	out := Print(c)
	c2, err := Parse("reprint.conf", out)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, out)
	}
	for i, want := range terms {
		got := c2.ACL["fw"].Terms[i]
		if len(got.State) != len(want.State) {
			t.Fatalf("term %d state changed: %v -> %v\n%s", i, want.State, got.State, out)
		}
		for j := range want.State {
			if got.State[j] != want.State[j] {
				t.Fatalf("term %d state changed: %v -> %v", i, want.State, got.State)
			}
		}
	}
}

func TestACLStateRejectsUnknownValue(t *testing.T) {
	if _, err := Parse("t.conf", `acl { filter f { term t { state bogus; action permit; } } }`+
		"\nrouting { table main { } }\n"); err == nil {
		t.Fatal("unknown state value accepted")
	}
}

// A stateful rule must bring the flow table up on its own: requiring a
// separate `system flows` switch would mean a correct-looking rule that
// silently matches nothing.
func TestACLStateImpliesFlowTracking(t *testing.T) {
	c, err := Parse("t.conf", `acl {
    filter fw {
        term allow-return { state established; action permit; }
        default-action deny;
    }
}
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ fw ]; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	if c.System.Flows != nil {
		t.Fatal("test config should not declare system flows")
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	// The runner and the differ both decide this through FlowTableNeeded; this
	// asserts the information they read is in the model.
	found := false
	for _, f := range c.ACL {
		for _, term := range f.Terms {
			if len(term.State) > 0 {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("state term not visible in the model")
	}
}

// Every stateful-firewall snippet published in the user guide must parse and
// validate — the docs_syntax_check_test.go convention: a doc example that does
// not is worse than no example.
func TestPublishedStatefulExamplesParse(t *testing.T) {
	// The app-policy example needs `system dpi enable`, whose validation asks
	// whether the BINARY carries a classifier — irrelevant to whether the
	// published snippet is well-formed, which is what this test pins.
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return true }
	defer func() { ClassifierAvailable = orig }()
	cases := map[string]string{
		"stateful pair": `acl {
    filter lan-out {
        term allow-http-out { protocol tcp; destination-port 80;  state new; action permit; }
        term allow-tls-out  { protocol tcp; destination-port 443; state new; action permit; }
        term allow-dns-out  { protocol udp; destination-port 53;  state new; action permit; }
        term keep          { state established; action permit; }
        default-action deny;
    }
    filter wan-in {
        term drop-stray { protocol tcp; state invalid; action deny; }
        term returns    { state established; action permit; }
        default-action deny;
    }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24;   ingress-acl [ lan-out ]; }
    wan0 { driver afxdp; address 203.0.113.1/30; ingress-acl [ wan-in ]; }
}
routing { table main { } }
`,
		// The USER-GUIDE "Exporting flow records" snippet, verbatim.
		"flow export block": `system {
    flows {
        enable;
        export {
            collector 198.51.100.9;
            port 4739;
            queue-depth 8192;
            observation-domain 1;
        }
    }
}
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`,
		"flows block": `system {
    flows {
        enable;
        max-flows 2m;
        tcp-established 600;
        udp 300;
        icmp 60;
    }
}
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`,
		"app policy": `system { dpi { enable; } }
acl {
    filter lan-out {
        term hard-block     { protocol tcp; destination-port 4444; action deny; }
        term block-torrent  { application bittorrent; action deny; }
        term allow-work-web { protocol tcp; destination-port [ 80 443 ]; application [ github slack office365 ]; action permit; }
        term throttle-video { application youtube; action rate-limit 50m; }
        term keep           { state established; action permit; }
        default-action deny;
    }
}
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ lan-out ]; } }
routing { table main { } }
`,
		"dual stack app policy": `system { dpi { enable; } flows { enable; } }
acl {
    filter lan-out {
        term allow-web { protocol tcp; destination-port [ 80 443 ]; state new; action permit; }
        term keep      { state established; action permit; }
        default-action deny;
    }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; address 2001:db8:1::1/64; ingress-acl [ lan-out ]; }
}
routing { table main { } }
`,
		"dpi sizing": `system {
    flows { enable; }
    dpi {
        enable;
        max-classifying 65536;
        packet-budget 32;
        classify-timeout 3;
    }
}
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`,
		"state list": `acl { filter f { term t { state [ new established ]; action permit; } default-action deny; } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
routing { table main { } }
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := Parse(name+".conf", body)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if err := Validate(c); err != nil {
				t.Fatalf("validate: %v", err)
			}
		})
	}
}

// The `system dpi` block parses, validates and round-trips.
func TestDPIConfigRoundTrip(t *testing.T) {
	// Validation refuses `enable` on a build with no classifier, which is the
	// correct behaviour and inconvenient for a config test, so this exercises
	// the grammar with the availability hook satisfied.
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return true }
	defer func() { ClassifierAvailable = orig }()

	src := `system {
    flows {
        enable;
    }
    dpi {
        enable;
        max-classifying 65536;
        packet-budget 16;
        classify-timeout 5;
        protocols-file /etc/teraplane/protos.txt;
    }
}
interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; }
}
routing {
    table main {
    }
}
`
	c, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	d := c.System.DPI
	if d == nil || !d.Enable {
		t.Fatal("dpi block not bound")
	}
	if d.MaxClassifying != 65536 || d.PacketBudget != 16 || d.ClassifyTimeout != 5 {
		t.Fatalf("bound %+v", d)
	}
	if d.ProtocolsFile != "/etc/teraplane/protos.txt" {
		t.Fatalf("protocols-file = %q", d.ProtocolsFile)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	out := Print(c)
	c2, err := Parse("reprint.conf", out)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, out)
	}
	if *c2.System.DPI != *d {
		t.Fatalf("round trip changed the block:\n%+v\n%+v\n%s", d, c2.System.DPI, out)
	}
}

// Asking for classification on a binary that has none must fail at commit,
// not start a router that silently identifies nothing.
func TestDPIRequiresAClassifier(t *testing.T) {
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return false }
	defer func() { ClassifierAvailable = orig }()

	c, err := Parse("t.conf", `system { dpi { enable; } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	err = Validate(c)
	if err == nil {
		t.Fatal("dpi enable accepted on a build with no classifier")
	}
	if !strings.Contains(err.Error(), "NDPI=") {
		t.Fatalf("the error should name the build flag, got: %v", err)
	}
}

func TestDPIConfigRejectsBadValues(t *testing.T) {
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return true }
	defer func() { ClassifierAvailable = orig }()
	for name, body := range map[string]string{
		"budget too large": `system { dpi { enable; packet-budget 999; } }`,
		"absurd timeout":   `system { dpi { enable; classify-timeout 99999; } }`,
		"absurd capacity":  `system { dpi { enable; max-classifying 99999999; } }`,
	} {
		t.Run(name, func(t *testing.T) {
			c, err := Parse("t.conf", body+"\nrouting { table main { } }\n")
			if err != nil {
				return
			}
			if err := Validate(c); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// M4 grammar: application terms and port lists parse, validate, round-trip.
func TestApplicationAndPortListRoundTrip(t *testing.T) {
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return true }
	defer func() { ClassifierAvailable = orig }()

	src := `system {
    dpi {
        enable;
    }
}
acl {
    filter work {
        term block-torrent {
            application bittorrent;
            action deny;
        }
        term allow-work {
            application [ github slack office365 ];
            action permit;
        }
        term allow-work-web {
            protocol tcp;
            destination-port [ 80 443 ];
            application [ github slack ];
            action permit;
        }
        term throttle-video {
            application youtube;
            action rate-limit 50m;
        }
        term web-ports {
            protocol tcp;
            source-port [ 1024-65535 ];
            destination-port [ 80 443 8000-8099 ];
            action permit;
        }
        default-action deny;
    }
}
interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ work ]; }
}
routing {
    table main {
    }
}
`
	c, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	terms := c.ACL["work"].Terms
	if got := terms[0].Application; len(got) != 1 || got[0] != "bittorrent" {
		t.Fatalf("term 0 application = %v", got)
	}
	if got := terms[1].Application; len(got) != 3 || got[2] != "office365" {
		t.Fatalf("term 1 application = %v", got)
	}
	if got := terms[2].DstPorts; len(got) != 2 || got[0].Lo != 80 || got[1].Lo != 443 {
		t.Fatalf("term 2 dst ports = %v", got)
	}
	if terms[2].DstPort != nil {
		t.Fatal("a two-value list also bound the singular field")
	}
	if got := terms[4].DstPorts; len(got) != 3 || got[2].Lo != 8000 || got[2].Hi != 8099 {
		t.Fatalf("term 4 dst ports = %v", got)
	}
	if got := terms[4].SrcPorts; len(got) != 1 || got[0].Lo != 1024 || got[0].Hi != 65535 {
		// A single-entry LIST binds the singular field by design.
		if terms[4].SrcPort == nil || terms[4].SrcPort.Lo != 1024 {
			t.Fatalf("term 4 src ports: singular=%v list=%v", terms[4].SrcPort, got)
		}
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	out := Print(c)
	c2, err := Parse("reprint.conf", out)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, out)
	}
	if len(c2.ACL["work"].Terms) != len(terms) {
		t.Fatalf("term count changed on reprint\n%s", out)
	}
	for i := range terms {
		a, b := terms[i], c2.ACL["work"].Terms[i]
		if len(a.Application) != len(b.Application) || len(a.DstPorts) != len(b.DstPorts) {
			t.Fatalf("term %d changed on reprint: %+v vs %+v\n%s", i, a, b, out)
		}
	}
}

// Application terms without dpi enable fail validation with the fix named.
func TestApplicationRequiresDPI(t *testing.T) {
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return true }
	defer func() { ClassifierAvailable = orig }()
	c, err := Parse("t.conf", `acl { filter f { term t { application github; action permit; } } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	err = Validate(c)
	if err == nil {
		t.Fatal("application term accepted without system dpi")
	}
	if !strings.Contains(err.Error(), "system dpi") {
		t.Fatalf("error should name the missing block: %v", err)
	}
}

func TestPortListDuplicateStatementRejected(t *testing.T) {
	_, err := Parse("t.conf", `acl { filter f { term t {
    protocol tcp;
    destination-port 80;
    destination-port [ 443 8080 ];
    action permit;
} } }
routing { table main { } }
`)
	if err == nil {
		t.Fatal("duplicate destination-port accepted")
	}
}

// The `flows { export { ... } }` block (docs/DESIGN-DPI.md §8) parses,
// validates, and survives the canonical printer.
//
// Note the comparison: FlowsConfig now holds Export as a POINTER, so the
// struct equality the test above uses would compare addresses and pass on two
// different exporters. The blocks are compared by value here on purpose.
func TestFlowExportConfigRoundTrip(t *testing.T) {
	src := `system {
    flows {
        enable;
        udp 120;
        export {
            collector 198.51.100.9;
            port 4739;
            queue-depth 8192;
            observation-domain 77;
        }
    }
}
interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; }
}
routing {
    table main {
    }
}
`
	c, err := Parse("test.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	e := c.System.Flows.Export
	if e == nil {
		t.Fatal("export block not bound")
	}
	if len(e.Collectors) != 1 || e.Collectors[0].Address != "198.51.100.9" || e.Port != 4739 ||
		e.QueueDepth != 8192 || e.ObservationDomain != 77 {
		t.Fatalf("bound %+v", e)
	}
	if e.EffectivePort(e.Collectors[0]) != 4739 || e.Collectors[0].EffectiveFormat() != FlowFormatIPFIX {
		t.Fatalf("defaults: %+v", e)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	out := Print(c)
	if !strings.Contains(out, "export {") || !strings.Contains(out, "collector 198.51.100.9;") {
		t.Fatalf("the printer dropped the export block:\n%s", out)
	}
	c2, err := Parse("reprint.conf", out)
	if err != nil {
		t.Fatalf("reparse printed config: %v\n%s", err, out)
	}
	g := c2.System.Flows.Export
	if g == nil || !reflect.DeepEqual(g, e) {
		t.Fatalf("round trip changed the export block:\n%+v\n%+v\n%s", e, g, out)
	}
}

// The multi-collector form: per-collector port/format/source, an active
// timeout, an interface restriction; and `export` alone turns tracking on.
func TestFlowExportCollectorsRoundTrip(t *testing.T) {
	src := `system {
    flows {
        export {
            collector 198.51.100.9 {
                port 2055;
                format netflow-v9;
                source 10.0.0.1;
            }
            collector 2001:db8::9;
            active-timeout 30;
            interfaces [ eth0 eth1 ];
            template-interval 10;
        }
    }
}
interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; }
    eth1 { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main {
    }
}
`
	c, err := Parse("test.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	e := c.System.Flows.Export
	want := &FlowExportConfig{
		Collectors: []FlowCollector{
			{Address: "198.51.100.9", Port: 2055, Format: "netflow-v9", Source: "10.0.0.1"},
			{Address: "2001:db8::9"},
		},
		ActiveTimeout: 30, Interfaces: []string{"eth0", "eth1"}, TemplateInterval: 10,
	}
	if !reflect.DeepEqual(e, want) {
		t.Fatalf("bound %+v", e)
	}
	if !c.System.Flows.Tracking() {
		t.Fatal("an export block must turn tracking on: a collector that receives nothing is the failure this exists to avoid")
	}
	if e.EffectivePort(e.Collectors[0]) != 2055 || e.EffectivePort(e.Collectors[1]) != DefaultIPFIXPort {
		t.Fatalf("effective ports: %d %d", e.EffectivePort(e.Collectors[0]), e.EffectivePort(e.Collectors[1]))
	}
	if e.EffectiveActiveTimeout() != 30 || (&FlowExportConfig{}).EffectiveActiveTimeout() != DefaultActiveTimeout {
		t.Fatal("active-timeout default")
	}
	out := Print(c)
	c2, err := Parse("reprint.conf", out)
	if err != nil {
		t.Fatalf("reparse printed config: %v\n%s", err, out)
	}
	if g := c2.System.Flows.Export; !reflect.DeepEqual(g, e) {
		t.Fatalf("round trip changed the export block:\n%+v\n%+v\n%s", e, g, out)
	}
	// A v9 collector with no port lands on 2055, not IPFIX's 4739.
	c3, err := Parse("v9.conf", `system { flows { export { collector 198.51.100.9 { format netflow-v9; } } } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if e := c3.System.Flows.Export; e.EffectivePort(e.Collectors[0]) != DefaultNetFlow9Port {
		t.Fatalf("v9 default port: %d", e.EffectivePort(e.Collectors[0]))
	}
	// Setpath builds the same block.
	c4 := New()
	c4.Interfaces["eth0"] = &Interface{Driver: "afpacket"}
	for _, path := range [][]string{
		{"system", "flows", "export", "collector", "198.51.100.9", "port", "2055", "format", "netflow-v9", "source", "10.0.0.1"},
		{"system", "flows", "export", "collector", "2001:db8::9"},
		{"system", "flows", "export", "active-timeout", "30"},
		{"system", "flows", "export", "interfaces", "eth0", "eth1"},
	} {
		if err := applyPath(c4, path, opSet); err != nil {
			t.Fatalf("set %v: %v", path, err)
		}
	}
	got := c4.System.Flows.Export
	got.TemplateInterval = 10
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("setpath built %+v, want %+v", got, want)
	}
	if err := applyPath(c4, []string{"system", "flows", "export", "collector", "2001:db8::9"}, opDelete); err != nil {
		t.Fatal(err)
	}
	if len(got.Collectors) != 1 {
		t.Fatalf("delete collector left %+v", got.Collectors)
	}
	// Two collectors on one host: the port tells them apart. A set with a
	// port that nobody has adds one; without a port the address is
	// ambiguous, and delete takes the pair.
	for _, path := range [][]string{
		{"system", "flows", "export", "collector", "198.51.100.9", "port", "2056"},
		{"system", "flows", "export", "collector", "198.51.100.9", "port", "2056", "format", "ipfix"},
	} {
		if err := applyPath(c4, path, opSet); err != nil {
			t.Fatalf("set %v: %v", path, err)
		}
	}
	if len(got.Collectors) != 2 || got.Collectors[1].Port != 2056 || got.Collectors[1].Format != "ipfix" || got.Collectors[0].Port != 2055 {
		t.Fatalf("a second collector on the host: %+v", got.Collectors)
	}
	if err := applyPath(c4, []string{"system", "flows", "export", "collector", "198.51.100.9", "source", "10.0.0.2"}, opSet); err == nil {
		t.Fatal("two collectors at one address, no port: must be refused as ambiguous")
	}
	if err := applyPath(c4, []string{"system", "flows", "export", "collector", "198.51.100.9", "port", "2056"}, opDelete); err != nil {
		t.Fatal(err)
	}
	if len(got.Collectors) != 1 || got.Collectors[0].Port != 2055 {
		t.Fatalf("delete by pair removed the wrong one: %+v", got.Collectors)
	}
	if err := applyPath(c4, []string{"system", "flows", "export", "collector", "203.0.113.1"}, opDelete); err == nil {
		t.Fatal("deleting a collector that is not there must say so")
	}
}

// An export block that cannot work must be refused at commit, not discovered
// as a silent absence of records months later.
func TestFlowExportConfigRejectsBadValues(t *testing.T) {
	cases := map[string]string{
		"no collector":             `system { flows { enable; export { port 4739; } } }`,
		"collector is a name":      `system { flows { enable; export { collector collector.example.com; } } }`,
		"port out of range":        `system { flows { enable; export { collector 198.51.100.9; port 70000; } } }`,
		"absurd queue":             `system { flows { enable; export { collector 198.51.100.9; queue-depth 99999999; } } }`,
		"unknown statement":        `system { flows { enable; export { collector 198.51.100.9; nonsense 3; } } }`,
		"bad format":               `system { flows { export { collector 198.51.100.9 { format netflow-v5; } } } }`,
		"source in other family":   `system { flows { export { collector 198.51.100.9 { source 2001:db8::1; } } } }`,
		"active-timeout too small": `system { flows { export { collector 198.51.100.9; active-timeout 5; } } }`,
		"duplicate collector":      `system { flows { export { collector 198.51.100.9; collector 198.51.100.9; } } }`,
		"unknown interface":        `system { flows { export { collector 198.51.100.9; interfaces [ nope ]; } } }`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := Parse("t.conf", body+"\nrouting { table main { } }\n")
			if err != nil {
				return // rejected at parse: also fine
			}
			if err := Validate(c); err == nil {
				t.Fatalf("accepted %s", body)
			}
		})
	}
}

// A collector's identity is its address and port, in the form `show flows`
// prints, whatever the operator typed and whichever port was defaulted.
func TestFlowExportCollectorKey(t *testing.T) {
	e := &FlowExportConfig{}
	cases := []struct {
		col  FlowCollector
		want string
	}{
		{FlowCollector{Address: "198.51.100.9"}, "198.51.100.9:4739"},
		{FlowCollector{Address: "198.51.100.9", Format: FlowFormatNetFlow9}, "198.51.100.9:2055"},
		{FlowCollector{Address: "198.51.100.9", Port: 9995, Source: "198.51.100.1"}, "198.51.100.9:9995"},
		{FlowCollector{Address: "2001:DB8:0::9"}, "[2001:db8::9]:4739"},
	}
	for _, c := range cases {
		if got := e.CollectorKey(c.col); got != c.want {
			t.Errorf("%+v: key %q, want %q", c.col, got, c.want)
		}
	}
	if c, err := Parse("t.conf", `system { flows { export { collector 2001:db8::9; collector 2001:DB8::9 { port 4739; } } } }
routing { table main { } }
`); err != nil {
		t.Fatal(err)
	} else {
		var ve *ValidationError
		if err := Validate(c); !errors.As(err, &ve) || !strings.Contains(strings.Join(ve.Problems, "\n"), "collector [2001:db8::9]:4739 is listed twice") {
			t.Fatalf("two spellings of one collector: %v", err)
		}
	}
}

// A `system flows` edit restarts the ports only when the workers' view
// changes: the table's capacity, the export buffer appearing, disappearing
// or resizing, and classification. Collectors, timeouts and the interface
// list are live — an operator pointing export at a new collector must not
// drop every flow on the box to do it.
func TestDiffFlowsLiveVersusRestart(t *testing.T) {
	base := func(flows string) *Config {
		return mustParse(t, `system { flows { `+flows+` } }
interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; }
    eth1 { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
`)
	}
	one := func(old, new *Config) Change {
		t.Helper()
		var found []Change
		for _, c := range Diff(old, new) {
			if c.Kind == KindFlows {
				found = append(found, c)
			}
		}
		if len(found) != 1 {
			t.Fatalf("%d flows changes, want 1: %+v", len(found), found)
		}
		return found[0]
	}
	exp := `export { collector 198.51.100.9; }`
	for _, tc := range []struct {
		name     string
		old, new string
		restart  bool
	}{
		{"new collector", exp, `export { collector 198.51.100.10; }`, false},
		{"second collector", exp, `export { collector 198.51.100.9; collector 198.51.100.10 { format netflow-v9; } }`, false},
		{"active-timeout", exp, `export { collector 198.51.100.9; active-timeout 30; }`, false},
		{"interfaces", exp, `export { collector 198.51.100.9; interfaces [ eth0 ]; }`, false},
		{"template-interval", exp, `export { collector 198.51.100.9; template-interval 5; }`, false},
		{"idle timeout", `enable; udp 30;`, `enable; udp 60;`, false},
		{"queue-depth", exp, `export { collector 198.51.100.9; queue-depth 65536; }`, true},
		{"export added", `enable;`, `enable; ` + exp, true},
		{"export removed", `enable; ` + exp, `enable;`, true},
		{"max-flows", `enable;`, `enable; max-flows 2000000;`, true},
	} {
		c := one(base(tc.old), base(tc.new))
		if c.PortRestart != tc.restart {
			t.Errorf("%s: PortRestart=%v, want %v (%s)", tc.name, c.PortRestart, tc.restart, c.Path)
		}
	}
}
