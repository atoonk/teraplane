package config

import "testing"

// The flow table is built for the first config that needs one, at start or by
// a live commit, and handed to the workers in the same step as the program
// that reads it (runner execWithFlows). So a commit that makes it necessary
// for the first time is live, like the one that removes the last need.
//
// It used to be a port restart, because the table was built only when the
// runner started: applied live, a first `state` term on a default-deny filter
// saw every packet as untracked and dropped all of it. The runner test
// TestFirstStateTermTakesEffectLive holds that failure shut.
func TestFirstFlowTermIsLive(t *testing.T) {
	const ifs = `interfaces { r0 { driver afpacket; address 10.0.0.1/24; ingress-acl fw; } }
`
	stateless := ifs + `acl { filter fw { term all { action permit; } } }`
	stateful := ifs + `acl { filter fw { term keep { state established; action permit; } default-action deny; } }`
	stateful2 := ifs + `acl { filter fw { term keep { state established; action permit; } term new { state new; protocol tcp; action permit; } default-action deny; } }`
	app := `system { dpi { enable; } }
` + ifs + `acl { filter fw { term nodns { application dns; action deny; } default-action permit; } }`
	appBase := `system { dpi { enable; } }
` + stateless
	tracked := `system { flows { enable; } }
`
	cases := []struct {
		name     string
		old, new string
	}{
		{"the first state term", stateless, stateful},
		{"a second state term", stateful, stateful2},
		{"the last state term removed", stateful, stateless},
		{"a state term where flows are already tracked", tracked + stateless, tracked + stateful},
		{"a stateless edit", stateless, ifs + `acl { filter fw { term all { protocol tcp; action permit; } } }`},
		{"an application term where dpi is on", appBase, app},
	}
	for _, c := range cases {
		d := Diff(mustParse(t, c.old), mustParse(t, c.new))
		if len(d) != 1 || d[0].Kind != KindACL {
			t.Errorf("%s: %+v, want one acl change", c.name, d)
			continue
		}
		if d[0].PortRestart || d[0].RestartWhy != "" {
			t.Errorf("%s: PortRestart=%v (%q), want a live change", c.name, d[0].PortRestart, d[0].RestartWhy)
		}
	}
	for _, src := range []string{stateful, app, tracked + stateless, appBase} {
		if !mustParse(t, src).FlowTableNeeded() {
			t.Errorf("FlowTableNeeded is false for:\n%s", src)
		}
	}
	if mustParse(t, stateless).FlowTableNeeded() {
		t.Error("a stateless filter needs no flow table")
	}
}

// What a `system flows` edit costs. Tracking on and off is live, with the
// table built or taken away under running ports. The restarts that are left
// each have a reason of their own: a table in use cannot be resized under
// its flows, and the export buffer and the classifiers are attached once.
func TestFlowsDiffRestartVsLive(t *testing.T) {
	const ifs = `interfaces { r0 { driver afpacket; address 10.0.0.1/24; ingress-acl fw; } }
`
	const stateless = `acl { filter fw { term all { action permit; } } }`
	const stateful = `acl { filter fw { term keep { state established; action permit; } default-action deny; } }`
	cfg := func(sys, acl string) string {
		return "system { hostname t; " + sys + " }\n" + ifs + acl
	}
	cases := []struct {
		name     string
		old, new string
		why      string // "" = live
	}{
		{"tracking on", cfg("", stateless), cfg("flows { enable; }", stateless), ""},
		{"tracking off", cfg("flows { enable; }", stateless), cfg("", stateless), ""},
		{"tracking on with a capacity, no table before", cfg("", stateless), cfg("flows { enable; max-flows 200000; }", stateless), ""},
		{"tracking off, a capacity dropped with it", cfg("flows { enable; max-flows 200000; }", stateless), cfg("", stateless), ""},
		{"tracking on where a state term built the table", cfg("", stateful), cfg("flows { enable; }", stateful), ""},
		{"tracking off where a state term keeps the table", cfg("flows { enable; }", stateful), cfg("", stateful), ""},
		{"timeouts only, no table", cfg("", stateless), cfg("flows { udp 30; }", stateless), ""},
		{"timeouts only, tracked", cfg("flows { enable; }", stateless), cfg("flows { enable; udp 30; }", stateless), ""},
		{"a capacity nothing uses", cfg("flows { max-flows 200000; }", stateless), cfg("flows { max-flows 400000; }", stateless), ""},

		{"capacity of a tracked table", cfg("flows { enable; }", stateless), cfg("flows { enable; max-flows 200000; }", stateless), "flow table resized"},
		{"capacity of a table a state term built", cfg("", stateful), cfg("flows { max-flows 200000; }", stateful), "flow table resized"},
		{"tracking on with a capacity, over a state term's table", cfg("", stateful), cfg("flows { enable; max-flows 200000; }", stateful), "flow table resized"},
		{"export on", cfg("flows { enable; }", stateless), cfg("flows { enable; export { collector 198.51.100.9; } }", stateless), "flow export turned on"},
		{"export on from nothing", cfg("", stateless), cfg("flows { export { collector 198.51.100.9; } }", stateless), "flow export turned on"},
		{"export off", cfg("flows { enable; export { collector 198.51.100.9; } }", stateless), cfg("flows { enable; }", stateless), "flow export turned off"},
		{"classification on", cfg("flows { enable; }", stateless), cfg("flows { enable; } dpi { enable; }", stateless), "classification turned on"},
		{"classification off, tracking off", cfg("flows { enable; } dpi { enable; }", stateless), cfg("", stateless), "classification turned off"},
	}
	for _, c := range cases {
		d := Diff(mustParse(t, c.old), mustParse(t, c.new))
		if len(d) != 1 || d[0].Kind != KindFlows {
			t.Errorf("%s: %+v, want one flows change", c.name, d)
			continue
		}
		if d[0].RestartWhy != c.why || d[0].PortRestart != (c.why != "") {
			t.Errorf("%s: PortRestart=%v (%q), want reason %q", c.name, d[0].PortRestart, d[0].RestartWhy, c.why)
		}
	}
}
