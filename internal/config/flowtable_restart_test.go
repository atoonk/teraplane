package config

import "testing"

// The flow table is built when the runner starts. A commit that makes it
// necessary for the first time therefore has to restart the ports, and has to
// say so in the plan: applied live, a first `state` term on a default-deny
// filter saw every packet as untracked and dropped all of it.
func TestFirstFlowTermPlansAPortRestart(t *testing.T) {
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
		restart  bool
	}{
		{"the first state term", stateless, stateful, true},
		{"a second state term", stateful, stateful2, false},
		{"the last state term removed", stateful, stateless, false},
		{"a state term where flows are already tracked", tracked + stateless, tracked + stateful, false},
		{"a stateless edit", stateless, ifs + `acl { filter fw { term all { protocol tcp; action permit; } } }`, false},
		// classification on its own already makes the table necessary
		{"an application term where dpi is on", appBase, app, false},
	}
	for _, c := range cases {
		d := Diff(mustParse(t, c.old), mustParse(t, c.new))
		if len(d) != 1 || d[0].Kind != KindACL {
			t.Errorf("%s: %+v, want one acl change", c.name, d)
			continue
		}
		if d[0].PortRestart != c.restart {
			t.Errorf("%s: PortRestart=%v, want %v", c.name, d[0].PortRestart, c.restart)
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
