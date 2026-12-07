package runner

import (
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// The flow table must come up for a stateful ACL rule whether or not the
// operator also wrote `system flows`, and must stay down when nothing needs
// it — an always-on table would cost every plain router the memory and the
// per-packet work for a feature it does not use.
func TestFlowShapeFollowsPolicy(t *testing.T) {
	cases := []struct {
		name string
		conf string
		want bool
	}{
		{"nothing configured", `
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`, false},
		{"stateless acl only", `
acl { filter f { term t { protocol tcp; destination-port 22; action deny; } default-action permit; } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
routing { table main { } }
`, false},
		{"state term implies tracking", `
acl { filter f { term t { state established; action permit; } default-action deny; } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
routing { table main { } }
`, true},
		{"application term implies tracking", `
system { dpi { enable; } }
acl { filter f { term t { application dns; action deny; } default-action permit; } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
routing { table main { } }
`, true},
		{"system flows alone", `
system { flows { enable; } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := config.Parse("t.conf", tc.conf)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := flowShapeOf(c).enabled; got != tc.want {
				t.Fatalf("flow tracking enabled = %v, want %v", got, tc.want)
			}
		})
	}
}

// Sizing changes rebuild the table (and drop its flows); everything else must
// reuse it, which is what keeps an unrelated commit from clearing state.
func TestFlowShapeStableAcrossUnrelatedChanges(t *testing.T) {
	base := `system { flows { enable; max-flows 100000; } }
acl { filter f { term t { state established; action permit; } default-action deny; } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
routing { table main { } }
`
	edited := `system { flows { enable; max-flows 100000; udp 120; } }
acl { filter f { term t { state established; action permit; }
                 term u { protocol tcp; destination-port 22; action deny; }
                 default-action deny; } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
routing { table main { } }
`
	resized := `system { flows { enable; max-flows 200000; } }
acl { filter f { term t { state established; action permit; } default-action deny; } }
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
routing { table main { } }
`
	parse := func(s string) *config.Config {
		c, err := config.Parse("t.conf", s)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b, cc := flowShapeOf(parse(base)), flowShapeOf(parse(edited)), flowShapeOf(parse(resized))
	if a != b {
		t.Fatalf("an added term / retuned timeout changed the table shape: %+v -> %+v", a, b)
	}
	if a == cc {
		t.Fatalf("max-flows change did not change the shape: %+v", a)
	}
}
