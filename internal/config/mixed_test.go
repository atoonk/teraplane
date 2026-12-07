package config

import (
	"strings"
	"testing"
)

// TestMixedAFXDPVhostValidation: the PE shape, afxdp underlay + vhost VM, and
// what the queue planner makes of widening either side. A member narrower
// than the widest interface shares its transmit queues under the runner's
// lock, whichever driver it is; nothing here is refused.
func TestMixedAFXDPVhostValidation(t *testing.T) {
	for _, tc := range []struct{ name, ifaces, want string }{
		{"the PE shape: afxdp underlay + vhost VM",
			`    eno2 { driver afxdp; address 10.0.0.1/24; }
    vm0  { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } bridge-domain tenant; }`,
			""},
		{"afxdp trunk with a VLAN + vhost VM",
			`    eno2 { driver afxdp; vlan 2131 { address 10.1.0.1/30; } }
    vm0  { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } bridge-domain tenant; }`,
			""},
		{"multi-queue afxdp beside a one-queue VM: the VM's queue is shared",
			`    eno2 { driver afxdp; queues 4; address 10.0.0.1/24; }
    vm0  { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } bridge-domain tenant; }`,
			""},
		{"multi-queue vhost beside a one-queue underlay: the underlay's queue is shared",
			`    eno2 { driver afxdp; address 10.0.0.1/24; }
    vm0  { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } queues 4; bridge-domain tenant; }`,
			""},
		{"a third driver with per-worker transmit queues joins",
			`    eno2 { driver afxdp; address 10.0.0.1/24; }
    eno3 { driver afpacket; address 10.9.0.1/24; }
    vm0  { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } bridge-domain tenant; }`,
			""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", `system { hostname t; }
bridge-domains { tenant { } }
interfaces {
`+tc.ifaces+`
}
routing { table main { } }`)
			if err != nil {
				t.Fatal(err)
			}
			err = Validate(c.Effective())
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused a supported mixed shape: %v", err)
			case tc.want != "" && err == nil:
				t.Errorf("accepted a shape the planner cannot build (%s)", tc.want)
			case tc.want != "" && err != nil && !strings.Contains(err.Error(), tc.want):
				t.Errorf("refused for the wrong reason: %v", err)
			}
		})
	}
}
