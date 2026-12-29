package config

import (
	"strings"
	"testing"
)

// The first pair on an afxdp port reopens its ports: the card's S-tag offloads
// are decided when the port is opened, and a pair on a port that was opened
// without that is a frame the card has already changed. Only the first, and
// only where the driver is afxdp.
func TestFirstPairRestartsAFXDP(t *testing.T) {
	const why = "first service-vlan pair on an afxdp port"
	pair := "service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }"
	more := "service-vlan 100 { vlan 20 { address 192.0.2.1/24; } vlan 30 { address 192.0.3.1/24; } }"
	port := func(driver, units string) string {
		return "interfaces { wan0 { driver " + driver + "; " + units + " } }\nrouting { table main { } }"
	}
	bond := func(m0, m1, units string) string {
		return "interfaces { m0 { driver " + m0 + "; } m1 { driver " + m1 + "; } bond0 { bond { member m0; member m1; } " + units + " } }\nrouting { table main { } }"
	}
	loose := "interfaces { m0 { driver afxdp; } m1 { driver afxdp; } bond0 { bond { member m0; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } } } }\nrouting { table main { } }"
	joined := "interfaces { m0 { driver afxdp; } m1 { driver afxdp; } bond0 { bond { member m0; member m1; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } } } }\nrouting { table main { } }"
	restart := func(from, to string) (bool, string) {
		for _, ch := range Diff(mustParse(t, from).Effective(), mustParse(t, to).Effective()) {
			if ch.PortRestart {
				return true, ch.RestartWhy
			}
		}
		return false, ""
	}
	for _, c := range []struct {
		name     string
		from, to string
		want     bool
	}{
		{"pair on a bare afxdp port", port("afxdp", ""), port("afxdp", pair), true},
		{"pair on an afxdp port that has a plain vlan", port("afxdp", "vlan 5 { address 10.5.0.1/24; }"), port("afxdp", "vlan 5 { address 10.5.0.1/24; } "+pair), true},
		{"second pair", port("afxdp", pair), port("afxdp", more), false},
		{"last pair removed", port("afxdp", pair), port("afxdp", ""), false},
		{"pair on afpacket", port("afpacket", ""), port("afpacket", pair), false},
		{"pair on a bond of afxdp members", bond("afxdp", "afxdp", ""), bond("afxdp", "afxdp", pair), true},
		{"pair on a bond of afpacket members", bond("afpacket", "afpacket", ""), bond("afpacket", "afpacket", pair), false},
		{"pair on a mixed bond", bond("afxdp", "afpacket", ""), bond("afxdp", "afpacket", pair), true},
		{"second pair on a bond", bond("afxdp", "afxdp", pair), bond("afxdp", "afxdp", more), false},
		{"an afxdp port joins a bond that has pairs", loose, joined, true},
		{"an afxdp port leaves a bond that has pairs", joined, loose, false},
		{"first plain vlan on a bond keeps what main does", bond("afxdp", "afxdp", ""), bond("afxdp", "afxdp", "vlan 5 { address 10.5.0.1/24; }"), false},
	} {
		got, w := restart(c.from, c.to)
		if got != c.want {
			t.Errorf("%s: restart = %v, want %v", c.name, got, c.want)
		}
		if got && c.want && !strings.Contains(w, why) {
			t.Errorf("%s: reason %q, want it to say %q", c.name, w, why)
		}
	}
}

// PortHasStacked: a pair on the port, or on a bond it is a member of.
func TestPortHasStacked(t *testing.T) {
	cfg := mustParse(t, `interfaces { m0 { driver afxdp; } m1 { driver afxdp; } m2 { driver afxdp; }
  bond0 { bond { member m0; member m1; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } } }
  w { driver afpacket; vlan 5 { address 10.5.0.1/24; } } }
routing { table main { } }`)
	for dev, want := range map[string]bool{"m0": true, "m1": true, "m2": false, "bond0": true, "w": false, "nope": false} {
		if got := cfg.PortHasStacked(dev); got != want {
			t.Errorf("PortHasStacked(%q) = %v, want %v", dev, got, want)
		}
	}
}
