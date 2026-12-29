package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// noQinQCorpus is a configuration with every kind of unit a port can have and
// no double-tagged one. It must not change when the code is touched.
const noQinQCorpus = `
system { hostname edge; }
interfaces {
    wan0 { driver afpacket; mtu 1600; tcp-mss 1452; address 203.0.113.1/30;
        vlan 10 { address 10.10.0.1/24; mtu 1500; tcp-mss mtu; }
        vlan 11 { address 10.11.0.1/24; mtu 1600;
            vrrp 11 { address 10.11.0.254; version 2; advertise-interval 3; }
        }
    }
    lan0 { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64; }
    up0 { driver afpacket; }
    up1 { driver afpacket; }
    bond0 { address 198.51.100.1/24;
        bond { member up0; member up1; min-links 2; lacp passive; }
        vlan 30 { address 10.30.0.1/24; }
    }
    irb { unit 0 { address 10.50.0.1/24; } }
}
routing {
    table main {
        route 0.0.0.0/0 { next-hop 203.0.113.2; }
    }
}
`

func noQinQSnapshot(t *testing.T) []byte {
	t.Helper()
	c, err := Parse("t", noQinQCorpus)
	if err != nil {
		t.Fatal(err)
	}
	mut, err := Parse("t", strings.NewReplacer("10.10.0.1/24", "10.10.0.9/24", "mtu 1600; address 10.11", "mtu 1550; address 10.11",
		"hostname edge", "hostname core", "vlan 30 {", "vlan 31 {").Replace(noQinQCorpus))
	if err != nil {
		t.Fatal(err)
	}
	var vErr string
	if err := Validate(c); err != nil {
		vErr = err.Error()
	}
	cj, _ := json.MarshalIndent(c, "", " ")
	fwd, _ := json.MarshalIndent(Diff(c, mut), "", " ")
	back, _ := json.MarshalIndent(Diff(mut, c), "", " ")
	pj, _ := json.Marshal(map[string]any{"validate": vErr, "print": Print(c), "pool": PoolBufSize(c)})
	return append(append(append(append(cj, fwd...), back...), pj...), '\n')
}
