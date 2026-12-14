package config

import (
	"strings"
	"testing"
)

// TestMacIgnoredOnNetdevDriverWarns: `mac` on a port backed by a kernel netdev
// is accepted but not applied, so the operator is told; on a driver that takes
// its address from config it is not.
func TestMacIgnoredOnNetdevDriverWarns(t *testing.T) {
	c, err := Parse("t", `
interfaces {
    eth1 { driver afpacket; mac 02:00:00:00:00:01; address 192.0.2.1/24; }
    eth2 { driver afxdp; address 198.51.100.1/24; }
    m0   { driver memif; mac 02:00:00:00:00:02; address 203.0.113.1/24; memif { socket /tmp/m0.sock; } }
    eth3 { driver afpacket; }
    bond0 { mac 02:00:00:00:00:03; bond { member eth3; } address 192.0.2.65/26; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	var hits []string
	for _, w := range Warnings(c) {
		if strings.Contains(w, "is ignored by driver") {
			hits = append(hits, w)
		}
	}
	if len(hits) != 1 || !strings.Contains(hits[0], "interface eth1:") || !strings.Contains(hits[0], "afpacket") {
		t.Fatalf("want one warning, for eth1 on afpacket; got %q", hits)
	}
}

// Two `lacp` statements in one bond are refused: the last one used to win
// without a word.
func TestBondLACPStatementGivenTwice(t *testing.T) {
	for _, body := range []string{
		"lacp active; lacp passive;",
		"lacp active; lacp-rate fast; lacp-rate slow;",
		"lacp active; lacp-system-priority 1; lacp-system-priority 2;",
	} {
		_, err := Parse("t", "interfaces { eth1 { driver afpacket; } bond0 { bond { member eth1; "+body+" } } }")
		if err == nil || !strings.Contains(err.Error(), "given twice") {
			t.Errorf("%s: got %v, want a refusal", body, err)
		}
	}
}
