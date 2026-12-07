package rib

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// TestSyncSourceScales guards the RIB against the O(n^2) settle/resolve
// regression: syncing many static routes through one connected subnet must
// complete quickly (this hung indefinitely before resolve() became a
// longest-prefix probe) and every route must resolve active.
func TestSyncSourceScales(t *testing.T) {
	const n = 100000
	r := New()
	r.RegisterSource(SourceConnected, DistanceConnected)
	r.RegisterSource(SourceStatic, DistanceStatic)
	r.SyncConnected([]Entry{{Table: "main", Prefix: netip.MustParsePrefix("192.168.49.0/24"),
		Source: SourceConnected, If: config.LogicalIf{Device: "eno2"}}})
	nh := netip.MustParseAddr("192.168.49.4")
	ents := make([]Entry, n)
	for i := range ents {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		ents[i] = Entry{Table: "main", Prefix: p, Source: SourceStatic, NextHop: nh}
	}
	if _, err := r.SyncSource(SourceStatic, ents); err != nil {
		t.Fatal(err)
	}
	// a sampled route resolves active on-link via the connected subnet
	m, ok := r.Lookup("main", netip.MustParseAddr("10.1.2.3"))
	if !ok || m.Best.Status != StatusActive {
		t.Fatalf("sampled route did not resolve active: ok=%v status=%v", ok, m.Best.Status)
	}
}
