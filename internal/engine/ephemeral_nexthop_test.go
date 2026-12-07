package engine

import (
	"net/netip"
	"strings"
	"testing"
)

// TestEphemeralRejectsUnspecifiedNextHop pins that a RIB agent route with an
// unspecified next-hop (0.0.0.0 / ::) is rejected. Left accepted, it would
// recursively resolve down to a covering route (e.g. the default) and silently
// forward the prefix via the default gateway, masking operator error.
func TestEphemeralRejectsUnspecifiedNextHop(t *testing.T) {
	e, _ := lbTestEngine(t)
	if err := e.RegisterEphemeral("bgp", 20, 0); err != nil {
		t.Fatalf("register: %v", err)
	}
	bad := []EphemeralRoute{{
		Prefix:  netip.MustParsePrefix("172.16.0.0/12"),
		NextHop: netip.MustParseAddr("0.0.0.0"),
	}}
	if err := e.EphemeralApply("bgp", bad, false); err == nil {
		t.Fatal("an unspecified v4 next-hop (0.0.0.0) was accepted, want rejection")
	} else if !strings.Contains(err.Error(), "unspecified") {
		t.Fatalf("wrong error for 0.0.0.0 next-hop: %v", err)
	}

	bad6 := []EphemeralRoute{{
		Prefix:  netip.MustParsePrefix("2001:db8::/32"),
		NextHop: netip.MustParseAddr("::"),
	}}
	if err := e.EphemeralApply("bgp", bad6, false); err == nil {
		t.Fatal("an unspecified v6 next-hop (::) was accepted, want rejection")
	}

	// a genuine next-hop is still accepted
	good := []EphemeralRoute{{
		Prefix:  netip.MustParsePrefix("172.16.0.0/12"),
		NextHop: netip.MustParseAddr("10.9.0.2"),
	}}
	if err := e.EphemeralApply("bgp", good, false); err != nil {
		t.Fatalf("a valid next-hop was rejected: %v", err)
	}
}
