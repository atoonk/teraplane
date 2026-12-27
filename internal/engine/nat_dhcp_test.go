package engine

import (
	"net/netip"
	"strings"
	"testing"
)

// A masquerade `to interface` follows the address of the interface: the lease
// its dhcp client uses (the runner reads the leases the RIB mirrors), or its
// configured address. The engine says when: at the bell, at the end of a
// commit, and when a runner takes over. These run the runner's real DHCP
// clients against a server played in the test (dhBootLeases).

func natIfText(a, nat string) string {
	return `interfaces {
    a { driver afpacket; ` + a + ` nat outside; }
    b { driver afpacket; address 10.2.0.1/24; nat inside; }
}
routing { table main { } table blue { } }
nat { ` + nat + ` }`
}

const natIfRule = "masquerade lan { from 10.2.0.0/24; to interface a; }"

// natRule is what rule lan translates behind now, and the interface it takes
// it from.
func natRule(g *acRig) (ext netip.Addr, ifc string, found bool) {
	for _, r := range g.r.NATRules() {
		if r.Name == "lan" {
			return r.External, r.Interface, true
		}
	}
	return netip.Addr{}, "", false
}

func natExternalIs(g *acRig, want netip.Addr) func() bool {
	return func() bool { e, _, ok := natRule(g); return ok && e == want }
}

func TestNATFollowsDHCPLease(t *testing.T) {
	g, serve := dhBootLeases(t, natIfText("", ""))
	if err := g.commit(natIfText("dhcp;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	vrWait(t, "the rule behind the lease", natExternalIs(g, dhLeaseA.Addr()))
	if _, ifc, _ := natRule(g); ifc != "a" {
		t.Errorf("interface %q, want a", ifc)
	}
	// The server gives another address from now on; a commit that changes the
	// client's options starts it again. Nobody commits the NAT.
	other := netip.MustParsePrefix("192.0.2.50/24")
	serve(0, other)
	if err := g.commit(natIfText("dhcp { hostname other; }", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	vrWait(t, "the rule behind the new lease", natExternalIs(g, other.Addr()))
}

// The lease comes after the commit that put the rule behind it: nothing
// commits again, only the bell follows.
func TestNATFollowsLateLease(t *testing.T) {
	g, serve := dhBootLeases(t, natIfText("", ""))
	serve(0, dhPause)
	if err := g.commit(natIfText("dhcp;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if e, _, _ := natRule(g); e.IsValid() {
		t.Fatalf("external %s before any lease", e)
	}
	serve(0, dhLeaseA)
	vrWait(t, "the rule behind the lease", natExternalIs(g, dhLeaseA.Addr()))
}

func TestNATFollowsStaticAddressChange(t *testing.T) {
	g := acBoot(t, natIfText("address 198.51.100.2/24;", ""))
	if err := g.commit(natIfText("address 198.51.100.2/24;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if e, _, _ := natRule(g); e != netip.MustParseAddr("198.51.100.2") {
		t.Fatalf("external %s, want the address of a", e)
	}
	// The NAT section does not change: only the interface's address.
	if err := g.commit(natIfText("address 198.51.100.7/24;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if e, _, _ := natRule(g); e != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("external %s after the address moved, want 198.51.100.7", e)
	}
}

// A confirmed commit that moves the interface's address and is not confirmed:
// the rollback is an ordinary commit, and the rule is behind the old address.
func TestNATFollowsAutoRollback(t *testing.T) {
	g := acBoot(t, natIfText("address 198.51.100.2/24;", ""))
	if err := g.commit(natIfText("address 198.51.100.2/24;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if err := g.e.SetCandidate(natIfText("address 198.51.100.7/24;", natIfRule)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.e.Commit(CommitOpts{Comment: "t", ConfirmSeconds: 3600}); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if e, _, _ := natRule(g); e != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("external %s after the confirmed commit, want 198.51.100.7", e)
	}
	g.e.mu.Lock()
	deadline := g.e.confirm.deadline
	g.e.mu.Unlock()
	g.e.autoRollback(deadline)
	if e, _, _ := natRule(g); e != netip.MustParseAddr("198.51.100.2") {
		t.Fatalf("external %s after the auto-rollback, want 198.51.100.2", e)
	}
}

// A commit that fails after it parked the client puts the lease back, and the
// rule behind it.
func TestNATFailedCommitKeepsExternal(t *testing.T) {
	g := dhBoot(t, natIfText("", ""))
	if err := g.commit(natIfText("dhcp;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	vrWait(t, "the rule behind the lease", natExternalIs(g, dhLeaseA.Addr()))
	// The NAT step runs while the changed client is parked: no address, so the
	// rule has none. The undo runs in the same state; what puts the lease back
	// is the end of the revert.
	rule2 := "masquerade lan { from 10.2.0.0/24; from 10.3.0.0/24; to interface a; }"
	if err := g.commit(acBadGeo + natIfText("dhcp { hostname other; }", rule2)); err == nil {
		t.Fatal("a commit with a country database that does not exist succeeded")
	}
	vrWait(t, "the rule behind the lease again", natExternalIs(g, dhLeaseA.Addr()))
}

// To an address and back: each form is what the rule says, nothing of the
// other is left.
func TestNATToInterfaceAndToAddressSwitch(t *testing.T) {
	g := dhBoot(t, natIfText("", ""))
	if err := g.commit(natIfText("dhcp;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	vrWait(t, "the rule behind the lease", natExternalIs(g, dhLeaseA.Addr()))
	if err := g.commit(natIfText("dhcp;", "masquerade lan { from 10.2.0.0/24; to 203.0.113.1; }")); err != nil {
		t.Fatalf("commit to an address: %v", err)
	}
	if e, ifc, _ := natRule(g); e != netip.MustParseAddr("203.0.113.1") || ifc != "" {
		t.Fatalf("to an address: external %s interface %q", e, ifc)
	}
	if err := g.commit(natIfText("dhcp;", natIfRule)); err != nil {
		t.Fatalf("commit back: %v", err)
	}
	if e, ifc, _ := natRule(g); e != dhLeaseA.Addr() || ifc != "a" {
		t.Fatalf("back to the interface: external %s interface %q", e, ifc)
	}
	if err := g.commit(natIfText("dhcp;", "")); err != nil {
		t.Fatalf("commit deleting the rule: %v", err)
	}
	if _, _, found := natRule(g); found {
		t.Fatal("the rule is still in the program")
	}
}

// The interface a rule names cannot lose the address (and the dhcp) it is
// named for, or go, in a commit.
func TestNATToInterfaceRefusesLosingItsInterface(t *testing.T) {
	g := dhBoot(t, natIfText("", ""))
	if err := g.commit(natIfText("dhcp;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	vrWait(t, "the rule behind the lease", natExternalIs(g, dhLeaseA.Addr()))
	err := g.e.SetCandidate(natIfText("", natIfRule))
	if err == nil {
		_, err = g.e.Commit(CommitOpts{Comment: "t"})
	}
	if err == nil || !strings.Contains(err.Error(), "to interface a has no IPv4 address and no dhcp") {
		t.Fatalf("dhcp removed from the interface the rule names: %v", err)
	}
	if e, _, _ := natRule(g); e != dhLeaseA.Addr() {
		t.Fatalf("external %s after the refused commit, want %s", e, dhLeaseA.Addr())
	}
}

// A port with `dhcp` and `linux-cp` has the lease on its twin too, written by
// the engine from the runner's leases: the rule still follows the lease the
// runner uses, which is what the dataplane has, and a renewal with another
// address moves both.
func TestNATFollowsDHCPLeaseOnALinuxCPPort(t *testing.T) {
	g, serve := dhBootLeases(t, natIfText("dhcp; linux-cp on;", ""))
	if err := g.commit(natIfText("dhcp; linux-cp on;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	vrWait(t, "the rule behind the lease", natExternalIs(g, dhLeaseA.Addr()))
	g.e.mu.Lock()
	t.Logf("linux-cp manager running: %v", g.e.lcp != nil)
	g.e.mu.Unlock()
	other := netip.MustParsePrefix("192.0.2.50/24")
	serve(0, other)
	if err := g.commit(natIfText("dhcp { hostname other; } linux-cp on;", natIfRule)); err != nil {
		t.Fatalf("commit: %v", err)
	}
	vrWait(t, "the rule behind the new lease", natExternalIs(g, other.Addr()))
}
