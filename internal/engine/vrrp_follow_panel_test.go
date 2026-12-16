package engine

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
)

// acFailBefore applies a commit to cand up to its first step of kind, then
// undoes it the way applyAll does when that step fails. The rig has no step
// between the address steps and the VRRP step that fails by itself (on a
// router it is a device that refuses an MTU, or an ACL the classifier cannot
// build), so the failure is placed by hand.
func acFailBefore(t *testing.T, g *acRig, text string, kind config.Kind) {
	t.Helper()
	cand, err := config.Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	old := g.e.active.Load().Effective
	changes := config.Diff(old, cand)
	n := 0
	for _, c := range changes {
		if c.Kind == kind {
			break
		}
		if err := g.e.applyOne(c, cand, old); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n == 0 || n == len(changes) {
		t.Fatalf("%d of %d steps applied before %v: the case proves nothing", n, len(changes), kind)
	}
	g.e.revert(changes[:n], cand, old)
}

// A commit changes a bridge domain's membership, removes a follower, and
// fails before its VRRP step. The bridge step gave the runner the candidate's
// virtual routers, so undoing only the steps applied left the follower gone.
func TestCommitFailingBeforeTheVRRPStepKeepsTheFollower(t *testing.T) {
	text := func(follow, bridge string) string {
		return `interfaces {
    a { driver afpacket; ` + vrOwn + ` ` + vrGroup + ` }
    b { driver afpacket; ` + follow + ` }
    c { driver afpacket; ` + bridge + ` }
}
bridge-domains { extra { } }
routing { table main { } }`
	}
	g := acBoot(t, text(vfFollow, ""))
	g.r.IfIDs[config.LogicalIf{Device: "c"}] = 1
	g.r.BdIDs = map[string]dataplane.BdID{}
	has := func() bool {
		return vrHas(g.state(), "route 198.51.100.0/24 connected if1") && vfRIB(g, "198.51.100.0/24", rib.SourceConnected)
	}
	vrWait(t, "the follower Active", has)
	acFailBefore(t, g, text("", "bridge-domain extra;"), config.KindVRRP)
	vrWait(t, "the follower Active again after the failed commit", has)
	if got := g.r.VRRPStatus(); len(got.Routers) != 2*2 {
		t.Fatalf("%d virtual routers after the failed commit, want 4", len(got.Routers))
	}
}

// A commit makes the address an Active router holds an address of the
// interface too, and fails before its VRRP step. Undoing the address step
// takes the address off the workers, and the router is still Active for it.
func TestCommitFailingAfterAddingTheVirtualAddressKeepsIt(t *testing.T) {
	text := func(own string) string {
		return `interfaces {
    a { driver afpacket; ` + own + ` vrrp 10 { address 192.0.2.1; advertise-interval 0.02; } }
    b { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { } }`
	}
	g := acBoot(t, text("address 192.0.2.2/24;"))
	has := func() bool {
		return vrLocal(g, "main", vrVIP4) && slices.ContainsFunc(g.state(), func(l string) bool {
			return strings.HasPrefix(l, "addr ") && strings.Contains(l, "192.0.2.1")
		})
	}
	vrWait(t, "Active, holding the address", has)
	acFailBefore(t, g, text("address 192.0.2.2/24; address 192.0.2.1/24;"), config.KindVRRP)
	if !vrLocal(g, "main", vrVIP4) {
		t.Fatal("no longer Active after the revert: the case proves nothing")
	}
	if !has() {
		t.Errorf("Active after the failed commit, and the worker lost 192.0.2.1:\n  %s", strings.Join(g.state(), "\n  "))
	}
}

// An address in 169.254.0.0/16 is an IPv4 address like any other: its
// connected route follows a changed prefix length, and two interfaces of one
// table that share the subnet get the warning any shared subnet gets.
func TestLinkLocal4IsAnOrdinarySubnet(t *testing.T) {
	g := acBoot(t, acText("address 169.254.1.1/24;", ""))
	if err := g.commit(acText("address 169.254.1.1/25;", "")); err != nil {
		t.Fatal(err)
	}
	st := g.state()
	if vrHas(st, "route 169.254.1.0/24 connected if0") || !vrHas(st, "route 169.254.1.0/25 connected if0") {
		t.Errorf("after /24 -> /25 the workers hold:\n  %s", strings.Join(st, "\n  "))
	}
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 169.254.1.1/24; }
    b { driver afpacket; address 169.254.1.2/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	warns := config.Warnings(cfg)
	if !slices.ContainsFunc(warns, func(w string) bool { return strings.Contains(w, "both carry 169.254.1.0/24") }) {
		t.Errorf("two interfaces of one table in 169.254.1.0/24: warnings %q; want the one any shared subnet gets", warns)
	}
}

// acTx records the gratuitous ARPs the workers send from here on, as the
// addresses announced.
func acTx(g *acRig) func() []string {
	var mu sync.Mutex
	var got []string
	g.r.Exec(func(dp *dataplane.Dataplane) {
		dp.TxHook = func(_ dataplane.BufferID, _ *dataplane.PacketBuffer, b []byte) {
			if len(b) >= 42 && binary.BigEndian.Uint16(b[12:14]) == 0x0806 && [4]byte(b[28:32]) == [4]byte(b[38:42]) {
				mu.Lock()
				got = append(got, netip.AddrFrom4([4]byte(b[28:32])).String())
				mu.Unlock()
			}
		}
	})
	return func() []string {
		time.Sleep(100 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(got)
	}
}

// A commit that adds an address announces it once, when every step stood,
// also on an interface with a virtual router. A commit that fails announces
// nothing: the hosts would have learned an address the router did not keep.
func TestCommitAnnouncesAnAddedAddressOnce(t *testing.T) {
	text := func(own string) string {
		return `interfaces {
    a { driver afpacket; address 192.0.2.2/24; ` + own + ` vrrp 10 { address 192.0.2.1; priority 1; advertise-interval 40; } }
    b { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { } }`
	}
	g := acBoot(t, text(""))
	sent := acTx(g)
	if err := g.commit(acBadGeo + text("address 10.70.0.1/24;")); err == nil {
		t.Fatal("the commit should have failed")
	}
	if got := sent(); len(got) != 0 {
		t.Fatalf("a commit that failed announced %v", got)
	}
	if err := g.commit(text("address 10.70.0.1/24;")); err != nil {
		t.Fatal(err)
	}
	if got := sent(); !slices.Equal(got, []string{"10.70.0.1"}) {
		t.Fatalf("announced %v, want 10.70.0.1 once", got)
	}
}
