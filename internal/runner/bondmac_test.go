package runner

import (
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

func bondBootMACs(t *testing.T, cfg *config.Config, eth0, eth1 [6]byte) *Runner {
	t.Helper()
	r := greTestRunner(t)
	r.Ports = map[string]uint16{"eth0": 0, "eth1": 1}
	r.PortMAC = map[string][6]byte{"eth0": eth0, "eth1": eth1}
	r.bonds = map[string]bondApplied{}
	execBootSerial(r, func(dp *dataplane.Dataplane) { r.programBond(dp, cfg) })
	return r
}

// Two routers that both call their bond "bond0" must not end up with one MAC:
// on a shared LAN they would answer for each other, and to an LACP partner
// they would be one system. The first member's address tells them apart.
func TestBondMACIsPerRouter(t *testing.T) {
	a0, a1 := [6]byte{0x3c, 0xfd, 0xfe, 0, 0, 0x10}, [6]byte{0x3c, 0xfd, 0xfe, 0, 0, 0x11}
	b0, b1 := [6]byte{0x3c, 0xfd, 0xfe, 0, 0, 0x20}, [6]byte{0x3c, 0xfd, 0xfe, 0, 0, 0x21}
	cfg := bondParse(t, bothMembers, "")

	ra, rb := bondBootMACs(t, cfg, a0, a1), bondBootMACs(t, cfg, b0, b1)
	ma, mb := ra.bonds["bond0"].mac, rb.bonds["bond0"].mac
	if ma == mb {
		t.Fatalf("two routers, one bond MAC: %x", ma)
	}
	for _, m := range [][6]byte{ma, mb} {
		if m[0] != 0x02 || m[1] != 0xbd {
			t.Errorf("bond MAC %x: want the locally administered 02:bd prefix", m)
		}
	}
	// The same router gets the same MAC again (a restart), whatever its
	// second member is.
	if again := bondBootMACs(t, cfg, a0, b1).bonds["bond0"].mac; again != ma {
		t.Errorf("the MAC changed across a restart: %x, then %x", ma, again)
	}
	// It is the one show prints and the one the Linux twin is given.
	if got, ok := ra.MACBytes("bond0"); !ok || got != ma {
		t.Errorf("MACBytes(bond0) = %x, %v; want %x", got, ok, ma)
	}
	if got, want := ra.BondMACStr("bond0"), ra.MACOf("bond0"); got != want || got == "00:00:00:00:00:00" {
		t.Errorf("BondMACStr %q, MACOf %q", got, want)
	}
	if got := ra.BondMACStr("bond7"); got != "" {
		t.Errorf("a bond that is not running has MAC %q", got)
	}
	if got, ok := ra.MACBytes("eth0"); !ok || got != a0 {
		t.Errorf("MACBytes(eth0) = %x, %v: a member keeps its own", got, ok)
	}

	// A configured mac wins, and is the same on any router.
	src := "interfaces {\n    eth0 { driver afpacket; }\n    eth1 { driver afpacket; }\n" +
		"    bond0 { mac 02:00:00:aa:bb:cc; bond { " + bothMembers + " } address 10.0.9.1/24; }\n}\n" +
		"routing { table main { } }\n"
	pinned, err := config.Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	want := [6]byte{0x02, 0, 0, 0xaa, 0xbb, 0xcc}
	for _, r := range []*Runner{bondBootMACs(t, pinned, a0, a1), bondBootMACs(t, pinned, b0, b1)} {
		if got := r.bonds["bond0"].mac; got != want {
			t.Errorf("configured mac: got %x, want %x", got, want)
		}
	}
}

// A frame the Linux twin sends names a port. For a physical interface that is
// its own port; for a bond it is the bond's logical interface, which the
// dataplane turns into a member per frame. An interface with neither has no
// twin to send for.
func TestTxPortNamesTheBondNotAMember(t *testing.T) {
	r := bondBootMACs(t, bondParse(t, bothMembers, ""), [6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 2})
	for dev, want := range map[string]uint16{"eth0": 0, "eth1": 1} {
		if got, ok := r.TxPort(dev); !ok || got != want {
			t.Errorf("TxPort(%s) = %d, %v; want %d", dev, got, ok, want)
		}
	}
	bond, ok := r.TxPort("bond0")
	if !ok || bond != r.bonds["bond0"].ifID {
		t.Fatalf("TxPort(bond0) = %d, %v; want the bond's interface %d", bond, ok, r.bonds["bond0"].ifID)
	}
	if bond == 0 || bond == 1 {
		t.Fatalf("TxPort(bond0) = %d: that is a member's port, every frame would leave on it", bond)
	}
	if _, ok := r.PortIndex("bond0"); ok {
		t.Error("PortIndex(bond0) answered: a bond has no port of its own")
	}
	if p, ok := r.TxPort("bond7"); ok {
		t.Errorf("TxPort(bond7) = %d for an interface that does not exist", p)
	}
}
