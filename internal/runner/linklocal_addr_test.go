package runner

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// An operator may configure the very fe80:: the interface derives (it is a
// legal address to write down, and a peer may have been told to use it).
// Removing that configured address must not leave the interface without a
// link-local: the two are the same /128, so the delete takes both.
func TestDelAddrKeepsTheDerivedLinkLocal(t *testing.T) {
	r := &Runner{}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	derived, ok := dp.SetInterfaceLinkLocal6(0)
	if !ok {
		t.Fatal("no derived link-local")
	}
	a := netip.MustParsePrefix(netip.AddrFrom16(derived).String() + "/64")
	r.addAddr(dp, 0, a)
	r.delAddr(dp, 0, a, nil)
	got, ok := dp.LinkLocal6(0)
	if !ok || got != derived {
		t.Errorf("after removing the configured copy: %x ok=%v, want the derived %x", got, ok, derived)
	}
	// An unrelated configured link-local goes away cleanly and leaves the
	// derived one alone.
	other := netip.MustParsePrefix("fe80::1/64")
	r.addAddr(dp, 0, other)
	r.delAddr(dp, 0, other, nil)
	if got, ok := dp.LinkLocal6(0); !ok || got != derived {
		t.Errorf("derived link-local disturbed by an unrelated address: %x ok=%v", got, ok)
	}
}
