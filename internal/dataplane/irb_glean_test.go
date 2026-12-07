package dataplane

import (
	"encoding/binary"
	"testing"
)

// TestIRBRouteInArpResolved is the regression test for the IRB routed-into-bridge
// bug found on the wire: a packet routed to a bridged host whose adjacency is
// resolved DYNAMICALLY (via an ARP reply), not pre-installed as a static
// neighbor. TestIRBRouteIn used AddNeighborStatic + a static /32, so the
// adjacency was complete at creation and never passed through resolveAdjacency,
// which is exactly where the bug lived: resolveAdjacency rebuilt the adjacency
// without recomputing rwArc, dropping the RewriteNextBvi egress arc, so routed
// traffic degraded to a plain untagged port tx (dropped no-interface on the
// wire) instead of bridging into the domain.
func TestIRBRouteInArpResolved(t *testing.T) {
	dp, _ := irbHome(t, 10)

	// The host is known to the BRIDGE (send a frame from it) but its NEIGHBOR is
	// left unresolved, so the WAN->host route must resolve dynamically via ARP.
	inject(t, dp, 0, mkIP4(bviMAC, hostA, 10, hostIP, wanDst, 17, []byte{1}))

	pkt := mkIP4(wanMAC, wanNHMAC, 0, wanDst, hostIP, 17, []byte{9, 9, 9, 9})
	inject(t, dp, 2, pkt) // glean: builds an incomplete /32 and ARPs (dropped)

	// the host replies to the BVI's ARP -> resolveAdjacency completes the /32
	inject(t, dp, 0, mkArp(10, arpOpReply, hostA, hostIP, gwIP, bviMAC))

	out, meta := inject(t, dp, 2, pkt)
	if out == nil {
		t.Fatalf("routed-in after dynamic ARP resolve dropped (drops %v)", dp.Drops)
	}
	if meta.OutputIf != 0 {
		t.Fatalf("egress port %d, want LAN member port 0", meta.OutputIf)
	}
	// It MUST bridge into the domain tagged vlan 10 (dst=host, src=BVI). Before
	// the fix, the lost RewriteNextBvi arc made it a plain untagged port tx.
	if binary.BigEndian.Uint16(out[12:14]) != EtherTypeVlan || binary.BigEndian.Uint16(out[14:16]) != 10 {
		t.Fatalf("egress not tagged vlan 10 (BVI egress arc lost on ARP resolve): %x", out[12:16])
	}
	if [6]byte(out[0:6]) != hostA || [6]byte(out[6:12]) != bviMAC {
		t.Fatalf("egress L2 = %x, want dst=host src=bvi", out[0:12])
	}
}
