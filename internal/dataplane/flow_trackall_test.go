package dataplane

import "testing"

// `system flows` with no filter attached anywhere: the ingress node is on
// the arc, the interface is in the track-everything set, and a forwarded
// packet creates a flow with an empty chain. This is what makes
// `flows { enable; }` (or an export block) enough on its own.
func TestFlowTrackAllWithoutFilter(t *testing.T) {
	cfg := ACLConfig{MaxIf: 1, TrackFlows: true, TrackAll: map[uint16]bool{0: true}}
	if cfg.Empty() {
		t.Fatal("a track-all set alone must program the node")
	}
	dp, h := flowRig(t, cfg, true)
	if dp.acl == nil || !dp.aclTrackAll(0) || dp.aclTrackAll(1) {
		t.Fatalf("track-all state: acl=%v if0=%v if1=%v", dp.acl != nil, dp.aclTrackAll(0), dp.aclTrackAll(1))
	}
	// if0 → tracked; the reply finds the same flow.
	sendPkt(t, dp, mkL4(0x0a000001, 0xcb007101, protoTCP, 1234, 80))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("after one packet on if0: %d flows, want 1", got)
	}
	out, _ := inject(t, dp, 1, mkL4(0xcb007101, 0x0a000001, protoTCP, 80, 1234))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("after the reply on if1 (not in the set): %d flows, want 1", got)
	}
	if out == nil {
		t.Fatal("the reply was not forwarded")
	}
	// if1 is not in the set: a NEW conversation entering there stays untracked.
	inject(t, dp, 1, mkL4(0xcb007102, 0x0a000001, protoUDP, 5000, 53))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("a flow from an interface outside the set was tracked: %d flows", got)
	}
	// And a fragment / ICMP error keeps the untracked rule.
	sendPkt(t, dp, mkICMPEchoID(0x0a000001, 0xcb007101, 3, 1)) // destination unreachable
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("an ICMP error was tracked: %d flows", got)
	}
}

// An empty config (no filters, no track-all) still means "no ACL program".
func TestACLConfigEmptyWithoutTrackAll(t *testing.T) {
	if !(ACLConfig{TrackFlows: true}).Empty() {
		t.Fatal("TrackFlows alone is not a program")
	}
}

// A flow's byte count is the IP packet, not the Ethernet frame: that is what
// octetDeltaCount means to a collector, and what every other exporter sends.
// The frame here is 14 + 20 + 8 bytes; the flow must carry 28.
func TestFlowBytesAreIPOctets(t *testing.T) {
	cfg := ACLConfig{MaxIf: 1, TrackFlows: true, TrackAll: map[uint16]bool{0: true}}
	dp, h := flowRig(t, cfg, true)
	pkt := mkL4(0x0a000001, 0xcb007101, protoUDP, 1234, 53)
	sendPkt(t, dp, pkt)
	sendPkt(t, dp, pkt)
	snap, _ := h.Snapshot(FlowFilter{}, 0)
	if len(snap) != 1 {
		t.Fatalf("%d flows, want 1", len(snap))
	}
	want := uint64(len(pkt)-EthHeaderLen) * 2
	if snap[0].Bytes != want {
		t.Fatalf("flow bytes %d, want %d (IP octets of two %d-byte frames)", snap[0].Bytes, want, len(pkt))
	}
}
