package dataplane

import "testing"

// A packet that a userspace tunnel (WireGuard) delivers has no Ethernet header
// in front of it, and when it leaves into GRE over IPv6 on a double-tagged
// underlay the encap moves it 4 bytes toward the tail to make room for the
// pair's header. The conversation it opens is admitted from the bytes of the
// packet where it is then, not where it was: an opener that comes out of one
// tunnel and goes into another must let its answer back through an output
// filter.
func TestAdmitThroughGRE6OverStacked(t *testing.T) {
	far6 := mkIP6(0x2001, 0x0db8, 9)

	dp := admitForwarder()
	dp.SetPortMAC(2, greUnderlayMAC)
	wg := dp.AddTunnelInterface([6]byte{2, 0, 0, 0, 7, 1})
	under := dp.AddInterface(2, qinqUp)
	dp.SetInterfaceAddr6(under, greLocal6())
	dp.AddNeighbor6Static(under, greRemote6(), greNbrMAC)
	dp.AddRoute6(greRemote6(), 128, greRemote6(), under)
	gre := dp.AddGRETunnel6(greLocal6(), greRemote6(), GREOptions{})
	dp.AddRouteViaGRE6(0, far6, 64, gre)

	at := elsewhere(map[uint16]ACLAttach{0: aclOut("est-out")})
	dp.SetACL(ACLConfig{MaxIf: gre + under + wg, HasIn: true, HasOut: true, Filters: admitFilters,
		TrackAll: map[uint16]bool{0: true, wg: true, gre: true}, TrackFlows: true, Attach: at})
	dp.InitFlowsFromHandle(NewFlowTable(4096, 1_000_000))

	var out []byte
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
	b := dp.BeginTunnelRx(wg)
	b.Add(mkV6UDP(lanSrc6, far6, 7000, 53, nil)[EthHeaderLen:])
	b.Flush()
	dp.RunPending()
	if len(out) < 22 || out[12] != 0x88 || out[13] != 0xa8 {
		t.Fatalf("the opener did not leave with the pair's header (drops %v): % x", dropNames(dp), out)
	}

	answer := gre6Arrival(mkV6UDP(far6, lanSrc6, 53, 7000, nil)[EthHeaderLen:], greProtoIPv6)
	if out, _ = inject(t, dp, 2, stackTags(answer)); out == nil {
		t.Fatalf("the answer was refused as not established: %v", dropNames(dp))
	}
}
