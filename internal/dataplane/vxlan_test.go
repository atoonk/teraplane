package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

const (
	vtepLocal  = uint32(0x0a000001) // 10.0.0.1  (our VTEP; if1's address)
	vtepRemote = uint32(0x0a000009) // 10.0.0.9  (remote VTEP)
	testVNI    = uint32(100)
)

var (
	underlayPortMAC = [6]byte{2, 0, 0, 0, 0xff, 1} // if1 (underlay) port MAC
	underlayNbrMAC  = [6]byte{2, 0xdd, 0, 0, 0, 9} // remote VTEP's L2 next hop
	localPortMAC    = [6]byte{2, 0, 0, 0, 0, 1}    // if0 (local BD member) port MAC
)

// vxlanRig builds a router with: an L2 bridge domain containing a local member
// (if0, port 0) and a VXLAN tunnel to the remote VTEP; and a routed
// underlay (if1, port 1) that owns the local VTEP address and has a resolved
// route to the remote VTEP.
func vxlanRig(t testing.TB) (dp *Dataplane, tunIf uint16) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 4})
	// underlay (if1): local VTEP + resolved route to the remote VTEP.
	dp.SetPortMAC(1, underlayPortMAC)
	dp.SetInterfaceAddr(1, vtepLocal)
	dp.AddNeighborStatic(1, vtepRemote, underlayNbrMAC)
	dp.AddRouteV4(vtepRemote, 32, vtepRemote, 1)
	// bridge domain 1: local member if0 + VXLAN tunnel T.
	dp.SetPortMAC(0, localPortMAC)
	dp.SetInterfaceL2Bridge(0, 1)
	tunIf = dp.AddVXLANTunnel(1, vtepLocal, vtepRemote, testVNI)
	return dp, tunIf
}

// innerFrame builds an inner Ethernet frame (dst, src, then a short payload).
func innerFrame(dst, src [6]byte, tag byte) []byte {
	f := make([]byte, 60)
	copy(f[0:6], dst[:])
	copy(f[6:12], src[:])
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	f[14] = tag // marker in the payload
	return f
}

// vxlanArrival wraps an inner frame in [outer-Eth | outer-IP | UDP | VXLAN].
func vxlanArrival(outerSrc, outerDst, vni uint32, inner []byte) []byte {
	p := make([]byte, EthHeaderLen+vxlanOverIP+len(inner))
	copy(p[0:6], underlayPortMAC[:]) // to us
	copy(p[6:12], underlayNbrMAC[:])
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	ip := p[EthHeaderLen:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(vxlanOverIP+len(inner)))
	ip[8] = 64
	ip[9] = 17
	binary.BigEndian.PutUint32(ip[12:16], outerSrc)
	binary.BigEndian.PutUint32(ip[16:20], outerDst)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	udp := ip[IPv4HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:2], vxlanPort)
	binary.BigEndian.PutUint16(udp[2:4], vxlanPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+vxlanHdrLen+len(inner)))
	vx := udp[8:]
	vx[0] = vxlanUDPFlag
	vx[4], vx[5], vx[6] = byte(vni>>16), byte(vni>>8), byte(vni)
	copy(p[EthHeaderLen+vxlanOverIP:], inner)
	return p
}

// TestVXLANEncapEgress: a frame bridged to the tunnel member egresses on the
// underlay as [underlay-L2 | outer-IP | UDP:4789 | VXLAN(VNI) | inner-frame].
func TestVXLANEncapEgress(t *testing.T) {
	dp, _ := vxlanRig(t)
	remoteMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	// unknown-unicast frame on if0 -> floods to the only other member (the tunnel).
	inner := innerFrame(remoteMAC, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x42)
	out, meta := inject(t, dp, 0, inner)
	if out == nil {
		t.Fatalf("not forwarded: %v", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress port = %d, want 1 (underlay)", meta.OutputIf)
	}
	// outer L2 -> underlay next hop; then outer IP/UDP/VXLAN.
	if [6]byte(out[0:6]) != underlayNbrMAC {
		t.Fatalf("outer dst MAC = %x, want %x", out[0:6], underlayNbrMAC)
	}
	ip := out[EthHeaderLen:]
	if ip[0] != 0x45 || ip[9] != 17 || !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatalf("outer IP malformed: %x", ip[:IPv4HeaderLen])
	}
	if binary.BigEndian.Uint32(ip[12:16]) != vtepLocal || binary.BigEndian.Uint32(ip[16:20]) != vtepRemote {
		t.Fatalf("outer src/dst wrong: %x -> %x", ip[12:16], ip[16:20])
	}
	udp := ip[IPv4HeaderLen:]
	if binary.BigEndian.Uint16(udp[2:4]) != vxlanPort {
		t.Fatalf("UDP dport = %d, want 4789", binary.BigEndian.Uint16(udp[2:4]))
	}
	if got := int(binary.BigEndian.Uint16(udp[4:6])); got != 8+vxlanHdrLen+len(inner) {
		t.Fatalf("UDP length = %d, want %d", got, 8+vxlanHdrLen+len(inner))
	}
	vx := udp[8:]
	vni := uint32(vx[4])<<16 | uint32(vx[5])<<8 | uint32(vx[6])
	if vx[0] != vxlanUDPFlag || vni != testVNI {
		t.Fatalf("VXLAN header wrong: flags=%#x vni=%d", vx[0], vni)
	}
	// inner frame preserved byte-for-byte.
	if !bytes.Equal(out[EthHeaderLen+vxlanOverIP:], inner) {
		t.Fatal("inner frame corrupted by encap")
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
}

// TestVXLANDecapIngress: a VXLAN packet addressed to our VTEP is decapsulated and
// its inner frame is bridged to the local member.
func TestVXLANDecapIngress(t *testing.T) {
	dp, tunIf := vxlanRig(t)
	remoteMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	// inner dst = broadcast -> floods to the local member if0.
	inner := innerFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, remoteMAC, 0x77)
	out, meta := inject(t, dp, 1, vxlanArrival(vtepRemote, vtepLocal, testVNI, inner))
	if out == nil {
		t.Fatalf("VXLAN packet not decapsulated/bridged: %v", dp.Drops)
	}
	if meta.OutputIf != 0 {
		t.Fatalf("decap egress port = %d, want 0 (local member)", meta.OutputIf)
	}
	// the local member receives the ORIGINAL inner frame.
	if !bytes.Equal(out, inner) {
		t.Fatalf("bridged inner frame differs:\n got %x\nwant %x", out, inner)
	}
	// the inner source MAC was learned behind the tunnel.
	if nb, ok := dp.l2fib.lookup(l2Key(dp.BdIndex(1), macU64(remoteMAC[:]))); !ok || nb != tunIf {
		t.Fatalf("inner src not learned behind the tunnel (ifID %d, ok %v)", nb, ok)
	}
}

// TestVXLANRoundTripLearning: after learning a remote MAC via decap, a frame to
// it is KNOWN-unicast encapsulated (not flooded) straight to the tunnel.
func TestVXLANRoundTripLearning(t *testing.T) {
	dp, _ := vxlanRig(t)
	remoteMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	localMAC := [6]byte{2, 0xaa, 0, 0, 0, 1}

	// 1) decap a frame from the remote host -> learn remoteMAC behind the tunnel,
	//    and (dst=localMAC, but localMAC unknown) flood to if0.
	dp.AddNeighborStatic(1, vtepRemote, underlayNbrMAC) // (already there; idempotent)
	inject(t, dp, 1, vxlanArrival(vtepRemote, vtepLocal, testVNI, innerFrame(localMAC, remoteMAC, 1)))

	// 2) a local host sends to remoteMAC -> KNOWN unicast, encapsulated to the VTEP.
	out, meta := inject(t, dp, 0, innerFrame(remoteMAC, localMAC, 2))
	if out == nil || meta.OutputIf != 1 {
		t.Fatalf("known-unicast to a learned remote MAC not sent via the tunnel: if=%d", meta.OutputIf)
	}
	// it egressed VXLAN-encapsulated (outer UDP:4789).
	if binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen+2:EthHeaderLen+IPv4HeaderLen+4]) != vxlanPort {
		t.Fatal("known-unicast to the remote was not VXLAN-encapsulated")
	}
}

// TestVXLANMultiSiteFlood: two tunnels (two remote VTEPs) in one domain — a BUM
// frame floods to BOTH, each encapsulated to its own VTEP (head-end replication).
func TestVXLANMultiSiteFlood(t *testing.T) {
	dp, _ := vxlanRig(t) // tunnel to vtepRemote (10.0.0.9)
	// add a second remote VTEP 10.0.0.10 as a second tunnel member.
	vtep2 := uint32(0x0a00000a)
	mac2 := [6]byte{2, 0xdd, 0, 0, 0, 10}
	dp.AddNeighborStatic(1, vtep2, mac2)
	dp.AddRouteV4(vtep2, 32, vtep2, 1)
	dp.AddVXLANTunnel(1, vtepLocal, vtep2, testVNI)

	inner := innerFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x55)
	outs, _ := injectAll(t, dp, 0, inner)
	dsts := map[uint32]bool{}
	for _, o := range outs {
		if len(o) >= EthHeaderLen+IPv4HeaderLen {
			dsts[binary.BigEndian.Uint32(o[EthHeaderLen+16:EthHeaderLen+20])] = true
		}
	}
	if !dsts[vtepRemote] || !dsts[vtep2] {
		t.Fatalf("BUM did not flood to both VTEPs: %v", dsts)
	}
}

// TestVXLANUnknownVNIDropped: a VXLAN packet for an unregistered VNI is dropped,
// not bridged.
func TestVXLANUnknownVNIDropped(t *testing.T) {
	dp, _ := vxlanRig(t)
	inner := innerFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [6]byte{2, 0xbb, 0, 0, 0, 2}, 0)
	out, _ := inject(t, dp, 1, vxlanArrival(vtepRemote, vtepLocal, 999 /*unknown VNI*/, inner))
	if out != nil {
		t.Fatalf("unknown-VNI VXLAN packet was bridged: %x", out[:14])
	}
}

// BenchmarkL2Bridge measures the L2 known-unicast bridging fast path
// (l2-input -> l2-output -> tx), where the VXLAN egress `vxlanTun` check was
// added. Two ports in one bridge domain; a static MAC makes it known-unicast.
func BenchmarkL2Bridge(b *testing.B) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
	dp.SetInterfaceL2Bridge(0, 1)
	dp.SetInterfaceL2Bridge(1, 1)
	dstMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	dp.AddL2FibStatic(1, dstMAC, 1) // dstMAC known behind if1
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}
	pkt := innerFrame(dstMAC, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x11)

	const batch = 256
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f := dp.GetFrame()
		for j := 0; j < batch; j++ {
			id, _ := dp.Pool.Alloc()
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
			f.Buffers[f.N] = id
			f.N++
		}
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	b.StopTimer()
	if dp.TxPackets == 0 {
		b.Fatal("nothing bridged")
	}
}

// FuzzVXLANDecap: hostile UDP:4789 arrivals through the decap path must never
// panic or read/write out of bounds.
func FuzzVXLANDecap(f *testing.F) {
	f.Add(vxlanArrival(vtepRemote, vtepLocal, testVNI, innerFrame([6]byte{1, 2, 3, 4, 5, 6}, [6]byte{6, 5, 4, 3, 2, 1}, 9)))
	f.Add([]byte{0x02, 0, 0, 0, 0xff, 1, 2, 0xdd, 0, 0, 0, 9, 0x08, 0x00, 0x45})
	f.Fuzz(func(t *testing.T, frame []byte) {
		dp, _ := vxlanRig(t)
		if len(frame) > MaxFrame*64 {
			frame = frame[:MaxFrame*64]
		}
		id, ok := dp.Pool.Alloc()
		if !ok {
			return
		}
		n := copy(dp.Pool.Data(id)[Headroom:], frame)
		dp.Pool.Meta(id).Reset(Headroom, uint16(n), 1) // arrive on the underlay port
		dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}
		fr := dp.GetFrame()
		fr.Buffers[0] = id
		fr.N = 1
		dp.SendFrame(dp.EthernetInput, fr)
		dp.RunPending() // must not panic / OOB
	})
}

// TestVXLANScalarEgress: scalar-mode forwarding encapsulates to a VXLAN member —
// both known-unicast (to a MAC learned behind the tunnel) and BUM flood (head-end
// replication) egress VXLAN-encapsulated on the underlay, via recirculation
// through ip4-lookup. Drives the real scalar pipeline (forwardOne + RunPending).
func TestVXLANScalarEgress(t *testing.T) {
	dp, tunIf := vxlanRig(t)
	remoteMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	dp.AddL2FibStatic(1, remoteMAC, tunIf)
	var got [][]byte
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		got = append(got, append([]byte(nil), b...))
	}
	drive := func(frame []byte) {
		got = got[:0]
		id, _ := dp.Pool.Alloc()
		copy(dp.Pool.Data(id)[Headroom:], frame)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(frame)), 0) // ingress if0
		dp.forwardOne(id, nil)
		dp.RunPending() // drains the recirculated (encapsulated) outer packet
	}
	assertVXLAN := func(out []byte) {
		t.Helper()
		if binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen+2:EthHeaderLen+IPv4HeaderLen+4]) != vxlanPort {
			t.Fatalf("scalar egress not VXLAN-encapsulated: %x", out)
		}
		if binary.BigEndian.Uint32(out[EthHeaderLen+16:EthHeaderLen+20]) != vtepRemote {
			t.Fatalf("outer dst = %x, want the remote VTEP", out[EthHeaderLen+16:EthHeaderLen+20])
		}
		if [6]byte(out[0:6]) != underlayNbrMAC {
			t.Fatalf("outer L2 not resolved to the underlay next hop: %x", out[0:6])
		}
	}

	// known-unicast to the learned remote MAC.
	drive(innerFrame(remoteMAC, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x42))
	if len(got) != 1 {
		t.Fatalf("scalar known-unicast: %d tx frames, want 1 (drops %v)", len(got), dp.Drops)
	}
	assertVXLAN(got[0])

	// broadcast -> head-end replication to the tunnel.
	drive(innerFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x55))
	if len(got) != 1 {
		t.Fatalf("scalar flood-to-tunnel: %d tx frames, want 1", len(got))
	}
	assertVXLAN(got[0])

	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak in scalar VXLAN egress: %d/%d free", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// TestVXLANRemoveTunnel: removal unregisters decap, stops egress via the tunnel,
// purges stations learned behind it, and a re-add works.
func TestVXLANRemoveTunnel(t *testing.T) {
	dp, tunIf := vxlanRig(t)
	remoteMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	// learn remoteMAC behind the tunnel via decap.
	inject(t, dp, 1, vxlanArrival(vtepRemote, vtepLocal, testVNI, innerFrame([6]byte{2, 0xaa, 0, 0, 0, 1}, remoteMAC, 1)))
	if _, ok := dp.l2fib.lookup(l2Key(dp.BdIndex(1), macU64(remoteMAC[:]))); !ok {
		t.Fatal("precondition: MAC not learned behind tunnel")
	}

	dp.RemoveVXLANTunnel(testVNI, vtepRemote)
	// station purged, decap gone, egress to the ex-tunnel no longer happens.
	if _, ok := dp.l2fib.lookup(l2Key(dp.BdIndex(1), macU64(remoteMAC[:]))); ok {
		t.Fatal("station behind removed tunnel not purged")
	}
	if out, _ := inject(t, dp, 1, vxlanArrival(vtepRemote, vtepLocal, testVNI, innerFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, remoteMAC, 2))); out != nil {
		t.Fatal("decap still active after removal")
	}
	// a BUM frame from the local member has no other members left -> drop, not crash.
	inject(t, dp, 0, innerFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [6]byte{2, 0xaa, 0, 0, 0, 1}, 3))
	// re-add: a tunnel to the same (vni, remote) works again, and it REUSES
	// the tombstoned interface id.
	//
	// This assertion used to be the opposite ("tombstoned ifID reused"), which
	// pinned a property that turned out to be a liability: interface ids are
	// uint16 and a bridge domain's members can come from BGP EVPN, so a remote
	// peer churning VTEPs walked the id space toward wrapping into the range
	// real ports occupy. The invariant is now "reuse only a fully purged
	// slot", which is what the checks below actually verify -- the old id
	// carries no station, no decap registration, and no domain membership
	// before it is handed out again.
	tun2 := dp.AddVXLANTunnel(1, vtepLocal, vtepRemote, testVNI)
	if tun2 != tunIf {
		t.Errorf("tombstoned ifID %d not reused (got %d): a peer churning VTEPs would "+
			"walk the uint16 id space", tunIf, tun2)
	}
	out, _ := inject(t, dp, 0, innerFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [6]byte{2, 0xaa, 0, 0, 0, 1}, 4))
	if out == nil {
		t.Fatalf("re-added tunnel does not forward: %v", dp.Drops)
	}
}

// TestVXLANScalarVectorEquiv: scalar and vector VXLAN egress produce a
// byte-identical wire frame for the same input (deterministic entropy port),
// so the two datapaths are interchangeable for VXLAN.
func TestVXLANScalarVectorEquiv(t *testing.T) {
	remoteMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	inner := innerFrame(remoteMAC, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x42)

	// vector: inject() runs the frame through the graph to tx.
	dpv, tunV := vxlanRig(t)
	dpv.AddL2FibStatic(1, remoteMAC, tunV)
	outV, _ := inject(t, dpv, 0, inner)
	if outV == nil {
		t.Fatal("vector egress produced nothing")
	}

	// scalar: forwardOne + RunPending, capturing the tx frame.
	dps, tunS := vxlanRig(t)
	dps.AddL2FibStatic(1, remoteMAC, tunS)
	var outS []byte
	dps.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { outS = append([]byte(nil), b...) }
	id, _ := dps.Pool.Alloc()
	copy(dps.Pool.Data(id)[Headroom:], inner)
	dps.Pool.Meta(id).Reset(Headroom, uint16(len(inner)), 0)
	dps.forwardOne(id, nil)
	dps.RunPending()

	if !bytes.Equal(outV, outS) {
		t.Fatalf("scalar/vector VXLAN egress differ:\n vector %x\n scalar %x", outV, outS)
	}
}

// TestVXLANSplitHorizon: a BUM frame that arrives FROM the overlay (decapsulated
// off one VXLAN tunnel) must be flooded to LOCAL members only, never re-encapsulated
// to ANOTHER VTEP. Head-end replication already delivered it to every VTEP; without
// this, a full mesh of 3+ VTEPs loops into a broadcast storm (found by
// synthetic-e2e-tests/32-vxlan-multi-vtep).
func TestVXLANSplitHorizon(t *testing.T) {
	const vtepRemote2 = uint32(0x0a00000a) // 10.0.0.10, a second remote VTEP
	underlayNbr2MAC := [6]byte{2, 0xdd, 0, 0, 0, 10}
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, underlayPortMAC)
	dp.SetInterfaceAddr(1, vtepLocal)
	dp.AddNeighborStatic(1, vtepRemote, underlayNbrMAC)
	dp.AddRouteV4(vtepRemote, 32, vtepRemote, 1)
	dp.AddNeighborStatic(1, vtepRemote2, underlayNbr2MAC)
	dp.AddRouteV4(vtepRemote2, 32, vtepRemote2, 1)
	dp.SetPortMAC(0, localPortMAC)
	dp.SetInterfaceL2Bridge(0, 1)
	dp.AddVXLANTunnel(1, vtepLocal, vtepRemote, testVNI)  // tunnel to remote 1
	dp.AddVXLANTunnel(1, vtepLocal, vtepRemote2, testVNI) // tunnel to remote 2

	// a broadcast inner frame arrives via the tunnel from remote 1
	remoteMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	bcast := innerFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, remoteMAC, 7)
	outs, metas := injectAll(t, dp, 1, vxlanArrival(vtepRemote, vtepLocal, testVNI, bcast))

	gotLocal := false
	for i, o := range outs {
		if metas[i].OutputIf == 0 { // local BD member (port 0)
			gotLocal = true
		}
		if len(o) >= EthHeaderLen+IPv4HeaderLen+8 && o[EthHeaderLen+9] == 17 {
			if dst := binary.BigEndian.Uint32(o[EthHeaderLen+16 : EthHeaderLen+20]); dst == vtepRemote2 {
				t.Fatalf("split-horizon violated: an overlay BUM frame was re-encapsulated to another VTEP (%08x)", dst)
			}
		}
	}
	if !gotLocal {
		t.Fatalf("the overlay BUM frame did not reach the local member")
	}
}

// TestVXLANChurnDoesNotExhaustIfIDs: a bridge domain's members can come from
// BGP EVPN, so a REMOTE peer decides how often they churn. Interface ids are
// uint16 and a tunnel's id was never reused, so advertise/withdraw cycles
// walked the space toward wrapping into the range real ports occupy —
// corrupting forwarding. A cap on live tunnels does not bound that: the
// attacker's lever is churn, not concurrency.
func TestVXLANChurnDoesNotExhaustIfIDs(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.BdIndex(1)
	const vni = 5000
	local := uint32(0x0a010001)

	before := len(dp.ifs.entries)
	// Far more cycles than live tunnels: the shape of the attack.
	for i := 0; i < 500; i++ {
		remote := uint32(0x0a020000) + uint32(i)
		dp.AddVXLANTunnel(1, local, remote, vni)
		dp.RemoveVXLANTunnel(vni, remote)
	}
	if grew := len(dp.ifs.entries) - before; grew > 1 {
		t.Errorf("500 advertise/withdraw cycles grew the interface table by %d slots: "+
			"a peer churning VTEPs still exhausts the uint16 id space", grew)
	}

	// And the reused slot must be CLEAN: a tunnel that comes back forwards,
	// and carries no station from its previous life.
	remote := uint32(0x0a020001)
	id := dp.AddVXLANTunnel(1, local, remote, vni)
	stale := [6]byte{2, 0xbb, 0, 0, 0, 9}
	dp.AddL2FibStatic(1, stale, id)
	dp.RemoveVXLANTunnel(vni, remote)
	if _, ok := dp.LookupL2Fib(1, stale); ok {
		t.Error("a station survived its tunnel's removal and would alias the reused id")
	}
	id2 := dp.AddVXLANTunnel(1, local, remote, vni)
	if id2 != id {
		t.Errorf("id %d not reused (got %d)", id, id2)
	}
	if _, ok := dp.LookupL2Fib(1, stale); ok {
		t.Error("the reused id inherited a station from the tunnel that held it before")
	}
	if _, ok := dp.LookupVXLANTunnel(vni, remote); !ok {
		t.Error("the reused tunnel is not registered for decap")
	}

	// ...and it must not inherit the previous tunnel's METERS either. The
	// counters are what an operator reads to decide whether an overlay path
	// is carrying traffic; a recycled slot that starts mid-count reports the
	// departed VTEP's bytes as the new one's, on a row named after the new
	// one. The ephemeral-port allocator has always reset these; this one did
	// not, and the two are the same operation.
	dp.RxPerIf[id] = 12345
	dp.RxBytesPerIf[id] = 999999
	dp.TxPerIfLog[id] = 777
	dp.TxBytesPerIfLog[id] = 888
	dp.RemoveVXLANTunnel(vni, remote)
	id3 := dp.AddVXLANTunnel(1, local, remote, vni)
	if id3 != id {
		t.Fatalf("id %d not reused (got %d)", id, id3)
	}
	if dp.RxPerIf[id3] != 0 || dp.RxBytesPerIf[id3] != 0 ||
		dp.TxPerIfLog[id3] != 0 || dp.TxBytesPerIfLog[id3] != 0 {
		t.Errorf("the reused tunnel inherited the previous VTEP's counters: "+
			"rx=%d rxb=%d tx=%d txb=%d, want all zero",
			dp.RxPerIf[id3], dp.RxBytesPerIf[id3], dp.TxPerIfLog[id3], dp.TxBytesPerIfLog[id3])
	}
}

// TestVXLANTunnelIDsRunOut: the allocator is driven by peers, so it has to
// refuse rather than wrap. Wrapping hands out id 0 -- the first physical port
// -- to a tunnel, and the two then share counters, FIB binding and bridge
// membership.
func TestVXLANTunnelIDsRunOut(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.BdIndex(1)
	// Fill the id space directly; allocating 65k tunnels through the real path
	// would take the test into minutes for no extra coverage.
	for len(dp.ifs.entries) < maxLogicalIfs {
		dp.ifs.entries = append(dp.ifs.entries, ifEntry{port: 0xffff})
	}
	got := dp.AddVXLANTunnel(1, 0x0a010001, 0x0a020001, 5000)
	if got != InvalidIfID {
		t.Errorf("allocated id %d past the ceiling (want InvalidIfID %d): "+
			"the next one wraps to 0 and aliases a physical port", got, InvalidIfID)
	}
	if _, ok := dp.LookupVXLANTunnel(5000, 0x0a020001); ok {
		t.Error("the refused tunnel was still registered for decap, so packets " +
			"would decap into whatever interface id 0 is")
	}
}

// A frame whose packet NAT has sent through another table is the tunnel's own
// packet once it is encapsulated: the note of where the inner one arrived must
// not follow it to the output filter of the underlay.
func TestVXLANOuterArrivedOnTheTunnel(t *testing.T) {
	dp, tunIf := vxlanRig(t)
	id, _ := dp.Pool.Alloc()
	m := dp.Pool.Meta(id)
	pkt := bcastL4(0x0a000001, 0x0a000002, 1234, 5678)
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m.Reset(Headroom, uint16(len(pkt)), 0)
	dp.Pool.steerLookup(m, 1)
	if got := dp.Pool.rxIf(id, m); got != 0 {
		t.Fatalf("setup: the frame arrived on %d", got)
	}
	if !dp.encapVXLAN4(m, dp.Pool.Data(id), dp.ifs.entries[tunIf].vxlanTun) {
		t.Fatal("setup: not encapsulated")
	}
	if got := dp.Pool.rxIf(id, m); got != tunIf || dp.Pool.steeredLive != 0 {
		t.Fatalf("the outer packet arrived on %d, want the tunnel, %d (%d steered)", got, tunIf, dp.Pool.steeredLive)
	}
	dp.Pool.Free(id)
}
