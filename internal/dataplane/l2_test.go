package dataplane

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
)

// mkEthFrame builds an Ethernet frame with an arbitrary EtherType payload.
func mkEthFrame(dst, src [6]byte, vlan uint16, et uint16, payload []byte) []byte {
	l2 := EthHeaderLen
	if vlan != 0 {
		l2 += VlanTagLen
	}
	p := make([]byte, l2+len(payload))
	copy(p[0:6], dst[:])
	copy(p[6:12], src[:])
	n := 12
	if vlan != 0 {
		p[n], p[n+1] = 0x81, 0x00
		binary.BigEndian.PutUint16(p[n+2:n+4], vlan)
		n += 4
	}
	binary.BigEndian.PutUint16(p[n:n+2], et)
	copy(p[l2:], payload)
	return p
}

// injectAll pushes one packet through the graph and collects every
// transmitted frame (flooding emits several).
func injectAll(t *testing.T, dp *Dataplane, port uint16, pkt []byte) (outs [][]byte, metas []PacketBuffer) {
	t.Helper()
	id, ok := dp.Pool.Alloc()
	if !ok {
		t.Fatal("pool exhausted")
	}
	if copy(dp.Pool.Data(id)[Headroom:], pkt) != len(pkt) {
		t.Fatalf("a packet of %d bytes does not fit into a buffer of %d", len(pkt), dp.Pool.Capacity())
	}
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), port)
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		outs = append(outs, append([]byte(nil), b...))
		metas = append(metas, *m)
	}
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	dp.TxHook = nil
	return outs, metas
}

var (
	hostA = [6]byte{0x02, 0xaa, 0, 0, 0, 1}
	hostB = [6]byte{0x02, 0xbb, 0, 0, 0, 2}
	hostC = [6]byte{0x02, 0xcc, 0, 0, 0, 3}
	bcast = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

// threePortBridge: ports 0,1,2 untagged, all members of bd 1.
func threePortBridge(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	for p := uint16(0); p < 3; p++ {
		ifID := dp.AddInterface(p, 0)
		dp.SetInterfaceL2Bridge(ifID, 1)
	}
	return dp
}

// TestL2FibDifferential: random learn/delete/sweep against a map reference,
// heavy on collisions (keys constrained to a few hash buckets).
func TestL2FibDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	f := newL2Fib()
	ref := map[uint64]uint16{}
	keys := make([]uint64, 200) // small key set -> frequent collisions
	for i := range keys {
		keys[i] = l2Key(uint16(rng.Intn(3)), uint64(rng.Intn(50)+1)<<8|uint64(rng.Intn(4)))
	}
	for op := 0; op < 20000; op++ {
		k := keys[rng.Intn(len(keys))]
		switch rng.Intn(4) {
		case 0, 1: // learn
			ifID := uint16(rng.Intn(8))
			f.learn(k, ifID)
			ref[k] = ifID
		case 2: // delete
			f.delete(k)
			delete(ref, k)
		case 3: // probe
			got, ok := f.lookup(k)
			want, wok := ref[k]
			if ok != wok || (ok && got != want) {
				t.Fatalf("op %d: lookup %x = (%d,%v), want (%d,%v)", op, k, got, ok, want, wok)
			}
		}
		if f.count != len(ref) {
			t.Fatalf("op %d: count %d, ref %d", op, f.count, len(ref))
		}
	}
	// verify every key at the end
	for k, want := range ref {
		if got, ok := f.lookup(k); !ok || got != want {
			t.Fatalf("final: lookup %x = (%d,%v), want %d", k, got, ok, want)
		}
	}
}

// TestL2FibAging: dynamic entries expire after l2AgeEpochs sweeps; static
// and recently-refreshed entries survive.
func TestL2FibAging(t *testing.T) {
	f := newL2Fib()
	kOld, kFresh, kStatic := l2Key(0, 0xaa), l2Key(0, 0xbb), l2Key(0, 0xcc)
	f.learn(kOld, 1)
	f.insertStatic(kStatic, 3)
	for i := 0; i < l2AgeEpochs+1; i++ {
		f.learn(kFresh, 2) // refreshed every epoch
		f.sweep()
	}
	if _, ok := f.lookup(kOld); ok {
		t.Fatal("stale entry survived aging")
	}
	if _, ok := f.lookup(kFresh); !ok {
		t.Fatal("refreshed entry aged out")
	}
	if _, ok := f.lookup(kStatic); !ok {
		t.Fatal("static entry aged out")
	}
}

// TestBridgeLearnFloodForward: the classic bridge lifecycle on 3 ports.
func TestBridgeLearnFloodForward(t *testing.T) {
	dp := threePortBridge(t)
	pay := []byte{0xde, 0xad, 0xbe, 0xef}

	// A (port 0) -> unknown B: flooded to ports 1 and 2, payload intact
	outs, metas := injectAll(t, dp, 0, mkEthFrame(hostB, hostA, 0, 0x0800, pay))
	if len(outs) != 2 {
		t.Fatalf("flood produced %d copies, want 2 (stats %+v)", len(outs), dp.L2)
	}
	seen := map[uint16]bool{}
	for i, o := range outs {
		seen[metas[i].OutputIf] = true
		if !bytes.Equal(o, mkEthFrame(hostB, hostA, 0, 0x0800, pay)) {
			t.Fatalf("flooded frame mutated: %x", o)
		}
	}
	if !seen[1] || !seen[2] || seen[0] {
		t.Fatalf("flooded to wrong ports: %v", seen)
	}

	// B replies from port 1: A is known (learned above) -> unicast to port 0
	outs, metas = injectAll(t, dp, 1, mkEthFrame(hostA, hostB, 0, 0x0800, pay))
	if len(outs) != 1 || metas[0].OutputIf != 0 {
		t.Fatalf("reply not unicast to port 0: %d copies", len(outs))
	}

	// A -> B again: now known unicast to port 1 only
	outs, metas = injectAll(t, dp, 0, mkEthFrame(hostB, hostA, 0, 0x0800, pay))
	if len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Fatalf("known unicast failed: %d copies to %d", len(outs), metas[0].OutputIf)
	}
	if dp.L2.KnownUnicast != 2 || dp.L2.Flooded != 1 {
		t.Fatalf("stats %+v", dp.L2)
	}

	// hairpin: C sends to A's MAC from A's own port -> filtered
	drops := dp.Drops[ErrFiltered]
	outs, _ = injectAll(t, dp, 0, mkEthFrame(hostA, hostC, 0, 0x0800, pay))
	if len(outs) != 0 || dp.Drops[ErrFiltered] != drops+1 {
		t.Fatalf("hairpin not filtered: %d outs", len(outs))
	}

	// broadcast floods even though the src is known
	outs, _ = injectAll(t, dp, 0, mkEthFrame(bcast, hostA, 0, 0x0806, pay))
	if len(outs) != 2 {
		t.Fatalf("broadcast: %d copies, want 2", len(outs))
	}
}

// TestBridgeVlanRewrite: bridging between untagged and tagged members
// pushes/pops the 802.1Q tag; MACs and payload never change.
func TestBridgeVlanRewrite(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	if0 := dp.AddInterface(0, 0) // untagged on port 0
	if1 := dp.AddInterface(1, 200)
	if2 := dp.AddInterface(1, 300) // two subifs, same trunk port
	dp.SetInterfaceL2Bridge(if0, 5)
	dp.SetInterfaceL2Bridge(if1, 5)
	_ = if2
	pay := []byte{1, 2, 3, 4, 5, 6}

	// learn B on the tagged side
	injectAll(t, dp, 1, mkEthFrame(hostA, hostB, 200, 0x86dd, pay))
	// A (untagged) -> B (tagged): tag pushed, VID 200
	outs, metas := injectAll(t, dp, 0, mkEthFrame(hostB, hostA, 0, 0x86dd, pay))
	if len(outs) != 1 {
		t.Fatalf("%d outputs (stats %+v)", len(outs), dp.L2)
	}
	want := mkEthFrame(hostB, hostA, 200, 0x86dd, pay)
	if !bytes.Equal(outs[0], want) {
		t.Fatalf("tag push wrong:\n got %x\nwant %x", outs[0], want)
	}
	if metas[0].OutputIf != 1 {
		t.Fatalf("wrong port %d", metas[0].OutputIf)
	}
	// B (tagged) -> A (untagged): tag popped
	outs, _ = injectAll(t, dp, 1, mkEthFrame(hostA, hostB, 200, 0x86dd, pay))
	want = mkEthFrame(hostA, hostB, 0, 0x86dd, pay)
	if len(outs) != 1 || !bytes.Equal(outs[0], want) {
		t.Fatalf("tag pop wrong:\n got %x\nwant %x", outs[0], want)
	}
}

// TestBridgeAndRouteCoexist: bridged ports and routed ports share one
// dataplane; the routed fast path is untouched by L2 configuration.
func TestBridgeAndRouteCoexist(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	// ports 0,1 bridged
	dp.SetInterfaceL2Bridge(dp.AddInterface(0, 0), 1)
	dp.SetInterfaceL2Bridge(dp.AddInterface(1, 0), 1)
	// port 2 routed (v4)
	rif := dp.AddInterface(2, 0)
	dp.SetPortMAC(2, [6]byte{0x02, 0x0d, 0x57, 0, 0, 2})
	dp.SetInterfaceAddr(rif, 0x0a020001)
	nhMAC := [6]byte{0x02, 0x44, 0, 0, 0, 9}
	dp.AddNeighborStatic(rif, 0x0a020002, nhMAC)
	dp.AddRouteV4(0x01000000, 16, 0x0a020002, rif)

	// bridge a frame 0 -> 1 (learn then unicast)
	pay := []byte{9, 9, 9, 9}
	injectAll(t, dp, 1, mkEthFrame(hostA, hostB, 0, 0x0800, pay))
	outs, metas := injectAll(t, dp, 0, mkEthFrame(hostB, hostA, 0, 0x0800, pay))
	if len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Fatal("bridging broken with routing configured")
	}
	// route an IPv4 packet in the same dataplane
	out, meta := inject(t, dp, 2, mkVlanPacket(0, 0x01000007))
	if out == nil || meta.OutputIf != 2 || [6]byte(out[0:6]) != nhMAC {
		t.Fatalf("routing broken with bridging configured: %x", out)
	}
	// and an IPv4 frame on a BRIDGED port must bridge, not route
	ipFrame := mkVlanPacket(0, 0x01000007) // dst MAC = router's port MAC
	outs, _ = injectAll(t, dp, 0, ipFrame)
	if dp.L2.Flooded < 2 { // unknown dst MAC on the bridge -> flooded
		t.Fatalf("IPv4 on bridged port was not bridged (stats %+v)", dp.L2)
	}
}

// TestScalarBridge: the scalar twin produces the same learn/flood/unicast
// behavior (flood copies via injectToTx included).
func TestScalarBridge(t *testing.T) {
	run := func(scalar bool) (outs [][]byte, stats L2Stats) {
		dp := threePortBridge(t)
		dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
			outs = append(outs, append([]byte(nil), b...))
		}
		pkts := [][]byte{
			mkEthFrame(hostB, hostA, 0, 0x0800, []byte{1}), // A->B: flood (2)
			mkEthFrame(hostA, hostB, 0, 0x0800, []byte{2}), // B->A: known (1)
			mkEthFrame(hostA, hostC, 0, 0x0800, []byte{3}), // C->A from A's port: hairpin (0)
			mkEthFrame(bcast, hostA, 0, 0x0800, []byte{4}), // bcast: flood (2)
		}
		ports := []uint16{0, 1, 0, 0}
		for i, pkt := range pkts {
			id, _ := dp.Pool.Alloc()
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), ports[i])
			if scalar {
				dp.forwardOne(id, nil)
				if len(dp.pending) > 0 {
					dp.RunPending()
				}
			} else {
				f := dp.GetFrame()
				f.Buffers[0] = id
				f.N = 1
				dp.SendFrame(dp.EthernetInput, f)
				dp.RunPending()
			}
		}
		return outs, dp.L2
	}
	vOuts, vStats := run(false)
	sOuts, sStats := run(true)
	if len(vOuts) != len(sOuts) {
		t.Fatalf("vector %d frames, scalar %d", len(vOuts), len(sOuts))
	}
	if vStats != sStats {
		t.Fatalf("stats diverge:\nvector %+v\nscalar %+v", vStats, sStats)
	}
	// same multiset of output frames
	for _, o := range vOuts {
		found := false
		for j, s := range sOuts {
			if bytes.Equal(o, s) {
				sOuts = append(sOuts[:j], sOuts[j+1:]...)
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("scalar missing frame %x", o)
		}
	}
}

// TestBridgeStaticEntry: static MACs steer traffic and survive aging.
func TestBridgeStaticEntry(t *testing.T) {
	dp := threePortBridge(t)
	dp.AddL2FibStatic(1, hostB, 2) // pin B to port 2 (logical if 2)
	outs, metas := injectAll(t, dp, 0, mkEthFrame(hostB, hostA, 0, 0x0800, []byte{1}))
	if len(outs) != 1 || metas[0].OutputIf != 2 {
		t.Fatalf("static entry not honored: %d copies", len(outs))
	}
	// learning from B's traffic on another port must NOT move a static entry
	injectAll(t, dp, 1, mkEthFrame(hostA, hostB, 0, 0x0800, []byte{2}))
	if out, _ := dp.LookupL2Fib(1, hostB); out != 2 {
		t.Fatalf("static entry moved to %d", out)
	}
	dp.BridgeTick()
	dp.BridgeTick()
	dp.BridgeTick()
	if _, ok := dp.LookupL2Fib(1, hostB); !ok {
		t.Fatal("static entry aged out")
	}
}
