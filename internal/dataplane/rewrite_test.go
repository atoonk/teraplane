package dataplane

import (
	"bytes"
	"encoding/binary"
	"github.com/atoonk/teraplane/internal/wire"
	"testing"
)

// TestRewriteInlineSpill: rw()/SetRewrite representation — inline for the common
// Ethernet/VLAN case (no spill, no allocation), spill only past the inline
// boundary, byte-exact either way; malformed/boundary lengths; and rw() ==
// L2[:L2Len] for every inline rewrite (the differential vs the old fixed read).
func TestRewriteInlineSpill(t *testing.T) {
	dst := [6]byte{2, 0xaa, 0, 0, 0, 1}
	src := [6]byte{2, 0, 0, 0, 0, 1}

	// untagged (14B) and tagged (18B): inline, and rw() == L2[:L2Len].
	for _, vlan := range []wire.VLAN{0, 100} {
		a := NewAdjacency(dst, src, vlan, 7)
		want := 14
		if vlan != 0 {
			want = 18
		}
		if int(a.L2Len) != want {
			t.Fatalf("vlan %d: L2Len=%d want %d", vlan, a.L2Len, want)
		}
		if a.spill != nil {
			t.Fatalf("vlan %d: common-case rewrite spilled", vlan)
		}
		if !bytes.Equal(a.rw(), a.L2[:a.L2Len]) {
			t.Fatalf("vlan %d: rw() differs from inline L2[:L2Len]", vlan)
		}
	}

	// SetRewrite boundary: exactly the inline capacity stays inline; one more spills.
	var a Adjacency
	cap := len(a.L2) // 18
	a.SetRewrite(make([]byte, cap))
	if a.spill != nil || int(a.L2Len) != cap {
		t.Fatalf("len==%d should be inline: spill=%v L2Len=%d", cap, a.spill != nil, a.L2Len)
	}
	enc := make([]byte, cap+1)
	for i := range enc {
		enc[i] = byte(i + 1)
	}
	a.SetRewrite(enc)
	if a.spill == nil || int(a.L2Len) != cap+1 || !bytes.Equal(a.rw(), enc) {
		t.Fatalf("len==%d should spill byte-exact: spill=%v rw=%x", cap+1, a.spill != nil, a.rw())
	}

	// a realistic encap length (VXLAN outer = 50B): spills, byte-exact.
	vx := make([]byte, 50)
	for i := range vx {
		vx[i] = byte(0x80 + i)
	}
	a.SetRewrite(vx)
	if len(a.rw()) != 50 || !bytes.Equal(a.rw(), vx) {
		t.Fatalf("50B rewrite not byte-exact: %x", a.rw())
	}

	// shrinking back to inline drops the spill.
	a.SetRewrite(make([]byte, 14))
	if a.spill != nil || int(a.L2Len) != 14 {
		t.Fatalf("shrink to inline did not clear spill: %v", a.spill != nil)
	}

	// zero length (malformed / incomplete): rw() is empty, no panic.
	a.SetRewrite(nil)
	if len(a.rw()) != 0 {
		t.Fatalf("zero rewrite: rw()=%x", a.rw())
	}
}

// TestRewriteNoDataplaneAlloc: forwarding must not allocate — rw() reads a
// pre-built rewrite (inline or spill), it never builds one on the packet path.
func TestRewriteNoDataplaneAlloc(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.AddNeighborStatic(0, 0x0a000002, [6]byte{2, 0xaa, 0, 0, 0, 1})
	dp.AddRouteV4(0x01000000, 8, 0x0a000002, 0)
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}
	pkt := mkV4Flow(0x01020304, 0x14000001, 1234, 80, 6)

	fwd := func() {
		id, _ := dp.Pool.Alloc()
		copy(dp.Pool.Data(id)[Headroom:], pkt)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
		f := dp.GetFrame()
		f.Buffers[0] = id
		f.N = 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	fwd() // warm pools
	if a := testing.AllocsPerRun(200, fwd); a != 0 {
		t.Fatalf("forwarding allocated %.1f times/op, want 0", a)
	}
}

// TestForwardVLANRewriteByteIdentical: a VLAN-tagged egress produces the exact
// 18-byte 802.1Q rewrite (differential proof the tagged path is unchanged).
func TestForwardVLANRewriteByteIdentical(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	sub := dp.AddInterface(0, 200) // port 0, VLAN 200
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 9})
	dp.SetInterfaceAddr(sub, 0x0a000001)
	peer := [6]byte{2, 0xbb, 0, 0, 0, 2}
	dp.AddNeighborStatic(sub, 0x0a000002, peer)
	dp.AddRouteV4(0x01000000, 8, 0x0a000002, sub)

	// ingress on the same subinterface (tagged) so egress is also tagged.
	in := mkVlanPacket(200, 0x01020304)
	out, meta := inject(t, dp, 0, in)
	if out == nil {
		t.Fatalf("not forwarded: %v", dp.Drops)
	}
	// exact 18-byte rewrite: dst=peer, src=port MAC, 0x8100, VID 200, 0x0800.
	want := make([]byte, 18)
	copy(want[0:6], peer[:])
	copy(want[6:12], []byte{2, 0, 0, 0, 0, 9})
	want[12], want[13] = 0x81, 0x00
	binary.BigEndian.PutUint16(want[14:16], 200)
	want[16], want[17] = 0x08, 0x00
	if !bytes.Equal(out[:18], want) {
		t.Fatalf("tagged rewrite not byte-identical:\n got %x\nwant %x", out[:18], want)
	}
	if meta.L3Off != 18 {
		t.Fatalf("L3Off=%d, want 18 (tagged)", meta.L3Off)
	}
}

// TestRewriteSpillLifecycle: an adjacency carrying a spill rewrite drops it on
// unresolve (rw() falls back to inline) and on pool retirement (cleared).
func TestRewriteSpillLifecycle(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.AddNeighborStatic(0, 0x0a000002, [6]byte{2, 0xaa, 0, 0, 0, 1})
	dp.AddRouteV4(0x01000000, 8, 0x0a000002, 0)

	// find the resolved adjacency and give it an (artificial) spill rewrite.
	ai := dp.v4Fibs[0].Lookup(0x01020304)
	if fwdIsObj(ai) {
		t.Fatal("unexpected object handle")
	}
	dp.Adj[ai].SetRewrite(make([]byte, 40))
	if dp.Adj[ai].spill == nil {
		t.Fatal("spill not set")
	}
	// unresolve (neighbor expiry / interface down) clears the spill.
	dp.unresolveAdjacency(ai)
	if dp.Adj[ai].spill != nil || dp.Adj[ai].L2Len != 0 {
		t.Fatalf("unresolve left spill=%v L2Len=%d", dp.Adj[ai].spill != nil, dp.Adj[ai].L2Len)
	}
	// retiring the adjacency (route delete) zeroes it, spill included.
	dp.Adj[ai].SetRewrite(make([]byte, 40))
	dp.DeleteRouteV4(0x01000000, 8, 0)
	if dp.Adj[ai].spill != nil || dp.Adj[ai].L2Len != 0 {
		t.Fatalf("retire left spill=%v", dp.Adj[ai].spill != nil)
	}
}
