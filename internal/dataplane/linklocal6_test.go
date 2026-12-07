package dataplane

import (
	"encoding/binary"
	"testing"
)

// Link-local addresses are link-scoped (RFC 4291 §2.5.6): a router must not
// forward a packet with a link-local source or destination to another link.
// With a default route installed, the FIB alone would happily send fe80::
// traffic out the far port, so the guard has to be explicit.
func TestIPv6LinkLocalIsNeverForwarded(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	portMAC := [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01} // mkV6's destination
	dp.SetPortMAC(0, portMAC)
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{}, 0, nh6, 1) // ::/0 via the far port

	ll := IP6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99}
	cases := []struct {
		name     string
		src, dst IP6
		forward  bool
		scoped   bool // dropped by the link-local guard
	}{
		{"global to global (control)", v6A, v6B, true, false},
		{"global to link-local", v6A, ll, false, true},
		{"link-local to global", ll, v6B, false, true},
		// A neighbor talking to us from its link-local address is local
		// delivery, not forwarding: the guard must leave it alone.
		{"link-local to our own address", ll, lanGw6, false, false},
	}
	for _, c := range cases {
		before := dp.Drops[ErrLinkLocal]
		out, _ := inject(t, dp, 0, mkV6UDP(c.src, c.dst, 4000, 4000, []byte("x")))
		if got := out != nil; got != c.forward {
			t.Fatalf("%s: forwarded=%v, want %v", c.name, got, c.forward)
		}
		want := before
		if c.scoped {
			want++
		}
		if dp.Drops[ErrLinkLocal] != want {
			t.Fatalf("%s: link-local drops %d -> %d, want %d", c.name, before, dp.Drops[ErrLinkLocal], want)
		}
	}
}

// A multicast destination has no unicast forwarding: without multicast
// routing the router drops it, whatever route covers ff00::/8.
func TestIPv6MulticastIsNeverForwarded(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{}, 0, nh6, 1)
	for _, dst := range []IP6{
		{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, // all-nodes, link scope
		{0xff, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, // global scope
	} {
		before := dp.Drops[ErrMulticast]
		if out, _ := inject(t, dp, 0, mkV6UDP(v6A, dst, 4000, 4000, []byte("x"))); out != nil {
			t.Fatalf("%x: multicast destination forwarded by the unicast FIB", dst)
		}
		if dp.Drops[ErrMulticast] != before+1 {
			t.Fatalf("%x: multicast drop not counted", dst)
		}
	}
}

// Every routed interface has a link-local address (RFC 4291 §2.8): fe80:: +
// the EUI-64 of its MAC, installed as a local /128 and nothing else. The
// router answers ND and echo for it, sources link-local exchanges from it,
// and still forwards no other link-local traffic.
func TestIPv6LinkLocalDerivedFromMAC(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}) // mkV6's destination
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{}, 0, nh6, 1)

	want := IP6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x00, 0x0d, 0x57, 0xff, 0xfe, 0xff, 0xff, 0x01}
	ll, ok := dp.SetInterfaceLinkLocal6(0)
	if !ok || ll != want {
		t.Fatalf("derived %x ok=%v, want fe80::d:57ff:feff:ff01", ll, ok)
	}
	if got, ok := dp.LinkLocal6(0); !ok || got != want {
		t.Fatalf("read-back %x ok=%v", got, ok)
	}
	dp.SetInterfaceLinkLocal6(0) // idempotent: one entry, not two
	if n := len(dp.ifs.entries[0].addrs6); n != 2 {
		t.Fatalf("addrs6 has %d entries after a repeat, want 2 (global + link-local)", n)
	}
	if _, ok := dp.SetInterfaceLinkLocal6(1); !ok {
		t.Fatal("port 1 has a MAC, so it gets a link-local too")
	}
	// A local /128 and nothing else: the FIB knows our address, not fe80::/64.
	if a := dp.Adj[dp.ifFib6(0).Lookup(&want)]; a.Kind != AdjLocal || a.IfID != 0 {
		t.Fatalf("our link-local resolves to %+v, want AdjLocal on if 0", a)
	}
	other := IP6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99}
	if a := dp.Adj[dp.ifFib6(0).Lookup(&other)]; a.Kind == AdjGlean || a.Kind == AdjLocal {
		t.Fatalf("another fe80:: resolves to %+v: a connected fe80::/64 leaked into the table", a)
	}

	// NS for the link-local draws an NA sourced from it, with our MAC.
	out, _ := inject(t, dp, 0, mkNS(0, other, want, peer6MAC))
	if out == nil || out[EthHeaderLen+IPv6HeaderLen] != icmp6NeighAdv {
		t.Fatal("no neighbor advertisement for our link-local")
	}
	if src := IP6(out[EthHeaderLen+8 : EthHeaderLen+24]); src != want {
		t.Fatalf("NA sourced from %x, want our link-local", src)
	}
	// Echo to it is answered in place (the scope guard exempts a local leaf).
	out, _ = inject(t, dp, 0, mkV6Echo(other, want, icmp6EchoReq, 7))
	if out == nil || out[EthHeaderLen+IPv6HeaderLen] != icmp6EchoReply {
		t.Fatal("echo to our link-local not answered")
	}
	// Any other link-local destination is still never forwarded.
	before := dp.Drops[ErrLinkLocal]
	if out, _ := inject(t, dp, 0, mkV6UDP(v6A, other, 4000, 4000, []byte("x"))); out != nil || dp.Drops[ErrLinkLocal] != before+1 {
		t.Fatal("a foreign link-local destination was forwarded")
	}
	// Port 1's link-local shares the table but not the link: arriving on
	// port 0 it is out of scope, not local delivery.
	ll1, _ := dp.LinkLocal6(1)
	before = dp.Drops[ErrLinkLocal]
	if out, _ := inject(t, dp, 0, mkV6Echo(other, ll1, icmp6EchoReq, 8)); out != nil || dp.Drops[ErrLinkLocal] != before+1 {
		t.Fatal("another interface's link-local was delivered on this link")
	}
	// A VLAN unit of port 0 shares the address; echo arriving on the unit is
	// answered on the unit, whichever interface installed the /128 last.
	unit := dp.AddInterface(0, 200)
	if got, ok := dp.SetInterfaceLinkLocal6(unit); !ok || got != want {
		t.Fatalf("vlan unit derived %x ok=%v, want the port's link-local", got, ok)
	}
	for _, in := range []struct {
		name string
		vlan uint16
	}{{"vlan unit", 200}, {"untagged port", 0}} {
		body := make([]byte, 8)
		body[0] = icmp6EchoReq
		out, _ = inject(t, dp, 0, mkV6(in.vlan, other, want, protoICMPv6, body, 64))
		if out == nil || out[len(out)-8] != icmp6EchoReply {
			t.Fatalf("%s: echo to the shared link-local not answered", in.name)
		}
	}
	dp.RemoveInterface(unit)

	// Our own solicitations: link-local target -> link-local source, global
	// target -> global source (RFC 4861 §7.2.2).
	llPeer := IP6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42}
	dp.AddRoute6(mask6(v6B, 64), 64, llPeer, 0)    // 2001:db8:2::/64 via fe80::42 on port 0
	dp.AddRoute6(mask6(dstV6, 16), 16, wanDst6, 0) // 3001::/16 via a global on port 0
	var nsSrc []IP6
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		if binary.BigEndian.Uint16(b[12:14]) == EtherTypeIPv6 && b[EthHeaderLen+IPv6HeaderLen] == icmp6NeighSol {
			nsSrc = append(nsSrc, IP6(b[EthHeaderLen+8:EthHeaderLen+24]))
		}
	}
	for _, dst := range []IP6{v6B, dstV6} {
		pkt := mkV6UDP(v6A, dst, 4000, 4000, []byte("x"))
		id, _ := dp.Pool.Alloc()
		copy(dp.Pool.Data(id)[Headroom:], pkt)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 1)
		f := dp.GetFrame()
		f.Buffers[0] = id
		f.N = 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	dp.TxHook = nil
	if len(nsSrc) != 2 || nsSrc[0] != want || nsSrc[1] != lanGw6 {
		t.Fatalf("NS sources %x, want [link-local, global]", nsSrc)
	}

	// Clear removes the /128 and the address; the global stays.
	dp.ClearInterfaceLinkLocal6(0)
	if _, ok := dp.LinkLocal6(0); ok || dp.ifs.entries[0].hasAddr6(want) {
		t.Fatal("link-local survived ClearInterfaceLinkLocal6")
	}
	if a := dp.Adj[dp.ifFib6(0).Lookup(&want)]; a.Kind == AdjLocal {
		t.Fatal("the /128 survived ClearInterfaceLinkLocal6")
	}
	if !dp.ifs.entries[0].hasAddr6(lanGw6) {
		t.Fatal("the global address went with it")
	}
	// A VLAN unit shares the port's MAC and therefore its link-local; the
	// generic teardown drain (RemoveInterface) takes it away again.
	sub := dp.AddInterface(0, 100)
	if got, ok := dp.SetInterfaceLinkLocal6(sub); !ok || got != want {
		t.Fatalf("vlan unit derived %x ok=%v, want the port's link-local", got, ok)
	}
	dp.RemoveInterface(sub)
	if _, ok := dp.LinkLocal6(sub); ok {
		t.Fatal("RemoveInterface left the derived link-local behind")
	}
	// No MAC, no address.
	noMAC := dp.AddInterface(3, 0)
	if _, ok := dp.SetInterfaceLinkLocal6(noMAC); ok {
		t.Fatal("an interface without a MAC got a link-local")
	}
}

// srcAddr6For does not depend on insertion order: a link-local target is
// answered from the link-local, an off-prefix global target from a global,
// whichever came first.
func TestSrcAddr6ForPrefersScope(t *testing.T) {
	ll := IP6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	e := &ifEntry{addrs6: []IP6{ll, lanGw6}}
	if got := e.srcAddr6For(dstV6); got != lanGw6 {
		t.Fatalf("global target sourced from %x, want the global", got)
	}
	if got := e.srcAddr6For(IP6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}); got != ll {
		t.Fatalf("link-local target sourced from %x, want the link-local", got)
	}
	if got := e.srcAddr6For(lanSrc6); got != lanGw6 {
		t.Fatalf("on-prefix target sourced from %x, want the same-/64 address", got)
	}
	if got := (&ifEntry{addrs6: []IP6{ll}}).srcAddr6For(dstV6); got != ll {
		t.Fatalf("link-local-only interface sourced from %x, want the link-local", got)
	}
}

// A port and its VLAN units share one MAC, so they derive the SAME
// link-local and share a single local /128 in a shared table. Whichever of
// them is torn down first must not take the address away from the others:
// the FIB entry is keyed by prefix alone, so an unconditional delete used to
// leave the survivors advertising an address they no longer answered.
func TestIPv6LinkLocalSurvivesASharingInterface(t *testing.T) {
	newRig := func() (*Dataplane, IP6, uint16) {
		dp := NewForwarder(Config{Routes: -1, Outputs: 2})
		dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
		dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
		dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
		dp.AddRoute6(IP6{}, 0, nh6, 1) // ::/0: what the address used to fall through to
		ll, ok := dp.SetInterfaceLinkLocal6(0)
		if !ok {
			t.Fatal("the port got no link-local")
		}
		unit := dp.AddInterface(0, 200)
		if got, ok := dp.SetInterfaceLinkLocal6(unit); !ok || got != ll {
			t.Fatalf("vlan unit derived %x ok=%v, want the port's %x", got, ok, ll)
		}
		return dp, ll, unit
	}
	// deliversLocally reports whether ip still resolves to one of our own
	// addresses in the port's table (rather than the default route).
	deliversLocally := func(dp *Dataplane, ip IP6) bool {
		adj := dp.ifFib6(0).Lookup(&ip)
		return adj != 0 && !fwdIsObj(adj) && dp.Adj[adj].Kind == AdjLocal
	}
	for _, c := range []struct {
		name string
		drop func(dp *Dataplane, unit uint16)
	}{
		{"the unit is deleted", func(dp *Dataplane, unit uint16) { dp.RemoveInterface(unit) }},
		{"the unit moves table", func(dp *Dataplane, unit uint16) { dp.ClearInterfaceLinkLocal6(unit) }},
		{"the unit is bridged", func(dp *Dataplane, unit uint16) {
			dp.ClearInterfaceLinkLocal6(unit)
			dp.SetInterfaceL2Bridge(unit, 1)
		}},
	} {
		dp, ll, unit := newRig()
		c.drop(dp, unit)
		if !deliversLocally(dp, ll) {
			t.Errorf("%s: the port's own link-local no longer delivers locally", c.name)
		}
		if _, ok := dp.LinkLocal6(0); !ok {
			t.Errorf("%s: the port lost its link-local entirely", c.name)
		}
	}
	// ...and the last one out does remove it.
	dp, ll, unit := newRig()
	dp.RemoveInterface(unit)
	dp.ClearInterfaceLinkLocal6(0)
	if deliversLocally(dp, ll) {
		t.Error("the /128 outlived its last owner")
	}
}

// Only a routed link of its own gets a link-local. Asking for one on a GRE
// tunnel used to panic (its port is 0xffff, not a port index).
func TestIPv6LinkLocalOnlyOnRoutedLinks(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.AddNeighborStatic(0, 0x0a000002, [6]byte{2, 2, 2, 2, 2, 9})

	gre := dp.AddGRETunnel(0x0a000001, 0x0a000002, GREOptions{})
	if _, ok := dp.SetInterfaceLinkLocal6(gre); ok {
		t.Error("a GRE tunnel got a link-local")
	}
	bridged := dp.AddInterface(0, 300)
	dp.SetInterfaceL2Bridge(bridged, 1)
	if _, ok := dp.SetInterfaceLinkLocal6(bridged); ok {
		t.Error("a bridge member got a link-local")
	}
	if _, ok := dp.SetInterfaceLinkLocal6(uint16(len(dp.ifs.entries) + 5)); ok {
		t.Error("an interface that does not exist got a link-local")
	}
	// The BVI sits in the same per-interface table as the domain's members
	// (that is how l2-flood finds its domain), but it is the router port.
	bvi := dp.AddBVI(1, [6]byte{0x02, 0, 0, 0, 5, 1})
	ll, ok := dp.SetInterfaceLinkLocal6(bvi)
	want := IP6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xfe, 0, 5, 1}
	if !ok || ll != want {
		t.Errorf("the BVI got %v ok=%v, want %v (a routed interface has a link-local)", ll, ok, want)
	}
	if !dp.ifs.entries[bvi].hasAddr6(want) {
		t.Error("the BVI's link-local was not installed as an address")
	}
}

// MPLS disposition re-enters IPv6 forwarding through its own lookup, so the
// scope rules have to hold there too: an explicit-null label is otherwise a
// way for any on-link peer to have a link-local or multicast destination
// carried away by whatever route covers it.
func TestIPv6ScopeHoldsThroughMplsDisposition(t *testing.T) {
	ll := IP6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99}
	mc := IP6{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}
	for _, c := range []struct {
		name string
		dst  IP6
		want ErrorCode
	}{
		{"link-local", ll, ErrLinkLocal},
		{"multicast", mc, ErrMulticast},
	} {
		dp := mplsRig(t)
		host6 := mkIP6(0x2001, 0x0db8, 1)
		host6[15] = 5
		dp.AddRoute6(IP6{}, 0, host6, 0) // the covering route it used to take
		pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(2, 0, true, 60)}, mplsPayload6(c.dst, 64))
		out, meta := inject(t, dp, 1, pkt)
		if out != nil {
			t.Errorf("%s: explicit-null disposition forwarded it out port %d", c.name, meta.OutputIf)
		}
		if dp.Drops[c.want] == 0 {
			t.Errorf("%s: not counted as %v, drops = %v", c.name, c.want, dp.Drops)
		}
	}
}

// An ICMPv6 error is routed back to the sender, so it must never carry a
// link-local source. Every routed interface now has a derived fe80::, so a
// v4-only transit port would otherwise answer an off-link sender from an
// address the next router discards -- and disclose its MAC doing it. Such an
// interface stays silent, as it did before it had any IPv6 address.
func TestIPv6ErrorNeverSourcedFromLinkLocal(t *testing.T) {
	rig := func(withGlobal bool) (*Dataplane, uint16) {
		dp := NewForwarder(Config{Routes: -1, Outputs: 2})
		dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
		dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
		dp.SetInterfaceLinkLocal6(0) // the arrival interface: link-local only
		if withGlobal {
			dp.SetInterfaceAddr6(0, lanGw6)
		}
		dp.SetInterfaceAddr6(1, nh6)
		dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
		dp.AddRoute6(IP6{}, 0, nh6, 1)
		return dp, 0
	}
	// hop limit 1 from an off-link (global) sender: the error would go back
	// to a global address, so a link-local source is not an option.
	expire := func(dp *Dataplane, in uint16) []byte {
		pkt := mkV6UDP(v6A, v6B, 4000, 4000, []byte("x"))
		pkt[EthHeaderLen+7] = 1 // hop limit
		out, _ := inject(t, dp, in, pkt)
		return out
	}
	// The arrival interface has only its derived link-local, but the egress
	// interface in the same table has a global: borrow it rather than lose
	// the error (a lost Packet Too Big is a PMTUD black hole).
	dp, in := rig(false)
	out := expire(dp, in)
	if out == nil {
		t.Fatal("no ICMPv6 error: the table has a global to source it from")
	}
	var src IP6
	copy(src[:], out[EthHeaderLen+8:EthHeaderLen+24])
	if src != nh6 {
		t.Errorf("borrowed source %x, want the other interface's global %x", src, nh6)
	}
	if dp.Drops[ErrTTLExpired] == 0 {
		t.Error("the packet was not dropped as hop-limit-expired")
	}
	// Nothing in the table has a global: stay silent rather than emit an
	// unroutable link-local source.
	dp = NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetInterfaceLinkLocal6(0)
	dp.SetInterfaceLinkLocal6(1)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{}, 0, nh6, 1)
	if out := expire(dp, 0); out != nil {
		s := out[EthHeaderLen+8 : EthHeaderLen+24]
		t.Errorf("a table with no global address answered anyway, source %x", s)
	}
	// With a global address it still answers, from the global.
	dp, in = rig(true)
	out = expire(dp, in)
	if out == nil {
		t.Fatal("an interface with a global address emitted no ICMPv6 error")
	}
	copy(src[:], out[EthHeaderLen+8:EthHeaderLen+24])
	if isLinkLocal6(src[:]) || src != lanGw6 {
		t.Errorf("ICMPv6 error sourced from %x, want the global %x", src, lanGw6)
	}
}

// The host stack's egress resolver bypasses ip6-lookup and knows only a
// table: a reply to an on-link fe80:: sender must not be resolved through
// the default route and emitted on another port.
func TestIPv6HostStackEgressHoldsScope(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetInterfaceLinkLocal6(0)
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.SetInterfaceAddr6(1, nh6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{}, 0, nh6, 1) // ::/0 via port 1
	for _, c := range []struct {
		name string
		dst  IP6
	}{
		{"link-local", IP6{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x66}},
		{"multicast", IP6{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}},
	} {
		if l2, port, st := dp.ResolveEgressL2v6(0, &c.dst); st != EgressNoRoute {
			t.Errorf("%s: resolved status=%v port=%d l2=%x, want no route", c.name, st, port, l2)
		}
	}
	global := nh6
	global[15] = 0x77
	if _, port, st := dp.ResolveEgressL2v6(0, &global); st != EgressOK || port != 1 {
		t.Errorf("a global still resolves via the default route: status=%v port=%d", st, port)
	}
}

// A bond owns the bundle's L3: a member port's untagged ingress classifies as
// the bond, so a link-local on the member could never be answered. The rule
// lives here, not in the runner, so every path that enslaves or frees a port
// carries it -- boot, a live member change, a bridge.
func TestIPv6LinkLocalFollowsBondMembership(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	for p := uint16(0); p < 3; p++ {
		dp.SetPortMAC(p, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, byte(p + 1)})
		dp.SetInterfaceLinkLocal6(p) // routed links at boot, before the bond exists
	}
	for p := uint16(0); p < 3; p++ {
		if _, ok := dp.LinkLocal6(p); !ok {
			t.Fatalf("port %d has no link-local before the bond", p)
		}
	}
	bond := dp.AddBond([6]byte{0x02, 0x0d, 0x57, 0xbb, 0xbb, 0x01}, []uint16{0, 1})
	for _, p := range []uint16{0, 1} {
		if ll, ok := dp.LinkLocal6(p); ok {
			t.Errorf("bond member port %d kept link-local %x", p, ll)
		}
		if _, ok := dp.SetInterfaceLinkLocal6(p); ok {
			t.Errorf("a bond member port %d was given a link-local on request", p)
		}
	}
	if _, ok := dp.SetInterfaceLinkLocal6(bond); !ok { // as the runner programs it
		t.Error("the bond itself was refused a link-local")
	}
	if _, ok := dp.LinkLocal6(2); !ok {
		t.Error("an unrelated port lost its link-local")
	}
	// Port 0 leaves the bundle: a routed link again.
	dp.SetBondMembers(bond, []uint16{1})
	if _, ok := dp.LinkLocal6(0); !ok {
		t.Error("a port that left the bond did not get its link-local back")
	}
	if ll, ok := dp.LinkLocal6(1); ok {
		t.Errorf("remaining bond member kept link-local %x", ll)
	}
	// And joining live takes it away again.
	dp.SetBondMembers(bond, []uint16{0, 1})
	if ll, ok := dp.LinkLocal6(0); ok {
		t.Errorf("a port that joined the bond live kept link-local %x", ll)
	}
}

// A BVI has no port of its own: its wire is the bridge domain, and its zero
// port field names physical port 0 by accident. ARP, ND and echo all leave
// through bvi-output for that reason; the ICMP error emitters did not, so a
// traceroute through an IRB gateway got nothing while a frame carrying the
// BVI's MAC went out an unrelated port. (Reachable for IPv6 only since every
// BVI derives a link-local and can borrow a global to answer with.)
func TestICMPErrorFromBVIBridgesIntoItsDomain(t *testing.T) {
	rig := func() (*Dataplane, uint16) {
		dp := NewForwarder(Config{Routes: -1, Outputs: 3})
		dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
		dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
		dp.SetInterfaceL2Bridge(1, 1) // port 1 is the domain's member
		bvi := dp.AddBVI(1, [6]byte{0x02, 0, 0, 0, 5, 1})
		dp.SetInterfaceLinkLocal6(bvi)  // the BVI is a routed interface: it has one
		dp.SetInterfaceAddr6(0, lanGw6) // the global the error borrows
		dp.SetInterfaceAddr6(2, nh6)
		dp.AddNeighbor6Static(2, nh6, [6]byte{2, 2, 2, 2, 2, 9})
		dp.AddRoute6(IP6{}, 0, nh6, 2)
		return dp, bvi
	}
	dp, bvi := rig()
	if _, ok := dp.LinkLocal6(bvi); !ok {
		t.Fatal("the BVI has no link-local to borrow a global beside")
	}
	pkt := mkV6UDP(v6A, v6B, 4000, 4000, []byte("x"))
	copy(pkt[0:6], []byte{0x02, 0, 0, 0, 5, 1}) // to the BVI MAC: bridged, then routed
	pkt[EthHeaderLen+7] = 1                     // hop limit
	out, meta := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatal("no ICMPv6 error from a BVI arrival")
	}
	// Observed at tx, AFTER bvi-output has resolved the domain: a bridged
	// frame carries the MEMBER the destination MAC was learned on (port 1
	// here). An injectToTx would have kept the BVI's own port field, which is
	// physical port 0 -- the wrong wire, and the bug this pins.
	if meta.OutputIf != 1 {
		t.Errorf("the error left on interface %d, want the bridge member 1 (0 = the BVI's accidental port)", meta.OutputIf)
	}
	var dst [6]byte
	copy(dst[:], out[0:6])
	if dst != [6]byte{0x02, 0xee, 0, 0, 0, 2} { // the sender's MAC (mkV6UDP)
		t.Errorf("error addressed to %x, want the sender", dst)
	}
}

// A member leaving an L2 bond is not a routed link: SetInterfaceL2Bridge put
// the member's untagged traffic in the l2Untagged table as the bond, nothing
// takes it back, and classifyEthSlow reads that table first. Handing it a
// link-local would advertise an address whose solicitations are bridged away.
func TestIPv6NoLinkLocalOnAnL2BondMember(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	for p := uint16(0); p < 2; p++ {
		dp.SetPortMAC(p, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, byte(p + 1)})
	}
	bond := dp.AddBond([6]byte{0x02, 0x0d, 0x57, 0xbb, 0xbb, 0x01}, []uint16{0, 1})
	dp.SetInterfaceL2Bridge(bond, 1) // an L2 bond: a bridge member
	dp.SetBondMembers(bond, []uint16{0})
	if ll, ok := dp.LinkLocal6(1); ok {
		t.Errorf("a port that left an L2 bond was given link-local %x, which nothing answers", ll)
	}
	if _, ok := dp.SetInterfaceLinkLocal6(1); ok {
		t.Error("a still-bridged port was given a link-local on request")
	}
}

// The ICMP error limiter must charge the ATTEMPT. An interface in a table with
// no global address can never source an error, so crediting only successful
// emissions left the gap check passing on every packet -- and every packet then
// paid for source selection, including borrowGlobal6's walk of the interface
// table, on the worker's fast path.
func TestICMPErrorLimiterChargesTheAttempt(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetInterfaceLinkLocal6(0) // no global anywhere in this table
	dp.SetInterfaceLinkLocal6(1)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{}, 0, nh6, 1)
	before := dp.teLastNs
	pkt := mkV6UDP(v6A, v6B, 4000, 4000, []byte("x"))
	pkt[EthHeaderLen+7] = 1 // hop limit
	if out, _ := inject(t, dp, 0, pkt); out != nil {
		t.Fatal("an error was emitted from a table with no global address")
	}
	if dp.teLastNs == before {
		t.Error("a failed emission left the limiter unarmed: every packet pays for source selection")
	}
	if dp.TimeExceeded != 0 {
		t.Errorf("TimeExceeded counted %d errors that were never sent", dp.TimeExceeded)
	}
}

// A group-bit source MAC is illegal on the wire; copied into the error's
// destination it makes the reply multicast, which a bridge domain floods to
// every member -- on demand, chosen by whoever sent the frame.
func TestNoICMPErrorTowardAGroupMAC(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.SetInterfaceAddr6(1, nh6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{}, 0, nh6, 1)
	pkt := mkV6UDP(v6A, v6B, 4000, 4000, []byte("x"))
	pkt[EthHeaderLen+7] = 1
	copy(pkt[6:12], []byte{0x01, 0x00, 0x5e, 0, 0, 0x01}) // group bit set in the SOURCE
	if out, _ := inject(t, dp, 0, pkt); out != nil {
		t.Errorf("an ICMPv6 error was addressed to a group MAC %x", out[0:6])
	}
	if dp.Drops[ErrTTLExpired] == 0 {
		t.Error("the packet itself was not dropped")
	}
}

// The IPv4 twin of the same rule, and the one that carries the NAT trap: this
// emitter is keyed on rxIf (the arrival interface) because NAT steering moves
// m.InputIf to the table's interface. A BVI arrival must be bridged whichever
// way the lookup was steered.
func TestICMPv4ErrorFromBVIBridgesIntoItsDomain(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetInterfaceL2Bridge(1, 1)
	bvi := dp.AddBVI(1, [6]byte{0x02, 0, 0, 0, 5, 1})
	dp.SetInterfaceAddr(bvi, 0x0a050001) // 10.5.0.1 on the gateway
	dp.SetInterfaceAddr(2, 0x0a140001)
	dp.AddNeighborStatic(2, 0x0a14000a, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0, 0, 0x0a14000a, 2) // default via port 2
	pkt := mkL4(0x0a05000a, 0x08080808, protoUDP, 4000, 4000)
	copy(pkt[0:6], []byte{0x02, 0, 0, 0, 5, 1}) // to the BVI MAC: bridged, then routed
	h := pkt[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[8] = 1 // TTL: expires at this hop
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	out, meta := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatal("no ICMPv4 error from a BVI arrival")
	}
	if meta.OutputIf != 1 {
		t.Errorf("the error left on interface %d, want the bridge member 1 (see the v6 twin)", meta.OutputIf)
	}
}

// NAT steering (the overlapping-VPC case) moves m.InputIf to the table's
// interface and remembers the arrival in rxIf. An ICMP error goes back the way
// the packet came, so every part of building it -- source address, source MAC,
// and the choice between a port and a bridge domain -- must read rxIf. Reading
// m.InputIf sent a BVI's error out physical port 0 whenever a rule steered it.
func TestICMPv4ErrorFollowsArrivalInterfaceUnderNATSteering(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetPortMAC(2, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x03})
	dp.SetInterfaceL2Bridge(1, 1) // port 1 is the domain's member
	bvi := dp.AddBVI(1, [6]byte{0x02, 0, 0, 0, 5, 1})
	dp.SetInterfaceAddr(bvi, 0x0a050001)
	dp.SetInterfaceAddr(2, 0x0a140001)
	// The domain has to know the sender's MAC, as it would after l2-input
	// learned it; otherwise the error floods instead of picking the member.
	dp.AddL2FibStatic(1, [6]byte{0x02, 0xee, 0, 0, 0, 2}, 1)

	pkt := mkL4(0x0a05000a, 0x08080808, protoUDP, 4000, 4000)
	copy(pkt[0:6], []byte{0x02, 0, 0, 0, 5, 1})
	copy(pkt[6:12], []byte{0x02, 0xee, 0, 0, 0, 2})
	id, ok := dp.Pool.Alloc()
	if !ok {
		t.Fatal("pool exhausted")
	}
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(len(pkt)), 1)
	m.L3Off = EthHeaderLen
	m.InputIf = bvi           // l2-input diverted the frame to the gateway
	dp.Pool.steerLookup(m, 2) // a masquerade rule with an out-interface
	var out []byte
	var meta PacketBuffer
	dp.TxHook = func(_ BufferID, mm *PacketBuffer, b []byte) { out = append([]byte(nil), b...); meta = *mm }
	if !dp.emitICMPError4(id, m, 11, 0, 0) {
		t.Fatal("no ICMP error emitted")
	}
	dp.RunPending()
	dp.TxHook = nil
	if out == nil {
		t.Fatal("the error never reached tx")
	}
	if meta.OutputIf != 1 {
		t.Errorf("the steered error left on interface %d, want the arrival domain's member 1 (0 = the BVI's accidental port, 2 = the steered-to port)", meta.OutputIf)
	}
}

// Which global gets borrowed matters: an operator expects a router to answer
// from its loopback, and a loopback does not come and go with a port.
func TestBorrowedICMPv6SourcePrefersALoopback(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetInterfaceLinkLocal6(0) // the arrival interface: link-local only
	dp.SetInterfaceAddr6(1, nh6) // a transit port, lower index than the loopback
	lo, _ := dp.AddLoopbackPair([6]byte{0x02, 0, 0, 0, 0xaa, 1}, [6]byte{0x02, 0, 0, 0, 0xaa, 2})
	loAddr := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	dp.SetInterfaceAddr6(lo, loAddr)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{}, 0, nh6, 1)
	pkt := mkV6UDP(v6A, v6B, 4000, 4000, []byte("x"))
	pkt[EthHeaderLen+7] = 1
	out, _ := inject(t, dp, 0, pkt)
	if out == nil {
		t.Fatal("no ICMPv6 error emitted")
	}
	var src IP6
	copy(src[:], out[EthHeaderLen+8:EthHeaderLen+24])
	if src != loAddr {
		t.Errorf("error sourced from %x, want the loopback %x", src, loAddr)
	}
}
