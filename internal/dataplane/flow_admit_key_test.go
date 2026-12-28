package dataplane

import (
	"encoding/binary"
	"testing"
)

// The flow key a packet arrived under goes along to its exit and is what is
// admitted there (BufferPool.arriveKey). It is evidence, so it must never
// outlive the packet or pass to another one. Each test here is one event in the
// life of a buffer.

// stale is the key of a conversation that nothing in a test sends a packet of.
var stale = makeSessKey(protoUDP, 0x0a0000c8, 0xcb0071c8, 1, 1, 0)

// staleRig has a record of the stale conversation, and its key left in every
// buffer, as if no path had ever cleared one.
func staleRig(t *testing.T, track map[uint16]bool, at map[uint16]ACLAttach) (r *admitRig, admitted func() bool) {
	t.Helper()
	r = newAdmitRig(t, track, at)
	idx := mustCreate(t, r.h.ft, stale, 1)
	p := r.dp.Pool
	for i := range p.waits {
		p.setWaits(BufferID(i), waitsV4)
		p.arriveKey[i] = stale
	}
	return r, func() bool { return r.h.ft.at(idx).state.Load()&flowStAdmitted != 0 }
}

// noKeys checks that no buffer has a mark, and that the count agrees.
func noKeys(t *testing.T, what string, p *BufferPool) {
	t.Helper()
	for i, w := range p.waits {
		if w != waitsNone {
			t.Fatalf("%s: buffer %d still has a key", what, i)
		}
	}
	if p.waitsLive != 0 {
		t.Fatalf("%s: %d keys counted, none there", what, p.waitsLive)
	}
}

// Every way a buffer goes back to where it can be reused.
func TestArrivalKeyEndsWithTheBuffer(t *testing.T) {
	hold := func(p *BufferPool, ids ...BufferID) {
		p.keepArrivals()
		for _, id := range ids {
			p.setWaits(id, waitsV4)
			p.arriveKey[id] = stale
		}
		if p.waitsLive != len(ids) {
			t.Fatalf("setup: %d keys, want %d", p.waitsLive, len(ids))
		}
	}
	for _, external := range []bool{false, true} {
		pool := func() (*BufferPool, []BufferID) {
			var p *BufferPool
			if external {
				p = newExternal(t, 16, 2048, 2048)
				for i := 0; i < 16; i++ {
					p.Park(BufferID(i))
				}
			} else {
				p = newOwnPool(16, 2048, 2048) // never checked: Park is not for a held buffer
			}
			var ids []BufferID
			for i := 0; i < 3; i++ {
				id, ok := p.Alloc()
				if !ok {
					t.Fatal("setup: no buffer")
				}
				ids = append(ids, id)
			}
			return p, ids
		}
		for _, tc := range []struct {
			name string
			end  func(p *BufferPool, ids []BufferID)
		}{
			{"Free", func(p *BufferPool, ids []BufferID) {
				for _, id := range ids {
					p.Free(id)
				}
			}},
			{"FreeN", func(p *BufferPool, ids []BufferID) { p.FreeN(ids) }},
			{"FreeChain", func(p *BufferPool, ids []BufferID) {
				p.chain[ids[0]].next, p.chain[ids[1]].next = ids[1]+1, ids[2]+1
				p.FreeChain(ids[0])
			}},
			{"LoanOut", func(p *BufferPool, ids []BufferID) {
				for _, id := range ids {
					p.LoanOut(id)
				}
			}},
			{"Park", func(p *BufferPool, ids []BufferID) {
				for _, id := range ids {
					p.Park(id)
				}
			}},
			{"ResetToFull", func(p *BufferPool, ids []BufferID) { p.ResetToFull() }},
		} {
			p, ids := pool()
			hold(p, ids...)
			tc.end(p, ids)
			noKeys(t, tc.name, p)
		}
	}
}

// A frame that is transmitted in place comes back from the kernel without a
// free. What NAT noted about its last packet must not be there either: it says
// which interface, and so which subscriber's table, a packet came from.
func TestLoanedOutFrameIsNotSteered(t *testing.T) {
	p := newExternal(t, 4, 2048, 2048)
	m := p.Meta(1)
	m.Reset(Headroom, 60, 3)
	p.steerLookup(m, 5)
	p.LoanOut(1)
	m.Reset(Headroom, 60, 7)
	if got := p.rxIf(1, m); got != 7 || p.steeredLive != 0 {
		t.Fatalf("the next packet in the frame arrived on %d, want 7 (%d steered)", got, p.steeredLive)
	}
}

// Whatever becomes of a packet that waits, nothing is left when it is gone.
func TestArrivalKeyIsGoneWithThePacket(t *testing.T) {
	r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("open")})
	r.send("passed", 0, mkUDPPol(aLan, aWan, 7000, 53), true)
	noKeys(t, "passed", r.dp.Pool)
	r.send("refused", 1, mkUDPPol(aWan, aLan, 53, 7001), false)
	noKeys(t, "refused", r.dp.Pool)
	r.send("no route", 0, mkUDPPol(aLan, 0xc6336409, 7000, 53), false)
	noKeys(t, "no route", r.dp.Pool)
	r.send("IPv6 refused", 1, mkV6UDP(wanDst6, lanSrc6, 53, 7001, nil), false)
	noKeys(t, "IPv6 refused", r.dp.Pool)
}

// A packet in a buffer with an old key: the input replaces it or drops it.
func TestFreshArrivalReplacesTheKey(t *testing.T) {
	icmpErr := mkICMPEchoReq(aLan, aWan, 1, 1)
	icmpErr[EthHeaderLen+IPv4HeaderLen] = 3
	for _, tc := range []struct {
		name  string
		track map[uint16]bool
		pkt   []byte
	}{
		{"tracked", map[uint16]bool{0: true}, mkUDPPol(aLan, aWan, 7000, 53)},
		{"tracked, IPv6", map[uint16]bool{0: true}, mkV6UDP(lanSrc6, wanDst6, 7000, 53, nil)},
		{"untracked interface", map[uint16]bool{1: true}, mkUDPPol(aLan, aWan, 7000, 53)},
		{"untracked interface, IPv6", map[uint16]bool{1: true}, mkV6UDP(lanSrc6, wanDst6, 7000, 53, nil)},
		{"a later fragment", map[uint16]bool{0: true}, laterFragment(aLan, aWan, protoUDP, 7, false)},
		{"an ICMP error", map[uint16]bool{0: true}, icmpErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, admitted := staleRig(t, tc.track, elsewhere(map[uint16]ACLAttach{}))
			r.send("the packet", 0, tc.pkt, true)
			if admitted() {
				t.Fatal("it admitted the conversation of the packet before it")
			}
		})
	}
	t.Run("a stateless filter and no tracking", func(t *testing.T) {
		r, admitted := staleRig(t, nil, elsewhere(map[uint16]ACLAttach{0: aclIn("all")}))
		r.send("the packet", 0, mkUDPPol(aLan, aWan, 7000, 53), true)
		if admitted() {
			t.Fatal("it admitted the conversation of the packet before it")
		}
		r.hits("the packet", "all", "all", 1)
	})
	t.Run("established", func(t *testing.T) {
		r, admitted := staleRig(t, trackBoth, elsewhere(map[uint16]ACLAttach{}))
		k := makeSessKey(protoUDP, aLan, aWan, 7000, 53, 0)
		mustCreate(t, r.h.ft, k, 1)
		r.h.ft.admit(k, flowStAdmitted)
		r.send("the packet", 0, mkUDPPol(aLan, aWan, 7000, 53), true)
		if admitted() {
			t.Fatal("it admitted the conversation of the packet before it")
		}
	})
	t.Run("the packet's own is admitted", func(t *testing.T) {
		r, _ := staleRig(t, trackBoth, elsewhere(map[uint16]ACLAttach{0: aclOut("est")}))
		r.send("opener", 0, mkUDPPol(aLan, aWan, 7000, 53), true)
		r.send("answer", 1, mkUDPPol(aWan, aLan, 53, 7000), true)
	})
}

// watchOutput notes, for every packet that reaches the output filters of either
// family, whether it still has a key.
func watchOutput(dp *Dataplane) *[]bool {
	seen := &[]bool{}
	for _, name := range []string{"acl-output", "acl6-output"} {
		id, _ := dp.NodeByName(name)
		node := &dp.Nodes[id]
		fn := node.Fn
		node.Fn = func(dp *Dataplane, n *Node, in *Frame) {
			for _, b := range in.Buffers[:in.N] {
				*seen = append(*seen, dp.Pool.waiting(b))
			}
			fn(dp, n, in)
		}
	}
	return seen
}

// The inner packet of a tunnel admits its conversation at the encapsulation.
// The outer packet is another packet: it has no key, and an output filter on
// the underlay that permits it admits nothing.
func TestOuterPacketHasNoKey(t *testing.T) {
	const far = uint32(0xc0a80209)
	rig := func(t *testing.T) *admitRig {
		r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est-out"), 1: aclOut("all")})
		r.dp.SetInterfaceAddr(1, 0xcb007101)
		tun := r.dp.AddGRETunnel(0xcb007101, aWan, GREOptions{})
		r.dp.AddRouteViaGRE4(0, 0xc0a80200, 24, tun)
		return r
	}
	far6 := mkIP6(0x2001, 0x0db8, 9)
	for _, under := range []string{"IPv4", "IPv6"} {
		t.Run("encapsulated in "+under, func(t *testing.T) {
			r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est-out"), 1: aclOut("all")})
			var tun uint16
			if under == "IPv4" {
				r.dp.SetInterfaceAddr(1, 0xcb007101)
				tun = r.dp.AddGRETunnel(0xcb007101, aWan, GREOptions{})
			} else {
				local := wanDst6
				local[15] = 1
				r.dp.SetInterfaceAddr6(1, local)
				tun = r.dp.AddGRETunnel6(local, wanDst6, GREOptions{})
			}
			r.dp.AddRouteViaGRE4(0, 0xc0a80200, 24, tun)
			r.dp.AddRouteViaGRE6(0, far6, 64, tun)
			seen := watchOutput(r.dp)
			r.send("IPv4 opener", 0, mkUDPPol(aLan, far, 7000, 53), true)
			r.send("IPv6 opener", 0, mkV6UDP(lanSrc6, far6, 7000, 53, nil), true)
			if len(*seen) != 2 || (*seen)[0] || (*seen)[1] {
				t.Fatalf("outer packets at the output filter, with a key: %v; want two, without", *seen)
			}
			r.send("IPv4 answer", 1, mkUDPPol(far, aLan, 53, 7000), true)
			r.send("IPv6 answer", 1, mkV6UDP(far6, lanSrc6, 53, 7000, nil), true)
		})
	}
	t.Run("not encapsulated", func(t *testing.T) {
		r := rig(t)
		p := mkUDPPol(aLan, far, 7000, 53)
		ip := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
		ip[8], ip[10], ip[11] = 1, 0, 0
		binary.BigEndian.PutUint16(ip[10:], ChecksumIPv4(ip))
		inject(t, r.dp, 0, p) // Time Exceeded may leave, the packet does not
		if r.dp.Drops[ErrTTLExpired] != 1 {
			t.Fatalf("setup: not expired: %v", r.dp.Drops)
		}
		noKeys(t, "expired at the tunnel", r.dp.Pool)
		r.send("reverse", 1, mkUDPPol(far, aLan, 53, 7000), false)
	})
	// What NAT noted about the inner packet's arrival is the inner packet's.
	t.Run("not steered", func(t *testing.T) {
		r := rig(t)
		id, _ := r.dp.Pool.Alloc()
		m := r.dp.Pool.Meta(id)
		pkt := mkUDPPol(aLan, far, 7000, 53)
		copy(r.dp.Pool.Data(id)[Headroom:], pkt)
		m.Reset(Headroom, uint16(len(pkt)), 0)
		m.L3Off = EthHeaderLen
		r.dp.Pool.steerLookup(m, 1)
		m.NextHop = r.dp.v4FibForIf(0).Lookup(far)
		if !r.dp.encapMidchain4(m, r.dp.Pool.Data(id)) {
			t.Fatal("setup: not encapsulated")
		}
		if got := r.dp.arrivedOn(id, m); got != m.InputIf {
			t.Fatalf("the outer packet arrived on %d, want the tunnel, %d", got, m.InputIf)
		}
		r.dp.Pool.Free(id)
	})
}

// What the router makes of a packet, or copies from it, is not that packet.
func TestCopiesAndErrorsHaveNoKey(t *testing.T) {
	// A frame routed into a bridge domain and flooded to two members.
	r := newAdmitRig(t, trackBoth, elsewhere(map[uint16]ACLAttach{0: aclOut("est")}))
	dp := r.dp
	p5 := dp.AddInterface(1, 100)
	p6 := dp.AddInterface(2, 100)
	dp.SetInterfaceL2Bridge(p5, 1)
	dp.SetInterfaceL2Bridge(p6, 1)
	bvi := dp.AddBVI(1, bviMAC)
	dp.BindInterfaceV4Fib(bvi, 0)
	const host = uint32(0xc6336409)
	dp.AddNeighborStatic(bvi, host, hostA)
	dp.AddRouteV4(0xc6336400, 24, host, bvi)
	send := func(pkt []byte) (n int) {
		id, _ := dp.Pool.Alloc()
		copy(dp.Pool.Data(id)[Headroom:], pkt)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
		dp.TxHook = func(id BufferID, _ *PacketBuffer, _ []byte) {
			n++
			if dp.Pool.waiting(id) {
				t.Error("a frame left with a key")
			}
		}
		f := dp.GetFrame()
		f.Buffers[0], f.N = id, 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
		dp.TxHook = nil
		return n
	}
	if n := send(mkUDPPol(aLan, host, 7000, 53)); n != 2 {
		t.Fatalf("setup: %d copies, want 2 (drops %v)", n, dp.Drops)
	}
	noKeys(t, "flooded", dp.Pool)
	id, _ := dp.Pool.Alloc()
	dp.Pool.Meta(id).Reset(Headroom, 60, 0)
	dp.Pool.setWaits(id, waitsV4)
	if c, ok := dp.cloneBuffer(id, dp.Pool.Meta(id)); !ok || dp.Pool.waiting(c) {
		t.Fatal("a copy took the key of its original")
	}
	dp.Pool.Free(id)

	// An ICMP error about a packet that waits.
	r = newAdmitRig(t, trackBoth, elsewhere(map[uint16]ACLAttach{0: aclOut("est")}))
	dp = r.dp
	dp.SetInterfaceAddr(0, 0x0a000001)
	pkt := mkUDPPol(aLan, aWan, 7000, 53)
	ip := pkt[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	ip[8], ip[10], ip[11] = 1, 0, 0
	binary.BigEndian.PutUint16(ip[10:], ChecksumIPv4(ip))
	if n := send(pkt); n != 1 || dp.TimeExceeded != 1 {
		t.Fatalf("setup: %d packets, %d Time Exceeded", n, dp.TimeExceeded)
	}
	noKeys(t, "expired", dp.Pool)
	r.send("reverse of the expired packet", 1, mkUDPPol(aWan, aLan, 53, 7000), false)
}

// A packet that waits for a neighbor keeps its key, whatever passes meanwhile.
// When the last output filter goes it is not kept any longer: the input's permit
// is the last word then, and the conversation is admitted with that change,
// while the packet is still waiting.
func TestParkedPacketKeepsItsKey(t *testing.T) {
	const far = uint32(0xc6336409)
	for _, last := range []bool{false, true} {
		r := newAdmitRig(t, trackBoth, elsewhere(map[uint16]ACLAttach{0: aclOut("est")}))
		r.dp.SetInterfaceAddr(1, 0xc6336401)
		r.dp.AddConnectedV4(0xc6336400, 24, 1)
		inject(t, r.dp, 0, mkUDPPol(aLan, far, 7000, 53)) // an ARP request leaves
		if r.dp.Pool.waitsLive != 1 {
			t.Fatalf("setup: %d packets wait, want the parked one", r.dp.Pool.waitsLive)
		}
		r.send("another", 0, mkUDPPol(aLan, aWan, 7001, 53), true)
		if last {
			r.dp.SetACL(admitACL(trackBoth, nil)) // admitted here, not on release
			noKeys(t, "no output filter any more", r.dp.Pool)
			r.dp.SetACL(admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut("est")}))
		} else {
			r.send("not admitted while it waits", 1, mkUDPPol(far, aLan, 53, 7000), false)
			r.dp.AddNeighborStatic(1, far, [6]byte{2, 2, 2, 2, 2, 8})
			r.dp.RunPending()
			noKeys(t, "released", r.dp.Pool)
		}
		r.send("answer", 1, mkUDPPol(far, aLan, 53, 7000), true)
	}
}

// Every segment of a super-frame is a packet of its conversation.
func TestSegmentsCarryTheKey(t *testing.T) {
	r := newAdmitRig(t, trackBoth, elsewhere(map[uint16]ACLAttach{0: aclOut("est")}))
	p := r.dp.Pool
	frame, hdrLen, csumStart := gsoBuildTCP4(3000, 1, gsoTCPFlagPSH)
	id, _ := p.AllocChainFrom(frame)
	m := p.Meta(id)
	m.GSOType, m.L3Off = gsoTypeTCPv4, EthHeaderLen
	p.SetGSO(id, 0, 1000, hdrLen, csumStart, 16)
	p.setWaits(id, waitsV4|waitsOpening)
	p.arriveKey[id] = stale
	var out [gsoMaxOutSegs]BufferID
	n, ok := r.dp.segmentChain(id, m, 1500, &out)
	if !ok || n < 2 {
		t.Fatalf("setup: %d segments", n)
	}
	for _, s := range out[:n] {
		if p.waits[s] != waitsV4|waitsOpening || p.arriveKey[s] != stale {
			t.Fatalf("a segment has mark %d and key %+v", p.waits[s], p.arriveKey[s])
		}
	}
	p.FreeN(out[:n])
	p.FreeChain(id)
	noKeys(t, "freed", p)
}
