package dataplane

import (
	"encoding/binary"
	"testing"
)

// A filter can permit `state invalid`, so that connections go on after the table
// was lost. The first segment it lets through admits the connection as one that
// was picked up: both ends go on. It does not open one. An opening SYN is only
// established if an opening SYN has passed before.

const (
	synAck = tcpFlagSYN | tcpFlagACK
	ack    = tcpFlagACK
	syn    = tcpFlagSYN
)

// pickupPlaces are the places the filter that permits established and invalid,
// "pickup", can be in for a packet from the outside to the inside.
var pickupPlaces = []struct {
	name  string
	track map[uint16]bool
	at    map[uint16]ACLAttach
	setup func(dp *Dataplane)
}{
	{"on the output", trackBoth, map[uint16]ACLAttach{0: aclOut("pickup")}, nil},
	{"on the input", nil, map[uint16]ACLAttach{0: aclIn("resume"), 1: aclIn("pickup")}, nil},
	{"on the input, a filter on another output", nil, elsewhere(map[uint16]ACLAttach{0: aclIn("resume"), 1: aclIn("pickup")}), nil},
	{"on the input, a stateless output", nil, map[uint16]ACLAttach{0: {Ingress: []string{"resume"}, Egress: []string{"all"}}, 1: aclIn("pickup")}, nil},
	{"on the output, input filters", nil, map[uint16]ACLAttach{0: {Ingress: []string{"resume"}, Egress: []string{"pickup"}}, 1: aclIn("resume-in")}, nil},
	{"on the output, a forwarding policy", nil, map[uint16]ACLAttach{0: aclOut("pickup")}, func(dp *Dataplane) { routeAll(dp, 0, 1) }},
	{"on the input, a forwarding policy", nil, map[uint16]ACLAttach{0: aclIn("resume"), 1: aclIn("pickup")}, func(dp *Dataplane) { routeAll(dp, 0, 1) }},
}

func TestPickUpDoesNotOpen(t *testing.T) {
	for _, tc := range pickupPlaces {
		t.Run(tc.name, func(t *testing.T) {
			eachFam(t, func(t *testing.T, f admitFam) {
				r := newAdmitRig(t, tc.track, tc.at)
				if tc.setup != nil {
					tc.setup(r.dp)
				}
				in := func(what string, flags uint8, pass bool) { r.send(what, 1, f.tbck(5000, 443, flags), pass) }
				in("SYN", syn, false)
				in("ACK, permitted as invalid", ack, true)
				in("SYN after it", syn, false)
				in("SYN again", syn, false)
				r.hits("so far", "pickup", "inv", 1)
				in("data", ack, true)
				r.hits("so far", "pickup", "est", 1)
				r.send("the inside answers", 0, f.tout(443, 5000, ack), true)
				in("SYN after an answer", syn, false)
				in("data", ack, true)
				if got := oneFlow(t, r.h).Admission; got != "pickup" {
					t.Fatalf("shown as %q", got)
				}
			})
		})
	}
}

// Behind a port forward the SYN is looked up through the translation.
func TestPickUpDoesNotOpenAPortForward(t *testing.T) {
	cfg := NATConfig{Masquerade: admitMasq,
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP, ExtAddr: natExt, ExtPort: 8080, IntAddr: hpServer, IntPort: 80}}}
	for _, tc := range pickupPlaces[1:5] {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := natAdmitRig(t, cfg, map[uint16]ACLAttach{})
			r.dp.SetACL(admitACL(tc.track, tc.at))
			cl := func(f uint8) []byte { return mkTCPFlagsPkt(wanHost, natExt, 5000, 8080, f) }
			r.send("ACK", 1, cl(ack), true)
			r.send("SYN", 1, cl(syn), false)
			r.send("the server answers", 0, mkTCPFlagsPkt(hpServer, wanHost, 80, 5000, ack), true)
			r.send("SYN after an answer", 1, cl(syn), false)
			r.send("data", 1, cl(ack), true)
			r.flows("one connection", 1)
		})
	}
}

// Once an opening SYN is permitted the connection is like any other.
func TestPickUpThenAPermittedSYN(t *testing.T) {
	for _, exit := range []string{"output", "no filter on the output"} {
		t.Run(exit, func(t *testing.T) {
			eachFam(t, func(t *testing.T, f admitFam) {
				acl := func(filter string) ACLConfig {
					if exit == "output" {
						return admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut(filter)})
					}
					return admitACL(nil, elsewhere(map[uint16]ACLAttach{1: aclIn(filter)}))
				}
				r := newAdmitRig(t, nil, nil)
				r.dp.SetACL(acl("pickup"))
				r.send("ACK", 1, f.tbck(5000, 443, ack), true)
				r.send("SYN", 1, f.tbck(5000, 443, syn), false)
				r.dp.SetACL(acl("open"))
				r.send("SYN, permitted", 1, f.tbck(5000, 443, syn), true)
				r.hits("SYN", "open", "new", 1)
				if got := oneFlow(t, r.h).Admission; got != "admitted" {
					t.Fatalf("shown as %q", got)
				}
				r.send("its retransmission", 1, f.tbck(5000, 443, syn), true)
				r.send("SYN-ACK", 0, f.tout(443, 5000, synAck), true)
				r.send("ACK", 1, f.tbck(5000, 443, ack), true)
				r.hits("after the SYN", "open", "new", 1)
				r.hits("after the SYN", "open", "est", 2)
			})
		})
	}
}

// A SYN-ACK is a new packet to the filters. Permitted, it admits the connection
// it belongs to, and does not stand in for the SYN that opens one.
func TestSYNACKIsNotAnOpening(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("open")})
		r.send("SYN-ACK", 1, f.tbck(5000, 443, synAck), true)
		r.dp.SetACL(admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("est-out")}))
		r.send("SYN from the same end", 1, f.tbck(5000, 443, syn), false)
		r.send("SYN from the other", 0, f.tout(443, 5000, syn), false)
		r.send("data", 1, f.tbck(5000, 443, ack), true)
		r.send("SYN-ACK again", 1, f.tbck(5000, 443, synAck), true)
	})
}

// Both ends open at once: the first SYN that is permitted opens the connection
// for the other's as well.
func TestSimultaneousOpen(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est-out"), 1: aclOut("open")})
		r.send("SYN from the outside", 1, f.tbck(5000, 443, syn), false)
		r.send("SYN from the inside", 0, f.tout(443, 5000, syn), true)
		r.send("SYN from the outside", 1, f.tbck(5000, 443, syn), true)
		r.send("SYN-ACK", 0, f.tout(443, 5000, synAck), true)
		r.send("SYN-ACK", 1, f.tbck(5000, 443, synAck), true)
		r.hits("the inside's", "open", "new", 1)
		r.hits("the outside's", "est-out", "est", 2)
	})
}

// Every exit has to pass on that the packet was a SYN: a connection it opens is
// established for the retransmission too. The exits that change the packet are
// the ones to look at.
func TestOpeningIsCarriedToEveryExit(t *testing.T) {
	const far = uint32(0xc0a80209)
	far6 := mkIP6(0x2001, 0x0db8, 9)
	for _, under := range []string{"GRE over IPv4", "GRE over IPv6", "MPLS", "irb", "loopback pair", "segments"} {
		t.Run(under, func(t *testing.T) {
			r := newAdmitRig(t, nil, elsewhere(map[uint16]ACLAttach{0: aclIn("open-in")}))
			var tun, last uint16
			v6 := true
			switch under {
			case "GRE over IPv4":
				r.dp.SetInterfaceAddr(1, 0xcb007101)
				tun = r.dp.AddGRETunnel(0xcb007101, aWan, GREOptions{})
			case "GRE over IPv6":
				local := wanDst6
				local[15] = 1
				r.dp.SetInterfaceAddr6(1, local)
				tun = r.dp.AddGRETunnel6(local, wanDst6, GREOptions{})
			case "MPLS":
				r.dp.SetInterfaceMpls(1, true)
				r.dp.AddRouteV4Labels(far&^0xff, 24, aWan, 1, []uint32{16001})
				r.dp.AddRoute6Labels(far6, 64, wanDst6, 1, []uint32{16002})
			case "irb":
				r.dp.SetInterfaceL2Bridge(2, 1)
				bvi := r.dp.AddBVI(1, bviMAC)
				r.dp.BindInterfaceV4Fib(bvi, 0)
				r.dp.BindInterfaceV6Fib(bvi, 0)
				r.dp.AddNeighborStatic(bvi, far, hostA)
				r.dp.AddRouteV4(far&^0xff, 24, far, bvi)
				r.dp.AddNeighbor6Static(bvi, far6, hostA)
				r.dp.AddRoute6(far6, 64, far6, bvi)
				last = bvi
			case "loopback pair":
				macB := [6]byte{2, 0, 0, 0, 9, 0xb0}
				a, b := r.dp.AddLoopbackPair([6]byte{2, 0, 0, 0, 9, 0xa0}, macB)
				r.dp.V4FibIndex(7)
				r.dp.V6FibIndex(7)
				for _, i := range []uint16{b, 2} {
					r.dp.BindInterfaceV4Fib(i, 7)
					r.dp.BindInterfaceV6Fib(i, 7)
				}
				// By way of the cable to the far host in table 7, on port 2.
				near6 := mkIP6(0x2001, 0x0db8, 8)
				r.dp.AddNeighborStatic(a, 0x0a090002, macB)
				r.dp.AddRouteV4(far&^0xff, 24, 0x0a090002, a)
				r.dp.AddNeighbor6Static(a, near6, macB)
				r.dp.AddRoute6(far6, 64, near6, a)
				r.dp.AddNeighborStatic(2, far, hostA)
				r.dp.AddRouteV4(far&^0xff, 24, far, 2)
				r.dp.AddNeighbor6Static(2, far6, hostA)
				r.dp.AddRoute6(far6, 64, far6, 2)
				last = b
			case "segments":
				v6 = false
				r.dp.AddRouteV4(far&^0xff, 24, aWan, 1)
			}
			if tun != 0 {
				r.dp.AddRouteViaGRE4(0, far&^0xff, 24, tun)
				r.dp.AddRouteViaGRE6(0, far6, 64, tun)
			}
			if last != 0 {
				// Port 2 has traffic here, and the output filter is on port 1.
				c := admitACL(nil, map[uint16]ACLAttach{0: aclIn("open-in"), 1: aclOut("open")})
				c.MaxIf = last
				r.dp.SetACL(c)
			}
			if under == "segments" {
				pkt := make([]byte, EthHeaderLen+IPv4HeaderLen+20+3000)
				copy(pkt, mkTCPFlagsPkt(aLan, far, 40000, 443, syn))
				ip := pkt[EthHeaderLen:]
				binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
				ip[10], ip[11] = 0, 0
				binary.BigEndian.PutUint16(ip[10:], ChecksumIPv4(ip[:IPv4HeaderLen]))
				ip[IPv4HeaderLen+12] = 0x50
				h := EthHeaderLen + IPv4HeaderLen
				if o, _ := injectGSOChain(t, r.dp, 0, pkt, gsoTypeTCPv4, 1400, h+20, h); len(o) < 2 {
					t.Fatalf("setup: %d segments (drops %v)", len(o), r.dp.Drops)
				}
			} else {
				r.send("SYN", 0, mkTCPFlagsPkt(aLan, far, 40000, 443, syn), true)
			}
			r.send("its retransmission", 0, mkTCPFlagsPkt(aLan, far, 40000, 443, syn), true)
			r.hits("IPv4", "open-in", "est", 1)
			if v6 {
				r.send("IPv6 SYN", 0, admitTCP6(lanSrc6, far6, 40000, 443, syn), true)
				r.send("its retransmission", 0, admitTCP6(lanSrc6, far6, 40000, 443, syn), true)
				r.hits("IPv6", "open-in", "est", 2)
			}
		})
	}
}

// What `show flows` says is what the next packet meets.
func TestShownAdmissionIsWhatTheFilterDoes(t *testing.T) {
	r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est")})
	r.send("a refused SYN", 1, mkTCPFlagsPkt(aWan, aLan, 5000, 443, syn), false)
	r.send("the inside's own", 0, mkTCPFlagsPkt(aLan, aWan, 6000, 443, syn), true)
	r.send("a datagram", 0, mkUDPPol(aLan, aWan, 7000, 53), true)
	flows, _ := r.h.Snapshot(FlowFilter{}, 1_000_000)
	want := map[uint16]string{5000: "observed", 6000: "admitted", 7000: "admitted"}
	for _, f := range flows {
		if f.Admission != want[f.SrcPort] {
			t.Errorf("port %d shown as %q, want %q", f.SrcPort, f.Admission, want[f.SrcPort])
		}
	}
	if len(flows) != len(want) {
		t.Fatalf("%d flows, want %d", len(flows), len(want))
	}
}

// The input reads the conversation of a SYN to a published server through the
// translation, and with no output filter it is admitted once nat44 has made it.
func TestSYNOpensAPortForwardWithoutOutputFilters(t *testing.T) {
	r, _ := natAdmitRig(t, NATConfig{Masquerade: admitMasq,
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP, ExtAddr: natExt, ExtPort: 8080, IntAddr: hpServer, IntPort: 80}}},
		map[uint16]ACLAttach{})
	r.dp.SetACL(admitACL(nil, map[uint16]ACLAttach{0: aclIn("est"), 1: aclIn("open-in")}))
	r.dp.SetFeature("acl-output", false)
	client := mkTCPFlagsPkt(wanHost, natExt, 5000, 8080, syn)
	r.send("SYN", 1, client, true)
	r.send("its retransmission", 1, client, true)
	r.hits("the SYN", "open-in", "new", 1)
	r.hits("its retransmission", "open-in", "est", 1)
	r.send("SYN-ACK", 0, mkTCPFlagsPkt(hpServer, wanHost, 80, 5000, synAck), true)
	r.hits("SYN-ACK", "est", "est", 1)
}
