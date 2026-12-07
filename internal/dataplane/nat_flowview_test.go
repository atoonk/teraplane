package dataplane

import (
	"encoding/binary"
	"testing"
)

// The flow table keys a conversation by its INSIDE tuple. A packet arriving on
// a `nat outside` interface carries the outside one, so stateful policy on the
// public interface can only recognise it if the lookup resolves the NAT
// mapping first (nat_flowview.go). These pin that resolution directly, at the
// level where the failure is a wrong tuple rather than a lost ping.
//
// ICMP has its own case because it has its own convention: the query
// Identifier rides the source slot outbound and the DESTINATION slot on the
// return. The first version of this fix read the L4 port fields for ICMP,
// looked every ping up under (0, 0), found nothing, and left ping broken while
// TCP worked.

// mkICMPEchoRep builds the outside-to-inside reply to mkICMPEchoReq.
func mkICMPEchoRep(src, dst uint32, id, seq uint16) []byte {
	pkt := mkICMPEchoReq(src, dst, id, seq)
	ic := pkt[EthHeaderLen+IPv4HeaderLen:]
	ic[0] = 0 // echo reply
	binary.BigEndian.PutUint16(ic[2:4], 0)
	binary.BigEndian.PutUint16(ic[2:4], ChecksumFold(ChecksumSum(ic)))
	return pkt
}

// viewOf runs the resolver over a raw frame the way the ACL node does.
func viewOf(dp *Dataplane, pkt []byte) natInsideView {
	l3 := EthHeaderLen
	ihl := int(pkt[l3]&0x0f) * 4
	return dp.natInsideViewFor(pkt, l3, ihl, pkt[l3+9])
}

func TestNATInsideViewResolvesTCPReturn(t *testing.T) {
	dp, _ := cgRig(t, 1024)

	out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if out == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	extPort := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])

	// The reply as it arrives on the outside interface: to the external
	// address and the translated port.
	v := viewOf(dp, mkTCP(wanHost, natExt, 80, extPort))
	if !v.valid {
		t.Fatalf("no inside view for a live session's return packet: an established-only filter on the public interface would drop it")
	}
	if v.addr != lanHost || !v.hasPort || v.port != 1234 {
		t.Fatalf("inside view = %08x:%d (hasPort %v), want %08x:1234", v.addr, v.port, v.hasPort, lanHost)
	}
}

func TestNATInsideViewResolvesICMPReturn(t *testing.T) {
	dp, _ := cgRig(t, 1024)

	const origID = 4321
	out, _ := natInject(t, dp, 0, mkICMPEchoReq(lanHost, wanHost, origID, 1))
	if out == nil {
		t.Fatalf("outbound echo dropped: %v", dp.Drops)
	}
	extID := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen+4:])

	v := viewOf(dp, mkICMPEchoRep(wanHost, natExt, extID, 1))
	if !v.valid {
		t.Fatalf("no inside view for an echo reply: ping through CGNAT would fail under a stateful public filter")
	}
	if v.addr != lanHost {
		t.Fatalf("inside view dst = %08x, want %08x", v.addr, lanHost)
	}
	if !v.hasPort || v.port != origID {
		t.Fatalf("inside view id = %d (hasPort %v), want %d: the query Identifier is the ICMP port", v.port, v.hasPort, origID)
	}
}

// Traffic belonging to no session must NOT resolve: it has no conversation to
// join, and policy is entitled to see it as new (and deny it).
func TestNATInsideViewRefusesUnsolicited(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	if v := viewOf(dp, mkTCP(wanHost, natExt, 80, 9999)); v.valid {
		t.Fatalf("unsolicited inbound resolved to an inside view (%08x:%d): it would inherit a subscriber's flow state", v.addr, v.port)
	}
	if v := viewOf(dp, mkICMPEchoRep(wanHost, natExt, 1, 1)); v.valid {
		t.Fatalf("unsolicited echo reply resolved to an inside view (%08x:%d)", v.addr, v.port)
	}
}

// The key a lookup is built from must be the inside one, end to end: same
// conversation, same key, whichever interface the packet arrived on.
func TestFlowKeyMatchesAcrossNAT(t *testing.T) {
	dp, _ := cgRig(t, 1024)

	outbound := mkTCP(lanHost, wanHost, 1234, 80)
	var pf pktFields
	l3, ihl := EthHeaderLen, IPv4HeaderLen
	parseL4For(t, outbound, l3, ihl, &pf)
	inKey, ok := flowKeyFor(outbound, l3, ihl, flowProtoTCP, 0, &pf, natInsideView{})
	if !ok {
		t.Fatal("no flow key for the outbound packet")
	}

	out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if out == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	extPort := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])

	ret := mkTCP(wanHost, natExt, 80, extPort)
	var rpf pktFields
	parseL4For(t, ret, l3, ihl, &rpf)
	retKey, ok := flowKeyFor(ret, l3, ihl, flowProtoTCP, 0, &rpf, viewOf(dp, ret))
	if !ok {
		t.Fatal("no flow key for the return packet")
	}
	// Same conversation seen from the other side: the addresses and ports are
	// mirrored, so the keys are each other's reverse rather than identical.
	if retKey.addrs.src != inKey.addrs.dst || retKey.addrs.dst != inKey.addrs.src {
		t.Fatalf("return key addresses %08x->%08x are not the mirror of %08x->%08x",
			retKey.addrs.src, retKey.addrs.dst, inKey.addrs.src, inKey.addrs.dst)
	}
	if retKey.srcPort() != inKey.dstPort() || retKey.dstPort() != inKey.srcPort() {
		t.Fatalf("return key ports %d->%d are not the mirror of %d->%d",
			retKey.srcPort(), retKey.dstPort(), inKey.srcPort(), inKey.dstPort())
	}
}

// parseL4For fills the L4 fields flowKeyFor reads, the way the ACL node's
// parse does.
func parseL4For(t *testing.T, pkt []byte, l3, ihl int, pf *pktFields) {
	t.Helper()
	l4 := pkt[l3+ihl:]
	pf.hasL4 = true
	pf.sport = binary.BigEndian.Uint16(l4[0:2])
	pf.dport = binary.BigEndian.Uint16(l4[2:4])
}

// Static NAT resolves the same way PAT does. These two branches had no
// coverage at all: review verified them by hand on a running router, which is
// exactly the sort of thing that quietly stops being true.

func TestNATInsideViewResolvesPortForward(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP,
			ExtAddr: routerIP, ExtPort: 8080, IntAddr: lanHost, IntPort: 80}},
	})
	// An inbound connection to the forwarded port belongs to the conversation
	// the inside server will see, so the flow key has to name the server.
	v := viewOf(dp, mkTCP(wanHost, routerIP, 5555, 8080))
	if !v.valid || v.addr != lanHost || !v.hasPort || v.port != 80 {
		t.Fatalf("port-forward view = %+v, want %08x:80", v, lanHost)
	}
	// A port with no forward is not part of anything.
	if v := viewOf(dp, mkTCP(wanHost, routerIP, 5555, 9999)); v.valid {
		t.Fatalf("an unforwarded port resolved: %+v", v)
	}
}

func TestNATInsideViewResolvesOneToOne(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
	})
	// 1:1 rewrites the address and leaves the port alone, so the view says the
	// inside host and keeps the wire port.
	v := viewOf(dp, mkTCP(wanHost, natExt, 5555, 443))
	if !v.valid || v.addr != lanHost || !v.hasPort || v.port != 443 {
		t.Fatalf("1:1 view = %+v, want %08x:443", v, lanHost)
	}
	// Traffic to an address with no mapping stays on its wire tuple.
	if v := viewOf(dp, mkTCP(wanHost, routerIP, 5555, 443)); v.valid {
		t.Fatalf("an unmapped destination resolved: %+v", v)
	}
}
