package dataplane

import (
	"encoding/binary"
	"testing"
)

// A bridge domain whose gateway is taken away is a plain L2 domain again, as
// if it had booted without one: nothing is routed out of it and nothing in it
// is heard by the router. Stripping the BVI's addresses is not enough for
// that. The BVI's MAC stays in the domain's MAC table and the BVI stays bound
// to a routing table, so a host that still has the gateway's MAC in its ARP
// cache keeps being routed.

func arpReplyIn(outs [][]byte) []byte {
	for _, o := range outs {
		if binary.BigEndian.Uint16(o[12:14]) == etherTypeARP && binary.BigEndian.Uint16(o[14+6:14+8]) == arpOpReply {
			return o
		}
	}
	return nil
}

func TestDetachedBVINeitherRoutesNorHears(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	toWAN := mkIP4(bviMAC, hostA, 0, hostIP, wanDst, 17, []byte{1, 2, 3, 4})
	arp := mkArpReq(hostA, 0, hostIP, gwIP)

	// Control: the gateway routes and answers.
	if out, meta := inject(t, dp, 0, toWAN); out == nil || meta.OutputIf != 2 {
		t.Fatalf("control: the bound gateway did not route to the WAN (drops %v)", dp.Drops)
	}
	if outs, _ := injectAll(t, dp, 0, arp); arpReplyIn(outs) == nil {
		t.Fatal("control: the bound gateway did not answer ARP")
	}

	// The addresses go, the BVI stays: this is all an unbind used to do.
	dp.RemoveInterfaceAddr(bvi, gwIP, 24)
	if out, meta := inject(t, dp, 0, toWAN); out == nil || meta.OutputIf != 2 {
		t.Fatalf("control: an address-less BVI was expected to keep routing; the premise of this test is gone (drops %v)", dp.Drops)
	}

	dp.DetachBVI(1)
	if id, ok := dp.BVIFor(1); ok {
		t.Fatalf("the domain still names interface %d as its BVI", id)
	}
	if id, ok := dp.LookupL2Fib(1, bviMAC); ok {
		t.Fatalf("the gateway MAC is still in the domain's MAC table, on interface %d", id)
	}
	if _, ok := dp.BVIMAC(1); ok {
		t.Fatal("BVIMAC reports a MAC for a domain without a BVI")
	}

	// A frame to the old gateway MAC is unknown unicast now: flooded to the
	// other member, never to the WAN.
	punts := dp.L2.BviPunt
	outs, metas := injectAll(t, dp, 0, toWAN)
	if len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Fatalf("a frame to the old gateway MAC: %d copies, want one, flooded to port 1", len(outs))
	}
	if string(outs[0]) != string(toWAN) {
		t.Fatalf("the flooded frame was rewritten: %x", outs[0])
	}
	// A broadcast is flooded and not handed to the router.
	outs, _ = injectAll(t, dp, 0, arp)
	if arpReplyIn(outs) != nil {
		t.Fatal("the detached BVI answered ARP")
	}
	if dp.L2.BviPunt != punts {
		t.Fatalf("frames were handed to a detached BVI: %d punts", dp.L2.BviPunt-punts)
	}

	// A gateway given back to the domain is the same interface, with the MAC
	// it is given now.
	mac2 := [6]byte{0x02, 0xbb, 0x00, 0x00, 0x00, 0x02}
	if got := dp.AddBVI(1, mac2); got != bvi {
		t.Fatalf("AddBVI after a detach made interface %d, want the domain's own %d", got, bvi)
	}
	if got, ok := dp.BVIMAC(1); !ok || got != mac2 {
		t.Fatalf("BVIMAC = %x %v, want %x", got, ok, mac2)
	}
	if id, ok := dp.LookupL2Fib(1, mac2); !ok || id != bvi {
		t.Fatalf("the new gateway MAC is on interface %d (%v), want the BVI %d", id, ok, bvi)
	}
	if id, ok := dp.LookupL2Fib(1, bviMAC); ok {
		t.Fatalf("the old gateway MAC came back, on interface %d", id)
	}
	dp.SetInterfaceAddr(bvi, gwIP)
	dp.AddConnectedV4(0x0a000000, 24, bvi)
	toWAN2 := mkIP4(mac2, hostA, 0, hostIP, wanDst, 17, []byte{1, 2, 3, 4})
	if out, meta := inject(t, dp, 0, toWAN2); out == nil || meta.OutputIf != 2 {
		t.Fatalf("the gateway given back did not route to the WAN (drops %v)", dp.Drops)
	}
	outs, _ = injectAll(t, dp, 0, arp)
	reply := arpReplyIn(outs)
	if reply == nil {
		t.Fatal("the gateway given back did not answer ARP")
	}
	if [6]byte(reply[6:12]) != mac2 || [6]byte(reply[14+8:14+14]) != mac2 {
		t.Fatalf("the ARP reply carries %x / %x, want the new MAC %x", reply[6:12], reply[14+8:14+14], mac2)
	}
	// Idempotent while attached, whatever MAC is passed.
	if got := dp.AddBVI(1, bviMAC); got != bvi {
		t.Fatalf("AddBVI on an attached domain made interface %d", got)
	}
	if got, _ := dp.BVIMAC(1); got != mac2 {
		t.Fatalf("AddBVI on an attached domain changed its MAC to %x", got)
	}
}
