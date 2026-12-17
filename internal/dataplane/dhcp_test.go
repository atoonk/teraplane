package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

type dhcpSinkT struct {
	ifs  []uint16
	pkts [][]byte
}

func (s *dhcpSinkT) DHCPPacket(ifID uint16, l3 []byte) {
	s.ifs = append(s.ifs, ifID)
	s.pkts = append(s.pkts, append([]byte(nil), l3...))
}

var bcastMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// dhcpReply is a server (192.0.2.254) reply, UDP 67 -> 68.
func dhcpReply(dstMAC [6]byte, vlan uint16, dstIP uint32) []byte {
	u := make([]byte, 8+16)
	binary.BigEndian.PutUint16(u[0:], 67)
	binary.BigEndian.PutUint16(u[2:], 68)
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	return mkIP4(dstMAC, vrFarMAC, vlan, 0xc00002fe, dstIP, protoUDP, u)
}

func TestDHCPRx(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			sub := dp.AddInterface(0, 100)
			sink := &dhcpSinkT{}
			dp.SetDHCPSink(sink)
			dp.SetDHCP(0, true)
			dp.SetDHCP(sub, true)
			consumed := dp.Drops[ErrLocalConsumed]

			cases := []struct {
				name string
				pkt  []byte
				ifID uint16
				l3   int
			}{
				{"broadcast", dhcpReply(bcastMAC, 0, 0xffffffff), 0, EthHeaderLen},
				{"unicast to yiaddr and the port MAC", dhcpReply(vrIfMAC, 0, 0xc0000263), 0, EthHeaderLen},
				{"renewing, to the leased address", dhcpReply(vrIfMAC, 0, vrOwn), 0, EthHeaderLen},
				{"VLAN", dhcpReply(bcastMAC, 100, 0xffffffff), sub, EthHeaderLen + VlanTagLen},
			}
			for i, c := range cases {
				if out := path.send(t, dp, 0, c.pkt); out != nil {
					t.Fatalf("%s: sent on", c.name)
				}
				if len(sink.pkts) != i+1 || sink.ifs[i] != c.ifID || !bytes.Equal(sink.pkts[i], c.pkt[c.l3:]) {
					t.Fatalf("%s: not handed over right (%d pkts, ifs %v)", c.name, len(sink.pkts), sink.ifs)
				}
			}
			if got := dp.Drops[ErrLocalConsumed] - consumed; got != uint64(len(cases)) {
				t.Fatalf("local-consumed grew by %d, want %d", got, len(cases))
			}

			n := len(sink.pkts)
			// Not a reply: a fragment, a request (68 -> 67), a truncated UDP header.
			frag := dhcpReply(bcastMAC, 0, 0xffffffff)
			frag[EthHeaderLen+6] = 0x20 // more fragments
			req := dhcpReply(bcastMAC, 0, 0xffffffff)
			req[EthHeaderLen+IPv4HeaderLen+1], req[EthHeaderLen+IPv4HeaderLen+3] = 68, 67
			short := dhcpReply(bcastMAC, 0, 0xffffffff)[:EthHeaderLen+IPv4HeaderLen+3]
			for _, p := range [][]byte{frag, req, short} {
				path.send(t, dp, 0, p)
			}
			// An interface that runs no client.
			path.send(t, dp, 1, dhcpReply(bcastMAC, 0, 0xffffffff))
			path.send(t, dp, 1, dhcpReply(vrUpMAC, 0, vrUp))
			if len(sink.pkts) != n {
				t.Fatalf("%d packets reached the sink that should not have", len(sink.pkts)-n)
			}

			// Off again, and the check is gone; no sink still consumes.
			dp.SetDHCP(0, false)
			dp.SetDHCP(sub, false)
			if dp.hasDHCP {
				t.Fatal("hasDHCP still set")
			}
			path.send(t, dp, 0, dhcpReply(bcastMAC, 0, 0xffffffff))
			if len(sink.pkts) != n {
				t.Fatal("reply taken after SetDHCP(false)")
			}
			dp.SetDHCPSink(nil)
			dp.SetDHCP(0, true)
			consumed = dp.Drops[ErrLocalConsumed]
			path.send(t, dp, 0, dhcpReply(bcastMAC, 0, 0xffffffff))
			if dp.Drops[ErrLocalConsumed] != consumed+1 {
				t.Fatal("reply with no sink not consumed")
			}
		})
	}
}

// The bridge hands the gateway of a domain (its irb unit) the replies the
// DHCP client is waiting for, as it does on a routed port. A broadcast reply
// is also flooded on: other members of the domain may be waiting for it.
func TestDHCPOnBVIUnicast(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	sink := &dhcpSinkT{}
	dp.SetDHCPSink(sink)
	dp.SetDHCP(bvi, true)
	pkt := dhcpReply(bviMAC, 0, hostIP)
	outs, _ := injectAll(t, dp, 0, pkt)
	if len(outs) != 0 {
		t.Fatalf("the reply was forwarded %d times", len(outs))
	}
	if len(sink.pkts) != 1 || sink.ifs[0] != bvi || !bytes.Equal(sink.pkts[0], pkt[EthHeaderLen:]) {
		t.Fatalf("not handed over right (%d pkts, ifs %v)", len(sink.pkts), sink.ifs)
	}
}

func TestDHCPOnBVIFlooded(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	sink := &dhcpSinkT{}
	dp.SetDHCPSink(sink)
	dp.SetDHCP(bvi, true)
	pkt := dhcpReply(bcastMAC, 0, 0xffffffff)
	outs, metas := injectAll(t, dp, 0, pkt)
	if len(sink.pkts) != 1 || sink.ifs[0] != bvi || !bytes.Equal(sink.pkts[0], pkt[EthHeaderLen:]) {
		t.Fatalf("not handed over right (%d pkts, ifs %v)", len(sink.pkts), sink.ifs)
	}
	if len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Fatalf("the reply went to %d members, want the one other member", len(outs))
	}
}

func TestDHCPOnBVIOff(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	sink := &dhcpSinkT{}
	dp.SetDHCPSink(sink)
	dp.SetDHCP(bvi, true)
	dp.SetDHCP(bvi, false)
	injectAll(t, dp, 0, dhcpReply(bcastMAC, 0, 0xffffffff))
	injectAll(t, dp, 0, dhcpReply(bviMAC, 0, hostIP))
	if len(sink.pkts) != 0 {
		t.Fatalf("a reply was taken on an irb unit without dhcp")
	}
}
