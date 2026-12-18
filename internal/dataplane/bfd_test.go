package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

type bfdSinkT struct {
	ifs  []uint16
	pkts [][]byte
}

func (s *bfdSinkT) BFDPacket(ifID uint16, l3 []byte) {
	s.ifs = append(s.ifs, ifID)
	s.pkts = append(s.pkts, append([]byte(nil), l3...))
}

// bfdPkt4/6 are BFD-shaped UDP packets from the far host to the router.
func bfdPkt4(dport uint16) []byte {
	u := make([]byte, 8+24)
	binary.BigEndian.PutUint16(u[0:], 49152)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	p := mkIP4(vrIfMAC, vrHostMAC, 0, vrHost, vrOwn, protoUDP, u)
	setTTL4(p, 255) // single hop (RFC 5881)
	return p
}

func bfdPkt6(dport uint16) []byte {
	u := make([]byte, 8+24)
	binary.BigEndian.PutUint16(u[0:], 49152)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	p := mkV6(0, vrHost6, vrOwn6, protoUDP, u, 255)
	copy(p[0:6], vrIfMAC[:])
	copy(p[6:12], vrHostMAC[:])
	return p
}

func TestBFDRxToSink(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			sink := &bfdSinkT{}
			dp.SetBFDSink(sink)
			dp.SetBFD(0, true)
			for i, pkt := range [][]byte{bfdPkt4(3784), bfdPkt6(3784)} {
				consumed := dp.Drops[ErrLocalConsumed]
				if out := path.send(t, dp, 0, pkt); out != nil {
					t.Fatal("sent on")
				}
				if len(sink.pkts) != i+1 || sink.ifs[i] != 0 || !bytes.Equal(sink.pkts[i], pkt[EthHeaderLen:]) {
					t.Fatalf("pkt %d not handed over right (%d pkts)", i, len(sink.pkts))
				}
				if dp.Drops[ErrLocalConsumed] != consumed+1 {
					t.Fatalf("pkt %d: local-consumed not counted", i)
				}
			}
		})
	}
}

func TestBFDRxIgnoredWhenOff(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			sink := &bfdSinkT{}
			dp.SetBFDSink(sink)
			path.send(t, dp, 0, bfdPkt4(3784)) // no interface marked
			path.send(t, dp, 0, bfdPkt6(3784))
			dp.SetBFD(1, true) // another interface than the arrival one
			path.send(t, dp, 0, bfdPkt4(3784))
			dp.SetBFD(1, false)
			if dp.hasBFD {
				t.Fatal("hasBFD still set")
			}
			if len(sink.pkts) != 0 {
				t.Fatalf("%d packets reached the sink", len(sink.pkts))
			}
		})
	}
}

func TestBFDRxOtherPort(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			sink := &bfdSinkT{}
			dp.SetBFDSink(sink)
			dp.SetBFD(0, true)
			path.send(t, dp, 0, bfdPkt4(3785))
			path.send(t, dp, 0, bfdPkt6(3785))
			frag := bfdPkt4(3784)
			frag[EthHeaderLen+6] = 0x20
			path.send(t, dp, 0, frag)
			if len(sink.pkts) != 0 {
				t.Fatalf("%d packets reached the sink", len(sink.pkts))
			}
		})
	}
}

// A packet to the BFD port on an interface that runs BFD that is no single-hop
// control packet is dropped before it reaches the sink, and counted: a TTL or
// hop limit under 255 (from off the link), or more than a control packet.
// Neither goes on to the host stack.
func TestBFDRxRejected(t *testing.T) {
	long4 := func() []byte {
		u := make([]byte, 8+bfdMaxLen+1)
		binary.BigEndian.PutUint16(u[0:], 49152)
		binary.BigEndian.PutUint16(u[2:], bfdPort)
		binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
		p := mkIP4(vrIfMAC, vrHostMAC, 0, vrHost, vrOwn, protoUDP, u)
		setTTL4(p, 255)
		return p
	}
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			sink := &bfdSinkT{}
			dp.SetBFDSink(sink)
			dp.SetBFD(0, true)
			ttl254 := bfdPkt4(bfdPort)
			setTTL4(ttl254, 254)
			hop254 := bfdPkt6(bfdPort)
			setHop6(hop254, 254)
			for name, pkt := range map[string][]byte{"ttl 254": ttl254, "hop limit 254": hop254, "too long": long4()} {
				was, consumed := dp.Drops[ErrBFDRejected], dp.Drops[ErrLocalConsumed]
				if out := path.send(t, dp, 0, pkt); out != nil {
					t.Fatalf("%s: sent on", name)
				}
				if dp.Drops[ErrBFDRejected] != was+1 || dp.Drops[ErrLocalConsumed] != consumed {
					t.Fatalf("%s: bfd-rejected %d -> %d, local-consumed %d -> %d", name, was, dp.Drops[ErrBFDRejected], consumed, dp.Drops[ErrLocalConsumed])
				}
			}
			if len(sink.pkts) != 0 {
				t.Fatalf("%d packets reached the sink", len(sink.pkts))
			}
			// A control packet still goes through after them.
			path.send(t, dp, 0, bfdPkt4(bfdPort))
			if len(sink.pkts) != 1 {
				t.Fatal("the control packet after them did not reach the sink")
			}
		})
	}
}
