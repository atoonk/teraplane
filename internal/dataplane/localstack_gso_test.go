package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// recordingStack is a LocalStack that keeps a copy of every packet it is given.
type recordingStack struct{ pkts [][]byte }

func (r *recordingStack) InjectInbound(ip []byte) {
	r.pkts = append(r.pkts, append([]byte(nil), ip...))
}

// TestPuntSuperFrameToHostStack: a GSO super-frame addressed to the router
// (what GRO makes of a BGP table transfer arriving on an afpacket port) reaches
// the host stack as its individual segments, each a complete IP packet with
// valid checksums, carrying the whole payload in order. Handing over the
// chain's first buffer gave the stack a truncated packet it dropped, and the
// peer's TCP crawled through retransmission backoff.
func TestPuntSuperFrameToHostStack(t *testing.T) {
	for _, tc := range []struct {
		name  string
		v4    bool
		build func(int, uint32, byte) ([]byte, int, int)
		typ   uint8
		tag   int // bytes of VLAN tag in front of the IP header
	}{
		{"tcp4", true, gsoBuildTCP4, gsoTypeTCPv4, 0},
		{"tcp6", false, gsoBuildTCP6, gsoTypeTCPv6, 0},
		// A session on a VLAN subinterface: the frame is still tagged here.
		{"tcp4 on a subinterface", true, gsoBuildTCP4, gsoTypeTCPv4, VlanTagLen},
		{"tcp6 on a subinterface", false, gsoBuildTCP6, gsoTypeTCPv6, VlanTagLen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := newGSOTestDP(64)
			rs := &recordingStack{}
			dp.localStack = rs
			const payloadLen, mss = 2896 + 700, 1448 // two full segments and a tail
			frame, hdrLen, csumStart := tc.build(payloadLen, 0x20000000, gsoTCPFlagPSH)
			free0 := dp.Pool.NumFree()
			wire := frame
			if tc.tag != 0 {
				wire = tagFrame(frame, 100)
			}
			id := gsoChainFixture(t, dp, wire, tc.typ, mss, hdrLen+tc.tag, csumStart+tc.tag)
			m := dp.Pool.Meta(id)
			m.L3Off = uint16(EthHeaderLen + tc.tag)

			if !dp.puntToHostStack(id, m) {
				t.Fatalf("punt refused a valid super-frame, err=%d", m.Error)
			}
			if len(rs.pkts) != 3 {
				t.Fatalf("host stack got %d packets, want 3 segments", len(rs.pkts))
			}
			var payload []byte
			for i, ip := range rs.pkts {
				eth := append(make([]byte, EthHeaderLen), ip...) // the checksum helpers take a frame
				if tc.v4 {
					if tl := int(binary.BigEndian.Uint16(ip[2:4])); tl != len(ip) {
						t.Fatalf("seg %d: IP total length %d, packet is %d bytes", i, tl, len(ip))
					}
					if !gsoIPValid(eth, 20) {
						t.Fatalf("seg %d: IP checksum invalid", i)
					}
				} else if pl := int(binary.BigEndian.Uint16(ip[4:6])); pl != len(ip)-40 {
					t.Fatalf("seg %d: IPv6 payload length %d, packet carries %d", i, pl, len(ip)-40)
				}
				if !gsoL4Valid(eth, tc.v4, csumStart, protoTCP) {
					t.Fatalf("seg %d: TCP checksum invalid", i)
				}
				payload = append(payload, ip[hdrLen-EthHeaderLen:]...)
			}
			if !bytes.Equal(payload, frame[hdrLen:]) {
				t.Fatal("segments do not carry the super-frame's payload, in order")
			}
			// The segments are freed after injection; the head chain is still
			// the caller's, to drop.
			dp.Pool.FreeChain(id)
			if got := dp.Pool.NumFree(); got != free0 {
				t.Fatalf("pool leaked: %d free, want %d", got, free0)
			}
		})
	}
}

// TestPuntPlainPacketToHostStack: an ordinary packet still goes over as is.
func TestPuntPlainPacketToHostStack(t *testing.T) {
	dp := newGSOTestDP(8)
	rs := &recordingStack{}
	dp.localStack = rs
	frame, _, _ := gsoBuildTCP4(100, 1, gsoTCPFlagPSH)
	id, _ := dp.Pool.Alloc()
	n := copy(dp.Pool.Data(id)[Headroom:], frame)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(n), 0)
	m.L3Off = EthHeaderLen
	if !dp.puntToHostStack(id, m) || len(rs.pkts) != 1 || !bytes.Equal(rs.pkts[0], frame[EthHeaderLen:]) {
		t.Fatalf("plain packet not handed over unchanged: %d packets", len(rs.pkts))
	}
}

// TestPuntSuperFrameToTap: the same super-frame on a Linux-Control-Plane
// interface reaches the TAP as complete Ethernet frames, one per segment.
func TestPuntSuperFrameToTap(t *testing.T) {
	dp := newGSOTestDP(64)
	pr := &punts{}
	dp.puntSink = pr
	frame, hdrLen, csumStart := gsoBuildTCP4(2896+700, 0x30000000, gsoTCPFlagPSH)
	id := gsoChainFixture(t, dp, frame, gsoTypeTCPv4, 1448, hdrLen, csumStart)
	m := dp.Pool.Meta(id)
	m.L3Off = EthHeaderLen
	if !dp.puntLocalToTap(id, m) || m.Error != 0 {
		t.Fatalf("punt refused a valid super-frame, err=%d", m.Error)
	}
	if len(pr.frames) != 3 {
		t.Fatalf("TAP got %d frames, want 3 segments", len(pr.frames))
	}
	for i, f := range pr.frames {
		if !gsoIPValid(f, 20) || !gsoL4Valid(f, true, csumStart, protoTCP) {
			t.Fatalf("frame %d: checksums invalid", i)
		}
		if tl := int(binary.BigEndian.Uint16(f[16:18])); tl != len(f)-EthHeaderLen {
			t.Fatalf("frame %d: IP total length %d, frame carries %d", i, tl, len(f)-EthHeaderLen)
		}
	}
	dp.Pool.FreeChain(id)
}
