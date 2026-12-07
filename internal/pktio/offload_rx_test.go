//go:build linux

package pktio

import (
	"encoding/binary"
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// taggedSuperFrame is what an X550 delivers for a VLAN subinterface when GRO
// has merged a TCP burst: Ethernet, the 802.1Q tag put back by packetio, IPv4,
// TCP with timestamps (32 bytes), and n payload bytes.
func taggedSuperFrame(n int, v6ExtHdr bool) []byte {
	f := make([]byte, 0, 128+n)
	f = append(f, 2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2)
	f = append(f, 0x81, 0x00, 0x08, 0x53) // VLAN 2131
	if v6ExtHdr {
		f = append(f, 0x86, 0xdd)
		ip := make([]byte, 40)
		ip[0] = 0x60
		binary.BigEndian.PutUint16(ip[4:6], uint16(8+32+n))
		ip[6] = 60 // destination options, then TCP
		f = append(f, ip...)
		f = append(f, 6, 0, 1, 4, 0, 0, 0, 0) // next header TCP, 8 bytes long
	} else {
		f = append(f, 0x08, 0x00)
		ip := make([]byte, 20)
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+32+n))
		ip[9] = 6
		f = append(f, ip...)
	}
	tcp := make([]byte, 32)
	tcp[12] = 8 << 4
	f = append(f, tcp...)
	return append(f, make([]byte, n)...)
}

// A super-frame's header length is taken from the packet, not from the
// kernel's hdr_len.
//
// On receive hdr_len is skb_headlen: how much of the packet the driver kept
// in one piece. A veth or virtio sender keeps only the headers there, so the
// field happens to be the header length and every lab agreed with it. ixgbe
// builds the packet around its receive page, so on an X550 the field is the
// whole first segment: 1518 for a tagged frame with 70 bytes of headers. The
// graph took that as the header length, decided the segments could not fit a
// 1500-byte egress, sent the frame to software segmentation, and dropped it
// there as a bad frame: bulk TCP between two VLAN subinterfaces of one NIC
// moved one segment per retransmit timer.
func TestSuperFrameHeaderLengthIsParsedNotTrusted(t *testing.T) {
	for _, tc := range []struct {
		name      string
		v6ExtHdr  bool
		gsoType   uint8
		mss       int
		csumStart uint16
		wantHdr   int
	}{
		// The parser reads this one outright.
		{"tagged tcp4", false, packetio.OffloadGSOTCPv4, 1448, 38, 70},
		// The parser refuses extension headers; csum_start gives the answer.
		{"tagged tcp6 behind an extension header", true, packetio.OffloadGSOTCPv6, 1420, 66, 98},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1})
			frame := taggedSuperFrame(2*tc.mss, tc.v6ExtHdr)
			p := &Port{Port: 3, multiBuf: true}
			// As a multi-buffer device delivers it: the first segment, then the
			// rest.
			p.rxSegs = [][]byte{frame[:1518], frame[1518:]}
			o := packetio.Offload{
				Flags:     packetio.OffloadNeedsCsum,
				GSOType:   tc.gsoType,
				HdrLen:    1518, // skb_headlen on ixgbe, not the header length
				GSOSize:   uint16(tc.mss),
				CsumStart: tc.csumStart,
				CsumOff:   16,
			}
			var f dataplane.Frame
			n := 0
			if !p.emit(dp.Pool, &f, o, len(frame), &n) || n != 1 || f.N != 1 {
				t.Fatalf("emit: n=%d frame.N=%d", n, f.N)
			}
			id := f.Buffers[0]
			_, gsoSize, hdrLen, csumStart, csumOff := dp.Pool.GSO(id)
			if hdrLen != tc.wantHdr || csumStart != int(tc.csumStart) || csumOff != 16 || gsoSize != tc.mss {
				t.Fatalf("descriptor: hdrLen=%d csumStart=%d csumOff=%d gsoSize=%d; want %d/%d/16/%d",
					hdrLen, csumStart, csumOff, gsoSize, tc.wantHdr, tc.csumStart, tc.mss)
			}
			// What the egress asks before passing the frame on whole: do the
			// segments fit 1500 bytes? L3 starts after the tag, at 18.
			if l3 := hdrLen - 18 + gsoSize; l3 != 1500 {
				t.Fatalf("a segment would be %d bytes at L3, want 1500", l3)
			}
			dp.Pool.FreeChain(id)
		})
	}
}
