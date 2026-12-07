package dataplane

import (
	"encoding/binary"
	"testing"
)

// A GSO super-frame's L4 checksum field is not a finished checksum: it is the
// pseudo-header PARTIAL that the segmenting kernel (or the NIC) finishes per
// segment. That partial covers the addresses but NOT the ports, so when NAT
// rewrites such a packet it must apply the address delta and must NOT apply the
// port delta — applying it corrupts every segment the kernel then emits.
//
// natRewrite grew a partialCsum argument for exactly this, threaded through all
// eight production call sites as m.GSOType != 0. Both existing test call sites
// pass false, so until now the branch that fix created had never executed in a
// test.
//
// The first version of these tests compared the result with ChecksumUpdate32
// on the same seed, which is the code under test agreeing with itself: the
// address delta was applied with the wrong sign (a partial is the sum, a
// finished checksum is its complement) and every NATed super-frame left with
// a checksum a verifying receiver refused. On a real NIC that was bulk TCP
// through masquerade, CGNAT or a load-balancer VIP on afpacket dropping from
// 9 Gbit/s to nothing; the labs turn veth offloads off and never saw a
// super-frame. These tests now build the partial the way the kernel does,
// from the pseudo-header, and check it is still that after the rewrite.

const (
	pcOldAddr = uint32(0x0a000005) // 10.0.0.5
	pcNewAddr = uint32(0x01020304) // 1.2.3.4
	pcOldPort = uint16(40000)
	pcNewPort = uint16(50000)
)

// pcTCP builds an IPv4+TCP packet at l3=0 with the given L4 checksum field.
func pcTCP(csum uint16) []byte {
	b := make([]byte, 40)
	b[0] = 0x45
	b[9] = protoTCP
	binary.BigEndian.PutUint32(b[12:16], pcOldAddr)
	binary.BigEndian.PutUint32(b[16:20], 0x08080808)
	binary.BigEndian.PutUint16(b[20:22], pcOldPort) // sport
	binary.BigEndian.PutUint16(b[22:24], 443)       // dport
	b[32] = 5 << 4                                  // data offset
	binary.BigEndian.PutUint16(b[36:38], csum)
	return b
}

// pseudoPartial is what the kernel leaves in the L4 checksum field of a
// CHECKSUM_PARTIAL packet: the folded one's-complement sum of the IPv4
// pseudo-header (addresses, protocol, L4 length), not complemented.
func pseudoPartial(ip []byte, l4len int) uint16 {
	var sum uint32
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	sum += uint32(ip[9]) + uint32(l4len)
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// samePartial compares two partial sums: 0x0000 and 0xffff are the same value
// in one's-complement arithmetic.
func samePartial(a, b uint16) bool {
	if a == 0xffff {
		a = 0
	}
	if b == 0xffff {
		b = 0
	}
	return a == b
}

func TestNATRewritePartialChecksumIsStillThePseudoHeaderSum(t *testing.T) {
	dp := &Dataplane{}
	// Source and destination rewrites, with and without a port, and address
	// pairs whose delta carries and does not carry.
	for _, tc := range []struct {
		name    string
		newAddr uint32
		dstSide bool
		hasPort bool
	}{
		{"source, port", pcNewAddr, false, true},
		{"source, no port", 0xc6336407, false, false},
		{"destination, port", 0xfffffffe, true, true},
		{"destination, no port", 0x00000001, true, false},
	} {
		tg := natTarget{addr: tc.newAddr, port: pcNewPort, hasPort: tc.hasPort}
		const tcpLen = 20 + 31000 // a super-frame: the length is the whole burst
		pkt := pcTCP(0)
		binary.BigEndian.PutUint16(pkt[36:38], pseudoPartial(pkt, tcpLen))
		dp.natRewrite(pkt, 0, 20, protoTCP, tc.dstSide, tg, true)
		got := binary.BigEndian.Uint16(pkt[36:38])
		if want := pseudoPartial(pkt, tcpLen); !samePartial(got, want) {
			t.Errorf("%s: TCP partial after the rewrite = %#04x, want %#04x (the pseudo-header "+
				"sum of the new addresses); every segment cut from this super-frame "+
				"would fail its checksum", tc.name, got, want)
		}

		udp := make([]byte, 28)
		udp[0] = 0x45
		udp[9] = protoUDP
		binary.BigEndian.PutUint32(udp[12:16], pcOldAddr)
		binary.BigEndian.PutUint32(udp[16:20], 0x08080808)
		binary.BigEndian.PutUint16(udp[20:22], pcOldPort)
		binary.BigEndian.PutUint16(udp[22:24], 443)
		const udpLen = 8 + 1200
		binary.BigEndian.PutUint16(udp[26:28], pseudoPartial(udp, udpLen))
		dp.natRewrite(udp, 0, 20, protoUDP, tc.dstSide, tg, true)
		got = binary.BigEndian.Uint16(udp[26:28])
		if want := pseudoPartial(udp, udpLen); !samePartial(got, want) {
			t.Errorf("%s: UDP partial after the rewrite = %#04x, want %#04x", tc.name, got, want)
		}
	}
}

func TestNATRewritePartialChecksumSkipsPortDelta(t *testing.T) {
	dp := &Dataplane{}
	tg := natTarget{addr: pcNewAddr, port: pcNewPort, hasPort: true}
	const seed = uint16(0x1234)

	// Finished checksum: both deltas apply.
	full := pcTCP(seed)
	dp.natRewrite(full, 0, 20, protoTCP, false, tg, false)
	wantFull := ChecksumUpdate16(ChecksumUpdate32(seed, pcOldAddr, pcNewAddr), pcOldPort, pcNewPort)
	if got := binary.BigEndian.Uint16(full[36:38]); got != wantFull {
		t.Errorf("finished checksum = %#04x, want %#04x", got, wantFull)
	}

	// Pseudo-header partial: the address delta only, so the result does not
	// depend on the port at all.
	part := pcTCP(seed)
	dp.natRewrite(part, 0, 20, protoTCP, false, tg, true)
	other := pcTCP(seed)
	dp.natRewrite(other, 0, 20, protoTCP, false, natTarget{addr: pcNewAddr, port: pcNewPort + 7, hasPort: true}, true)
	got := binary.BigEndian.Uint16(part[36:38])
	if got == wantFull {
		t.Fatal("port delta applied to a pseudo-header partial: every emitted segment " +
			"would carry a wrong checksum")
	}
	if o := binary.BigEndian.Uint16(other[36:38]); got != o {
		t.Errorf("the partial depends on the translated port (%#04x vs %#04x); the "+
			"pseudo-header does not cover ports", got, o)
	}

	// The port itself is still translated either way — only the checksum
	// treatment differs.
	if p := binary.BigEndian.Uint16(part[20:22]); p != pcNewPort {
		t.Errorf("source port = %d, want %d", p, pcNewPort)
	}
}

// A UDP partial may legitimately be 0x0000. For a finished checksum that means
// "no checksum present" and must be left alone; for a partial it is a real seed
// that still needs the address delta, or the segmenting kernel completes it
// from a stale value.
func TestNATRewriteUDPZeroPartialStillGetsAddressDelta(t *testing.T) {
	dp := &Dataplane{}
	tg := natTarget{addr: pcNewAddr, port: pcNewPort, hasPort: true}
	mk := func() []byte {
		b := make([]byte, 28)
		b[0] = 0x45
		b[9] = protoUDP
		binary.BigEndian.PutUint32(b[12:16], pcOldAddr)
		binary.BigEndian.PutUint32(b[16:20], 0x08080808)
		binary.BigEndian.PutUint16(b[20:22], pcOldPort)
		binary.BigEndian.PutUint16(b[22:24], 443)
		binary.BigEndian.PutUint16(b[24:26], 8)
		binary.BigEndian.PutUint16(b[26:28], 0) // zero checksum field
		return b
	}

	finished := mk()
	dp.natRewrite(finished, 0, 20, protoUDP, false, tg, false)
	if got := binary.BigEndian.Uint16(finished[26:28]); got != 0 {
		t.Errorf("no-checksum datagram = %#04x, want 0x0000 (must stay absent)", got)
	}

	partial := mk()
	dp.natRewrite(partial, 0, 20, protoUDP, false, tg, true)
	got := binary.BigEndian.Uint16(partial[26:28])
	if got == 0 {
		t.Fatal("zero UDP partial left untouched: the kernel would finish it from a stale seed")
	}
	// Address delta only: a seed of zero is the pseudo-header sum of some
	// length, and moving the source address moves it by exactly the address
	// delta (0 and 0xffff being the same value in one's-complement arithmetic).
	want := checksumPartialUpdate32(0, pcOldAddr, pcNewAddr)
	if !samePartial(got, want) {
		t.Errorf("zero partial = %#04x, want %#04x", got, want)
	}
}
