package dataplane

import (
	"encoding/binary"
	"testing"
)

// TestNATRewriteUDPComputedZeroChecksumBecomesAllOnes pins RFC 768: when the
// incremental NAT rewrite folds the UDP checksum to 0x0000, it must be written
// as all-ones (0xFFFF) rather than 0x0000, because 0x0000 means "no checksum
// present" and would silently disable the receiver's verification of that
// datagram. A genuine no-checksum datagram (field already 0) must stay 0.
func TestNATRewriteUDPComputedZeroChecksumBecomesAllOnes(t *testing.T) {
	const (
		oldAddr = uint32(0x0a000005) // 10.0.0.5 (inside)
		newAddr = uint32(0x01020304) // 1.2.3.4  (external, masqueraded)
		oldPort = uint16(40000)
		newPort = uint16(50000)
	)
	// A 20-byte IPv4 header + 8-byte UDP header at l3=0 (natRewrite needs no L2).
	mk := func(udpcsum uint16) []byte {
		b := make([]byte, 28)
		b[0] = 0x45
		b[9] = protoUDP
		binary.BigEndian.PutUint32(b[12:16], oldAddr)    // src
		binary.BigEndian.PutUint32(b[16:20], 0x08080808) // dst 8.8.8.8
		binary.BigEndian.PutUint16(b[20:22], oldPort)    // sport
		binary.BigEndian.PutUint16(b[22:24], 443)        // dport
		binary.BigEndian.PutUint16(b[24:26], 8)          // udp length
		binary.BigEndian.PutUint16(b[26:28], udpcsum)    // udp checksum
		return b
	}
	dp := &Dataplane{}
	tg := natTarget{addr: newAddr, port: newPort, hasPort: true}

	// Find a pre-rewrite checksum whose incremental update folds to exactly 0.
	var x uint16
	found := false
	for c := 1; c <= 0xffff; c++ {
		v := ChecksumUpdate32(uint16(c), oldAddr, newAddr)
		v = ChecksumUpdate16(v, oldPort, newPort)
		if v == 0 {
			x, found = uint16(c), true
			break
		}
	}
	if !found {
		t.Fatal("no pre-rewrite checksum folds to zero (test construction failed)")
	}

	data := mk(x)
	dp.natRewrite(data, 0, 20, protoUDP, false, tg, false)
	switch got := binary.BigEndian.Uint16(data[26:28]); got {
	case 0x0000:
		t.Fatal("computed UDP checksum written as 0x0000 (RFC 768 violation: must be 0xFFFF)")
	case 0xffff:
		// correct
	default:
		t.Fatalf("unexpected checksum %#04x for a computed-zero fold (want 0xFFFF)", got)
	}

	// A datagram that arrived with no checksum (0) must remain 0 after rewrite.
	data0 := mk(0)
	dp.natRewrite(data0, 0, 20, protoUDP, false, tg, false)
	if got := binary.BigEndian.Uint16(data0[26:28]); got != 0 {
		t.Fatalf("no-checksum UDP datagram must stay 0x0000, got %#04x", got)
	}
}
