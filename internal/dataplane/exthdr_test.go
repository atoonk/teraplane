package dataplane

// Robustness gap 2: IPv6 extension-header traversal. A port-based ACL term must
// classify the real upper-layer protocol/ports even when they sit behind
// extension headers (hop-by-hop, routing, dest-opts, fragment). Reading the
// next-header at the fixed IPv6 offset lets an attacker evade a port DENY by
// prepending an extension header. See docs/DESIGN-ROBUSTNESS.md.

import (
	"encoding/binary"
	"testing"
)

// mkV6HopByHopTCP builds eth+IPv6 with a Hop-by-Hop extension header in front of
// a TCP header — the ports are NOT at the fixed l3+40 offset.
func mkV6HopByHopTCP(src, dst IP6, sport, dport uint16, hbhNext byte) []byte {
	body := make([]byte, 8+8) // hop-by-hop (8) + TCP ports (in the first 4)
	body[0] = hbhNext         // hop-by-hop's next header (protoTCP)
	body[1] = 0               // hdr-ext-len 0 → 8 bytes
	binary.BigEndian.PutUint16(body[8:10], sport)
	binary.BigEndian.PutUint16(body[10:12], dport)
	return mkV6(0, src, dst, 0 /*hop-by-hop*/, body, 64)
}

// mkV6TwoExtTCP stacks a routing header after a hop-by-hop, then TCP — exercises
// walking more than one extension header.
func mkV6TwoExtTCP(src, dst IP6, sport, dport uint16) []byte {
	body := make([]byte, 8+8+8)
	body[0] = 43 // hop-by-hop next = routing header
	body[1] = 0
	body[8] = protoTCP // routing header next = TCP
	body[9] = 0
	binary.BigEndian.PutUint16(body[16:18], sport)
	binary.BigEndian.PutUint16(body[18:20], dport)
	return mkV6(0, src, dst, 0, body, 64)
}

// The walker must never panic or read past the packet on a malformed chain,
// and must report offsets within the packet.
func TestIPv6L4WalkerBounds(t *testing.T) {
	base := mkV6L4(lanSrc6, wanDst6, protoTCP, 1, 2) // 14 + 40 + 8
	cases := map[string][]byte{
		"plain-tcp":       base,
		"truncated-at-l3": base[:EthHeaderLen+40],
		"hbh-truncated":   append([]byte(nil), mkV6(0, lanSrc6, wanDst6, 0, []byte{protoTCP, 0}, 64)...),
		"hbh-huge-len":    mkV6(0, lanSrc6, wanDst6, 0, []byte{protoTCP, 0xff, 0, 0, 0, 0, 0, 0}, 64),
		"frag-nonfirst":   mkV6(0, lanSrc6, wanDst6, 44, []byte{protoTCP, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 64),
		"esp":             mkV6(0, lanSrc6, wanDst6, 50, []byte{0, 0, 0, 0, 0, 0, 0, 0}, 64),
		"chain-of-hbh":    mkV6(0, lanSrc6, wanDst6, 0, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 64),
		"empty-after-eth": make([]byte, EthHeaderLen),
	}
	for name, frame := range cases {
		l3 := EthHeaderLen
		if len(frame) < l3 {
			continue
		}
		proto, off, _, ok, _, _ := ipv6L4(frame, l3)
		if ok && (off < 0 || off > len(frame)) {
			t.Fatalf("%s: walker returned out-of-range offset %d (proto %d, len %d)", name, off, proto, len(frame))
		}
	}
}

func FuzzIPv6L4(f *testing.F) {
	f.Add(mkV6L4(lanSrc6, wanDst6, protoTCP, 1, 2))
	f.Add(mkV6HopByHopTCP(lanSrc6, wanDst6, 1, 22, protoTCP))
	f.Add(mkV6TwoExtTCP(lanSrc6, wanDst6, 1, 22))
	f.Fuzz(func(t *testing.T, frame []byte) {
		for l3 := 0; l3 <= EthHeaderLen && l3 <= len(frame); l3 += EthHeaderLen {
			_, off, _, ok, _, _ := ipv6L4(frame, l3) // must not panic
			if ok && (off < 0 || off > len(frame)) {
				t.Fatalf("out-of-range L4 offset %d for %d-byte frame", off, len(frame))
			}
		}
	})
}

// A port-based v6 deny must catch TCP-to-22 hidden behind a hop-by-hop header.
func TestACLv6ExtHeaderPortMatch(t *testing.T) {
	dp := aclRig6(t, v6ssh(lanSrc6, mask64))

	// baseline: plain TCP/22 is denied (sanity).
	if out, _ := inject(t, dp, 0, mkV6L4(lanSrc6, wanDst6, protoTCP, 40000, 22)); out != nil {
		t.Fatal("plain v6 SSH should be denied")
	}
	// the evasion: same TCP/22 behind a hop-by-hop header. Must still be denied.
	if out, _ := inject(t, dp, 0, mkV6HopByHopTCP(lanSrc6, wanDst6, 40000, 22, protoTCP)); out != nil {
		t.Fatal("v6 SSH behind a hop-by-hop header evaded the port deny")
	}
	// two stacked extension headers, still TCP/22 → denied.
	if out, _ := inject(t, dp, 0, mkV6TwoExtTCP(lanSrc6, wanDst6, 40000, 22)); out != nil {
		t.Fatal("v6 SSH behind hop-by-hop+routing headers evaded the port deny")
	}
	// a DIFFERENT port behind the header must still be permitted (no over-match).
	if out, _ := inject(t, dp, 0, mkV6HopByHopTCP(lanSrc6, wanDst6, 40000, 443, protoTCP)); out == nil {
		t.Fatal("TCP/443 behind a hop-by-hop header should be permitted")
	}
}
