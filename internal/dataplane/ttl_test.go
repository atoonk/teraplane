package dataplane

// TTL / Hop-Limit forwarding behaviour (routed traffic only):
//   - IPv4 TTL and IPv6 Hop Limit are decremented on routed packets;
//   - the IPv4 header checksum is updated incrementally (RFC 1624);
//   - expiry drops the packet and emits ICMP/ICMPv6 Time Exceeded, rate-limited;
//   - bridged (L2) traffic and locally-terminated packets are NOT decremented.

import (
	"encoding/binary"
	"testing"
	"time"
)

const wan4 = 0xcb000009 // 203.0.0.9, reachable via if1 in ttlRig4

// ttlRig4: route 203.0.0.0/8 out if1; if0 has address 10.0.0.1 (to source the
// Time Exceeded). A fixed clock keeps the rate limiter deterministic.
func ttlRig4(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr(0, 0x0a000001) // 10.0.0.1
	dp.AddNeighborStatic(1, 0xcb000002, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddRouteV4(0xcb000000, 8, 0xcb000002, 1)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	return dp
}

// ttlRig6: route 2001:db8:2::/64 out if1; if0 has lanGw6 (sources the ICMPv6).
func ttlRig6(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	return dp
}

// setTTL4 rewrites an Ethernet+IPv4 frame's TTL and fixes the header checksum.
func setTTL4(p []byte, ttl byte) {
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[8] = ttl
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
}

func setHop6(p []byte, hop byte) { p[EthHeaderLen+7] = hop }

// --- normal forwarding: decrement + checksum --------------------------------

func TestForwardDecrementsTTL4(t *testing.T) {
	dp := ttlRig4(t)
	in := mkL4(0x0a000005, wan4, protoUDP, 1, 2)
	setTTL4(in, 64)
	out, meta := inject(t, dp, 0, in)
	if out == nil {
		t.Fatalf("routed packet dropped (drops %+v)", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress if %d, want 1", meta.OutputIf)
	}
	ip := out[EthHeaderLen:]
	if ip[8] != 63 {
		t.Fatalf("TTL = %d, want 63 (decremented once)", ip[8])
	}
	if !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatal("IPv4 checksum invalid after TTL decrement")
	}
	if dp.TimeExceeded != 0 {
		t.Fatalf("Time Exceeded emitted for a normal forward: %d", dp.TimeExceeded)
	}
}

func TestForwardDecrementsHopLimit6(t *testing.T) {
	dp := ttlRig6(t)
	in := mkV6L4(lanSrc6, wanDst6, protoUDP, 1, 2)
	setHop6(in, 64)
	out, meta := inject(t, dp, 0, in)
	if out == nil {
		t.Fatalf("routed v6 packet dropped (drops %+v)", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress if %d, want 1", meta.OutputIf)
	}
	if hop := out[EthHeaderLen+7]; hop != 63 {
		t.Fatalf("hop limit = %d, want 63", hop)
	}
	if dp.TimeExceeded != 0 {
		t.Fatalf("Time Exceeded emitted for a normal v6 forward: %d", dp.TimeExceeded)
	}
}

// The incremental checksum update must equal a full recompute, for every TTL.
func TestIncrementalChecksumMatchesFull(t *testing.T) {
	dp := ttlRig4(t)
	for ttl := 2; ttl <= 255; ttl++ {
		in := mkL4(0x0a000005, wan4, protoUDP, 1, 2)
		setTTL4(in, byte(ttl))
		out, _ := inject(t, dp, 0, in)
		if out == nil {
			t.Fatalf("ttl %d: dropped", ttl)
		}
		h := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
		if h[8] != byte(ttl-1) {
			t.Fatalf("ttl %d: got %d", ttl, h[8])
		}
		got := binary.BigEndian.Uint16(h[10:12])
		var zeroed [IPv4HeaderLen]byte
		copy(zeroed[:], h)
		zeroed[10], zeroed[11] = 0, 0
		if want := ChecksumIPv4(zeroed[:]); got != want {
			t.Fatalf("ttl %d: incremental checksum %04x != full recompute %04x", ttl, got, want)
		}
	}
}

// TTL 2 decrements to 1 and still forwards (boundary); TTL 1 expires.
func TestTTLBoundary(t *testing.T) {
	dp := ttlRig4(t)
	in := mkL4(0x0a000005, wan4, protoUDP, 1, 2)
	setTTL4(in, 2)
	out, _ := inject(t, dp, 0, in)
	if out == nil || out[EthHeaderLen+8] != 1 {
		t.Fatalf("TTL 2 should forward with TTL 1, got out=%v", out != nil)
	}
	// the forwarded frame is not an ICMP error
	if out[EthHeaderLen+9] != protoUDP {
		t.Fatalf("expected forwarded UDP, got proto %d", out[EthHeaderLen+9])
	}
}

// --- expiry -> ICMP Time Exceeded -------------------------------------------

func TestTTLExpiryICMP4(t *testing.T) {
	dp := ttlRig4(t)
	in := mkL4(0x0a000005 /*10.0.0.5*/, wan4, protoUDP, 1, 2)
	setTTL4(in, 1) // will decrement to 0 -> expire
	out, meta := inject(t, dp, 0, in)
	if out == nil {
		t.Fatal("TTL expiry should emit an ICMP Time Exceeded")
	}
	if dp.Drops[ErrTTLExpired] != 1 {
		t.Fatalf("ttl-expired drops = %d, want 1", dp.Drops[ErrTTLExpired])
	}
	if dp.TimeExceeded != 1 {
		t.Fatalf("TimeExceeded = %d, want 1", dp.TimeExceeded)
	}
	// L2: returned to the sender's MAC out the ingress port, from our MAC.
	if [6]byte(out[0:6]) != [6]byte{0x02, 0, 0, 0, 0, 2} {
		t.Fatalf("dst MAC %x, want the original L2 source", out[0:6])
	}
	if [6]byte(out[6:12]) != [6]byte{0x02, 0, 0, 0, 0, 1} {
		t.Fatalf("src MAC %x, want ingress port MAC", out[6:12])
	}
	if meta.OutputIf != 0 {
		t.Fatalf("ICMP egressed if %d, want ingress if 0", meta.OutputIf)
	}
	ip := out[EthHeaderLen:]
	if ip[9] != protoICMP {
		t.Fatalf("reply proto %d, want ICMP", ip[9])
	}
	if beU32(ip[12:16]) != 0x0a000001 || beU32(ip[16:20]) != 0x0a000005 {
		t.Fatalf("reply IPs %08x->%08x, want 0a000001->0a000005", beU32(ip[12:16]), beU32(ip[16:20]))
	}
	if !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatal("ICMP reply IP checksum invalid")
	}
	icmp := ip[IPv4HeaderLen:]
	if icmp[0] != 11 || icmp[1] != 0 {
		t.Fatalf("ICMP type/code %d/%d, want 11/0 (Time Exceeded / TTL in transit)", icmp[0], icmp[1])
	}
	if inetChecksum(icmp) != 0 {
		t.Fatal("ICMP message checksum invalid")
	}
	// the message quotes the offending IP header (its dst is wan4)
	if beU32(icmp[8+16:8+20]) != wan4 {
		t.Fatalf("quoted dst %08x, want the original %08x", beU32(icmp[8+16:8+20]), wan4)
	}
}

func TestHopLimitExpiryICMP6(t *testing.T) {
	dp := ttlRig6(t)
	in := mkV6L4(lanSrc6, wanDst6, protoUDP, 1, 2)
	setHop6(in, 1)
	out, _ := inject(t, dp, 0, in)
	if out == nil {
		t.Fatal("hop-limit expiry should emit an ICMPv6 Time Exceeded")
	}
	if dp.Drops[ErrTTLExpired] != 1 || dp.TimeExceeded != 1 {
		t.Fatalf("drops=%d TimeExceeded=%d, want 1/1", dp.Drops[ErrTTLExpired], dp.TimeExceeded)
	}
	ip := out[EthHeaderLen:]
	if ip[6] != protoICMPv6 {
		t.Fatalf("next-header %d, want ICMPv6", ip[6])
	}
	var src, dst IP6
	copy(src[:], ip[8:24])
	copy(dst[:], ip[24:40])
	if src != lanGw6 || dst != lanSrc6 {
		t.Fatalf("reply %v->%v, want %v->%v", src, dst, lanGw6, lanSrc6)
	}
	icmp := ip[IPv6HeaderLen:]
	if icmp[0] != 3 || icmp[1] != 0 {
		t.Fatalf("ICMPv6 type/code %d/%d, want 3/0 (Time Exceeded / hop limit)", icmp[0], icmp[1])
	}
	if !icmp6ChecksumValid(ip[:IPv6HeaderLen], icmp) {
		t.Fatal("ICMPv6 checksum invalid")
	}
}

// --- rate limiting ----------------------------------------------------------

// Many packets expiring at the same instant yield exactly one ICMP; each is
// still dropped and counted.
func TestTimeExceededRateLimitBurst(t *testing.T) {
	dp := ttlRig4(t)
	for i := 0; i < 10; i++ {
		in := mkL4(0x0a000005, wan4, protoUDP, uint16(i), 2)
		setTTL4(in, 1)
		inject(t, dp, 0, in)
	}
	if dp.Drops[ErrTTLExpired] != 10 {
		t.Fatalf("ttl-expired drops = %d, want 10", dp.Drops[ErrTTLExpired])
	}
	if dp.TimeExceeded != 1 {
		t.Fatalf("TimeExceeded = %d, want 1 (rest rate-limited)", dp.TimeExceeded)
	}
}

// Over a one-second window the router emits at most 20 Time Exceeded messages.
func TestTimeExceededRate20PerSec(t *testing.T) {
	dp := ttlRig4(t)
	clk := int64(1_000_000_000) // 1s
	dp.Clock = func() time.Time { return time.Unix(0, clk) }
	// 1000 expiring packets, 1 ms apart => a 999 ms span.
	for i := 0; i < 1000; i++ {
		in := mkL4(0x0a000005, wan4, protoUDP, uint16(i), 2)
		setTTL4(in, 1)
		inject(t, dp, 0, in)
		clk += 1_000_000 // +1 ms
	}
	if dp.Drops[ErrTTLExpired] != 1000 {
		t.Fatalf("dropped %d, want 1000", dp.Drops[ErrTTLExpired])
	}
	// emissions at 0,50,...,950 ms = 20 within the window.
	if dp.TimeExceeded != 20 {
		t.Fatalf("TimeExceeded over ~1s = %d, want 20", dp.TimeExceeded)
	}
}

// --- bridged traffic must NOT be modified -----------------------------------

func TestBridgedTTLUnchanged(t *testing.T) {
	dp := threePortBridge(t)
	// an IPv4 packet with TTL 1 — if it were routed it would expire; bridged it
	// must pass through untouched.
	ipPkt := make([]byte, 28)
	ipPkt[0] = 0x45
	binary.BigEndian.PutUint16(ipPkt[2:4], 28)
	ipPkt[8], ipPkt[9] = 1, protoUDP // TTL 1
	binary.BigEndian.PutUint32(ipPkt[12:16], 0x0a000005)
	binary.BigEndian.PutUint32(ipPkt[16:20], wan4)
	binary.BigEndian.PutUint16(ipPkt[10:12], ChecksumIPv4(ipPkt[:20]))
	frame := mkEthFrame([6]byte{0x02, 0, 0, 0, 0, 0xbb}, [6]byte{0x02, 0, 0, 0, 0, 0xaa}, 0, 0x0800, ipPkt)

	outs, _ := injectAll(t, dp, 0, frame) // unknown unicast -> floods to ports 1,2
	if len(outs) != 2 {
		t.Fatalf("bridge flooded to %d ports, want 2", len(outs))
	}
	for _, out := range outs {
		if out[EthHeaderLen+8] != 1 {
			t.Fatalf("bridged TTL = %d, want 1 (unchanged)", out[EthHeaderLen+8])
		}
		if string(out[EthHeaderLen:]) != string(ipPkt) {
			t.Fatal("bridged L3 payload was modified")
		}
	}
	if dp.TimeExceeded != 0 || dp.Drops[ErrTTLExpired] != 0 {
		t.Fatalf("bridging touched TTL: TimeExceeded=%d ttl-drops=%d", dp.TimeExceeded, dp.Drops[ErrTTLExpired])
	}
}

// --- locally terminated packets are not "forwarded" -------------------------

// An ICMP echo to the router's own address with TTL 1 must be answered, not
// dropped as expired: it is terminated locally, never forwarded/decremented.
func TestLocalNotDecremented(t *testing.T) {
	dp := ttlRig4(t)
	echo := mkEcho4(0x0a000001, 0x1234, 1) // to the router's own 10.0.0.1
	setTTL4(echo, 1)
	out, _ := inject(t, dp, 0, echo)
	if out == nil {
		t.Fatal("echo to the router with TTL 1 should be answered, not expired")
	}
	if dp.TimeExceeded != 0 || dp.Drops[ErrTTLExpired] != 0 {
		t.Fatalf("local packet treated as forwarded: TimeExceeded=%d ttl-drops=%d",
			dp.TimeExceeded, dp.Drops[ErrTTLExpired])
	}
	// it is an echo reply (type 0), sourced from the router
	icmp := out[EthHeaderLen+IPv4HeaderLen:]
	if icmp[0] != icmp4EchoReply {
		t.Fatalf("reply ICMP type %d, want echo reply", icmp[0])
	}
}
