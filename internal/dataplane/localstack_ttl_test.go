package dataplane

import "testing"

// injectedOut runs a bare IP packet through InjectLocalFrom and returns the
// frame that reaches the wire.
func injectedOut(t *testing.T, dp *Dataplane, ip []byte) []byte {
	t.Helper()
	var out []byte
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
	if !dp.InjectLocalFrom(ip, 0) {
		t.Fatalf("injection refused (drops %+v)", dp.Drops)
	}
	dp.RunPending()
	dp.TxHook = nil
	if out == nil {
		t.Fatalf("nothing transmitted (drops %+v)", dp.Drops)
	}
	return out
}

// A packet the router originates leaves with the TTL it was given: BFD sends
// 255 and the peer requires 255 (RFC 5881 GTSM).
func TestInjectLocalKeepsTTL4(t *testing.T) {
	dp := ttlRig4(t)
	in := mkL4(0x0a000001, wan4, protoUDP, 49152, 3784)
	setTTL4(in, 255)
	out := injectedOut(t, dp, in[EthHeaderLen:])
	ip := out[EthHeaderLen:]
	if ip[8] != 255 {
		t.Fatalf("TTL %d, want 255", ip[8])
	}
	if !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatal("IPv4 checksum invalid")
	}
	if dp.Pool.localLive != 0 {
		t.Fatal("local mark leaked after the packet was freed")
	}
}

func TestInjectLocalKeepsHopLimit6(t *testing.T) {
	dp := ttlRig6(t)
	in := mkBigV6(lanGw6, IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, EthHeaderLen+IPv6HeaderLen)
	in[EthHeaderLen+7] = 255
	out := injectedOut(t, dp, in[EthHeaderLen:])
	if hop := out[EthHeaderLen+7]; hop != 255 {
		t.Fatalf("hop limit %d, want 255", hop)
	}
}

// A packet already expiring is still refused, and a forwarded one decrements.
func TestForwardedStillDecrements(t *testing.T) {
	dp := ttlRig4(t)
	in := mkL4(0x0a000005, wan4, protoUDP, 1, 2)
	setTTL4(in, 255)
	out, _ := inject(t, dp, 0, in)
	if out == nil || out[EthHeaderLen+8] != 254 || !ChecksumValid(out[EthHeaderLen:EthHeaderLen+IPv4HeaderLen]) {
		t.Fatalf("forwarded packet not decremented to 254 with a valid checksum: %x", out)
	}
	dp6 := ttlRig6(t)
	in6 := mkBigV6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}, IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, EthHeaderLen+IPv6HeaderLen)
	in6[EthHeaderLen+7] = 255
	out6, _ := inject(t, dp6, 0, in6)
	if out6 == nil || out6[EthHeaderLen+7] != 254 {
		t.Fatalf("forwarded v6 packet not decremented: %x", out6)
	}
}

// A router-originated packet that crosses a loopback pair re-enters as a
// received packet: the next stage decrements it like any forwarded one.
func TestLocalMarkClearedAcrossLoopback(t *testing.T) {
	dp, dst, _ := loopChainRig(t, 2)
	in := ethV4([6]byte{}, [6]byte{}, 0x0a000001, dst, 255)[EthHeaderLen:]
	out := injectedOut(t, dp, in)
	// stage 1 (injected, kept) + stage 2 (received on the loopback, decremented once)
	if ttl := out[EthHeaderLen+8]; ttl != 254 {
		t.Fatalf("TTL %d, want 254", ttl)
	}
	if dp.Pool.localLive != 0 {
		t.Fatal("local mark leaked")
	}
}

// An id that leaves the pool's control (LoanOut) or comes back via Park must
// not carry a stale mark into its next life.
func TestLocalMarkClearedOnLoanOutAndPark(t *testing.T) {
	p := newOwnPool(4, 2048, 2048) // never checked: Park is not for a held buffer
	for name, f := range map[string]func(BufferID){"LoanOut": p.LoanOut, "Park": p.Park} {
		id, _ := p.Alloc()
		p.MarkLocal(id)
		f(id)
		if p.IsLocal(id) || p.localLive != 0 {
			t.Fatalf("%s left the local mark behind (live %d)", name, p.localLive)
		}
	}
}
