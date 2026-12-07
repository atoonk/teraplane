package dataplane

import (
	"encoding/binary"
	"testing"
)

// ethV4 builds an Ethernet/IPv4 frame (dst -> a destination, given TTL).
func ethV4(dstMAC, srcMAC [6]byte, src, dst uint32, ttl byte) []byte {
	f := make([]byte, EthHeaderLen+IPv4HeaderLen+8)
	copy(f[0:6], dstMAC[:])
	copy(f[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
	ip := f[EthHeaderLen:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(IPv4HeaderLen+8))
	ip[8] = ttl
	ip[9] = 17
	binary.BigEndian.PutUint32(ip[12:16], src)
	binary.BigEndian.PutUint32(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	return f
}

// loopChainRig builds an N-VRF chain in one dataplane: ingress if0 (VRF0),
// egress if1 (VRF(N-1)), connected by N-1 loopback pairs. VRF k routes the
// destination D toward the next stage; only the last VRF routes it to the sink.
// Returns dp, the destination D, and the sink MAC.
func loopChainRig(t testing.TB, nHops int) (dp *Dataplane, dst uint32, sinkMAC [6]byte) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 2})
	dst = 0x08080808
	sinkMAC = [6]byte{2, 0xff, 0, 0, 0, 9}
	if0MAC := [6]byte{2, 0, 0, 0, 0, 0}
	dp.SetPortMAC(0, if0MAC)
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 1})
	for v := 0; v < nHops; v++ {
		dp.V4FibIndex(FibID(v))
	}
	dp.BindInterfaceV4Fib(0, 0)              // if0 in VRF0 (ingress)
	dp.BindInterfaceV4Fib(1, FibID(nHops-1)) // if1 in last VRF (egress)
	// N-1 loopback pairs connect VRF k (egress end A) to VRF k+1 (ingress end B).
	egressIf := uint16(0) // the interface VRF k routes toward; starts as... set per stage
	for k := 0; k < nHops; k++ {
		if k < nHops-1 {
			macA := [6]byte{2, 0, 0, 0, byte(k), 0xa0}
			macB := [6]byte{2, 0, 0, 0, byte(k), 0xb0}
			a, b := dp.AddLoopbackPair(macA, macB)
			dp.BindInterfaceV4Fib(a, FibID(k))   // A end in VRF k
			dp.BindInterfaceV4Fib(b, FibID(k+1)) // B end in VRF k+1
			// VRF k: D via a next-hop on loopback A, resolving to B's MAC.
			nh := 0x0a000002 | uint32(k)<<16
			dp.AddNeighborStatic(a, nh, macB)
			dp.AddRouteV4(dst, 32, nh, a)
			_ = egressIf
		} else {
			// last VRF: route D out if1 to the sink.
			nh := uint32(0x0a990002)
			dp.AddNeighborStatic(1, nh, sinkMAC)
			dp.AddRouteV4(dst, 32, nh, 1)
		}
	}
	return dp, dst, sinkMAC
}

// TestLoopbackChain: a packet forwarded through N VRFs makes N real forwarding
// decisions — it egresses the final interface with TTL decremented exactly N.
func TestLoopbackChain(t *testing.T) {
	for _, n := range []int{1, 2, 3, 6} {
		dp, dst, sinkMAC := loopChainRig(t, n)
		out, meta := inject(t, dp, 0, ethV4([6]byte{2, 0, 0, 0, 0, 0}, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x0a000001, dst, 64))
		if out == nil {
			t.Fatalf("n=%d: not forwarded: %v", n, dp.Drops)
		}
		if meta.OutputIf != 1 {
			t.Fatalf("n=%d: egress port = %d, want 1", n, meta.OutputIf)
		}
		if [6]byte(out[0:6]) != sinkMAC {
			t.Fatalf("n=%d: egress dst MAC = %x, want sink %x", n, out[0:6], sinkMAC)
		}
		ttl := out[EthHeaderLen+8]
		if int(ttl) != 64-n { // exactly N forwarding decisions
			t.Fatalf("n=%d: egress TTL = %d, want %d (exactly %d hops)", n, ttl, 64-n, n)
		}
		if dp.Pool.NumFree() != dp.Pool.Cap() {
			t.Fatalf("n=%d: buffer leak", n)
		}
	}
}

// TestLoopbackTTLExpiry: a packet with TTL = N is dropped mid-chain (a real hop
// decrements it to 0), proving each stage is a genuine TTL-decrementing hop —
// the basis for traceroute showing N hops.
func TestLoopbackTTLExpiry(t *testing.T) {
	dp, dst, _ := loopChainRig(t, 6)
	// TTL 3 survives 2 hops (3->2->1) then expires at hop 3 -> dropped, no egress.
	out, _ := inject(t, dp, 0, ethV4([6]byte{2, 0, 0, 0, 0, 0}, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x0a000001, dst, 3))
	if out != nil {
		t.Fatalf("TTL=3 through 6 hops should expire, but egressed: TTL %d", out[EthHeaderLen+8])
	}
	if dp.Drops[ErrTTLExpired] == 0 {
		t.Fatalf("expected a ttl-expired drop, got %v", dp.Drops)
	}
}
