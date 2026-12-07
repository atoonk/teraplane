package hoststack

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

// TestDialFromRuntimeAddress covers the path a tunnel-terminated service needs:
// an address the stack did NOT have at build time is added later, and a dial
// sourced from it must actually emit a SYN carrying that source. A tailscale
// node's tailnet address is exactly this case (assigned by control after boot),
// and a BGP session peering over the tunnel depends on it.
func TestDialFromRuntimeAddress(t *testing.T) {
	out := make(chan []byte, 8)
	s, err := New([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}, 1500, false,
		func(p []byte, _ GSOInfo) {
			cp := append([]byte(nil), p...)
			select {
			case out <- cp:
			default:
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	learned := netip.MustParsePrefix("100.64.0.1/32")
	if err := s.AddAddress(learned); err != nil {
		t.Fatalf("AddAddress: %v", err)
	}
	if err := s.AddAddress(learned); err != nil {
		t.Fatalf("AddAddress must be idempotent: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The remote is unreachable in this test; we only need the SYN to leave.
	go s.DialContextTCPFrom(ctx, netip.AddrPortFrom(learned.Addr(), 0),
		netip.MustParseAddrPort("100.64.0.2:179"))

	select {
	case p := <-out:
		if len(p) < 20 || p[0]>>4 != 4 {
			t.Fatalf("not an IPv4 packet: % x", p[:min(len(p), 20)])
		}
		src := netip.AddrFrom4([4]byte{p[12], p[13], p[14], p[15]})
		dst := netip.AddrFrom4([4]byte{p[16], p[17], p[18], p[19]})
		if src != learned.Addr() {
			t.Fatalf("SYN sourced from %v, want the learned address %v", src, learned.Addr())
		}
		if dst != netip.MustParseAddr("100.64.0.2") {
			t.Fatalf("SYN destination %v", dst)
		}
		t.Logf("SYN %v -> %v left the stack sourced from the runtime-added address", src, dst)
	case <-time.After(3 * time.Second):
		t.Fatal("no packet left the stack: the dial never reached the wire")
	}
}
