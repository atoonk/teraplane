package wgconn

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// The inline decrypt fast path authenticates a packet with the peer's transport
// key, which proves WHICH peer sent it. It does not prove that the peer may use
// the inner source address it claims. WireGuard calls that second check
// cryptokey routing, and the slow path does it in device/receive.go:512-540.
//
// Before this was added, a peer holding a valid session could forge an inner
// source belonging to any other node and the fast path would forward it. These
// tests pin the header handling the check depends on, and exercise the
// AllowedPeerSourceIP call itself against a real *device.Peer with a populated
// allowed-IPs trie (built via IpcSet, the exported configuration path).

func v4Packet(src [4]byte, totalLen int, buf int) []byte {
	p := make([]byte, buf)
	p[0] = 4<<4 | 5
	binary.BigEndian.PutUint16(p[ipv4OffsetTotalLen:], uint16(totalLen))
	copy(p[ipv4OffsetSrc:], src[:])
	return p
}

func v6Packet(src [16]byte, payloadLen int, buf int) []byte {
	p := make([]byte, buf)
	p[0] = 6 << 4
	binary.BigEndian.PutUint16(p[ipv6OffsetPayloadLen:], uint16(payloadLen))
	copy(p[ipv6OffsetSrc:], src[:])
	return p
}

// A nil peer means we could not determine what the peer is allowed to send, so
// the packet must be dropped. Failing open here would reintroduce the bypass.
func TestAllowedInnerFailsClosedWithoutPeer(t *testing.T) {
	pkt := v4Packet([4]byte{100, 64, 0, 2}, 40, 60)
	if _, ok := allowedInner(pkt, nil); ok {
		t.Fatal("a packet with no peer was allowed; it must fail closed")
	}
}

// Malformed or non-IP inner packets must be dropped, not forwarded. The slow
// path drops each of these, so the fast path has to as well.
func TestAllowedInnerRejectsMalformed(t *testing.T) {
	for _, tc := range []struct {
		name string
		pkt  []byte
	}{
		{"empty", []byte{}},
		{"not ipv4 or ipv6", []byte{0x50, 0, 0, 0, 0, 0, 0, 0}},
		{"v4 shorter than a header", v4Packet([4]byte{10, 0, 0, 1}, 20, ipv4.HeaderLen-1)},
		{"v4 total length longer than the buffer", v4Packet([4]byte{10, 0, 0, 1}, 200, 60)},
		{"v4 total length below a header", v4Packet([4]byte{10, 0, 0, 1}, 10, 60)},
		{"v6 shorter than a header", v6Packet([16]byte{0x20, 0x01}, 0, ipv6.HeaderLen-1)},
		{"v6 payload length longer than the buffer", v6Packet([16]byte{0x20, 0x01}, 500, 60)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := allowedInner(tc.pkt, nil); ok {
				t.Fatalf("malformed packet was allowed: %s", tc.name)
			}
		})
	}
}

// newAllowedPeer builds a real *device.Peer whose allowed IPs contain cidr,
// through the exported configuration path (IpcSet), so allowedInner can be
// exercised end to end without a rig.
func newAllowedPeer(t *testing.T, cidr string) *device.Peer {
	t.Helper()
	dev := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(),
		device.NewLogger(device.LogLevelError, "test"))
	t.Cleanup(dev.Close)
	if err := dev.Up(); err != nil { // see newLiveSession: EventUp is async
		t.Fatal(err)
	}
	var priv, pub [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(pub[:]); err != nil {
		t.Fatal(err)
	}
	if err := dev.IpcSet("private_key=" + hex.EncodeToString(priv[:])); err != nil {
		t.Fatal(err)
	}
	if err := dev.IpcSet("public_key=" + hex.EncodeToString(pub[:]) + "\nallowed_ip=" + cidr); err != nil {
		t.Fatal(err)
	}
	peer := dev.LookupPeer(device.NoisePublicKey(pub))
	if peer == nil {
		t.Fatal("peer not found after IpcSet")
	}
	return peer
}

// An allowed source must be forwarded TRIMMED to the length the header
// declares. wireguard-go pads plaintext to a 16-byte boundary, so the buffer is
// routinely longer than the packet; forwarding the untrimmed buffer would leak
// the padding bytes into the forwarded packet. The slow path trims with
// elem.packet = elem.packet[:length]; this pins our mirror of it.
func TestAllowedInnerTrimsToDeclaredLength(t *testing.T) {
	peer := newAllowedPeer(t, "10.0.0.0/24")
	// Buffer deliberately larger than the declared length, with a non-zero
	// tail so an untrimmed result is obvious.
	const declared = 40
	pkt := v4Packet([4]byte{10, 0, 0, 1}, declared, 120)
	for i := declared; i < len(pkt); i++ {
		pkt[i] = 0xAA
	}
	got, ok := allowedInner(pkt, peer)
	if !ok {
		t.Fatal("an allowed source was rejected")
	}
	if len(got) != declared {
		t.Fatalf("forwarded %d bytes, want the declared %d: padding leaked", len(got), declared)
	}
}

// A source outside the peer's allowed IPs must be dropped even though the
// session authenticated: this is the cryptokey-routing check itself.
func TestAllowedInnerRejectsForeignSource(t *testing.T) {
	peer := newAllowedPeer(t, "10.0.0.0/24")
	if _, ok := allowedInner(v4Packet([4]byte{192, 168, 1, 1}, 40, 60), peer); ok {
		t.Fatal("a source outside allowed IPs was forwarded: cryptokey routing bypass")
	}
}

// Guard the header offsets against drift. If any of these stop matching
// wireguard-go's device/receive.go, the check silently reads the wrong bytes and
// starts allowing or denying the wrong packets.
func TestInnerHeaderOffsetsMatchWireguard(t *testing.T) {
	if ipv4OffsetTotalLen != 2 || ipv4OffsetSrc != 12 {
		t.Errorf("IPv4 offsets drifted: totalLen=%d src=%d, want 2 and 12", ipv4OffsetTotalLen, ipv4OffsetSrc)
	}
	if ipv6OffsetPayloadLen != 4 || ipv6OffsetSrc != 8 {
		t.Errorf("IPv6 offsets drifted: payloadLen=%d src=%d, want 4 and 8", ipv6OffsetPayloadLen, ipv6OffsetSrc)
	}
	if net.IPv4len != 4 || net.IPv6len != 16 {
		t.Fatal("address lengths are not what the slicing assumes")
	}
}
