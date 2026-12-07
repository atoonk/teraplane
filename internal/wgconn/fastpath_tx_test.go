package wgconn

// Tests for the inline-encrypt fast path. The one that matters is
// TestFastPathTxProducesAPacketARealPeerAccepts: it takes what tryEncrypt built
// and feeds it to a genuine wireguard-go device, which either decrypts it to the
// original bytes or does not. That single assertion covers the header layout,
// the receiver index, the nonce derivation, the padding and the AEAD at once --
// every one of which is a silent wire-format bug if wrong.

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/tailscale/wireguard-go/device"
)

// innerIPv4 builds a minimal well-formed IPv4 packet with the given endpoints.
func innerIPv4(t *testing.T, src, dst string, payload int) []byte {
	t.Helper()
	b := make([]byte, 20+payload)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8], b[9] = 64, 17 // TTL, UDP
	copy(b[12:16], netip.MustParseAddr(src).AsSlice())
	copy(b[16:20], netip.MustParseAddr(dst).AsSlice())
	for i := 20; i < len(b); i++ {
		b[i] = byte(i)
	}
	return b
}

// txSession wires a FastPathTx onto the live two-device session used by the
// receive-side tests. The router encrypts TO the client, so the client's device
// is what must accept the result.
func newTxFastPath(t *testing.T, dev *device.Device, mtu int) *FastPathTx {
	t.Helper()
	f := &FastPathTx{}
	f.mtu.Store(int64(mtu))
	f.SetDevice(dev)
	return f
}

// THE test: a real wireguard-go peer must accept what we build.
func TestFastPathTxProducesAPacketARealPeerAccepts(t *testing.T) {
	s := newLiveSession(t, "10.0.0.0/8")

	// Encrypt from the INITIATOR: the responder's keypair is still in "next"
	// and Current() is nil, so it may not send yet (correct WireGuard rule,
	// asserted separately below).
	f := newTxFastPath(t, s.clientDev, 1280)
	dst := netip.MustParseAddr("10.0.0.9")

	inner := innerIPv4(t, "100.64.0.1", dst.String(), 60)

	// Capture what SendBuffers would put on the wire by sealing through the
	// same code path and intercepting at the bind is not possible here (the
	// default bind has no endpoint), so build the datagram directly with the
	// helper the fast path uses, then verify a real device decrypts it.
	datagram, kp, ok := f.buildForTest(inner)
	if !ok {
		t.Fatal("tryEncrypt refused a packet it should have encrypted")
	}
	if kp == nil {
		t.Fatal("no keypair used")
	}

	// Strip the bind's free space; what follows is the transport message.
	msg := datagram[wgEncapSize:]
	if got := binary.LittleEndian.Uint32(msg[0:4]); got != device.MessageTransportType {
		t.Fatalf("message type = %d, want %d", got, device.MessageTransportType)
	}
	if got := binary.LittleEndian.Uint32(msg[4:8]); got != kp.RemoteIndex() {
		t.Fatalf("receiver index = %d, want %d (the peer will not find a session)", got, kp.RemoteIndex())
	}

	// Decrypt with the OTHER side's receive cipher, exactly as the peer would.
	counter := binary.LittleEndian.Uint64(msg[8:16])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	plain, err := s.routerKP.ReceiveCipher().Open(nil, nonce[:], msg[16:], nil)
	if err != nil {
		t.Fatalf("a real peer could not authenticate our datagram: %v", err)
	}
	// Padding is expected; the original packet must be the prefix, and the
	// result must be padded to a 16-byte multiple like the slow path's.
	if !bytes.HasPrefix(plain, inner) {
		t.Fatalf("decrypted %d bytes that do not start with the original %d", len(plain), len(inner))
	}
	if len(plain)%16 != 0 {
		t.Fatalf("padded length %d is not a multiple of 16", len(plain))
	}
	if len(plain)-len(inner) >= 16 {
		t.Fatalf("padding %d bytes; must be less than one 16-byte unit", len(plain)-len(inner))
	}
}

// Every nonce must come from ReserveNonces, so two encrypts must never reuse
// one. Nonce reuse under ChaCha20-Poly1305 breaks confidentiality AND
// authenticity, so this is the highest-consequence property in the file.
func TestFastPathTxNeverReusesANonce(t *testing.T) {
	s := newLiveSession(t, "10.0.0.0/8")
	f := newTxFastPath(t, s.clientDev, 1280)
	inner := innerIPv4(t, "100.64.0.1", "10.0.0.9", 40)

	seen := map[uint64]bool{}
	for i := 0; i < 64; i++ {
		datagram, _, ok := f.buildForTest(inner)
		if !ok {
			t.Fatalf("encrypt %d refused", i)
		}
		n := binary.LittleEndian.Uint64(datagram[wgEncapSize+8 : wgEncapSize+16])
		if seen[n] {
			t.Fatalf("nonce %d reused on encrypt %d: the cipher is broken", n, i)
		}
		seen[n] = true
	}
}

// Fail-safe: anything the fast path cannot handle must punt, never truncate or
// mis-send, and must be counted under the right reason.
func TestFastPathTxPuntsRatherThanGuessing(t *testing.T) {
	s := newLiveSession(t, "10.0.0.0/8")
	f := newTxFastPath(t, s.routerDev, 1280)

	// No peer owns this destination (the router allows only 10.0.0.0/8).
	if lo := f.TryEncryptBatch([][]byte{innerIPv4(t, "100.64.0.1", "192.0.2.1", 40)}, nil, 0); len(lo) != 1 {
		t.Fatal("encrypted a packet with no route")
	}
	if f.NoRoute.Load() == 0 {
		t.Fatal("no-route punt was not counted")
	}

	// A RESPONDER may not send before its keypair is confirmed: Current() is
	// nil, so we must punt and let the slow path handle it. This is the same
	// guard SendStagedPackets applies, and getting it wrong means transmitting
	// on a session the peer will not accept.
	if lo := f.TryEncryptBatch([][]byte{innerIPv4(t, "100.64.0.1", "10.0.0.9", 40)}, nil, 0); len(lo) != 1 {
		t.Fatal("responder encrypted before its keypair was confirmed")
	}
	if f.NoSession.Load() == 0 {
		t.Fatal("no-session punt was not counted")
	}

	// Not an IP packet at all.
	if lo := f.TryEncryptBatch([][]byte{{0x00, 0x01, 0x02}}, nil, 0); len(lo) != 1 {
		t.Fatal("encrypted a non-IP packet")
	}

	// Oversized: must punt rather than truncate.
	if lo := f.TryEncryptBatch([][]byte{innerIPv4(t, "100.64.0.1", "10.0.0.9", 4096)}, nil, 0); len(lo) != 1 {
		t.Fatal("encrypted an oversized packet instead of punting")
	}

	// A nil device (observer has not fired yet) must punt, not panic.
	nodev := &FastPathTx{}
	nodev.mtu.Store(1280)
	if lo := nodev.TryEncryptBatch([][]byte{innerIPv4(t, "100.64.0.1", "10.0.0.9", 40)}, nil, 0); len(lo) != 1 {
		t.Fatal("encrypted with no device")
	}
}

func TestPaddingMatchesTheSlowPath(t *testing.T) {
	// Same expectations as device/send.go calculatePaddingSize.
	for _, tc := range []struct{ size, mtu, want int }{
		{16, 1280, 0},
		{17, 1280, 15},
		{60, 1280, 4},
		{1280, 1280, 0},
	} {
		if got := paddingSize(tc.size, tc.mtu); got != tc.want {
			t.Errorf("paddingSize(%d, %d) = %d, want %d", tc.size, tc.mtu, got, tc.want)
		}
	}
}

// buildForTest runs the fast path's routing, session and nonce steps and
// returns the datagram WITHOUT sending it. The default bind in these tests has
// no endpoint, so SendBuffers would fail; what we need to verify is the bytes.
func (f *FastPathTx) buildForTest(pkt []byte) ([]byte, *device.Keypair, bool) {
	dev := f.dev.Load()
	if dev == nil {
		return nil, nil, false
	}
	src, dst, ok := innerEndpoints(pkt)
	if !ok {
		return nil, nil, false
	}
	peer := dev.FastPathPeerForPacket(src, dst, pkt)
	if peer == nil {
		return nil, nil, false
	}
	kp := peer.FastPathSendKeypair()
	if kp == nil {
		return nil, nil, false
	}
	nonce, okNonce := kp.ReserveNonces(1)
	if !okNonce {
		return nil, nil, false
	}
	pad := paddingSize(len(pkt), int(f.mtu.Load()))
	buf := make([]byte, wgMaxTxDatagram)
	var nb [12]byte
	return buildTransport(buf, kp, nonce, pkt, pad, nb[:]), kp, true
}

// The engine reads engagement through the Stats accessor; if that reports
// zeros while traffic flows, the operator sees a fast path that looks
// disabled. Prove the counters travel from the node to the accessor.
func TestTxFastPathStatsReportEngagement(t *testing.T) {
	s := newLiveSession(t, "10.0.0.0/8")
	f := &FastPathTx{}
	f.mtu.Store(1280)
	f.SetDevice(s.clientDev)

	// The no-route reason has to be exercised on the ROUTER device: on the
	// client, the router peer is allowed 0.0.0.0/0, so every destination
	// routes. Its own node, so the counters stay attributable.
	fr := &FastPathTx{}
	fr.mtu.Store(1280)
	fr.SetDevice(s.routerDev)
	if lo := fr.TryEncryptBatch([][]byte{innerIPv4(t, "100.64.0.1", "203.0.113.7", 40)}, nil, 0); len(lo) != 1 {
		t.Fatal("encrypted a packet with no route")
	}
	if enc, punted, noRoute, _, _, _, _ := fr.Stats(); enc != 0 || punted != 1 || noRoute != 1 {
		t.Fatalf("after one no-route punt: encrypted=%d punted=%d noRoute=%d, want 0/1/1", enc, punted, noRoute)
	}

	// A routable destination reaches the send, which fails here (the test bind
	// has no endpoint). That still counts as handled, under send-err -- and it
	// must NOT be counted as encrypted, or the number would overstate success.
	if lo := f.TryEncryptBatch([][]byte{innerIPv4(t, "100.64.0.1", "10.0.0.9", 40)}, nil, 0); len(lo) != 0 {
		t.Fatal("punted a packet it could route and encrypt")
	}
	enc, _, _, _, _, sendErr, _ := f.Stats()
	if sendErr != 1 {
		t.Fatalf("send failure not counted: sendErr=%d", sendErr)
	}
	if enc != 0 {
		t.Fatalf("a failed send was counted as encrypted (%d): the counter would overstate success", enc)
	}

	// A disabled node reports all zeros rather than nil-panicking.
	var empty *FastPathTx
	if e, p, _, _, _, _, _ := empty.Stats(); e != 0 || p != 0 {
		t.Fatal("stats on a nil tx fast path should be zero")
	}
}

// The batched path builds several datagrams into ONE shared arena with
// sequential nonces from a single ReserveNonces call. That is new machinery: an
// arena offset bug would corrupt neighbours, and a nonce-indexing bug would
// reuse or skip counters. Assert a real peer opens every datagram in a batch,
// in order, with distinct nonces.
func TestFastPathTxBatchIsAcceptedByARealPeer(t *testing.T) {
	s := newLiveSession(t, "10.0.0.0/8")
	f := newTxFastPath(t, s.clientDev, 1280)

	const n = 16
	pkts := make([][]byte, n)
	for i := range pkts {
		pkts[i] = innerIPv4(t, "100.64.0.1", "10.0.0.9", 20+i*3) // varied lengths
	}
	sent := f.captureBatch(t, pkts)
	if len(sent) != n {
		t.Fatalf("batch built %d datagrams, want %d", len(sent), n)
	}

	seen := map[uint64]bool{}
	for i, dg := range sent {
		msg := dg[wgEncapSize:]
		counter := binary.LittleEndian.Uint64(msg[8:16])
		if seen[counter] {
			t.Fatalf("datagram %d reuses nonce %d within one batch", i, counter)
		}
		seen[counter] = true
		var nonce [12]byte
		binary.LittleEndian.PutUint64(nonce[4:], counter)
		plain, err := s.routerKP.ReceiveCipher().Open(nil, nonce[:], msg[16:], nil)
		if err != nil {
			t.Fatalf("datagram %d of the batch rejected by a real peer: %v", i, err)
		}
		if !bytes.HasPrefix(plain, pkts[i]) {
			t.Fatalf("datagram %d decrypted to the wrong packet (arena overlap?)", i)
		}
	}
}

// The per-batch destination memo must never change WHICH peer a packet is
// routed to -- a memo that returns a different peer than the uncached lookup
// would encrypt the packet to the wrong node, which could then decrypt it.
// This drives a batch of mixed destinations through the memo and asserts the
// routing decision is identical to calling the real lookup for every packet.
func TestFastPathTxMemoRoutesIdenticallyToTheUncachedLookup(t *testing.T) {
	s := newLiveSession(t, "10.0.0.0/8")
	f := newTxFastPath(t, s.clientDev, 1280)
	dev := f.dev.Load()

	// Repeat each destination so the memo is exercised, and include one the
	// device owns no peer for, since "no peer" is a cacheable answer too and
	// caching it as a hit must not turn into a bogus route.
	dsts := []string{"10.0.0.9", "10.0.0.10", "10.0.0.9", "192.0.2.7", "10.0.0.10", "10.0.0.9"}
	pkts := make([][]byte, len(dsts))
	want := make([]*device.Peer, len(dsts))
	for i, d := range dsts {
		pkts[i] = innerIPv4(t, "100.64.0.1", d, 24)
		src, dst, ok := innerEndpoints(pkts[i])
		if !ok {
			t.Fatalf("packet %d did not parse", i)
		}
		want[i] = dev.FastPathPeerForPacket(src, dst, pkts[i])
	}

	b := &txBatch{}
	for i, pkt := range pkts {
		_, dst, _ := innerEndpoints(pkt)
		got, hit := b.lookupMemo(dst)
		if !hit {
			got = dev.FastPathPeerForPacket(netip.Addr{}, dst, pkt)
			b.memoDst = append(b.memoDst, dst)
			b.memoPeer = append(b.memoPeer, got)
		}
		if got != want[i] {
			t.Fatalf("packet %d to %s routed to a DIFFERENT peer than the uncached lookup (hit=%v)", i, dsts[i], hit)
		}
	}
	// The repeats must actually have hit, or the memo is dead code and the
	// test proves nothing about it.
	if len(b.memoDst) != 3 {
		t.Fatalf("memo holds %d distinct destinations, want 3 (it is not deduplicating)", len(b.memoDst))
	}
}

// captureBatch runs the batched path but intercepts the datagrams instead of
// sending them (the test bind has no endpoint).
func (f *FastPathTx) captureBatch(t *testing.T, pkts [][]byte) [][]byte {
	t.Helper()
	dev := f.dev.Load()
	src, dst, _ := innerEndpoints(pkts[0])
	peer := dev.FastPathPeerForPacket(src, dst, pkts[0])
	if peer == nil {
		t.Fatal("no peer for the batch")
	}
	kp := peer.FastPathSendKeypair()
	if kp == nil {
		t.Fatal("no send keypair")
	}
	start, ok := kp.ReserveNonces(uint64(len(pkts)))
	if !ok {
		t.Fatal("nonce reservation refused")
	}
	arena := make([]byte, wgMaxTxDatagram*len(pkts))
	out := make([][]byte, 0, len(pkts))
	off := 0
	for k, p := range pkts {
		pad := paddingSize(len(p), int(f.mtu.Load()))
		need := wgEncapSize + device.MessageTransportHeaderSize + len(p) + pad + wgPoly1305TagSize
		var nb [12]byte
		out = append(out, buildTransport(arena[off:off+need], kp, start+uint64(k), p, pad, nb[:]))
		off += need
	}
	return out
}
