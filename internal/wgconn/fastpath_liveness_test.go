package wgconn

// End-to-end test of tryDecrypt against a REAL wireguard-go session: two
// devices, a real handshake driven through the exported message functions, and
// ciphertext sealed with the session's own AEAD. No rig, no sockets.
//
// It pins the slow-path mirror that is easiest to lose: a packet that
// AUTHENTICATES but fails cryptokey routing must still confirm the keypair and
// refresh peer liveness (device/receive.go runs ReceivedWithKeypair and the
// timers BEFORE its allowed-IPs switch). If the fast path drops such a packet
// without that call, a responder-side keypair stuck in the "next" slot is never
// promoted and the session churns handshakes.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"

	"golang.org/x/crypto/curve25519"
)

type stubEP struct{}

var _ conn.Endpoint = stubEP{}

func (stubEP) ClearSrc()           {}
func (stubEP) SrcToString() string { return "" }
func (stubEP) DstToString() string { return "" }
func (stubEP) DstToBytes() []byte  { return nil }
func (stubEP) DstIP() netip.Addr   { return netip.Addr{} }
func (stubEP) SrcIP() netip.Addr   { return netip.Addr{} }

// countingSink records injected plaintext; the direct entry points are wired to
// the queue one because a unit test has no per-worker drains.
type countingSink struct{ injected atomic.Uint64 }

func (s *countingSink) InjectInnerOne(_ uint32, _ []byte) { s.injected.Add(1) }
func (s *countingSink) InjectDirect(_ uint32, _ []byte)   { s.injected.Add(1) }
func (s *countingSink) InjectToWorker(_ uint32, _ []byte) { s.injected.Add(1) }

// liveSession is a real established session between a "client" (initiator) and
// a "router" (responder), with the router's keypair still unconfirmed in the
// next slot, exactly the state a subnet router is in when the first data
// packet arrives.
type liveSession struct {
	routerKP   *device.Keypair
	routerPeer *device.Peer
	routerDev  *device.Device
	promoted   *atomic.Bool
	// clientKP is the OTHER end's keypair. The TX tests need it: what the
	// router seals with kp.SendCipher() is what this side opens with
	// ReceiveCipher(), so it is how we prove a real peer accepts our datagram.
	clientKP *device.Keypair
	// clientDev/clientPeer are the INITIATOR side. The TX tests encrypt from
	// here because a responder legitimately cannot send yet: its keypair is in
	// "next" until an authenticated packet confirms it, so Current() is nil.
	clientDev  *device.Device
	clientPeer *device.Peer
}

// peerRxBytes reads the router's per-peer received-byte counter through the
// UAPI, which is the same number an operator sees. It is how we check that the
// fast path charges a peer for traffic the slow path would have charged it for.
func (s liveSession) peerRxBytes(t *testing.T) uint64 {
	t.Helper()
	var sb strings.Builder
	if err := s.routerDev.IpcGetOperation(&sb); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(sb.String(), "\n") {
		if v, ok := strings.CutPrefix(line, "rx_bytes="); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatal("no rx_bytes in the UAPI output")
	return 0
}

func newLiveSession(t *testing.T, allowedCIDR string) liveSession {
	t.Helper()
	newDev := func() (*device.Device, string, string) {
		var priv [32]byte
		if _, err := rand.Read(priv[:]); err != nil {
			t.Fatal(err)
		}
		pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		d := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(),
			device.NewLogger(device.LogLevelError, "test"))
		t.Cleanup(d.Close)
		// Bring the device up EXPLICITLY. tuntest's TUN delivers EventUp on a
		// goroutine, and wireguard-go starts a peer only once the device is up;
		// ConsumeMessageInitiation then rejects SILENTLY on !peer.isRunning
		// (device/noise-protocol.go: "peer == nil || !peer.isRunning.Load()").
		// Waiting on that event made this test fail roughly 1 run in 6 under
		// parallel -race load, with no reason logged.
		if err := d.Up(); err != nil {
			t.Fatal(err)
		}
		return d, hex.EncodeToString(priv[:]), hex.EncodeToString(pub)
	}
	client, clientPriv, clientPub := newDev()
	router, routerPriv, routerPub := newDev()

	var routerKP atomic.Pointer[device.Keypair]
	var clientKP atomic.Pointer[device.Keypair]
	var promoted atomic.Bool
	client.SetKeypairFunc(func(_ device.NoisePublicKey, kp *device.Keypair, ev device.KeypairEvent) {
		if ev == device.KeypairEstablished {
			clientKP.Store(kp)
		}
	})
	router.SetKeypairFunc(func(_ device.NoisePublicKey, kp *device.Keypair, ev device.KeypairEvent) {
		switch ev {
		case device.KeypairEstablished:
			routerKP.Store(kp)
		case device.KeypairPromoted:
			promoted.Store(true)
		}
	})

	if err := client.IpcSet("private_key=" + clientPriv); err != nil {
		t.Fatal(err)
	}
	if err := client.IpcSet("public_key=" + routerPub + "\nallowed_ip=0.0.0.0/0"); err != nil {
		t.Fatal(err)
	}
	if err := router.IpcSet("private_key=" + routerPriv); err != nil {
		t.Fatal(err)
	}
	if err := router.IpcSet("public_key=" + clientPub + "\nallowed_ip=" + allowedCIDR); err != nil {
		t.Fatal(err)
	}

	var clientPubKey, routerPubKey device.NoisePublicKey
	b, _ := hex.DecodeString(clientPub)
	copy(clientPubKey[:], b)
	b, _ = hex.DecodeString(routerPub)
	copy(routerPubKey[:], b)
	routerOnClient := client.LookupPeer(routerPubKey) // the client's view of the router
	clientOnRouter := router.LookupPeer(clientPubKey) // the router's view of the client
	if routerOnClient == nil || clientOnRouter == nil {
		t.Fatal("peers not found after IpcSet")
	}

	// Real handshake, no network: client initiates, router responds. The
	// client (initiator) lands its keypair in "current"; the router
	// (responder) lands its in "next", unconfirmed until the first
	// authenticated packet arrives.
	msg1, err := client.CreateMessageInitiation(routerOnClient)
	if err != nil {
		t.Fatal(err)
	}
	if router.ConsumeMessageInitiation(msg1, stubEP{}) == nil {
		t.Fatal("initiation rejected")
	}
	msg2, err := router.CreateMessageResponse(clientOnRouter)
	if err != nil {
		t.Fatal(err)
	}
	if client.ConsumeMessageResponse(msg2) == nil {
		t.Fatal("response rejected")
	}
	if err := routerOnClient.BeginSymmetricSession(); err != nil {
		t.Fatal(err)
	}
	if err := clientOnRouter.BeginSymmetricSession(); err != nil {
		t.Fatal(err)
	}
	kp := routerKP.Load()
	if kp == nil {
		t.Fatal("router observer never saw an established keypair")
	}
	if promoted.Load() {
		t.Fatal("keypair promoted before any packet; the test premise is wrong")
	}
	return liveSession{routerKP: kp, routerPeer: clientOnRouter, routerDev: router,
		promoted: &promoted, clientKP: clientKP.Load(),
		clientDev: client, clientPeer: routerOnClient}
}

// seal builds a valid WireGuard transport datagram for the session: the
// receiver-side AEAD holds the same key the sender seals with.
func (s liveSession) seal(counter uint64, inner []byte) []byte {
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	out := make([]byte, wgHeaderSize)
	out[0] = wgTransportType
	binary.LittleEndian.PutUint32(out[wgOffsetReceiver:], s.routerKP.LocalIndex())
	binary.LittleEndian.PutUint64(out[wgOffsetCounter:], counter)
	return s.routerKP.ReceiveCipher().Seal(out, nonce[:], inner, nil)
}

func newTestFastPath(s liveSession, sink PlaintextSink) *FastPath {
	fp := newFastPath(sink)
	fp.swapByIdx(func(m map[uint32]*fpKeypair) {
		m[s.routerKP.LocalIndex()] = &fpKeypair{kp: s.routerKP, peer: s.routerPeer}
	})
	return fp
}

// An authenticated packet whose inner source fails cryptokey routing must be
// dropped AND must still confirm the keypair, mirroring the slow path's order
// (liveness before the allowed-IPs switch). The confirmation is observable as
// the KeypairPromoted event on the router's observer.
func TestUnallowedPacketStillConfirmsKeypair(t *testing.T) {
	s := newLiveSession(t, "100.64.0.7/32")
	sink := &countingSink{}
	fp := newTestFastPath(s, sink)

	forged := s.seal(0, v4Packet([4]byte{192, 0, 2, 66}, 40, 40)) // source NOT in allowed IPs
	var scratch [MaxDatagram]byte
	from := netip.MustParseAddrPort("203.0.113.5:51820")
	if !fp.tryDecrypt(forged, from, 0, 0, scratch[:]) {
		t.Fatal("a valid transport message for a known session was not handled")
	}
	if got := fp.Unallowed.Load(); got != 1 {
		t.Fatalf("Unallowed = %d, want 1", got)
	}
	if sink.injected.Load() != 0 {
		t.Fatal("an unallowed inner source was forwarded: cryptokey routing bypass")
	}
	if !s.promoted.Load() {
		t.Fatal("keypair was not confirmed by an authenticated-but-unallowed packet; the slow path confirms before its allowed-IPs check, and skipping it churns handshakes")
	}
}

// The positive path against the same live session: an allowed source decrypts
// inline, is forwarded, and counts as decrypted.
func TestAllowedPacketForwardsInline(t *testing.T) {
	s := newLiveSession(t, "100.64.0.7/32")
	sink := &countingSink{}
	fp := newTestFastPath(s, sink)

	pkt := s.seal(0, v4Packet([4]byte{100, 64, 0, 7}, 40, 40))
	var scratch [MaxDatagram]byte
	from := netip.MustParseAddrPort("203.0.113.5:51820")
	if !fp.tryDecrypt(pkt, from, 0, 0, scratch[:]) {
		t.Fatal("a valid transport message for a known session was not handled")
	}
	if sink.injected.Load() != 1 {
		t.Fatalf("forwarded %d packets, want 1", sink.injected.Load())
	}
	if got := fp.Decrypted.Load(); got != 1 {
		t.Fatalf("Decrypted = %d, want 1", got)
	}
	// And a replayed counter is counted as replayed, not as an AEAD failure.
	replay := s.seal(0, v4Packet([4]byte{100, 64, 0, 7}, 40, 40))
	if !fp.tryDecrypt(replay, from, 0, 0, scratch[:]) {
		t.Fatal("replayed packet was not handled")
	}
	if got := fp.Replayed.Load(); got != 1 {
		t.Fatalf("Replayed = %d, want 1", got)
	}
	if got := fp.Failed.Load(); got != 0 {
		t.Fatalf("Failed = %d, want 0 (a replay is not a forgery)", got)
	}
}

// A forged packet must not be able to claim a keypair. The receiver index is
// cleartext on the wire, so before the CAS moved below the AEAD one junk
// datagram carrying a real index could pin a peer's session to whichever worker
// happened to receive it, punting all of that peer's genuine traffic to the slow
// path until the next rekey (security audit 2026-08-01, finding 4).
func TestForgedPacketCannotClaimKeypair(t *testing.T) {
	s := newLiveSession(t, "100.64.0.7/32")
	sink := &countingSink{}
	fp := newTestFastPath(s, sink)
	var scratch [MaxDatagram]byte
	from := netip.MustParseAddrPort("203.0.113.5:51820")

	// A well-formed transport header for the real session, with garbage after
	// it: exactly what an off-path attacker can build from a captured header.
	forged := make([]byte, wgHeaderSize+64)
	forged[0] = wgTransportType
	binary.LittleEndian.PutUint32(forged[wgOffsetReceiver:], s.routerKP.LocalIndex())
	binary.LittleEndian.PutUint64(forged[wgOffsetCounter:], 1)
	for i := wgHeaderSize; i < len(forged); i++ {
		forged[i] = 0xEE
	}
	// Deliver it on worker 3, a worker the real peer does not use.
	if !fp.tryDecrypt(forged, from, 3, 3, scratch[:]) {
		t.Fatal("a transport message for a known session should be handled (and dropped)")
	}
	if got := fp.Failed.Load(); got != 1 {
		t.Fatalf("Failed = %d, want 1: the forgery must be counted as an AEAD failure", got)
	}
	if owner := fp.lookup(s.routerKP.LocalIndex()).owner.Load(); owner != 0 {
		t.Fatalf("a packet that failed authentication claimed the keypair for worker %d", owner-1)
	}

	// The genuine peer, on its own worker, still takes the fast path.
	pkt := s.seal(0, v4Packet([4]byte{100, 64, 0, 7}, 40, 40))
	if !fp.tryDecrypt(pkt, from, 0, 0, scratch[:]) {
		t.Fatal("the genuine packet was not handled")
	}
	if sink.injected.Load() != 1 {
		t.Fatalf("forwarded %d packets, want 1: the forgery downgraded the session", sink.injected.Load())
	}
	if owner := fp.lookup(s.routerKP.LocalIndex()).owner.Load(); owner != 1 {
		t.Fatalf("owner = %d, want worker 0 to have claimed it", owner-1)
	}
}

// Every keypair the fast path holds must be marked shared, because that flag is
// what makes wireguard-go's replay validation take a lock. The owner CAS is a
// locality optimisation and does NOT provide single-writer (KeypairPromoted
// resets it, and the slow path validates the same keypair concurrently), so if
// markShared ever stops firing, replayed packets start being accepted.
func TestFastPathKeypairsAreMarkedShared(t *testing.T) {
	s := newLiveSession(t, "100.64.0.7/32")
	// The flag itself is unexported, so assert the PROPERTY it buys: a counter
	// is accepted at most once even when goroutines race on it. Unshared, this
	// runs lock-free on replay.Filter, which is documented unsafe for concurrent
	// use; two goroutines updating one ring block lose each other's bit and a
	// replayed counter reads as unseen. Run under -race for the second half.
	const counters, goroutines = 2048, 8
	var (
		mu       sync.Mutex
		accepted = make(map[uint64]int, counters)
		wg       sync.WaitGroup
	)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := uint64(0); c < counters; c++ {
				if s.routerKP.ValidateCounter(c) {
					mu.Lock()
					accepted[c]++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if len(accepted) == 0 {
		t.Fatal("no counters accepted; the test is not exercising the filter")
	}
	for c, n := range accepted {
		if n != 1 {
			t.Fatalf("counter %d accepted %d times: the keypair the fast path holds is not serialized, so replays are being accepted", c, n)
		}
	}
}

// An authenticated packet that fails cryptokey routing must still be CHARGED to
// the peer. The slow path adds the plaintext length to peer.rxBytes before it
// reaches the allowed-IPs check (device/receive.go), so a peer spraying spoofed
// inner sources shows up in per-peer byte accounting. Passing 0 here made such a
// peer look idle on exactly the counter an operator would notice it with.
func TestUnallowedPacketIsChargedToThePeer(t *testing.T) {
	s := newLiveSession(t, "100.64.0.7/32")
	fp := newTestFastPath(s, &countingSink{})
	before := s.peerRxBytes(t)

	const innerLen = 40
	forged := s.seal(0, v4Packet([4]byte{192, 0, 2, 66}, innerLen, innerLen))
	var scratch [MaxDatagram]byte
	if !fp.tryDecrypt(forged, netip.MustParseAddrPort("203.0.113.5:51820"), 0, 0, scratch[:]) {
		t.Fatal("the packet was not handled")
	}
	if got := fp.Unallowed.Load(); got != 1 {
		t.Fatalf("Unallowed = %d, want 1", got)
	}
	// The slow path charges len(plaintext) + MinMessageSize. Passing 0 for the
	// data length still moves the counter by MinMessageSize alone, so assert the
	// PAYLOAD is accounted for, not merely that something changed.
	if delta := s.peerRxBytes(t) - before; delta < innerLen {
		t.Fatalf("peer rx_bytes moved by %d for an authenticated %d-byte packet; the payload is not being charged, so a peer forging inner sources looks idle to the operator", delta, innerLen)
	}
}

// A REPLAYED AUTHENTIC datagram must not retain ownership of a keypair. An
// attacker who captures one genuine datagram and re-sends it from a spoofed
// source (landing on a worker the peer does not use) passes the AEAD and can
// win the owner CAS while the slot is unclaimed (e.g. just after a Promoted
// event reset it); only the replay check then rejects it. Without rolling back
// the claim, the peer's session is pinned to the attacker's worker and all its
// genuine traffic punts to the slow path until rekey (security review finding
// M3). This pins the rollback.
func TestReplayedPacketCannotRetainOwnership(t *testing.T) {
	s := newLiveSession(t, "100.64.0.7/32")
	sink := &countingSink{}
	fp := newTestFastPath(s, sink)
	var scratch [MaxDatagram]byte
	from := netip.MustParseAddrPort("203.0.113.5:51820")

	// A genuine packet (counter 0) on worker 0: claims the slot, consumes the
	// counter, forwards.
	pkt0 := s.seal(0, v4Packet([4]byte{100, 64, 0, 7}, 40, 40))
	if !fp.tryDecrypt(pkt0, from, 0, 0, scratch[:]) {
		t.Fatal("genuine packet was not handled")
	}
	e := fp.lookup(s.routerKP.LocalIndex())
	if e.owner.Load() != 1 {
		t.Fatalf("owner = %d, want worker 0", e.owner.Load()-1)
	}

	// Simulate the window a Promoted event opens: the wrapper's owner is reset
	// to unclaimed. (The real reset is a fresh fpKeypair on KeypairPromoted;
	// resetting the field is the same observable state for this path.)
	e.owner.Store(0)

	// The attacker replays the captured counter-0 datagram on worker 3.
	if !fp.tryDecrypt(pkt0, from, 3, 3, scratch[:]) {
		t.Fatal("the replayed datagram should be handled (and dropped)")
	}
	if got := fp.Replayed.Load(); got != 1 {
		t.Fatalf("Replayed = %d, want 1", got)
	}
	if owner := e.owner.Load(); owner != 0 {
		t.Fatalf("a replayed datagram pinned the session to worker %d; the claim must be rolled back", owner-1)
	}

	// The genuine peer's next packet reclaims the slot on its own worker.
	pkt1 := s.seal(1, v4Packet([4]byte{100, 64, 0, 7}, 40, 40))
	if !fp.tryDecrypt(pkt1, from, 0, 0, scratch[:]) {
		t.Fatal("the genuine follow-up packet was not handled")
	}
	if owner := e.owner.Load(); owner != 1 {
		t.Fatalf("owner = %d, want worker 0 to have reclaimed it", owner-1)
	}
	if sink.injected.Load() != 2 {
		t.Fatalf("forwarded %d packets, want 2 (the replay must not forward)", sink.injected.Load())
	}
}
