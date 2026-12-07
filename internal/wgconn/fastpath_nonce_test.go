package wgconn

// Change C (round 103): buildTransport's 12-byte AEAD nonce moved from a
// per-packet stack array -- which escaped to the heap because SendCipher()
// returns the cipher.AEAD INTERFACE -- to caller-owned scratch reused across
// packets. These tests exist because that scratch is now DIRTY on entry: it
// still holds the previous packet's nonce, so a missing zero-fill of bytes 0:4
// would silently encrypt with the wrong nonce and no peer would decrypt.

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/tailscale/wireguard-go/device"
)

// buildTransportRef is the PRE-CHANGE implementation, kept verbatim as the
// oracle. Same key, same nonce, same plaintext must give the same bytes.
func buildTransportRef(buf []byte, kp *device.Keypair, nonce uint64, pkt []byte, pad int) []byte {
	header := buf[wgEncapSize : wgEncapSize+device.MessageTransportHeaderSize]
	binary.LittleEndian.PutUint32(header[0:4], device.MessageTransportType)
	binary.LittleEndian.PutUint32(header[4:8], kp.RemoteIndex())
	binary.LittleEndian.PutUint64(header[8:16], nonce)

	content := buf[wgEncapSize+device.MessageTransportHeaderSize:][:0]
	content = append(content, pkt...)
	for i := 0; i < pad; i++ {
		content = append(content, 0)
	}

	var n12 [12]byte
	binary.LittleEndian.PutUint64(n12[4:], nonce)
	sealed := kp.SendCipher().Seal(header, n12[:], content, nil)
	return buf[:wgEncapSize+len(sealed)]
}

// txTestKeypair returns a real send keypair from the live two-device session,
// the same one the real-peer tests encrypt with.
func txTestKeypair(t *testing.T) *device.Keypair {
	t.Helper()
	s := newLiveSession(t, "10.0.0.0/8")
	f := newTxFastPath(t, s.clientDev, 1280)
	inner := innerIPv4(t, "100.64.0.1", "10.0.0.9", 60)
	src, dst, ok := innerEndpoints(inner)
	if !ok {
		t.Fatal("innerEndpoints refused the probe packet")
	}
	peer := s.clientDev.FastPathPeerForPacket(src, dst, inner)
	if peer == nil {
		t.Fatal("no peer for the probe packet")
	}
	kp := peer.FastPathSendKeypair()
	if kp == nil {
		t.Fatal("no send keypair")
	}
	_ = f
	return kp
}

// The reused scratch must produce byte-identical output to the fresh stack
// array, across nonces, payload sizes and padding -- with the scratch POISONED
// before every call, which is what reuse looks like in the batch loop.
func TestBuildTransportNonceScratchIsByteIdentical(t *testing.T) {
	kp := txTestKeypair(t)

	var shared [12]byte
	for _, plen := range []int{1, 20, 63, 64, 148, 1200, 1420} {
		for _, pad := range []int{0, 1, 7, 15} {
			for _, nonce := range []uint64{0, 1, 42, 1 << 20, 1<<32 - 1, 1 << 33} {
				pkt := make([]byte, plen)
				for i := range pkt {
					pkt[i] = byte(i * 7)
				}
				for i := range shared {
					shared[i] = 0xAA
				}
				bufNew := make([]byte, wgMaxTxDatagram)
				bufRef := make([]byte, wgMaxTxDatagram)
				got := buildTransport(bufNew, kp, nonce, pkt, pad, shared[:])
				want := buildTransportRef(bufRef, kp, nonce, pkt, pad)
				if !bytes.Equal(got, want) {
					t.Fatalf("len=%d pad=%d nonce=%d: datagram differs\n got %x\nwant %x",
						plen, pad, nonce, got, want)
				}
			}
		}
	}
}

// Consecutive packets through ONE scratch buffer, each decrypted by a real
// peer: this is the actual failure mode a dirty buffer would cause.
func TestBuildTransportSharedScratchRealPeerAcceptsEveryPacket(t *testing.T) {
	s := newLiveSession(t, "10.0.0.0/8")
	f := newTxFastPath(t, s.clientDev, 1280)
	dst := netip.MustParseAddr("10.0.0.9")

	pkts := make([][]byte, 8)
	for i := range pkts {
		pkts[i] = innerIPv4(t, "100.64.0.1", dst.String(), 40+i*13)
	}
	// captureBatch drives the batched path, which now hands b.nonce[:] to
	// every packet in the batch.
	out := f.captureBatch(t, pkts)
	if len(out) != len(pkts) {
		t.Fatalf("built %d datagrams, want %d", len(out), len(pkts))
	}
	for i, dg := range out {
		// Open it exactly as the real peer does, with the nonce taken from
		// the header we wrote -- so a dirty-scratch bug shows up as a failed
		// authentication, not a silent difference.
		msg := dg[wgEncapSize:]
		var nonce [12]byte
		binary.LittleEndian.PutUint64(nonce[4:], binary.LittleEndian.Uint64(msg[8:16]))
		plain, err := s.routerKP.ReceiveCipher().Open(nil, nonce[:], msg[16:], nil)
		if err != nil {
			t.Fatalf("packet %d: a real peer could not authenticate it: %v", i, err)
		}
		if !bytes.HasPrefix(plain, pkts[i]) {
			t.Fatalf("packet %d did not survive the shared scratch:\n got %x\nwant prefix %x", i, plain, pkts[i])
		}
	}
}

// The scratch must not allocate; that is the whole point of the change.
func TestBuildTransportDoesNotAllocate(t *testing.T) {
	kp := txTestKeypair(t)
	var shared [12]byte
	pkt := make([]byte, 148)
	buf := make([]byte, wgMaxTxDatagram)
	n := testing.AllocsPerRun(200, func() {
		buildTransport(buf, kp, 1234, pkt, 3, shared[:])
	})
	if n > 0 {
		t.Fatalf("buildTransport allocates %.1f times per call, want 0", n)
	}
}
