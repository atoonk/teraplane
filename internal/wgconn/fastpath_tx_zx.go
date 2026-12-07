package wgconn

// Inline WireGuard transport ENCRYPT for the static driver, on the zx2c4
// packetio fork. fastpath_tx.go's algorithm on that fork's API; its comments
// explain every step. What differs:
//
//   - No encapsulation headroom. The Tailscale fork's Bind.Send takes an
//     offset and SendBuffers hands it MessageEncapsulatingTransportSize free
//     bytes; zx2c4's Send has no offset and the constant does not exist, so a
//     datagram here starts AT the transport header. Building with the 8-byte
//     headroom would put 8 junk bytes on the wire and the peer would drop
//     every packet, silently. TestBuildTransportZXOpensWithThePeerCipher
//     opens what is built with a real receiving keypair.
//   - The peer for an inner destination is device.LookupPeerByIP(dst), the
//     cryptokey routing table upstream's RoutineReadFromTUN consults.
//   - FastPathSent(packets, wireBytes, anyData): no keypair, and the fork
//     counts the bytes itself.
//   - The batch cap is still sized against the 8128-counter window
//     (replayWindow), NOT this fork's 131008 (replayWindowZX). The window
//     that matters is the RECEIVER's, and the receiver is whatever the peer
//     runs: the Linux kernel keeps 8192, upstream wireguard-go 8128. Only a
//     peer on this same fork has the wide window, and nothing here can know.
//     The hardware test is against kernel WireGuard for exactly this reason.

import (
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"

	zxdevice "golang.zx2c4.com/wireguard/device"

	"github.com/atoonk/teraplane/internal/percpu"
)

// replayWindowZX is the anti-replay window of the zx2c4 packetio fork:
// replay.windowSize = (ringBlocks-1) * blockBits = (1<<11 - 1) * 64. It is
// what THIS side tolerates from a peer, pinned by
// TestReplayWindowZXMatchesTheRealFilter. The transmit batch bound does not
// use it (see the file comment): a kernel peer's window is 8192.
const replayWindowZX = 131008

// FastPathTxZX is the static driver's inline-encrypt node.
type FastPathTxZX struct {
	dev atomic.Pointer[zxdevice.Device]
	mtu atomic.Int64

	Encrypted      percpu.Counter
	Punted         percpu.Counter
	NoRoute        percpu.Counter
	NoSession      percpu.Counter
	NonceExhausted percpu.Counter
	SendErr        percpu.Counter
	NoDevice       percpu.Counter

	batchMax int
	pool     sync.Pool
}

// NewFastPathTxZX builds the inline-encrypt node, sized for
// MaxSupportedWorkers concurrent encrypters (fastpath_tx.go NewFastPathTx says
// why the ceiling is not a parameter).
func NewFastPathTxZX(mtu int) (*FastPathTxZX, error) {
	bm, err := txBatchMaxForZX(MaxSupportedWorkers)
	if err != nil {
		return nil, err
	}
	f := &FastPathTxZX{batchMax: bm}
	f.mtu.Store(1280)
	f.pool.New = func() any { return newTxBatchZX(bm) }
	f.SetMTU(mtu)
	return f, nil
}

// txBatchMaxForZX is txBatchMaxFor: the same bound against the same
// 8128-counter window, because the peer's window is the one that rejects a
// displaced nonce and a kernel peer's is 8192. Kept as its own function so the
// static driver's bound can diverge later (a per-peer "wide window" knob, say)
// without touching the Tailscale driver's.
func txBatchMaxForZX(maxWorkers int) (int, error) {
	if maxWorkers <= 0 {
		return 0, fmt.Errorf("wgconn: worker ceiling must be positive, got %d", maxWorkers)
	}
	safe := (replayWindow - slowPathReserve) / maxWorkers
	if safe < 1 {
		return 0, fmt.Errorf("wgconn: %d workers cannot batch safely inside the %d-packet replay window",
			maxWorkers, replayWindow)
	}
	want, from := txBatchDefault, "default"
	if v := os.Getenv("TERAPLANE_WG_TXBATCH"); v != "" {
		n, err := strconv.Atoi(v)
		switch {
		case err != nil || n <= 0:
			log.Printf("wgconn: TERAPLANE_WG_TXBATCH=%q is not a positive integer; using the default %d", v, txBatchDefault)
		case n > wgMaxTxBatchCeiling:
			log.Printf("wgconn: TERAPLANE_WG_TXBATCH=%d exceeds the %d ceiling; using %d", n, wgMaxTxBatchCeiling, wgMaxTxBatchCeiling)
			want, from = wgMaxTxBatchCeiling, "env"
		default:
			want, from = n, "env"
		}
	}
	if want > safe {
		// Said only for a value the operator asked for. The default being
		// brought down to fit the worker ceiling is this package's own
		// arithmetic, and it was logged by every process start, `-h` and
		// every test binary included.
		if from == "env" {
			log.Printf("wgconn: TX batch %d (%s) would displace nonces up to %d at %d workers, leaving less than the %d-packet slow-path reserve inside the %d-packet replay window; clamped to %d",
				want, from, want*maxWorkers-1, maxWorkers, slowPathReserve, replayWindow, safe)
		}
		want = safe
	}
	return want, nil
}

// BatchMax reports the per-send batch cap.
func (f *FastPathTxZX) BatchMax() int {
	if f == nil {
		return 0
	}
	return f.batchMax
}

// SetDevice publishes the wireguard device. Idempotent.
func (f *FastPathTxZX) SetDevice(d *zxdevice.Device) {
	if f != nil {
		f.dev.Store(d)
	}
}

// SetMTU records the tunnel MTU used for padding.
func (f *FastPathTxZX) SetMTU(mtu int) {
	if f != nil && mtu > 0 {
		f.mtu.Store(int64(mtu))
	}
}

// Stats reports inline-encrypt activity, as FastPathTx.Stats.
func (f *FastPathTxZX) Stats() (encrypted, punted, noRoute, noSession, nonceExhausted, sendErr, noDevice uint64) {
	if f == nil {
		return 0, 0, 0, 0, 0, 0, 0
	}
	return f.Encrypted.Load(), f.Punted.Load(), f.NoRoute.Load(),
		f.NoSession.Load(), f.NonceExhausted.Load(), f.SendErr.Load(), f.NoDevice.Load()
}

// buildTransportZX writes one transport message starting at buf[0]: no
// headroom (see the file comment). Byte-identical to upstream
// RoutineEncryption's output.
//
//	[0:16]   type(4) | receiver(4) | counter(8)
//	[16:..]  Seal(padded plaintext) || 16-byte tag
func buildTransportZX(buf []byte, kp *zxdevice.Keypair, nonce uint64, pkt []byte, pad int, nonceBuf []byte) []byte {
	header := buf[:zxdevice.MessageTransportHeaderSize]
	binary.LittleEndian.PutUint32(header[0:4], zxdevice.MessageTransportType)
	binary.LittleEndian.PutUint32(header[4:8], kp.RemoteIndex())
	binary.LittleEndian.PutUint64(header[8:16], nonce)

	content := buf[zxdevice.MessageTransportHeaderSize:][:0]
	content = append(content, pkt...)
	for i := 0; i < pad; i++ {
		content = append(content, 0)
	}

	binary.LittleEndian.PutUint32(nonceBuf[0:4], 0)
	binary.LittleEndian.PutUint64(nonceBuf[4:12], nonce)
	sealed := kp.SendCipher().Seal(header, nonceBuf[:12], content, nil)
	return buf[:len(sealed)]
}

type txBatchZX struct {
	arena    []byte
	bufs     [][]byte
	peers    []*zxdevice.Peer
	handled  []bool
	idx      []int
	memoDst  []netip.Addr
	memoPeer []*zxdevice.Peer
	nonce    [12]byte
}

func newTxBatchZX(cap int) *txBatchZX {
	return &txBatchZX{
		arena:   make([]byte, wgMaxTxDatagram*cap),
		bufs:    make([][]byte, 0, cap),
		peers:   make([]*zxdevice.Peer, 0, cap),
		handled: make([]bool, 0, cap),
		idx:     make([]int, 0, cap),
	}
}

func (b *txBatchZX) lookupMemo(dst netip.Addr) (*zxdevice.Peer, bool) {
	for i, d := range b.memoDst {
		if d == dst {
			return b.memoPeer[i], true
		}
	}
	return nil, false
}

// TryEncryptBatch encrypts a frame of outbound packets, grouped by peer, and
// appends whatever it declines to leftover for wireguard-go's own path.
func (f *FastPathTxZX) TryEncryptBatch(pkts [][]byte, leftover [][]byte, worker int) [][]byte {
	if f == nil || len(pkts) == 0 {
		return append(leftover, pkts...)
	}
	dev := f.dev.Load()
	if dev == nil {
		f.NoDevice.Add(worker, uint64(len(pkts)))
		f.Punted.Add(worker, uint64(len(pkts)))
		return append(leftover, pkts...)
	}
	mtu := int(f.mtu.Load())
	bm := f.batchMax
	if bm < 1 {
		bm = 1
	}
	for off := 0; off < len(pkts); off += bm {
		end := off + bm
		if end > len(pkts) {
			end = len(pkts)
		}
		leftover = f.encryptChunk(pkts[off:end], leftover, worker, dev, mtu)
	}
	return leftover
}

func (f *FastPathTxZX) encryptChunk(pkts [][]byte, leftover [][]byte, worker int, dev *zxdevice.Device, mtu int) [][]byte {
	b, _ := f.pool.Get().(*txBatchZX)
	if b == nil {
		b = newTxBatchZX(f.BatchMax())
	}
	defer f.pool.Put(b)
	n := len(pkts)
	b.peers = b.peers[:0]
	b.handled = b.handled[:0]
	b.memoDst = b.memoDst[:0]
	b.memoPeer = b.memoPeer[:0]

	// Pass 1: route every packet by its inner DESTINATION. Cryptokey routing
	// keys on the destination alone, so dst is a sound memo key.
	for i := 0; i < n; i++ {
		b.handled = append(b.handled, false)
		_, dst, ok := innerEndpoints(pkts[i])
		if !ok {
			b.peers = append(b.peers, nil)
			continue
		}
		if p, ok := b.lookupMemo(dst); ok {
			b.peers = append(b.peers, p)
			continue
		}
		p := dev.LookupPeerByIP(dst)
		b.memoDst = append(b.memoDst, dst)
		b.memoPeer = append(b.memoPeer, p)
		b.peers = append(b.peers, p)
	}

	// Pass 2: one keypair, one nonce reservation, one SendBuffers and one
	// liveness report per distinct peer.
	for i := 0; i < n; i++ {
		peer := b.peers[i]
		if peer == nil || b.handled[i] {
			continue
		}
		b.idx = b.idx[:0]
		for j := i; j < n; j++ {
			if b.peers[j] == peer && !b.handled[j] {
				b.idx = append(b.idx, j)
			}
		}
		punt := func(reason *percpu.Counter) {
			for _, j := range b.idx {
				b.handled[j] = true
				leftover = append(leftover, pkts[j])
				reason.Inc(worker)
				f.Punted.Inc(worker)
			}
		}
		kp := peer.FastPathSendKeypair()
		if kp == nil {
			punt(&f.NoSession)
			continue
		}
		start, okNonce := kp.ReserveNonces(uint64(len(b.idx)))
		if !okNonce {
			punt(&f.NonceExhausted)
			continue
		}

		b.bufs = b.bufs[:0]
		off := 0
		for k, j := range b.idx {
			p := pkts[j]
			pad := paddingSize(len(p), mtu)
			need := zxdevice.MessageTransportHeaderSize + len(p) + pad + wgPoly1305TagSize
			if need > wgMaxTxDatagram || off+need > len(b.arena) {
				for _, jj := range b.idx[k:] {
					b.handled[jj] = true
					leftover = append(leftover, pkts[jj])
					f.Punted.Inc(worker)
				}
				break
			}
			dg := buildTransportZX(b.arena[off:off+need], kp, start+uint64(k), p, pad, b.nonce[:])
			b.bufs = append(b.bufs, dg)
			b.handled[j] = true
			off += need
		}
		if len(b.bufs) == 0 {
			continue
		}
		if err := peer.SendBuffers(b.bufs); err != nil {
			f.SendErr.Add(worker, uint64(len(b.bufs)))
			continue
		}
		// wireBytes 0: SendBuffers has already added these bytes to the
		// peer's tx counter. FastPathSent's byte argument is for a fast path
		// that transmits on its own (the packetio gateway does); passing them
		// again here would double every peer's tx bytes. What it still does
		// is the part that matters: the sent timers and the rekey check.
		peer.FastPathSent(len(b.bufs), 0, true)
		f.Encrypted.Add(worker, uint64(len(b.bufs)))
	}

	for i := 0; i < n; i++ {
		if !b.handled[i] {
			leftover = append(leftover, pkts[i])
			f.NoRoute.Inc(worker)
			f.Punted.Inc(worker)
		}
	}
	return leftover
}
