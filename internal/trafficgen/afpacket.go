package trafficgen

import (
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
)

// AFPacketBackend drives an AF_PACKET socket bound to a Linux netdev — a physical
// NIC, or a veth for lab testing. It implements both TxBackend and RxBackend; a
// generator uses SendBatch, a sink uses Recv.
type AFPacketBackend struct {
	h      *afpacket.Handle
	rxbufs [][]byte
	lens   []int
	rxts   []int64
}

// OpenAFPacket binds an AF_PACKET socket to ifName (needs root/CAP_NET_RAW).
// rxTimeout arms SO_RCVTIMEO so a sink's Recv returns 0 on idle rather than
// blocking forever (0 leaves the socket blocking).
func OpenAFPacket(ifName string, rxTimeout time.Duration) (*AFPacketBackend, error) {
	h, err := afpacket.Open(ifName)
	if err != nil {
		return nil, err
	}
	if rxTimeout > 0 {
		_ = h.SetTimeout(rxTimeout)
	}
	const n = 256
	bufs := make([][]byte, n)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	return &AFPacketBackend{h: h, rxbufs: bufs, lens: make([]int, n), rxts: make([]int64, n)}, nil
}

// AF_PACKET's Send reports a count only; a closed handle surfaces as 0 sent,
// which the caller already treats as backpressure and retries.
func (b *AFPacketBackend) SendBatch(frames [][]byte) (int, error) { return b.h.Send(frames), nil }

func (b *AFPacketBackend) Recv(fn func(frame []byte, rxNanos int64)) int {
	got := b.h.ReceiveAt(b.rxbufs, b.lens, b.rxts)
	for i := 0; i < got; i++ {
		fn(b.rxbufs[i][:b.lens[i]], b.rxts[i])
	}
	return got
}

func (b *AFPacketBackend) Close() error { return b.h.Close() }
