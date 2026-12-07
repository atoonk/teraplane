//go:build linux

package afpacket

import (
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestPlainWriteDropsChains: a socket without PACKET_VNET_HDR can only send one
// contiguous buffer per packet, so a chain must be dropped whole rather than
// transmitted as its head alone — a half packet on the wire, with the tails
// leaked. The afxdp, memif and tundev writers all carry this backstop; the
// plain-mode afpacket writer did not.
//
// No socket needed: every buffer in the batch is a chain, so the filter empties
// the run and the send loop never executes. That is also the assertion — a
// zero-value Handle has no txIov, so if the chain reached the iovec build this
// test would panic.
func TestPlainWriteDropsChains(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	pool := dp.Pool
	full := pool.NumFree()

	head, ok := pool.AllocChainFrom(make([]byte, 6000))
	if !ok {
		t.Fatal("AllocChainFrom")
	}
	if pool.NumFree() == full {
		t.Fatal("chain alloc took no buffers; the test proves nothing")
	}
	m := pool.Meta(head)
	m.Reset(dataplane.Headroom, 1500, 0)
	m.GSOType = 1 // VIRTIO_NET_HDR_GSO_TCPV4
	pool.SetGSO(head, 1, 1400, 54, 34, 16)

	var h Handle // vnetHdr false: the plain path
	h.writeIDs(dp, []dataplane.BufferID{head})

	if got := pool.NumFree(); got != full {
		t.Errorf("pool leaked: %d free, want %d (chain tails not reclaimed)", got, full)
	}
	if h.TxDrops != 1 {
		t.Errorf("TxDrops = %d, want 1", h.TxDrops)
	}
	if h.TxPackets != 0 {
		t.Errorf("TxPackets = %d, want 0 (nothing may reach the wire)", h.TxPackets)
	}
}
