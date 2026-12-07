package afxdp_test

import (
	"testing"

	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestMultiPortDropFreesChains: a frame whose OutputIf names no port is counted
// and freed. If that free is FreeN rather than FreeChainN, a GSO super-frame
// leaks its tail buffers AND puts a head with a live chain link back on the free
// list — the next allocation of that id transmits someone else's bytes. The
// equivalent afpacket and vhostuser paths were fixed for this; afxdp was missed.
//
// No socket and no root: a MultiPort with zero ports sends every run down the
// no-such-port branch, which is exactly the path under test.
func TestMultiPortDropFreesChains(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	pool := dp.Pool
	full := pool.NumFree()

	// A 6 KB super-frame: head plus tails, so FreeN would strand the tails.
	head, ok := pool.AllocChainFrom(make([]byte, 6000))
	if !ok {
		t.Fatal("AllocChainFrom")
	}
	if pool.NumFree() == full {
		t.Fatal("chain alloc took no buffers; the test proves nothing")
	}
	m := pool.Meta(head)
	m.Reset(dataplane.Headroom, 1500, 0)
	m.GSOType = 1  // VIRTIO_NET_HDR_GSO_TCPV4
	m.OutputIf = 9 // no such port
	pool.SetGSO(head, 1, 1400, 54, 34, 16)

	f := dp.GetFrame()
	f.Buffers[0] = head
	f.N = 1

	mp := afxdp.NewMultiPort() // zero ports: every OutputIf is out of range
	mp.Write(dp, f)

	if got := pool.NumFree(); got != full {
		t.Errorf("pool leaked: %d free, want %d (chain tails not reclaimed)", got, full)
	}
	if mp.Drops != 1 {
		t.Errorf("Drops = %d, want 1", mp.Drops)
	}
}
