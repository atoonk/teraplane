package memif

import (
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// chainFrame builds a one-buffer-chain super-frame addressed to a port that
// does not exist, and returns it with the pool's full free count.
func chainFrame(t *testing.T, dp *dataplane.Dataplane, full int) *dataplane.Frame {
	t.Helper()
	pool := dp.Pool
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
	m.OutputIf = 9
	pool.SetGSO(head, 1, 1400, 54, 34, 16)
	f := dp.GetFrame()
	f.Buffers[0] = head
	f.N = 1
	return f
}

// TestMultiPortDropFreesChains / TestMultiIfaceDropFreesChains: a frame whose
// OutputIf names no port must be freed with FreeChainN. With FreeN the tails
// leak and the head goes back on the free list still linked, so a later
// allocation of that id transmits someone else's bytes. The afpacket and
// vhostuser twins of this path were fixed for exactly that; memif was missed.
//
// A MultiPort/MultiIface with zero members sends every run down the
// no-such-port branch, so neither a socket nor root is needed.
func TestMultiPortDropFreesChains(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	full := dp.Pool.NumFree()
	mp := NewMultiPort()
	mp.Write(dp, chainFrame(t, dp, full))
	if got := dp.Pool.NumFree(); got != full {
		t.Errorf("pool leaked: %d free, want %d (chain tails not reclaimed)", got, full)
	}
	if mp.Drops != 1 {
		t.Errorf("Drops = %d, want 1", mp.Drops)
	}
}

func TestMultiIfaceDropFreesChains(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	full := dp.Pool.NumFree()
	mi := NewMultiIface()
	mi.Write(dp, chainFrame(t, dp, full))
	if got := dp.Pool.NumFree(); got != full {
		t.Errorf("pool leaked: %d free, want %d (chain tails not reclaimed)", got, full)
	}
	if mi.Drops != 1 {
		t.Errorf("Drops = %d, want 1", mi.Drops)
	}
}
