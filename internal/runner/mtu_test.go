package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestMaxMTUFitsBufferPool keeps config.MaxMTU honest against the real
// dataplane geometry: a frame is deposited at Headroom within a pool buffer,
// and the largest L2 header is Ethernet+802.1Q. The pool is built at the tier
// MaxMTU itself selects, which is what Start does for a config carrying it;
// if the tiers or Headroom ever change, this pins the constant to be
// re-derived rather than silently allowing undeliverable MTUs.
func TestMaxMTUFitsBufferPool(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, BufSize: config.PoolBufSizeFor(config.MaxMTU)})
	limit := dp.Pool.Capacity() - dataplane.Headroom - (dataplane.EthHeaderLen + dataplane.VlanTagLen)
	if config.MaxMTU > limit {
		t.Fatalf("config.MaxMTU %d exceeds the deliverable maximum %d (bufSize %d - headroom %d - L2 %d)",
			config.MaxMTU, limit, dp.Pool.Capacity(), dataplane.Headroom,
			dataplane.EthHeaderLen+dataplane.VlanTagLen)
	}
	if got := config.PoolMTUCeiling(dp.Pool.Capacity()); got != limit {
		t.Fatalf("config.PoolMTUCeiling(%d) = %d, the pool delivers %d", dp.Pool.Capacity(), got, limit)
	}
	if config.MaxMTU != limit {
		t.Logf("note: config.MaxMTU %d < deliverable max %d (allowed, but headroom is unused)", config.MaxMTU, limit)
	}
}

// TestDefaultPoolTierIsUnchanged: the fast path was measured with 2048-byte
// buffers, and a config that asks for nothing larger must keep them. Every
// example config is such a config today; one that grows the tier is a
// deliberate change to its memory and cache footprint, not a side effect.
func TestDefaultPoolTierIsUnchanged(t *testing.T) {
	if got := config.PoolBufSize(nil); got != config.PoolBufSizeDefault {
		t.Fatalf("PoolBufSize(nil) = %d, want %d", got, config.PoolBufSizeDefault)
	}
	if got := config.PoolMTUCeiling(config.PoolBufSizeDefault); got != 1966 {
		t.Fatalf("the default tier carries mtu %d, want 1966 (today's ceiling)", got)
	}
	var files []string
	err := filepath.WalkDir("../../examples", func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Ext(p) == ".conf" {
			files = append(files, p)
		}
		return err
	})
	if err != nil || len(files) == 0 {
		t.Fatalf("walking examples: %v (%d files)", err, len(files))
	}
	for _, f := range files {
		text, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Parse(f, string(text))
		if err != nil {
			continue // fixtures for other tests may be deliberately invalid
		}
		if got := config.PoolBufSize(cfg); got != config.PoolBufSizeDefault {
			t.Errorf("%s: pool tier %d (largest mtu %d), want the %d default",
				f, got, config.MaxConfiguredMTU(cfg), config.PoolBufSizeDefault)
		}
	}
}

// The AF_XDP UMEM chunk follows the port's frame, not only the pool tier: a
// 2048-byte chunk delivers 1792 bytes behind the kernel's 256-byte XDP
// headroom, so generic mode with the library's default chunk could not carry
// an mtu above 1774 even in the default pool tier. Above that the port opens
// with 4096-byte chunks; the default 1500 keeps the library's choice.
func TestAFXDPChunkFollowsPortFrame(t *testing.T) {
	cases := []struct{ pool, mtu, want int }{
		{config.PoolBufSizeDefault, 1500, 0},
		{config.PoolBufSizeDefault, 1774, 0},
		{config.PoolBufSizeDefault, 1775, 4096},
		{config.PoolBufSizeDefault, 1966, 4096},
		{config.PoolBufSizeMid, 1500, 4096},
		{config.PoolBufSizeFor(config.MaxMTU), 9216, 4096},
	}
	for _, c := range cases {
		if got := afxdpFrameSizeFor(c.pool, c.mtu+portL2Overhead); got != c.want {
			t.Errorf("pool %d mtu %d: chunk %d, want %d", c.pool, c.mtu, got, c.want)
		}
	}
}

// A port needs the multi-buffer socket exactly when its frame exceeds what
// one 4096-byte chunk delivers (3840 bytes: mtu 3822 with a tag), and in-place
// mode is declined for such a port -- a chain of chunks is not one buffer.
func TestAFXDPMultiBufferFollowsPortFrame(t *testing.T) {
	cases := []struct {
		mtu  int
		want bool
	}{
		{1500, false}, {1966, false}, {3822, false}, {3823, true}, {9000, true}, {9216, true},
	}
	for _, c := range cases {
		if got := afxdpMultiBufferFor(c.mtu + portL2Overhead); got != c.want {
			t.Errorf("mtu %d: multi-buffer %v, want %v", c.mtu, got, c.want)
		}
	}
	t.Setenv("TERAPLANE_AFXDP_INPLACE", "1")
	for _, c := range cases {
		cfg := &config.Config{Interfaces: map[string]*config.Interface{
			"eth0": {Driver: "afxdp", MTU: c.mtu},
		}}
		r := &Runner{}
		if got := r.afxdpInplace(cfg, "eth0"); got == c.want {
			t.Errorf("mtu %d: in-place %v with multi-buffer %v; they must be exclusive", c.mtu, got, c.want)
		}
	}
}
