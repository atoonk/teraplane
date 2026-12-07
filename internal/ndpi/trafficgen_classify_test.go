//go:build ndpi

package ndpi

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/trafficgen"
)

type capTx struct {
	frames [][]byte
	limit  int
	cancel context.CancelFunc
}

func (c *capTx) SendBatch(fr [][]byte) (int, error) {
	for _, f := range fr {
		cp := make([]byte, len(f))
		copy(cp, f)
		c.frames = append(c.frames, cp)
		if len(c.frames) >= c.limit {
			c.cancel()
		}
	}
	return len(fr), nil
}
func (c *capTx) Close() error { return nil }

// The M0 loop closed: trafficgen's TLS payload mode must be classifiable by
// the real engine, and an nDPI custom protocols-file must map the generated
// SNI space to a pinned name — the exact mechanism the hermetic e2e scenarios
// and the CPS benches will rely on.
func TestTrafficgenTLSPayloadClassifies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cap := &capTx{limit: 24, cancel: cancel}
	g := trafficgen.NewGenerator(trafficgen.GenConfig{
		Flows: 1, Batch: 8, SrcIP: 0x0a000001, DstIP: 0x0a000002, DstPort: 443,
		Proto: 6, PayloadTLS: "bench.test",
	}, cap)
	if err := g.Run(ctx); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	protos := filepath.Join(dir, "protos.txt")
	if err := os.WriteFile(protos, []byte("host:\"bench.test\"@TeraplaneBench\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := NewDetector(protos)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	want, ok := d.ProtoByName("TeraplaneBench")
	if !ok {
		t.Fatal("custom protocol not registered")
	}

	f := NewFlow()
	defer f.Free()
	var res Result
	for i, fr := range cap.frames {
		res = d.Process(f, fr[14:], uint64(1000+i), DirC2S, true)
		if res.State == StateClassified || res.State == StateMonitoring {
			break
		}
	}
	if res.Unknown() {
		t.Fatalf("generated TLS flow not classified (host=%q)", f.Host())
	}
	if res.App != want {
		t.Fatalf("classified as %s.%s, want TeraplaneBench (host=%q)",
			d.ProtoName(res.Master), d.ProtoName(res.App), f.Host())
	}
	if !strings.HasSuffix(f.Host(), ".bench.test") || !strings.HasPrefix(f.Host(), "flow-") {
		t.Fatalf("unexpected SNI %q", f.Host())
	}
}
