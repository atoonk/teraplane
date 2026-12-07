package dataplane_test

import (
	"testing"

	dp "github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
)

// Forwarding fast-path benchmarks (scalar + vector) over all-forwardable memio
// traffic — the B1 variable-rewrite guardrail. Every packet hits rewriteIPv4's
// rw(), so this measures the inline-rewrite fast path.
func benchMemioForward(b *testing.B, scalar bool) {
	d := dp.NewForwarder(dp.Config{Routes: 16, Outputs: 4})
	d.TxHook = func(dp.BufferID, *dp.PacketBuffer, []byte) {}
	src := memio.New(memio.Config{Flows: 256, Routes: 16, PacketSize: 96, Seed: 3})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if scalar {
			d.RunScalar(src, 256, 256)
		} else {
			d.RunVector(src, 256, 256)
		}
	}
	b.StopTimer()
	if d.TxPackets == 0 {
		b.Fatal("nothing forwarded")
	}
}

func BenchmarkForwardScalarB1(b *testing.B) { benchMemioForward(b, true) }
func BenchmarkForwardVectorB1(b *testing.B) { benchMemioForward(b, false) }
