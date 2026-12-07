package dataplane_test

import (
	"testing"

	dp "github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
)

// What a feature node costs: the same all-forwardable vector through a graph
// with no feature registered, with every feature registered and switched off
// (what a router with nothing configured runs), and with the ACL nodes on
// the arc but nothing attached to them.
//
// The first two must not differ: a feature that is off is not on the path.
// The gap to the others is what switching a node on costs before it does
// any work, and so what leaving it off saves.
func benchFeatureArc(b *testing.B, register, in, out bool) {
	c := dp.Config{Routes: 16, Outputs: 4}
	if register {
		c.IPv4Features = []dp.Feature{
			{Name: "acl-input", Fn: dp.AclInputFn, Off: !in},
			{Name: "nat44", Fn: dp.Nat44Fn, Off: true},
			withOff(dp.LBFeature()),
			withOff(dp.PolicyFeature()),
			withOff(dp.LBRevFeature()),
		}
		c.IPv4OutputFeatures = []dp.Feature{{Name: "acl-output", Fn: dp.AclOutputFn, Off: !out}}
		c.IPv6Features = []dp.Feature{{Name: "acl6-input", Fn: dp.AclInput6Fn, Off: true}, withOff(dp.LBFeature6())}
		c.IPv6OutputFeatures = []dp.Feature{{Name: "acl6-output", Fn: dp.AclOutput6Fn, Off: true}}
	}
	d := dp.NewForwarder(c)
	d.TxHook = func(dp.BufferID, *dp.PacketBuffer, []byte) {}
	src := memio.New(memio.Config{Flows: 256, Routes: 16, PacketSize: 96, Seed: 3})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.RunVector(src, 256, 256)
	}
	b.StopTimer()
	if d.TxPackets == 0 {
		b.Fatal("nothing forwarded")
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*256), "ns/pkt")
}

func withOff(f dp.Feature) dp.Feature { f.Off = true; return f }

func BenchmarkFeatureArcNoneRegistered(b *testing.B) { benchFeatureArc(b, false, false, false) }
func BenchmarkFeatureArcAllOff(b *testing.B)         { benchFeatureArc(b, true, false, false) }
func BenchmarkFeatureArcIdleIngress(b *testing.B)    { benchFeatureArc(b, true, true, false) }
func BenchmarkFeatureArcIdleBoth(b *testing.B)       { benchFeatureArc(b, true, true, true) }
