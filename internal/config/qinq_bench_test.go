package config

import (
	"testing"

	"github.com/atoonk/teraplane/internal/wire"
)

// BenchmarkValidateDiffUnits is what a commit costs in the config layer with
// the largest sets: 4094 single-tag units against 4096 double-tagged ones (64
// outer units, 64 inner each), validated and diffed against a copy that has
// one more unit.
func BenchmarkValidateDiffUnits(b *testing.B) {
	build := func(extra bool, add func(*Interface, bool)) *Config {
		ifc := &Interface{Driver: "afpacket", VLANs: map[wire.VLAN]*Subinterface{}}
		add(ifc, extra)
		return &Config{Interfaces: map[string]*Interface{"wan0": ifc}}
	}
	plain := func(ifc *Interface, extra bool) {
		for v := 1; v <= 4094; v++ {
			ifc.VLANs[wire.VLAN(v)] = &Subinterface{}
		}
		if extra {
			ifc.VLANs[wire.VLAN(4095)] = &Subinterface{}
		}
	}
	pairs := func(ifc *Interface, extra bool) {
		for s := uint16(1); s <= 64; s++ {
			ifc.VLANs[wire.VLAN(s)] = &Subinterface{}
			for c := uint16(1); c <= 64; c++ {
				ifc.VLANs[wire.Stacked(s, c)] = &Subinterface{}
			}
		}
		if extra {
			ifc.VLANs[wire.Stacked(1, 65)] = &Subinterface{}
		}
	}
	for _, c := range []struct {
		name string
		add  func(*Interface, bool)
	}{{"4094plain", plain}, {"4096pairs", pairs}} {
		b.Run(c.name, func(b *testing.B) {
			old, new := build(false, c.add), build(true, c.add)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = Validate(new)
				_ = Diff(old, new)
			}
		})
	}
}
