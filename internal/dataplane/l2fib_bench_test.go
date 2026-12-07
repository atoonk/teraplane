package dataplane

import (
	"math/rand"
	"testing"
)

// BenchmarkL2Fib measures the two per-packet table operations: the
// destination lookup and the source learn-refresh (existing-entry hit).
func BenchmarkL2Fib(b *testing.B) {
	f := newL2Fib()
	rng := rand.New(rand.NewSource(42))
	const hosts = 8192
	keys := make([]uint64, hosts)
	for i := range keys {
		keys[i] = l2Key(uint16(i%4), uint64(rng.Int63())&0xffffffffffff)
		f.learn(keys[i], uint16(i%8))
	}
	b.Run("lookup", func(b *testing.B) {
		s := uint16(0)
		for i := 0; i < b.N; i++ {
			out, _ := f.lookup(keys[i&(hosts-1)])
			s += out
		}
		_ = s
	})
	b.Run("learn-hit", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			f.learn(keys[i&(hosts-1)], uint16(i&7))
		}
	})
}
