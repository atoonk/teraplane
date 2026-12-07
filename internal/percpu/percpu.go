// Package percpu provides per-worker sharded counters for per-packet hot
// paths. A plain atomic.Uint64 incremented by N workers is one cache line
// ping-ponged across every core on every packet; on the 48-core SAO rig the
// per-worker throughput HALVED each time the worker count doubled (667k@8 ->
// 387k@16 -> 275k@32 accepted/worker), the classic shared-line serialization
// curve. A Counter gives each worker its own padded slot: increments stay
// core-local, readers fold the slots.
package percpu

import "sync/atomic"

// slots bounds the worker count, matching clampShards' cap of 64 everywhere.
const slots = 64

type slot struct {
	v atomic.Uint64
	_ [56]byte // pad to one cache line so neighbouring slots never share
}

// Counter is a per-worker sharded uint64 counter. The zero value is ready.
type Counter struct {
	s [slots]slot
}

// Add adds n on idx's private slot. Any idx is CORRECT (Load sums all slots);
// the index only chooses which cache line takes the write, so pass the worker
// id when known and anything cheap (a hash, a shard, an overflow constant)
// when not.
func (c *Counter) Add(idx int, n uint64) {
	c.s[uint(idx)&(slots-1)].v.Add(n)
}

// Inc is Add(idx, 1).
func (c *Counter) Inc(idx int) {
	c.s[uint(idx)&(slots-1)].v.Add(1)
}

// Load returns the sum of every slot. Control-plane rate (stats endpoints).
func (c *Counter) Load() uint64 {
	var t uint64
	for i := range c.s {
		t += c.s[i].v.Load()
	}
	return t
}
