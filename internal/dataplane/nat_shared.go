package dataplane

// Declarations shared beyond stateful NAT. These once lived in nat_store.go
// alongside the NAT-4 map store; that store was retired when the CGNAT slab
// store (nat_cgstore.go) became the only stateful engine, but these types are
// used by the policer conntrack (pol_conntrack.go), the load balancer
// (lb_dnat.go, lb.go), the policy node (pol_node.go), and the CGNAT store's
// observability, so they outlive it.

import "sync/atomic"

// natStoreShards is the shard count of a sharded session table. Sessions spread
// across shards by key hash, so per-shard lock contention stays low. The CGNAT
// index (nat_slab.go) and the policer conntrack both size to this.
const natStoreShards = 256

// dirCount holds one direction's per-packet counters. Accessed atomically
// because the observability reader runs concurrently on the control-plane
// goroutine. Used by pol_conntrack.go alone, which places the two directions of a
// session on different cache lines: the forward writer (one core) and the
// reverse writer (another core) must not false-share.
type dirCount struct {
	pkts     uint64
	bytes    uint64
	lastSeen int64
}

// touch counts a packet and restarts the direction's idle clock. The clock
// never goes back: workers stamp a whole vector with one reading of the
// session clock and reach a session in any order, also across the two locks
// of a packet that moves its flow on a list, so a packet can carry an
// earlier time than one already recorded. That time must not make the
// session look idle for longer than it has been: a full table removes by
// it. A packet of the time already recorded, which is most of a vector's,
// writes nothing here.
func (d *dirCount) touch(now int64, length uint64) {
	atomic.AddUint64(&d.pkts, 1)
	atomic.AddUint64(&d.bytes, length)
	for {
		last := atomic.LoadInt64(&d.lastSeen)
		if now <= last || atomic.CompareAndSwapInt64(&d.lastSeen, last, now) {
			return
		}
	}
}

// hash is the session-key hash used by the CGNAT index and the policer
// conntrack. natSessKey itself is declared in nat.go.
func (k natSessKey) hash() uint32 {
	h := uint32(2166136261)
	h = (h ^ uint32(k.proto)) * 16777619
	h = (h ^ k.srcA) * 16777619
	h = (h ^ k.dstA) * 16777619
	h = (h ^ uint32(k.srcP)) * 16777619
	h = (h ^ uint32(k.dstP)) * 16777619
	h = (h ^ k.scope) * 16777619
	return h
}

// NATSessionFilter narrows a session listing. At a million sessions an
// unfiltered, unbounded dump is neither useful to a human nor kind to the
// machine, so callers pass what they are looking for and a limit; the total
// that matched before the limit applied is reported alongside the page.
type NATSessionFilter struct {
	Inside   uint32 // inside address
	External uint32 // external (translated) address
	ExtPort  uint16 // external port; requires External to be meaningful
	Remote   uint32 // remote peer address
	Proto    uint8  // IP protocol number
	HasProto bool
	Limit    int // 0 = no limit
}

// NATStoreStats summarizes a session table without materializing it: session
// counts by protocol and port-pool occupancy per external address. This is what
// the metrics endpoint and `show nat` read, so neither walks a million records.
type NATStoreStats struct {
	Active int
	TCP    int
	UDP    int
	ICMP   int
	Other  int
	// Ports is per external address, because capacity is: a pool can narrow the
	// range it hands out (`pool { port-range }`), so one box can run addresses
	// with different capacities and a single store-wide cap would misreport
	// utilization on every one of them.
	Ports map[uint32]NATPortStat
}

// NATPortStat is one external address's occupancy, in BOTH resources it can run
// out of.
//
// Ports are the obvious one. Under dynamic port-block allocation the binding
// constraint is usually the other: a block is placed on a 64-port grid of
// cgBlockSlots slots, and an address whose grid is full seats no further
// subscribers no matter how many individual ports are free. At a 512-port block
// that happens with 0.8% of the ports in use — so reporting ports alone means
// the number an operator watches reads near zero at the moment the pool stops
// working. That is not a missing metric, it is a misleading one.
type NATPortStat struct {
	Used int
	Cap  int
	// BlocksUsed and BlocksCap are grid slots, not blocks: a 128-port block
	// occupies two of them. Zero when port-block allocation is off, which is
	// how a caller tells "no blocks in use" from "blocks do not apply here".
	BlocksUsed int
	BlocksCap  int
}

// Util is the fraction of this address's BINDING resource that is spoken for —
// the larger of its port and grid occupancy.
//
// One number, and it is the one that predicts refusal. Both components are
// reported alongside so the operator can see which of the two is the wall.
func (p NATPortStat) Util() float64 {
	u := 0.0
	if p.Cap > 0 {
		u = float64(p.Used) / float64(p.Cap)
	}
	if p.BlocksCap > 0 {
		if b := float64(p.BlocksUsed) / float64(p.BlocksCap); b > u {
			u = b
		}
	}
	return u
}
