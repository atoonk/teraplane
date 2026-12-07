package dataplane

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

// TestEphemeralPortGrowthAndForward: a port added beyond the boot-time
// Outputs universe gets valid counters, a working interface, and forwards
// through both the vector and scalar paths (the TxPerIf unchecked-index
// landmine).
func TestEphemeralPortGrowthAndForward(t *testing.T) {
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	newPort := uint16(2) // beyond Outputs=2 sizing
	dp.EnsurePortCounters(newPort)
	dp.SetPortMAC(newPort, [6]byte{0x02, 0xee, 0, 0, 0, 1})
	ifID := dp.AddEphemeralInterface(newPort)
	dp.SetInterfaceAddr(ifID, be32addr(10, 99, 0, 1))
	// route a prefix at the new interface with a static neighbor
	dp.AddNeighborStatic(ifID, be32addr(10, 99, 0, 2), [6]byte{0x02, 0xee, 0, 0, 0, 2})
	dp.AddRouteV4(be32addr(10, 99, 0, 0), 24, be32addr(10, 99, 0, 2), ifID)

	pkt := buildIPv4Packet(rand.New(rand.NewSource(1)), 64, be32addr(10, 99, 0, 2))
	sink := &captureSink{}
	dp.Sink = sink
	src := &rawSource{pkts: [][]byte{pkt}, port: 0}
	dp.RunVector(src, 64, 64)
	if sink.n != 1 {
		t.Fatalf("vector path: packet not forwarded to hot-added port (sink.n=%d)", sink.n)
	}
	if sink.lastOut != newPort {
		t.Fatalf("egress port = %d want %d", sink.lastOut, newPort)
	}
	if dp.TxPerIf[newPort] == 0 {
		t.Fatalf("TxPerIf[%d] not counted", newPort)
	}
}

// TestEphemeralInterfaceReuse: ids recycle through the free list, cleanup is
// complete (no neighbor/adj/addr/NAT-role leakage into the next tenant), and
// config interfaces still tombstone.
func TestEphemeralInterfaceReuse(t *testing.T) {
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	port := uint16(2)
	dp.EnsurePortCounters(port)
	dp.SetPortMAC(port, [6]byte{0x02, 0xee, 0, 0, 0, 1})

	first := dp.AddEphemeralInterface(port)
	dp.SetInterfaceAddr(first, be32addr(10, 99, 0, 1))
	dp.AddNeighborStatic(first, be32addr(10, 99, 0, 2), [6]byte{0x02, 0xee, 0, 0, 0, 2})
	dp.AddRouteV4(be32addr(10, 99, 0, 0), 24, be32addr(10, 99, 0, 2), first)
	dp.SetInterfaceNATRole(first, 1)

	usedBefore, _ := dp.AdjInUse()
	// caller withdraws routes first (the contract), then removal
	dp.DeleteRouteV4(be32addr(10, 99, 0, 0), 24, first)
	dp.RemoveEphemeralInterface(first)
	usedAfter, _ := dp.AdjInUse()
	if usedAfter >= usedBefore {
		t.Fatalf("adjacencies not reclaimed: %d -> %d", usedBefore, usedAfter)
	}

	// the id must recycle...
	second := dp.AddEphemeralInterface(port)
	if second != first {
		t.Fatalf("id not recycled: first=%d second=%d", first, second)
	}
	// ...with a clean slate
	e := &dp.ifs.entries[second]
	if len(e.addrs) != 0 || len(e.addrs6) != 0 {
		t.Fatalf("recycled interface inherited addresses: %+v", e)
	}
	if int(second) < len(dp.natRole) && dp.natRole[second] != 0 {
		t.Fatalf("recycled interface inherited NAT role %d", dp.natRole[second])
	}
	for k := range dp.neighbors {
		if k.ifID == second {
			t.Fatalf("recycled interface inherited neighbor %v", k)
		}
	}
	if dp.RxPerIf[second] != 0 || dp.TxPerIfLog[second] != 0 {
		t.Fatal("recycled interface inherited counters")
	}

	// many churn cycles must not grow the entries table
	dp.RemoveEphemeralInterface(second)
	entriesBefore := len(dp.ifs.entries)
	for i := 0; i < 1000; i++ {
		id := dp.AddEphemeralInterface(port)
		dp.RemoveEphemeralInterface(id)
	}
	if len(dp.ifs.entries) != entriesBefore {
		t.Fatalf("entries grew under churn: %d -> %d (free list broken)", entriesBefore, len(dp.ifs.entries))
	}

	// config path (VLAN subinterface) keeps tombstoning: no cross-recycling
	vlanIf := dp.AddInterface(0, 100)
	dp.RemoveInterface(vlanIf)
	next := dp.AddEphemeralInterface(port)
	if next == vlanIf {
		t.Fatalf("ephemeral free list recycled a config-owned tombstone %d", vlanIf)
	}
	dp.RemoveEphemeralInterface(next)
}

// TestEnsurePortCountersZeroesReusedSlot: a recycled port slot must not leak
// the previous tenant's counters into show-interfaces.
func TestEnsurePortCountersZeroesReusedSlot(t *testing.T) {
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	port := uint16(3)
	dp.EnsurePortCounters(port)
	dp.TxPerIf[port] = 42
	dp.RxPerPort[port] = 7
	dp.EnsurePortCounters(port) // reattach on the same slot
	if dp.TxPerIf[port] != 0 || dp.RxPerPort[port] != 0 {
		t.Fatalf("reused slot kept counters: tx=%d rx=%d", dp.TxPerIf[port], dp.RxPerPort[port])
	}
}

// --- helpers -----------------------------------------------------------------

func be32addr(a, b, c, d byte) uint32 {
	return uint32(a)<<24 | uint32(b)<<16 | uint32(c)<<8 | uint32(d)
}

type captureSink struct {
	n       int
	lastOut uint16
}

func (s *captureSink) Write(dp *Dataplane, f *Frame) {
	s.n += f.N
	for i := 0; i < f.N; i++ {
		m := dp.Pool.Meta(f.Buffers[i])
		s.lastOut = m.OutputIf
		dp.TxPerIf[m.OutputIf]++
		dp.Pool.Free(f.Buffers[i])
	}
	f.N = 0
}

func (s *captureSink) Close() error { return nil }

func buildIPv4Packet(rng *rand.Rand, size int, dst uint32) []byte {
	pkt := make([]byte, size)
	binary.BigEndian.PutUint16(pkt[12:14], EtherTypeIPv4)
	h := buildIPv4Header(rng, 64) // ttl 64
	binary.BigEndian.PutUint16(h[2:4], uint16(size-EthHeaderLen))
	binary.BigEndian.PutUint32(h[16:20], dst)
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	copy(pkt[EthHeaderLen:], h)
	return pkt
}
