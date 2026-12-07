package memif

import "github.com/atoonk/teraplane/internal/dataplane"

// WriteIDs exposes the master TX path for MultiIface (Port.Write writes a whole
// frame; MultiIface dispatches per-port sub-slices).
func (p *Port) WriteIDs(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	p.writeIDs(dp, ids)
}

// SetPort sets a master's logical port index.
func (p *Port) SetPort(port uint16) { p.cfg.Port = port }

// Iface is a memif interface usable in the forwarding graph — a master Port or a
// slave Peer. MultiIface bundles a mix so one worker can forward across real memif
// interfaces (e.g. an in-process VRF chain built from master+slave cables).
type Iface interface {
	Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int
	WriteIDs(dp *dataplane.Dataplane, ids []dataplane.BufferID)
	Connected() bool
	SetPort(port uint16)
}

// MultiIface is a Source/Sink over a mixed set of master/slave interfaces, indexed
// by logical port. RX sweeps round-robin; TX dispatches each run of equal
// OutputIf to that port's interface.
type MultiIface struct {
	Ifaces []Iface
	rr     int
	Drops  uint64
}

var (
	_ dataplane.Source = (*MultiIface)(nil)
	_ dataplane.Sink   = (*MultiIface)(nil)
)

// NewMultiIface assigns each interface its port index (== position) so
// InputIf/OutputIf and adjacency OutIf agree.
func NewMultiIface(ifaces ...Iface) *MultiIface {
	for i, in := range ifaces {
		in.SetPort(uint16(i))
	}
	return &MultiIface{Ifaces: ifaces}
}

func (mp *MultiIface) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if len(mp.Ifaces) == 0 {
		return 0
	}
	total := 0
	for k := 0; k < len(mp.Ifaces) && total < max; k++ {
		total += mp.Ifaces[(mp.rr+k)%len(mp.Ifaces)].Read(dp, f, max-total)
	}
	mp.rr++
	return total
}

func (mp *MultiIface) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	pool := dp.Pool
	i := 0
	for i < f.N {
		port := pool.Meta(f.Buffers[i]).OutputIf
		j := i + 1
		for j < f.N && pool.Meta(f.Buffers[j]).OutputIf == port {
			j++
		}
		if int(port) < len(mp.Ifaces) {
			mp.Ifaces[port].WriteIDs(dp, f.Buffers[i:j])
		} else { // misconfigured adjacency: count and free
			mp.Drops += uint64(j - i)
			// FreeChainN, not FreeN: a GSO super-frame dropped here would
			// otherwise leak its tails and put a head with a live link back on
			// the free list, which a later recycle would transmit.
			pool.FreeChainN(f.Buffers[i:j])
		}
		i = j
	}
}

func (mp *MultiIface) Close() error { return nil }

// AllConnected reports whether every interface has completed its handshake.
func (mp *MultiIface) AllConnected() bool {
	for _, in := range mp.Ifaces {
		if !in.Connected() {
			return false
		}
	}
	return true
}
