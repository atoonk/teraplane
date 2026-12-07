package memif

import "github.com/atoonk/teraplane/internal/dataplane"

// MultiPort bundles several memif master Ports into one Source/Sink for a
// single worker, mirroring afpacket/afxdp MultiPort. RX sweeps the ports
// round-robin; TX dispatches each packet to the port named by its OutputIf.
type MultiPort struct {
	Ports []*Port
	rr    int
	Drops uint64 // packets whose OutputIf named no port
}

var (
	_ dataplane.Source = (*MultiPort)(nil)
	_ dataplane.Sink   = (*MultiPort)(nil)
)

// NewMultiPort assigns each port its physical index (== position) so InputIf /
// OutputIf and adjacency OutIf agree, then returns the aggregate.
func NewMultiPort(ports ...*Port) *MultiPort {
	for i, p := range ports {
		p.cfg.Port = uint16(i)
	}
	return &MultiPort{Ports: ports}
}

func (mp *MultiPort) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if len(mp.Ports) == 0 {
		return 0
	}
	total := 0
	for k := 0; k < len(mp.Ports) && total < max; k++ {
		p := mp.Ports[(mp.rr+k)%len(mp.Ports)]
		total += p.Read(dp, f, max-total)
	}
	mp.rr++
	return total
}

func (mp *MultiPort) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	pool := dp.Pool
	i := 0
	for i < f.N {
		port := pool.Meta(f.Buffers[i]).OutputIf
		j := i + 1
		for j < f.N && pool.Meta(f.Buffers[j]).OutputIf == port {
			j++
		}
		if int(port) < len(mp.Ports) {
			mp.Ports[port].writeIDs(dp, f.Buffers[i:j])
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

func (mp *MultiPort) Close() error {
	var first error
	for _, p := range mp.Ports {
		if err := p.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// AnyConnected reports whether at least one member port has a peer.
func (mp *MultiPort) AnyConnected() bool {
	for _, p := range mp.Ports {
		if p.Connected() {
			return true
		}
	}
	return false
}
