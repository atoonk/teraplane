package trafficgen

import "github.com/atoonk/teraplane/internal/memif"

// MemifBackend drives a memif SLAVE connected to a master listener — typically a
// running Teraplane daemon, so you can blast into its fast path (a generator's
// SendBatch pushes frames toward the master, S2M) and count what it forwards back
// (a sink's Recv drains master→slave, M2S). Ethernet mode; one ring pair per
// queue, up to what the master allows.
type MemifBackend struct {
	p *memif.Peer
}

// OpenMemif performs the slave handshake against the master's unix socket,
// asking for queues ring pairs (0 or 1 is one).
func OpenMemif(socket string, id uint32, queues int) (*MemifBackend, error) {
	p, err := memif.Connect(memif.PeerConfig{
		Socket: socket,
		ID:     id,
		Mode:   memif.ModeEthernet,
		Queues: queues,
	})
	if err != nil {
		return nil, err
	}
	return &MemifBackend{p: p}, nil
}

// memif has no permanent-failure signal of its own: TxBurst returns 0 both when
// the ring is full and when the peer is gone, so the error is always nil here
// and the caller's existing retry-on-0 behaviour is unchanged.
//
// With several ring pairs each frame goes to the ring its flow hashes to, so
// a flow keeps its order through a master that has a worker per ring.
func (b *MemifBackend) SendBatch(frames [][]byte) (int, error) {
	fill := func(i int, buf []byte) int { return copy(buf, frames[i]) }
	if b.p.Queues() == 1 {
		return b.p.TxBurst(len(frames), fill), nil
	}
	return b.p.TxBurstSteered(len(frames), func(i int) int { return flowHash(frames[i]) }, fill), nil
}

// flowHash picks a ring for a frame from its IPv4 or IPv6 addresses and
// ports (behind at most one VLAN tag); anything else goes to ring 0.
func flowHash(f []byte) int {
	l3 := 14
	if len(f) >= 18 && f[12] == 0x81 && f[13] == 0x00 {
		l3 = 18
	}
	if len(f) < l3+1 {
		return 0
	}
	var addr, ports []byte
	switch f[l3] >> 4 {
	case 4:
		ihl := int(f[l3]&0x0f) * 4
		if len(f) < l3+ihl+4 || ihl < 20 {
			return 0
		}
		addr, ports = f[l3+12:l3+20], f[l3+ihl:l3+ihl+4]
	case 6:
		if len(f) < l3+44 {
			return 0
		}
		addr, ports = f[l3+8:l3+40], f[l3+40:l3+44]
	default:
		return 0
	}
	h := uint32(2166136261)
	for _, b := range addr {
		h = (h ^ uint32(b)) * 16777619
	}
	for _, b := range ports {
		h = (h ^ uint32(b)) * 16777619
	}
	return int(h >> 1)
}

// memif is a shared-memory ring with no per-packet timestamp, so frames arrive
// with rxNanos 0 and the sink falls back to its own clock.
func (b *MemifBackend) Recv(fn func(frame []byte, rxNanos int64)) int {
	return b.p.RxBurst(func(frame []byte) { fn(frame, 0) })
}

func (b *MemifBackend) Close() error { return b.p.Close() }
