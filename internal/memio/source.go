// Package memio provides in-memory packet sources and sinks so the graph can
// be exercised and benchmarked without any real network I/O. Template
// packets are pre-built at construction time — generation cost stays outside
// measured hot loops; Read only copies bytes into pool buffers, which stands
// in for RX DMA and is identical for both forwarding modes.
package memio

import (
	"encoding/binary"
	"fmt"
	"math/rand"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// packet classes a template can belong to
const (
	classGood = iota
	classNonIP
	classBadHeader
	classTTL1
	classNoRoute
	numClasses
)

// Config describes the synthetic traffic mix.
type Config struct {
	Flows      int // distinct flows (src variation + dst spread over routes)
	Routes     int // must match the forwarder's Config.Routes
	PacketSize int // total frame bytes (>= 34); default 64

	// Percentages (0..100) of the traffic taking each abnormal path.
	// The remainder is well-formed, routed IPv4.
	PctNonIP     int // wrong EtherType -> dropped at ethernet-input
	PctBadHeader int // corrupted IPv4 header -> dropped at ip4-input
	PctTTL1      int // TTL=1 -> dropped at ip4-rewrite
	PctNoRoute   int // unrouted destination -> dropped at ip4-lookup

	// Divergence (0..100) controls how interleaved the classes are in the
	// packet stream: 0 keeps each class in long contiguous runs (best case
	// for run-based enqueueing), 100 shuffles the stream uniformly (worst
	// case: neighbors rarely share a path).
	Divergence int

	Templates int   // distinct pre-built packets; default max(1024, Flows)
	Seed      int64 // template shuffle/content seed; default 1

	// DstMAC overrides the destination MAC on generated frames (zero =
	// the synthetic router MAC). Needed when a kernel interface, which
	// filters on MAC, is the receiver.
	DstMAC [6]byte
}

func (c *Config) defaults() {
	if c.Flows == 0 {
		c.Flows = 1024
	}
	if c.Routes == 0 {
		c.Routes = 64
	}
	if c.PacketSize < 34 {
		c.PacketSize = 64
	}
	if c.Templates == 0 {
		c.Templates = 1024
		if c.Flows > c.Templates {
			c.Templates = c.Flows
		}
		if c.Templates > 1<<16 {
			c.Templates = 1 << 16
		}
	}
	if c.Seed == 0 {
		c.Seed = 1
	}
}

// Source implements dataplane.Source by cycling through pre-built template
// packets. Steady state performs zero heap allocation.
type Source struct {
	tmpls   [][]byte
	next    int
	pktSize int

	Packets uint64
	Bytes   uint64
}

var _ dataplane.Source = (*Source)(nil)

// New pre-builds the template stream for the given traffic mix.
func New(cfg Config) *Source {
	cfg.defaults()
	rng := rand.New(rand.NewSource(cfg.Seed))

	// Class per template position: contiguous blocks first (divergence 0)...
	classes := make([]int, cfg.Templates)
	nNonIP := cfg.Templates * cfg.PctNonIP / 100
	nBad := cfg.Templates * cfg.PctBadHeader / 100
	nTTL := cfg.Templates * cfg.PctTTL1 / 100
	nNoRt := cfg.Templates * cfg.PctNoRoute / 100
	i := 0
	fill := func(n, class int) {
		for j := 0; j < n && i < len(classes); j++ {
			classes[i] = class
			i++
		}
	}
	fill(nNonIP, classNonIP)
	fill(nBad, classBadHeader)
	fill(nTTL, classTTL1)
	fill(nNoRt, classNoRoute)
	fill(len(classes)-i, classGood)

	// ...then interleave according to divergence: each position is swapped
	// with a random one with probability Divergence%. 100 approximates a
	// uniform shuffle.
	for j := range classes {
		if rng.Intn(100) < cfg.Divergence {
			k := rng.Intn(len(classes))
			classes[j], classes[k] = classes[k], classes[j]
		}
	}

	s := &Source{tmpls: make([][]byte, cfg.Templates), pktSize: cfg.PacketSize}
	for j := range s.tmpls {
		s.tmpls[j] = buildPacket(cfg, classes[j], j%cfg.Flows, rng)
	}
	return s
}

// Templates pre-builds the packet stream for a traffic mix without wrapping
// it in a Source — used by traffic generators (examples/sender) that
// transmit the raw bytes themselves.
func Templates(cfg Config) [][]byte {
	return New(cfg).tmpls
}

// routerMAC is the receiving interface's address (unchecked by the graph,
// but keeps the packets honest).
var routerMAC = [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}

func buildPacket(cfg Config, class, flow int, rng *rand.Rand) []byte {
	p := make([]byte, cfg.PacketSize)

	// Ethernet
	dstMAC := routerMAC
	if cfg.DstMAC != ([6]byte{}) {
		dstMAC = cfg.DstMAC
	}
	copy(p[0:6], dstMAC[:])
	p[6] = 0x02 // locally administered src MAC, varies per flow
	p[7] = 0xf1
	binary.BigEndian.PutUint32(p[8:12], uint32(flow))
	etherType := uint16(dataplane.EtherTypeIPv4)
	if class == classNonIP {
		etherType = 0x88cc // LLDP: an EtherType the router doesn't handle
		// (must not be IPv6 0x86dd now that v6 is forwarded)
	}
	binary.BigEndian.PutUint16(p[12:14], etherType)

	// IPv4
	h := p[14:34]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(cfg.PacketSize-14)) // total length
	binary.BigEndian.PutUint16(h[4:6], uint16(flow))              // ident
	ttl := byte(64)
	if class == classTTL1 {
		ttl = 1
	}
	h[8] = ttl
	h[9] = 17 // UDP
	src := uint32(0x0a000000) | uint32(flow&0xffffff)
	var dst uint32
	if class == classNoRoute {
		dst = dataplane.NoRouteDst(uint16(flow))
	} else {
		dst = dataplane.RouteDst(flow%cfg.Routes, uint16(flow))
	}
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], dataplane.ChecksumIPv4(h))

	if class == classBadHeader {
		// Corrupt after checksumming so validation fails; flipping a source
		// address bit guarantees a checksum mismatch. Half get a bad
		// version/IHL nibble instead, exercising the other error path.
		if flow%2 == 0 {
			h[12] ^= 0x01
		} else {
			h[0] = 0x55 // version 5: rejected whatever follows
		}
	}

	// UDP header when it fits: ports derived from the flow so ACL/NAT
	// examples have real L4 fields to match (checksum 0 = "not computed").
	payload := 34
	if len(p) >= 42 {
		binary.BigEndian.PutUint16(p[34:36], uint16(1000+flow%1000)) // src port
		binary.BigEndian.PutUint16(p[36:38], uint16(2000+flow%100))  // dst port
		binary.BigEndian.PutUint16(p[38:40], uint16(len(p)-34))      // UDP length
		payload = 42
	}
	for i := payload; i < len(p); i++ {
		p[i] = byte(i ^ flow)
	}
	return p
}

// Read implements dataplane.Source: copy the next templates into freshly
// allocated pool buffers. It panics if they are too small for Config.PacketSize.
func (s *Source) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	pool := dp.Pool
	if room := pool.Capacity() - dataplane.Headroom; s.pktSize > room {
		panic(fmt.Sprintf("memio: packets of %d bytes, and a buffer has room for %d", s.pktSize, room))
	}
	n := 0
	for n < max {
		id, ok := pool.Alloc()
		if !ok {
			break
		}
		t := s.tmpls[s.next]
		s.next++
		if s.next == len(s.tmpls) {
			s.next = 0
		}
		copy(pool.Data(id)[dataplane.Headroom:], t)
		pool.Meta(id).Reset(dataplane.Headroom, uint16(len(t)), 0)
		f.Buffers[f.N] = id
		f.N++
		n++
	}
	s.Packets += uint64(n)
	s.Bytes += uint64(n) * uint64(s.pktSize)
	return n
}

// Close implements dataplane.Source; nothing to release.
func (s *Source) Close() error { return nil }
