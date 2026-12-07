// Bridge: a two-port learning Ethernet bridge built as a custom graph.
// Historically this demonstrated that the graph runtime is generic —
// nothing in the core knew about L2 switching. The core has since grown
// graph-native bridging (bridge domains, shared MAC table, flood + tag
// rewrite: internal/dataplane/l2*.go, docs/DESIGN-L2.md, router -l2);
// this example remains as the minimal pedagogical version. Structure
// follows the usual L2 path (l2-input -> l2-learn/l2-fwd -> l2-output): here
// learning and forwarding are one node with three arcs (tx-port0,
// tx-port1, drop).
//
// The MAC table is a small fixed-size open-addressing hash, kept to the
// production table's discipline (bounded, preallocated, cache-line-friendly probe
// runs, no allocation on the datapath). With two ports, flooding
// unknown-unicast/broadcast means "the other port", so no buffer cloning is
// needed; a real multi-port flood requires reference-counted clones.
//
//	go run ./examples/bridge
package main

import (
	"encoding/binary"
	"fmt"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// ---- L2 FIB: fixed-size open-addressing MAC table ----

const fibSlots = 1024 // power of two, >> expected hosts

type fibEntry struct {
	key  uint64 // MAC in low 48 bits | 1<<63 when used
	port uint16
}

type l2fib struct {
	slots [fibSlots]fibEntry
}

func macKey(b []byte) uint64 {
	return uint64(binary.BigEndian.Uint16(b[0:2]))<<32 | uint64(binary.BigEndian.Uint32(b[2:6]))
}

func (f *l2fib) learn(mac uint64, port uint16) {
	h := mac * 0x9e3779b97f4a7c15 >> 54 // fibonacci hash -> 10 bits
	for i := 0; i < fibSlots; i++ {
		s := &f.slots[(h+uint64(i))&(fibSlots-1)]
		if s.key == 0 || s.key == mac|1<<63 {
			s.key = mac | 1<<63
			s.port = port
			return
		}
	}
}

func (f *l2fib) lookup(mac uint64) (uint16, bool) {
	h := mac * 0x9e3779b97f4a7c15 >> 54
	for i := 0; i < fibSlots; i++ {
		s := &f.slots[(h+uint64(i))&(fibSlots-1)]
		if s.key == 0 {
			return 0, false
		}
		if s.key == mac|1<<63 {
			return s.port, true
		}
	}
	return 0, false
}

// ---- the bridge node ----

// l2-input arcs: same constants used by the classifier below and the
// Arc(...) wiring in main, so they cannot drift apart.
const (
	arcTx0 uint8 = iota
	arcTx1
	arcDrop
)

type bridge struct {
	fib     l2fib
	flooded uint64
	known   uint64
	sameIf  uint64
}

func (br *bridge) input(dp *dataplane.Dataplane, n *dataplane.Node, in *dataplane.Frame) {
	var nexts [dataplane.MaxFrame]uint8
	pool := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := pool.Meta(id)
		data := pool.Bytes(id, m)
		inPort := m.InputIf

		br.fib.learn(macKey(data[6:12]), inPort) // src MAC lives on the input port

		dst := macKey(data[0:6])
		port, ok := br.fib.lookup(dst)
		switch {
		case !ok || dst == 0xffffffffffff: // unknown unicast or broadcast: flood
			br.flooded++
			port = 1 - inPort // 2-port flood = the other port
		case port == inPort: // hairpin: bridges filter these
			br.sameIf++
			m.Error = dataplane.ErrFiltered
			nexts[i] = arcDrop
			continue
		default:
			br.known++
		}
		m.OutputIf = port
		if port == 0 {
			nexts[i] = arcTx0
		} else {
			nexts[i] = arcTx1
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// ---- synthetic two-port traffic ----

// conversation traffic between 8 hosts per port, plus periodic broadcasts.
type l2Source struct {
	n uint64
}

var _ dataplane.Source = (*l2Source)(nil)

func (s *l2Source) Close() error { return nil }

func hostMAC(port, i int) [6]byte {
	return [6]byte{0x02, byte(0xaa + port), 0, 0, 0, byte(i)}
}

func (s *l2Source) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	pool := dp.Pool
	for k := 0; k < max; k++ {
		id, ok := pool.Alloc()
		if !ok {
			return k
		}
		seq := s.n
		s.n++
		srcPort := int(seq & 1)
		srcHost := int(seq>>1) % 8
		buf := pool.Data(id)
		var dst [6]byte
		if seq%64 == 63 { // sprinkle broadcast (e.g. an ARP request)
			dst = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		} else { // talk to the same-numbered host on the other port
			dst = hostMAC(1-srcPort, srcHost)
		}
		src := hostMAC(srcPort, srcHost)
		copy(buf[0:6], dst[:])
		copy(buf[6:12], src[:])
		binary.BigEndian.PutUint16(buf[12:14], 0x0800)
		for i := 14; i < 64; i++ {
			buf[i] = byte(i)
		}
		pool.Meta(id).Reset(0, 64, uint16(srcPort))
		f.Buffers[f.N] = id
		f.N++
	}
	return max
}

func main() {
	br := &bridge{}
	txCount := [2]uint64{}
	mkTx := func(port int) dataplane.NodeFn {
		return func(dp *dataplane.Dataplane, n *dataplane.Node, in *dataplane.Frame) {
			txCount[port] += uint64(in.N)
			dp.Pool.FreeN(in.Buffers[:in.N])
		}
	}

	dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(4096, 2048)}
	dp.EthernetInput = dp.AddNode("l2-input", br.input,
		dataplane.Arc(arcTx0, "tx-port0"),
		dataplane.Arc(arcTx1, "tx-port1"),
		dataplane.Arc(arcDrop, "drop"))
	dp.AddNode("tx-port0", mkTx(0))
	dp.AddNode("tx-port1", mkTx(1))
	dp.AddNode("drop", func(dp *dataplane.Dataplane, n *dataplane.Node, in *dataplane.Frame) {
		dp.Pool.FreeN(in.Buffers[:in.N])
	})
	dp.Build()

	src := &l2Source{}
	const total = 2_000_000
	dp.RunVector(src, 256, total)

	fmt.Printf("bridged %d frames: %d known-unicast, %d flooded, %d same-port filtered\n",
		total, br.known, br.flooded, br.sameIf)
	fmt.Printf("tx port0 %d, tx port1 %d\n\n", txCount[0], txCount[1])
	fmt.Println("learned MAC table:")
	for i := range br.fib.slots {
		s := &br.fib.slots[i]
		if s.key != 0 {
			mac := s.key &^ (1 << 63)
			fmt.Printf("  %02x:%02x:%02x:%02x:%02x:%02x -> port %d\n",
				byte(mac>>40), byte(mac>>32), byte(mac>>24),
				byte(mac>>16), byte(mac>>8), byte(mac), s.port)
		}
	}
}
