// NAT: destination-prefix NAT as an IPv4 feature node — the skeleton of
// an inside-to-outside NAT44 node on the ip4-unicast feature arc. It
// rewrites the destination network before ip4-lookup runs, so translated
// packets are routed by their *new* destination, and it patches the IPv4
// header checksum incrementally (RFC 1624) rather than recomputing it.
// Runs on in-memory traffic; no root needed.
//
// A full NAT44 would key a bidirectional 5-tuple session table (a hash
// sized at startup) with a timer wheel for expiry; the graph placement and
// rewrite/checksum mechanics are what this example demonstrates.
//
//	go run ./examples/nat
package main

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
)

type prefixNAT struct {
	from       uint16 // dst /16 to translate
	to         uint16 // replacement /16
	translated uint64
}

func (nt *prefixNAT) node(dp *dataplane.Dataplane, n *dataplane.Node, in *dataplane.Frame) {
	var nexts [dataplane.MaxFrame]uint8
	pool := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := pool.Meta(id)
		data := pool.Bytes(id, m)
		l3 := int(m.L3Off)
		nexts[i] = dataplane.NextForward
		if len(data) < l3+20 {
			continue
		}
		if binary.BigEndian.Uint16(data[l3+16:l3+18]) != nt.from {
			continue
		}
		oldDst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
		newDst := uint32(nt.to)<<16 | oldDst&0xffff
		binary.BigEndian.PutUint32(data[l3+16:l3+20], newDst)
		csum := binary.BigEndian.Uint16(data[l3+10 : l3+12])
		binary.BigEndian.PutUint16(data[l3+10:l3+12],
			dataplane.ChecksumUpdate32(csum, oldDst, newDst))
		// UDP checksum is 0 ("not computed") in the generated traffic; a
		// real NAT must patch L4 checksums the same incremental way.
		nt.translated++
	}
	dp.EnqueueByNext(n, in, &nexts)
}

func main() {
	// Traffic to 1.1.0.0/16 (route 1) is translated to 1.48.0.0/16
	// (route 48), which a 64-route FIB sends out a different interface.
	nt := &prefixNAT{from: 0x0101, to: 0x0130}

	dp := dataplane.NewForwarder(dataplane.Config{
		Routes: 64, Outputs: 4,
		IPv4Features: []dataplane.Feature{{Name: "nat44", Fn: nt.node}},
	})

	// Verify checksums still validate after translation.
	validated, invalid := 0, 0
	dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, b []byte) {
		h := b[m.L3Off : m.L3Off+20]
		if dataplane.ChecksumValid(h) {
			validated++
		} else {
			invalid++
		}
	}

	src := memio.New(memio.Config{Flows: 1024, Routes: 64, PacketSize: 64})
	dp.ArmTrace(2)
	const total = 2_000_000
	dp.RunVector(src, 256, total)

	fmt.Printf("processed %d packets: forwarded %d, translated %d (dst 1.1/16 -> 1.48/16)\n",
		total, dp.TxPackets, nt.translated)
	fmt.Printf("post-NAT checksum validation: %d ok, %d bad\n\n", validated, invalid)
	fmt.Printf("packets per output interface (route 1 traffic now egresses route 48's port):\n")
	for i, c := range dp.TxPerIf {
		fmt.Printf("  if%d %10d\n", i, c)
	}
	fmt.Printf("\ngraph path of the first packets:\n")
	for _, t := range dp.Traces {
		fmt.Printf("  %s\n", strings.Join(t, " -> "))
	}
}
