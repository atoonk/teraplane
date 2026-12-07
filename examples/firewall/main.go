// Firewall: a stateless ACL as an IPv4 feature node, spliced between ip4-input
// and ip4-lookup, on the ip4-unicast feature arc. Runs on in-memory traffic; no
// root needed.
//
// The matcher here is a linear scan over a handful of rules, which is fine for
// a demo. The production-grade approach (see internal/dataplane/classifier.go
// and Haryachyy's 100GbE filtering write-up) is tuple-space search: group rules
// by mask shape and probe one exact-match hash table per shape, making cost
// O(#mask-shapes) instead of O(#rules).
//
//	go run ./examples/firewall
package main

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
)

// Rule matches on any combination of destination /16, protocol, and
// destination port (zero = wildcard).
type Rule struct {
	Name    string
	DstNet  uint16 // high 16 bits of dst address, 0 = any
	Proto   uint8  // 0 = any
	DstPort uint16 // 0 = any
}

type acl struct {
	rules   []Rule
	matched []uint64 // per-rule hit counter
}

// match returns the index of the first matching rule, or -1.
func (a *acl) match(m *dataplane.PacketBuffer, data []byte) int {
	l3 := int(m.L3Off)
	if len(data) < l3+20 {
		return -1
	}
	proto := data[l3+9]
	dstNet := binary.BigEndian.Uint16(data[l3+16 : l3+18])
	var dstPort uint16
	if proto == 17 && len(data) >= l3+24 { // UDP: enough for the port pair
		dstPort = binary.BigEndian.Uint16(data[l3+22 : l3+24])
	}
	for i := range a.rules {
		r := &a.rules[i]
		if (r.DstNet == 0 || r.DstNet == dstNet) &&
			(r.Proto == 0 || r.Proto == proto) &&
			(r.DstPort == 0 || r.DstPort == dstPort) {
			return i
		}
	}
	return -1
}

// node is the feature node body: classify every packet in the frame to
// continue-the-arc or drop.
func (a *acl) node(dp *dataplane.Dataplane, n *dataplane.Node, in *dataplane.Frame) {
	var nexts [dataplane.MaxFrame]uint8
	pool := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := pool.Meta(id)
		if r := a.match(m, pool.Bytes(id, m)); r >= 0 {
			a.matched[r]++
			m.Error = dataplane.ErrFiltered
			nexts[i] = dataplane.NextDrop
		} else {
			nexts[i] = dataplane.NextForward
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

func main() {
	fw := &acl{rules: []Rule{
		{Name: "deny dst 1.5.0.0/16", DstNet: 0x0105},
		{Name: "deny udp dst-port 2007", Proto: 17, DstPort: 2007},
	}}
	fw.matched = make([]uint64, len(fw.rules))

	dp := dataplane.NewForwarder(dataplane.Config{
		Routes: 64, Outputs: 4,
		IPv4Features: []dataplane.Feature{{Name: "acl", Fn: fw.node}},
	})
	src := memio.New(memio.Config{Flows: 1024, Routes: 64, PacketSize: 64})

	dp.ArmTrace(2)
	const total = 2_000_000
	dp.RunVector(src, 256, total)

	fmt.Printf("processed %d packets: forwarded %d, filtered %d\n\n",
		total, dp.TxPackets, dp.Drops[dataplane.ErrFiltered])
	for i, r := range fw.rules {
		fmt.Printf("  rule %-28s %10d hits\n", r.Name, fw.matched[i])
	}
	fmt.Printf("\ngraph path of the first packets:\n")
	for _, t := range dp.Traces {
		fmt.Printf("  %s\n", strings.Join(t, " -> "))
	}
	fmt.Printf("\n%-16s %12s %14s %8s\n", "Node", "Calls", "Vectors", "Vec/Call")
	for i := range dp.Nodes {
		n := &dp.Nodes[i]
		if n.Calls > 0 {
			fmt.Printf("%-16s %12d %14d %8.1f\n", n.Name, n.Calls, n.Vectors,
				float64(n.Vectors)/float64(n.Calls))
		}
	}
}
