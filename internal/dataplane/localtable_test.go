package dataplane

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

// The layout a BGP neighbor with a local-address of another table has: the
// neighbor is behind an irb unit in table 1, and the session is sourced from
// the address of a routed port in table 0. Port 2 is a second routed port in
// table 1, for the routes of that table that are not the neighbor.
const (
	xtOtherIP, xtOtherGW = uint32(0xc0000201), uint32(0xc0000202) // 192.0.2.1 on port 1, table 0, and its gateway
	xtVrfIP, xtVrfNH     = uint32(0xc6336401), uint32(0xc6336402) // 198.51.100.1 on port 2, table 1, and a next hop
	xtFar                = uint32(0xcb007109)                     // 203.0.113.9
)

var (
	xtVrfMAC   = [6]byte{0x02, 0x33, 0, 0, 0, 0x01}
	xtVrfNHMAC = [6]byte{0x02, 0x33, 0, 0, 0, 0x02}
	xtOther6   = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	xtOtherGW6 = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02)
	xtVrf6     = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	xtVrfNH6   = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02)
	xtFar6     = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09)
)

type xtRig struct {
	dp              *Dataplane
	bvi, other, vrf uint16
}

func crossTableRig(t testing.TB, cfg Config) xtRig {
	t.Helper()
	cfg.Routes, cfg.Outputs = -1, 3
	dp := NewForwarder(cfg)
	dp.SetInterfaceL2Bridge(dp.AddInterface(0, 0), 1)

	other := dp.AddInterface(1, 0)
	dp.SetPortMAC(1, wanMAC)
	dp.BindInterfaceV4Fib(other, 0)
	dp.BindInterfaceV6Fib(other, 0)
	dp.SetInterfaceAddr(other, xtOtherIP)
	dp.AddConnectedV4(0xc0000200, 24, other)
	dp.AddNeighborStatic(other, xtOtherGW, wanNHMAC)
	dp.AddRouteV4(0, 0, xtOtherGW, other)
	dp.SetInterfaceAddr6(other, xtOther6)
	dp.AddConnected6(mask6(xtOther6, 64), 64, other)
	dp.AddNeighbor6Static(other, xtOtherGW6, wanNHMAC)
	dp.AddRoute6(IP6{}, 0, xtOtherGW6, other)

	bvi := dp.AddBVI(1, bviMAC)
	dp.BindInterfaceV4Fib(bvi, 1)
	dp.BindInterfaceV6Fib(bvi, 1)
	dp.SetInterfaceAddr(bvi, gwIP)
	dp.AddConnectedV4(0x0a000000, 24, bvi)
	dp.AddNeighborStatic(bvi, hostIP, hostA)
	dp.SetInterfaceAddr6(bvi, gwV6)
	dp.AddConnected6(mask6(gwV6, 64), 64, bvi)
	dp.AddNeighbor6Static(bvi, lanV6, hostA)

	vrf := dp.AddInterface(2, 0)
	dp.SetPortMAC(2, xtVrfMAC)
	dp.BindInterfaceV4Fib(vrf, 1)
	dp.BindInterfaceV6Fib(vrf, 1)
	dp.SetInterfaceAddr(vrf, xtVrfIP)
	dp.AddConnectedV4(0xc6336400, 24, vrf)
	dp.AddNeighborStatic(vrf, xtVrfNH, xtVrfNHMAC)
	dp.SetInterfaceAddr6(vrf, xtVrf6)
	dp.AddConnected6(mask6(xtVrf6, 64), 64, vrf)
	dp.AddNeighbor6Static(vrf, xtVrfNH6, xtVrfNHMAC)
	return xtRig{dp: dp, bvi: bvi, other: other, vrf: vrf}
}

// xtSent is what one injected packet did: the frame and where it left, or
// nothing and the drop reason.
type xtSent struct {
	port  int
	frame []byte
	inIf  uint16
	drop  ErrorCode
}

func (s xtSent) String() string {
	if s.port < 0 {
		return "dropped as " + ErrorNames[s.drop]
	}
	return fmt.Sprintf("left port %d to %x (input interface %d)", s.port, s.frame[:6], s.inIf)
}

func (r xtRig) send(inject func(dp *Dataplane)) xtSent {
	dp := r.dp
	before := dp.Drops
	s := xtSent{port: -1}
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		s.port, s.frame, s.inIf = int(m.OutputIf), append([]byte(nil), b...), m.InputIf
	}
	inject(dp)
	dp.RunPending()
	dp.TxHook = nil
	for e := ErrorCode(1); e < NumErrors; e++ {
		if dp.Drops[e] != before[e] && e != ErrLocalConsumed {
			s.drop = e
		}
	}
	return s
}

func (r xtRig) inTable(pkt []byte, table FibID) xtSent {
	return r.send(func(dp *Dataplane) { dp.InjectLocalInTable(pkt, table) })
}

func (r xtRig) bySource(pkt []byte) xtSent {
	return r.send(func(dp *Dataplane) { dp.InjectLocal(pkt) })
}

func xtSYN6(src, dst IP6) []byte { return mkV6L4(src, dst, protoTCP, 40000, 179)[EthHeaderLen:] }

// bothLookups runs fn against the scalar and the staged body of ip4-lookup.
func bothLookups(t *testing.T, fn func(t *testing.T)) {
	savedF, savedS := lookupForceScalar, lookupForceStaged
	defer func() { lookupForceScalar, lookupForceStaged = savedF, savedS }()
	for _, staged := range []bool{false, true} {
		lookupForceScalar, lookupForceStaged = !staged, staged
		t.Run(map[bool]string{false: "scalar", true: "staged"}[staged], fn)
	}
}

// A packet the router sends to a neighbor of table 1 from an address of
// table 0 is looked up in table 1 when the sender names it. By its source
// address alone it is table 0's, and leaves by table 0's default gateway:
// that is what every other injected packet still does.
func TestInjectLocalInTableLooksUpInTheNamedTable(t *testing.T) {
	bothLookups(t, func(t *testing.T) {
		r := crossTableRig(t, Config{})
		syn := mkSYN4(xtOtherIP, hostIP, 2, mssOpt(1460))
		if s := r.inTable(syn, 1); s.port != 0 || [6]byte(s.frame[:6]) != hostA || [6]byte(s.frame[6:12]) != bviMAC {
			t.Errorf("named table 1, the packet %v, want port 0 to the neighbor %x from the gateway", s, hostA)
		} else if s.frame[EthHeaderLen+8] != 64 {
			t.Errorf("the router's own packet left with TTL %d, want the 64 it was sent with", s.frame[EthHeaderLen+8])
		}
		// By a routed port of table 1 the packet still says where it came
		// from (a bridge domain renames its input to the gateway).
		if s := r.inTable(mkSYN4(xtOtherIP, xtVrfNH, 2, nil), 1); s.port != 2 || [6]byte(s.frame[:6]) != xtVrfNHMAC {
			t.Errorf("named table 1, the packet %v, want port 2 to the next hop %x", s, xtVrfNHMAC)
		} else if s.inIf != r.other {
			t.Errorf("the packet's input interface is %d, want %d, the owner of its source address", s.inIf, r.other)
		}
		if s := r.bySource(syn); s.port != 1 || [6]byte(s.frame[:6]) != wanNHMAC {
			t.Errorf("with no table named, the packet %v, want table 0's gateway on port 1", s)
		}
		// The other way round: sourced from table 1, for a neighbor of main.
		if s := r.inTable(mkSYN4(gwIP, xtFar, 2, nil), 0); s.port != 1 || [6]byte(s.frame[:6]) != wanNHMAC {
			t.Errorf("sourced from table 1 and named main, the packet %v, want main's gateway on port 1", s)
		}
		if s := r.bySource(mkSYN4(gwIP, xtFar, 2, nil)); s.port >= 0 || s.drop != ErrNoRoute {
			t.Errorf("sourced from table 1 with no table named, the packet %v, want no route (table 1 has none)", s)
		}

		// The named table's answer goes where any lookup's does.
		if s := r.inTable(mkSYN4(xtOtherIP, 0xc6120001, 2, nil), 1); s.port >= 0 || s.drop != ErrNoRoute {
			t.Errorf("no route in table 1 (main has a default): the packet %v, want a no-route drop", s)
		}
		r.dp.AddRouteV4Discard(1, 0xc6120000, 24)
		if s := r.inTable(mkSYN4(xtOtherIP, 0xc6120001, 2, nil), 1); s.port >= 0 || s.drop != ErrDiscardRoute {
			t.Errorf("a discard route in table 1: the packet %v, want a discard-route drop", s)
		}
		r.dp.AddRouteV4NextTable(1, 0, xtFar&0xffffff00, 24)
		if s := r.inTable(mkSYN4(xtOtherIP, xtFar, 2, nil), 1); s.port != 1 || [6]byte(s.frame[:6]) != wanNHMAC {
			t.Errorf("a next-table leak in table 1: the packet %v, want main's gateway on port 1", s)
		}
		r.dp.AddRouteV4Multi(0xc6130000, 24, []uint32{xtVrfNH, hostIP}, []uint16{r.vrf, r.bvi})
		for i := uint16(0); i < 16; i++ {
			p := mkSYN4(xtOtherIP, 0xc6130001, 2, nil)
			binary.BigEndian.PutUint16(p[IPv4HeaderLen:], 40000+i)
			if s := r.inTable(p, 1); s.port != 0 && s.port != 2 {
				t.Errorf("an equal-cost route in table 1: the packet %v, want port 0 or 2", s)
			}
		}
		r.dp.AddRouteV4Labels(0xc6140000, 24, xtVrfNH, r.vrf, []uint32{100})
		if s := r.inTable(mkSYN4(xtOtherIP, 0xc6140001, 2, nil), 1); s.port != 2 ||
			binary.BigEndian.Uint16(s.frame[12:14]) != EtherTypeMPLS {
			t.Errorf("a labelled route in table 1: the packet %v, want port 2 with a label", s)
		}
		// One of the router's own addresses in the named table is local there.
		// It is handed to the host stack, whole, and not transmitted.
		stack := &recordingStack{}
		r.dp.SetLocalStack(stack)
		own := mkSYN4(xtOtherIP, xtVrfIP, 2, nil)
		consumed := r.dp.Drops[ErrLocalConsumed]
		s := r.inTable(own, 1)
		r.dp.SetLocalStack(nil)
		if s.port >= 0 || s.drop != 0 || r.dp.Drops[ErrLocalConsumed] != consumed+1 ||
			len(stack.pkts) != 1 || !bytes.Equal(stack.pkts[0], own) {
			t.Errorf("for an address of the router in table 1, the packet %v, with %d delivered to the host stack; want that packet delivered and nothing else",
				s, len(stack.pkts))
		}
		// In main, by its source address, the same destination is a route like any other.
		if s := r.bySource(own); s.port != 1 || len(stack.pkts) != 1 {
			t.Errorf("with no table named, the packet %v, want table 0's gateway on port 1 and no delivery", s)
		}

		// A table that is not there when the packet is looked up has no
		// routes: the packet does not fall back to main, whose default would
		// take it, and looking does not create the table.
		tables := len(r.dp.v4Fibs)
		for _, table := range []FibID{77, 1 << 30, 0xffffffff} {
			if s := r.inTable(syn, table); s.port >= 0 || s.drop != ErrNoRoute {
				t.Errorf("named table %d, which does not exist, the packet %v, want a no-route drop", table, s)
			}
			if _, made := r.dp.v4FibByID[table]; made || len(r.dp.v4Fibs) != tables {
				t.Errorf("looking a packet up in table %d created it (%d tables, were %d)", table, len(r.dp.v4Fibs), tables)
			}
		}
		// The cold resolver follows a leak as the lookup does.
		if _, port, graph, st := r.dp.ResolveEgressL2(r.dp.V4FibIndex(1), xtFar); st != EgressOK || graph || port != 1 {
			t.Errorf("resolving through table 1's next-table leak: status=%v graph=%v port=%d, want main's gateway on port 1", st, graph, port)
		}
		if r.dp.Panics != 0 {
			t.Errorf("%d panics", r.dp.Panics)
		}
	})
}

func TestInjectLocalInTableLooksUpInTheNamedTableV6(t *testing.T) {
	r := crossTableRig(t, Config{})
	syn := xtSYN6(xtOther6, lanV6)
	if s := r.inTable(syn, 1); s.port != 0 || [6]byte(s.frame[:6]) != hostA || [6]byte(s.frame[6:12]) != bviMAC {
		t.Errorf("named table 1, the packet %v, want port 0 to the neighbor %x from the gateway", s, hostA)
	} else if s.frame[EthHeaderLen+7] != 64 {
		t.Errorf("the router's own packet left with hop limit %d, want the 64 it was sent with", s.frame[EthHeaderLen+7])
	}
	if s := r.inTable(xtSYN6(xtOther6, xtVrfNH6), 1); s.port != 2 || [6]byte(s.frame[:6]) != xtVrfNHMAC {
		t.Errorf("named table 1, the packet %v, want port 2 to the next hop %x", s, xtVrfNHMAC)
	} else if s.inIf != r.other {
		t.Errorf("the packet's input interface is %d, want %d, the owner of its source address", s.inIf, r.other)
	}
	if s := r.bySource(syn); s.port != 1 || [6]byte(s.frame[:6]) != wanNHMAC {
		t.Errorf("with no table named, the packet %v, want table 0's gateway on port 1", s)
	}
	if s := r.inTable(xtSYN6(gwV6, xtFar6), 0); s.port != 1 || [6]byte(s.frame[:6]) != wanNHMAC {
		t.Errorf("sourced from table 1 and named main, the packet %v, want main's gateway on port 1", s)
	}
	if s := r.inTable(xtSYN6(xtOther6, xtFar6), 1); s.port >= 0 || s.drop != ErrNoRoute {
		t.Errorf("no route in table 1 (main has a default): the packet %v, want a no-route drop", s)
	}
	r.dp.AddRoute6Discard(1, mask6(xtFar6, 64), 64)
	if s := r.inTable(xtSYN6(xtOther6, xtFar6), 1); s.port >= 0 || s.drop != ErrDiscardRoute {
		t.Errorf("a discard route in table 1: the packet %v, want a discard-route drop", s)
	}

	// The scope rules of ip6-lookup hold: a link-local source or destination
	// is not forwarded, a multicast destination is not routed.
	ll := ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05)
	r.dp.AddNeighbor6Static(r.bvi, ll, hostA)
	if s := r.inTable(xtSYN6(xtOther6, ll), 1); s.port >= 0 || s.drop != ErrLinkLocal {
		t.Errorf("a link-local destination in a named table: the packet %v, want a link-local-scope drop", s)
	}
	llSrc := ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	if s := r.inTable(xtSYN6(llSrc, lanV6), 1); s.port >= 0 || s.drop != ErrLinkLocal {
		t.Errorf("a link-local source in a named table: the packet %v, want a link-local-scope drop", s)
	}
	// Judged on the named table's answer: this destination is the router's
	// own in main, where a link-local source may reach it, and a route by
	// port 2 in table 1, where it may not.
	r.dp.AddRoute6(mask6(xtOther6, 64), 64, xtVrfNH6, r.vrf)
	if s := r.inTable(xtSYN6(xtOther6, xtOther6), 1); s.port != 2 {
		t.Fatalf("table 1's route to main's subnet: the packet %v, want port 2", s)
	}
	if s := r.inTable(xtSYN6(llSrc, xtOther6), 1); s.port >= 0 || s.drop != ErrLinkLocal {
		t.Errorf("a link-local source for a destination table 1 routes: the packet %v, want a link-local-scope drop", s)
	}
	mc := ip6(0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	if s := r.inTable(xtSYN6(xtOther6, mc), 1); s.port >= 0 || s.drop != ErrMulticast {
		t.Errorf("a multicast destination in a named table: the packet %v, want a multicast drop", s)
	}
	tables := len(r.dp.v6Fibs)
	if s := r.inTable(syn, 77); s.port >= 0 || s.drop != ErrNoRoute {
		t.Errorf("named a table that does not exist, the packet %v, want a no-route drop", s)
	}
	if _, made := r.dp.v6FibByID[77]; made || len(r.dp.v6Fibs) != tables {
		t.Errorf("looking a packet up in table 77 created it")
	}
	if r.dp.Panics != 0 {
		t.Errorf("%d panics", r.dp.Panics)
	}
}

// The local lookup node gives the answer the ordinary one gives for the same
// table: naming the table the source address already selects, for every kind
// of route, the same frame leaves the same port, or the same drop is counted,
// as with no table named. That is every session whose local address is in its
// neighbor's table.
func TestLocalLookupAnswersAsTheOrdinaryLookup(t *testing.T) {
	const (
		ecmp, labelled, chain, cycle, deep, tooDeep = uint32(0xc6130001), uint32(0xc6140001), uint32(0xc6160001), uint32(0xc6170001), uint32(0xc6180001), uint32(0xc6190001)
		discard, miss, viaGRE, late                 = uint32(0xc6120001), uint32(0xc6150001), uint32(0xc0a80207), uint32(0xc61a0001)
		lateNH                                      = uint32(0xc6336409)
	)
	ecmp6, late6 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07), ip6(0x20, 0x01, 0x0d, 0xb8, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x06)
	lateNH6 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09)
	ll := ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05)
	llOwn := ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	mc := ip6(0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	build := func() xtRig {
		r := crossTableRig(t, Config{})
		dp := r.dp
		dp.AddRouteV4Discard(1, discard&0xffffff00, 24)
		dp.AddRoute6Discard(1, mask6(xtFar6, 64), 64)
		// Equal-cost over the irb unit and the routed port, plain and labelled.
		dp.AddRouteV4Multi(ecmp&0xffffff00, 24, []uint32{xtVrfNH, hostIP}, []uint16{r.vrf, r.bvi})
		dp.AddNeighborStatic(r.vrf, xtVrfNH+1, [6]byte{0x02, 0x33, 0, 0, 0, 0x03})
		dp.AddRouteV4MultiLabelsIn(1, labelled&0xffffff00, 24, []uint32{xtVrfNH, xtVrfNH + 1}, []uint16{r.vrf, r.vrf}, [][]uint32{{110}, {111}}, nil)
		dp.AddRoute6Multi(mask6(ecmp6, 64), 64, []IP6{xtVrfNH6, lanV6}, []uint16{r.vrf, r.bvi})
		// A GRE tunnel whose underlay is main's gateway, routed to in table 1.
		tun := dp.AddGRETunnel(xtOtherIP, xtOtherGW, GREOptions{})
		dp.AddRouteViaGRE4(1, viaGRE&0xffffff00, 24, tun)
		// Leaks: 1 -> 2 -> main; 1 -> 3 -> 1, a cycle; and chains of eight
		// transitions, the most that are followed, and of nine.
		dp.AddRouteV4NextTable(1, 2, chain&0xffffff00, 24)
		dp.AddRouteV4NextTable(2, 0, chain&0xffffff00, 24)
		dp.AddRouteV4NextTable(1, 3, cycle&0xffffff00, 24)
		dp.AddRouteV4NextTable(3, 1, cycle&0xffffff00, 24)
		for _, c := range []struct {
			dst  uint32
			hops int
		}{{deep, nextTableMaxDepth}, {tooDeep, nextTableMaxDepth + 1}} {
			from := FibID(1)
			for h := 1; h < c.hops; h++ {
				to := FibID(10*c.hops + h)
				dp.AddRouteV4NextTable(from, to, c.dst&0xffffff00, 24)
				from = to
			}
			dp.AddRouteV4NextTable(from, 0, c.dst&0xffffff00, 24)
		}
		// Routes by a next hop nobody has resolved yet.
		dp.AddRouteV4(late&0xffffff00, 24, lateNH, r.vrf)
		dp.AddRoute6(mask6(late6, 64), 64, lateNH6, r.vrf)
		dp.SetInterfaceAddr6(r.bvi, llOwn)
		return r
	}
	type kase struct {
		name      string
		pkt       []byte
		table     FibID
		delivered bool
	}
	big := func(df byte) []byte {
		p := append(mkSYN4(gwIP, xtVrfNH, 2, nil), make([]byte, 1600)...)
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		p[6] = df
		return p
	}
	ttl := func(p []byte, v byte) []byte { p[8] = v; return p }
	hop := func(p []byte, v byte) []byte { p[7] = v; return p }
	cases := []kase{
		{"a neighbor on the irb unit", mkSYN4(gwIP, hostIP, 2, mssOpt(1460)), 1, true},
		{"a neighbor on the routed port", mkSYN4(xtVrfIP, xtVrfNH, 2, nil), 1, true},
		{"main's default route", mkSYN4(xtOtherIP, xtFar, 2, nil), 0, true},
		{"main's connected gateway", mkSYN4(xtOtherIP, xtOtherGW, 2, nil), 0, true},
		{"a source address nobody owns", mkSYN4(0xc6630001, xtFar, 2, nil), 0, true},
		{"through a GRE tunnel", mkSYN4(gwIP, viaGRE, 2, nil), 1, true},
		{"a chain of two leaks", mkSYN4(gwIP, chain, 2, nil), 1, true},
		{"a cycle of leaks", mkSYN4(gwIP, cycle, 2, nil), 1, false},
		{"eight leaks", mkSYN4(gwIP, deep, 2, nil), 1, true},
		{"nine leaks", mkSYN4(gwIP, tooDeep, 2, nil), 1, false},
		{"a discard route", mkSYN4(gwIP, discard, 2, nil), 1, false},
		{"no route", mkSYN4(gwIP, miss, 2, nil), 1, false},
		{"the router's own address", mkSYN4(gwIP, xtVrfIP, 2, nil), 1, false},
		{"TTL 1", ttl(mkSYN4(gwIP, hostIP, 2, nil), 1), 1, false},
		{"TTL 255", ttl(mkSYN4(gwIP, hostIP, 2, nil), 255), 1, true},
		{"larger than the MTU, DF set", big(0x40), 1, false},
		{"larger than the MTU, DF clear", big(0), 1, false},
		{"larger than a buffer", append(mkSYN4(gwIP, hostIP, 2, nil), make([]byte, 70000)...), 1, false},
		{"IPv6, a neighbor on the irb unit", xtSYN6(gwV6, lanV6), 1, true},
		{"IPv6, a neighbor on the routed port", xtSYN6(xtVrf6, xtVrfNH6), 1, true},
		{"IPv6, main's default route", xtSYN6(xtOther6, xtFar6), 0, true},
		{"IPv6, a discard route", xtSYN6(gwV6, xtFar6), 1, false},
		{"IPv6, no route", xtSYN6(gwV6, xtOther6), 1, false},
		{"IPv6, hop limit 1", hop(xtSYN6(gwV6, lanV6), 1), 1, false},
		{"IPv6, hop limit 255", hop(xtSYN6(gwV6, lanV6), 255), 1, true},
		{"IPv6, a link-local destination on the link", xtSYN6(gwV6, ll), 1, false},
		{"IPv6, a link-local source", xtSYN6(llOwn, lanV6), 1, false},
		{"IPv6, the router's own link-local address", xtSYN6(llOwn, llOwn), 1, false},
		{"IPv6, a multicast destination", xtSYN6(gwV6, mc), 1, false},
	}
	// Enough flows for every member of the equal-cost routes.
	flows := func(name string, mk func(sport uint16) []byte) {
		for i := uint16(0); i < 64; i++ {
			cases = append(cases, kase{name, mk(40000 + i), 1, true})
		}
	}
	flows("an equal-cost route", func(sport uint16) []byte {
		p := mkSYN4(gwIP, ecmp, 2, nil)
		binary.BigEndian.PutUint16(p[IPv4HeaderLen:], sport)
		return p
	})
	flows("a labelled equal-cost route", func(sport uint16) []byte {
		p := mkSYN4(gwIP, labelled, 2, nil)
		binary.BigEndian.PutUint16(p[IPv4HeaderLen:], sport)
		return p
	})
	flows("IPv6, an equal-cost route", func(sport uint16) []byte {
		return mkV6L4(gwV6, ecmp6, protoTCP, sport, 179)[EthHeaderLen:]
	})
	// A next hop that is not resolved, then is.
	unresolved := []kase{
		{"an unresolved next hop", mkSYN4(gwIP, late, 2, nil), 1, true}, // the request for it
		{"IPv6, an unresolved next hop", xtSYN6(gwV6, late6), 1, true},
	}

	bothLookups(t, func(t *testing.T) {
		named, plain := build(), build()
		members := map[string]map[string]bool{}
		run := func(c kase) {
			got, want := named.inTable(c.pkt, c.table), plain.bySource(c.pkt)
			if got.port != want.port || string(got.frame) != string(want.frame) || got.inIf != want.inIf || got.drop != want.drop {
				t.Errorf("%s: named its own table the packet %v; with no table named it %v", c.name, got, want)
			}
			if named.dp.Drops != plain.dp.Drops || named.dp.TxPackets != plain.dp.TxPackets {
				t.Fatalf("%s: counters differ: named %v tx %d, plain %v tx %d", c.name, named.dp.Drops, named.dp.TxPackets, plain.dp.Drops, plain.dp.TxPackets)
			}
			if c.delivered != (want.port >= 0) {
				t.Errorf("%s: the packet %v, want something sent=%v: the case does not test what it says", c.name, want, c.delivered)
			}
			if members[c.name] == nil {
				members[c.name] = map[string]bool{}
			}
			if got.port >= 0 {
				members[c.name][fmt.Sprintf("port %d to %x", got.port, got.frame[:6])] = true
			}
		}
		for _, c := range cases {
			run(c)
		}
		for _, name := range []string{"an equal-cost route", "a labelled equal-cost route", "IPv6, an equal-cost route"} {
			if m := members[name]; len(m) != 2 {
				t.Errorf("%s: the flows left by %v, want both members", name, m)
			}
		}
		for _, c := range unresolved {
			run(c) // dropped, and a request for the next hop goes out
		}
		for _, r := range []xtRig{named, plain} {
			r.dp.AddNeighborStatic(r.vrf, lateNH, xtVrfNHMAC)
			r.dp.AddNeighbor6Static(r.vrf, lateNH6, xtVrfNHMAC)
		}
		for _, c := range unresolved {
			c.name, c.delivered = c.name+", once resolved", true
			run(c)
		}
		if named.dp.Panics != 0 || plain.dp.Panics != 0 {
			t.Errorf("panics: %d named, %d plain", named.dp.Panics, plain.dp.Panics)
		}
	})
}

// Only the table travels with the packet. Commands run between the injection
// and the dispatch of its frame (the worker drains its mailbox first), and
// one of them can retire the route the packet would have taken and give its
// adjacency index to another route. The lookup is done at dispatch, so the
// packet is dropped for want of a route, and never leaves by the new route's
// next hop.
func TestInjectLocalInTableIsLookedUpAtDispatch(t *testing.T) {
	r := crossTableRig(t, Config{})
	dp := r.dp
	const peer, unrelated = uint32(0x0a630005), uint32(0x0b000005)
	dp.AddRouteV4(peer, 32, xtVrfNH, r.vrf) // table 1, port 2
	syn := mkSYN4(xtOtherIP, peer, 2, nil)
	if s := r.inTable(syn, 1); s.port != 2 {
		t.Fatalf("before the change the packet %v, want port 2", s)
	}
	was := dp.v4Fibs[dp.V4FibIndex(1)].Lookup(peer)
	s := r.send(func(dp *Dataplane) {
		dp.InjectLocalInTable(syn, 1)
		dp.ReviewGleans()
		dp.DeleteRouteV4ByFib(1, peer, 32)
		// A new next hop on main's port: the adjacency the deleted route
		// released is the first free one.
		dp.AddNeighborStatic(r.other, 0xc0000209, [6]byte{2, 9, 9, 9, 9, 9})
		dp.AddRouteV4(unrelated, 32, 0xc0000209, r.other)
		dp.ReviewGleans()
	})
	if now := dp.v4Fibs[0].Lookup(unrelated); now != was {
		t.Fatalf("the new route took adjacency %d, not the deleted route's %d: this no longer tests a reused index", now, was)
	}
	if s.port >= 0 || s.drop != ErrNoRoute {
		t.Errorf("its route deleted before dispatch, the packet %v, want a no-route drop", s)
	}

	peer6, unrelated6 := xtFar6, ip6(0x20, 0x01, 0x0d, 0xb8, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08)
	dp.AddRoute6(peer6, 128, xtVrfNH6, r.vrf)
	syn6 := xtSYN6(xtOther6, peer6)
	if s := r.inTable(syn6, 1); s.port != 2 {
		t.Fatalf("IPv6: before the change the packet %v, want port 2", s)
	}
	was = dp.v6Fibs[dp.V6FibIndex(1)].Lookup(&peer6)
	s = r.send(func(dp *Dataplane) {
		dp.InjectLocalInTable(syn6, 1)
		dp.ReviewGleans()
		dp.DeleteRoute6ByFib(1, peer6, 128)
		gw := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09)
		dp.AddNeighbor6Static(r.other, gw, [6]byte{2, 9, 9, 9, 9, 9})
		dp.AddRoute6(unrelated6, 128, gw, r.other)
		dp.ReviewGleans()
	})
	if now := dp.v6Fibs[0].Lookup(&unrelated6); now != was {
		t.Fatalf("IPv6: the new route took adjacency %d, not the deleted route's %d: this no longer tests a reused index", now, was)
	}
	// Main's default is not table 1's: with the route gone there is none.
	if s.port >= 0 || s.drop != ErrNoRoute {
		t.Errorf("IPv6: its route deleted before dispatch, the packet %v, want a no-route drop", s)
	}

	// The interface that owns the source address moves to another table
	// before dispatch: the named table is still the one looked up.
	s = r.send(func(dp *Dataplane) {
		dp.InjectLocalInTable(mkSYN4(xtOtherIP, hostIP, 2, nil), 1)
		dp.BindInterfaceV4Fib(r.other, 5)
	})
	if s.port != 0 || [6]byte(s.frame[:6]) != hostA {
		t.Errorf("its source interface rebound before dispatch, the packet %v, want port 0 to the neighbor", s)
	}
	if dp.Panics != 0 {
		t.Errorf("%d panics", dp.Panics)
	}
}

// The record of a flow the router itself started names the interface that
// owns the packet's source address as its input, with a table named or not:
// the egress interface is never recorded as where the packet came in.
func TestInjectLocalInTableKeepsTheFlowInputInterface(t *testing.T) {
	for _, named := range []bool{false, true} {
		r := crossTableRig(t, Config{IPv4OutputFeatures: []Feature{{Name: "acl-output", Fn: AclOutputFn}}})
		r.dp.SetACL(ACLConfig{MaxIf: 8, HasOut: true, TrackFlows: true,
			Attach:  map[uint16]ACLAttach{r.vrf: {Egress: []string{"out"}}},
			Filters: []ACLSpec{{Name: "out", HasDefault: true, DefaultPermit: true}}})
		h := NewFlowTable(4096, 1_000_000)
		r.dp.InitFlowsFromHandle(h)
		exp := NewFlowExporter(16)
		h.SetExporter(exp)
		now := h.ft.epoch + 10
		r.dp.Clock = func() time.Time { return time.Unix(now, 0) }

		// Sourced from table 1's own port address so that both forms take
		// the same route; named, the table is given as well.
		syn := mkSYN4(gwIP, xtVrfNH, 2, nil)
		var s xtSent
		if named {
			s = r.inTable(syn, 1)
		} else {
			s = r.bySource(syn)
		}
		if s.port != 2 {
			t.Fatalf("named=%v: the packet %v, want port 2", named, s)
		}
		h.Clear(FlowFilter{}, now)
		recs := exp.Drain(nil)
		if len(recs) != 1 {
			t.Fatalf("named=%v: %d flow records, want 1", named, len(recs))
		}
		if recs[0].InIf != r.bvi {
			t.Errorf("named=%v: the flow's input interface is %d, want %d, the owner of the source address (egress is %d)",
				named, recs[0].InIf, r.bvi, r.vrf)
		}
	}
	// Across tables the input is still the source address's owner.
	r := crossTableRig(t, Config{IPv4OutputFeatures: []Feature{{Name: "acl-output", Fn: AclOutputFn}}})
	r.dp.SetACL(ACLConfig{MaxIf: 8, HasOut: true, TrackFlows: true,
		Attach:  map[uint16]ACLAttach{r.vrf: {Egress: []string{"out"}}},
		Filters: []ACLSpec{{Name: "out", HasDefault: true, DefaultPermit: true}}})
	h := NewFlowTable(4096, 1_000_000)
	r.dp.InitFlowsFromHandle(h)
	exp := NewFlowExporter(16)
	h.SetExporter(exp)
	now := h.ft.epoch + 10
	r.dp.Clock = func() time.Time { return time.Unix(now, 0) }
	if s := r.inTable(mkSYN4(xtOtherIP, xtVrfNH, 2, nil), 1); s.port != 2 {
		t.Fatalf("across tables the packet %v, want port 2", s)
	}
	h.Clear(FlowFilter{}, now)
	if recs := exp.Drain(nil); len(recs) != 1 || recs[0].InIf != r.other {
		t.Errorf("across tables: flow records %+v, want one with input interface %d", recs, r.other)
	}
}

// BenchmarkInjectLocalInTable is one packet of the router's own, named a
// table, from injection to the wire.
func BenchmarkInjectLocalInTable(b *testing.B) {
	r := crossTableRig(b, Config{})
	syn := mkSYN4(xtOtherIP, xtVrfNH, 2, mssOpt(1460))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.dp.InjectLocalInTable(syn, 1)
		r.dp.RunPending()
	}
	if r.dp.TxPackets != uint64(b.N) {
		b.Fatalf("%d packets sent of %d", r.dp.TxPackets, b.N)
	}
}

// An IPv6 packet shorter than its 40-byte header is refused at injection,
// counted as a bad length: 20 bytes is enough for IPv4 only. Nothing reads
// an address past the end of what the sender gave.
func TestInjectLocalRefusesAShortIPv6Packet(t *testing.T) {
	r := crossTableRig(t, Config{})
	dp := r.dp
	whole := xtSYN6(xtOther6, lanV6)[:40]
	whole[4], whole[5], whole[6] = 0, 0, 59 // no payload, no next header
	for _, c := range []struct {
		name   string
		inject func(ip []byte) bool
	}{
		{"InjectLocal", func(ip []byte) bool { return dp.InjectLocal(ip) }},
		{"InjectLocalInTable", func(ip []byte) bool { return dp.InjectLocalInTable(ip, 1) }},
	} {
		for _, n := range []int{20, 39, 40} {
			ip := append(make([]byte, 0, n), whole[:n]...) // nothing behind it to read
			before := dp.Drops
			var took, panicked bool
			func() {
				defer func() { panicked = recover() != nil }()
				took = c.inject(ip)
			}()
			dp.RunPending()
			short := dp.Drops[ErrBadLength] - before[ErrBadLength]
			if panicked {
				t.Errorf("%s, %d bytes of IPv6: panicked reading past the packet", c.name, n)
				continue
			}
			if want := n >= 40; took != want || (short == 0) != want {
				t.Errorf("%s, %d bytes of IPv6: accepted %v with %d bad-length drops; want accepted %v", c.name, n, took, short, want)
			}
		}
	}
	if dp.Panics != 0 {
		t.Errorf("%d dataplane panics", dp.Panics)
	}
}
