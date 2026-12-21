package dataplane

// What ARP and ND learned on an interface is forgotten when the interface
// loses its link. The station that answers when the link returns may be
// another one (a replaced peer, a failover to a twin with its own MAC), and
// an entry that survived the outage kept sending to the old address for up to
// neighborTTL, with nothing on the wire to correct it.
//
// The rig has two interfaces. A (interface 0) goes down and comes back; B
// (interface 1) is the control and carries the traffic in.

import (
	"encoding/binary"
	"testing"
	"time"
)

var (
	ldMAC    = [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01} // both ports: the packet builders address it
	ldOldMAC = [6]byte{0x02, 0xaa, 0, 0, 0, 0x01}
	ldNewMAC = [6]byte{0x02, 0xbb, 0, 0, 0, 0x02}
	ldPinMAC = [6]byte{0x02, 0xcc, 0, 0, 0, 0x03}

	ldNetB  uint32 = 0x0a030000 // 10.3.0.0/24 on B
	ldAddrB uint32 = 0x0a030001
	ldHostB uint32 = 0x0a030063

	ldGw     uint32 = 0x0a020002 // on A: next hop of 1.0.0.0/16, learned
	ldPinned uint32 = 0x0a020032 // on A: next hop of 2.0.0.0/16, configured
	ldSilent uint32 = 0x0a020003 // on A: next hop of 3.0.0.0/16, never answers in time

	ldAddrB6  = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	ldHostB6  = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x63}
	ldGw6     = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	ldPinned6 = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x32}
	ldSilent6 = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3}
	ldSrc6    = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}
	ldFar6    = [3]IP6{{0x30, 0x01, 15: 7}, {0x30, 0x02, 15: 7}, {0x30, 0x03, 15: 7}} // via ldGw6, ldPinned6, ldSilent6
)

type ldRig struct {
	t   *testing.T
	dp  *Dataplane
	now time.Time
}

func newLdRig(t *testing.T) *ldRig {
	t.Helper()
	r := &ldRig{t: t, dp: NewForwarder(Config{Routes: -1, Outputs: 2}), now: time.Unix(1000, 0)}
	dp := r.dp
	dp.Clock = func() time.Time { return r.now }
	for id := range uint16(2) {
		dp.SetPortMAC(id, ldMAC)
	}
	dp.SetInterfaceAddr(0, soAddr)
	dp.AddConnectedV4(soNet, 24, 0)
	dp.SetInterfaceAddr(1, ldAddrB)
	dp.AddConnectedV4(ldNetB, 24, 1)
	dp.SetInterfaceAddr6(0, soAddr6)
	dp.AddConnected6(mask6(soAddr6, 64), 64, 0)
	dp.SetInterfaceAddr6(1, ldAddrB6)
	dp.AddConnected6(mask6(ldAddrB6, 64), 64, 1)

	dp.AddRouteV4(0x01000000, 16, ldGw, 0)
	dp.AddNeighborStatic(0, ldPinned, ldPinMAC)
	dp.AddRouteV4(0x02000000, 16, ldPinned, 0)
	dp.AddRouteV4(0x03000000, 16, ldSilent, 0)
	dp.AddRoute6(mask6(ldFar6[0], 16), 16, ldGw6, 0)
	dp.AddNeighbor6Static(0, ldPinned6, ldPinMAC)
	dp.AddRoute6(mask6(ldFar6[1], 16), 16, ldPinned6, 0)
	dp.AddRoute6(mask6(ldFar6[2], 16), 16, ldSilent6, 0)
	dp.ReconcileConnected(r.plan(false))
	return r
}

// plan is the engine's selection with A up or down. B is always up.
func (r *ldRig) plan(aDown bool) ConnectedPlan {
	return ConnectedPlan{
		Slots: map[ConnectedKey]ConnectedOwner{
			connected4(0, soNet, 24):    {0, !aDown},
			connected6(0, soAddr6, 64):  {0, !aDown},
			connected4(0, ldNetB, 24):   {1, true},
			connected6(0, ldAddrB6, 64): {1, true},
		},
		Down: map[uint16]bool{0: aDown},
	}
}

// send passes one frame through the graph as received on port and returns
// every frame transmitted while it ran.
func (r *ldRig) send(port uint16, pkt []byte) (tx [][]byte) {
	r.t.Helper()
	dp := r.dp
	id, ok := dp.Pool.Alloc()
	if !ok {
		r.t.Fatal("pool exhausted")
	}
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), port)
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { tx = append(tx, append([]byte(nil), b...)) }
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	dp.TxHook = nil
	return tx
}

// What one transmitted frame is.
const (
	ldData = "data"
	ldAsk  = "request" // an ARP request or a neighbor solicitation
)

func ldKind(b []byte) string {
	switch binary.BigEndian.Uint16(b[12:14]) {
	case etherTypeARP:
		return ldAsk
	case EtherTypeIPv6:
		if b[EthHeaderLen+6] == protoICMPv6 && b[EthHeaderLen+IPv6HeaderLen] == icmp6NeighSol {
			return ldAsk
		}
	}
	return ldData
}

// one requires exactly one transmitted frame of the given kind and returns it.
func (r *ldRig) one(tx [][]byte, kind, what string) []byte {
	r.t.Helper()
	if len(tx) != 1 || ldKind(tx[0]) != kind {
		kinds := make([]string, len(tx))
		for i, b := range tx {
			kinds[i] = ldKind(b)
		}
		r.t.Fatalf("%s: transmitted %v, want one %s (drops %v)", what, kinds, kind, r.dp.Drops)
	}
	return tx[0]
}

// The two families behind one set of steps.
type ldFamily struct {
	name                      string
	host, hostB               func() []byte                   // a packet for a host on A's and on B's subnet
	viaGw, viaPinned, viaSlow func() []byte                   // packets for the three routes through A
	answer                    func(n int, mac [6]byte) []byte // the n-th station answers: 0 host, 1 hostB, 2 gw, 3 silent
	state                     func(dp *Dataplane, n int) (Neighbor, bool)
	routeAdj                  func(dp *Dataplane, n int) uint32 // the adjacency of the n-th route through A (0 gw, 1 pinned, 2 silent)
	mplsAdj                   func(dp *Dataplane) uint32        // an MPLS sibling of the gw adjacency
	learned                   func(dp *Dataplane) int           // reachable entries on A
}

func ldFamilies() []ldFamily {
	pkt6 := func(dst IP6) func() []byte {
		return func() []byte { return mkV6(0, ldSrc6, dst, 17, make([]byte, 8), 64) }
	}
	pkt4 := func(dst uint32) func() []byte { return func() []byte { return mkVlanPacket(0, dst) } }
	ips4 := []uint32{soHost, ldHostB, ldGw, ldSilent}
	ips6 := []IP6{soHost6, ldHostB6, ldGw6, ldSilent6}
	ifOf := func(n int) uint16 { return map[bool]uint16{true: 1}[n == 1] }
	return []ldFamily{{
		name: "IPv4",
		host: pkt4(soHost), hostB: pkt4(ldHostB),
		viaGw: pkt4(0x01000007), viaPinned: pkt4(0x02000007), viaSlow: pkt4(0x03000007),
		answer: func(n int, mac [6]byte) []byte {
			return mkArp(0, arpOpReply, mac, ips4[n], []uint32{soAddr, ldAddrB}[ifOf(n)], ldMAC)
		},
		state: func(dp *Dataplane, n int) (Neighbor, bool) { return dp.LookupNeighbor(ifOf(n), ips4[n]) },
		routeAdj: func(dp *Dataplane, n int) uint32 {
			return dp.ifFib(0).Lookup(uint32(n+1)<<24 | 7)
		},
		mplsAdj: func(dp *Dataplane) uint32 { return dp.adjacencyForNexthopMpls(ldGw, 0) },
		learned: func(dp *Dataplane) (n int) {
			for _, nb := range dp.Neighbors() {
				if nb.IfID == 0 && nb.State == NeighborReachable {
					n++
				}
			}
			return n
		},
	}, {
		name: "IPv6",
		host: pkt6(soHost6), hostB: pkt6(ldHostB6),
		viaGw: pkt6(ldFar6[0]), viaPinned: pkt6(ldFar6[1]), viaSlow: pkt6(ldFar6[2]),
		answer: func(n int, mac [6]byte) []byte {
			return mkNA(0, ips6[n], mac, []IP6{soAddr6, ldAddrB6}[ifOf(n)])
		},
		state: func(dp *Dataplane, n int) (Neighbor, bool) { return dp.LookupNeighbor6(ifOf(n), ips6[n]) },
		routeAdj: func(dp *Dataplane, n int) uint32 {
			return dp.ifFib6(0).Lookup(&ldFar6[n])
		},
		mplsAdj: func(dp *Dataplane) uint32 { return dp.adjacency6ForNexthopMpls(ldGw6, 0) },
		learned: func(dp *Dataplane) (n int) {
			for _, nb := range dp.Neighbors6Debug() {
				if nb.IfID == 0 && nb.State == NeighborReachable {
					n++
				}
			}
			return n
		},
	}}
}

func TestLinkDownForgetsLearnedNeighbors(t *testing.T) {
	for _, f := range ldFamilies() {
		t.Run(f.name, func(t *testing.T) {
			r := newLdRig(t)
			dp := r.dp
			dst := func(b []byte) [6]byte { return [6]byte(b[0:6]) }

			// Learn a host on A (through the connected route), a next hop on
			// A (through a route that stays installed) and a host on B.
			r.one(r.send(1, f.host()), ldAsk, "first packet for the host on A")
			r.one(r.send(0, f.answer(0, ldOldMAC)), ldData, "its answer releases the packet")
			r.one(r.send(1, f.viaGw()), ldAsk, "first packet through the next hop on A")
			r.one(r.send(0, f.answer(2, ldOldMAC)), ldData, "its answer releases the packet")
			r.one(r.send(0, f.hostB()), ldAsk, "first packet for the host on B")
			r.one(r.send(1, f.answer(1, ldOldMAC)), ldData, "its answer releases the packet")
			mpls := f.mplsAdj(dp)
			if dp.Adj[mpls].L2Len == 0 || dp.Adj[f.routeAdj(dp, 0)].L2Len == 0 {
				t.Fatal("rig: the next hop's adjacencies are not resolved")
			}
			if got := dst(r.one(r.send(1, f.host()), ldData, "host on A, resolved")); got != ldOldMAC {
				t.Fatalf("rig: forwarded to %x", got)
			}
			// One packet waits for a next hop that has not answered.
			r.one(r.send(1, f.viaSlow()), ldAsk, "packet through the silent next hop")
			if len(dp.Adj[f.routeAdj(dp, 2)].pending) != 1 || dp.Drops[ErrArpPending] != 0 {
				t.Fatalf("rig: parked %d, dropped %d", len(dp.Adj[f.routeAdj(dp, 2)].pending), dp.Drops[ErrArpPending])
			}
			if f.learned(dp) != 2 {
				t.Fatalf("rig: %d learned neighbors on A, want 2", f.learned(dp))
			}

			dp.ReconcileConnected(r.plan(true)) // A loses its link

			if nb, ok := f.state(dp, 0); ok {
				t.Errorf("the host learned on A is still in the table: %+v", nb)
			}
			// The route through the next hop is still installed (the RIB
			// withdraws it after this), so its entry stays, unresolved.
			if nb, ok := f.state(dp, 2); !ok || nb.State != NeighborIncomplete || nb.MAC != ([6]byte{}) {
				t.Errorf("the next hop learned on A: present %v, %+v; want an incomplete entry with no address", ok, nb)
			}
			if f.learned(dp) != 0 || dp.learnedPerIf[0] != 0 {
				t.Errorf("A still lists %d reachable neighbors (learn budget in use %d)", f.learned(dp), dp.learnedPerIf[0])
			}
			if a := &dp.Adj[f.routeAdj(dp, 0)]; a.L2Len != 0 {
				t.Errorf("the route's adjacency still carries a rewrite to %x", a.L2[:6])
			}
			if a := &dp.Adj[mpls]; a.L2Len != 0 || !a.Mpls {
				t.Errorf("the MPLS adjacency of the same next hop still carries a rewrite (L2Len %d, mpls %v)", a.L2Len, a.Mpls)
			}
			if dp.Drops[ErrArpPending] != 1 || len(dp.Adj[f.routeAdj(dp, 2)].pending) != 0 {
				t.Errorf("the parked packet: %d counted as dropped, %d still parked; want 1 and 0",
					dp.Drops[ErrArpPending], len(dp.Adj[f.routeAdj(dp, 2)].pending))
			}
			if dp.Pool.NumFree() != dp.Pool.Cap() {
				t.Errorf("%d buffers are held after the link went down", dp.Pool.Cap()-dp.Pool.NumFree())
			}
			// The configured neighbor on A and the learned one on B stay.
			if nb, _ := dp.LookupNeighbor(0, ldPinned); f.name == "IPv4" && (nb.State != NeighborStatic || nb.MAC != ldPinMAC) {
				t.Errorf("the configured neighbor on A: %+v", nb)
			}
			if nb, _ := dp.LookupNeighbor6(0, ldPinned6); f.name == "IPv6" && (nb.State != NeighborStatic || nb.MAC != ldPinMAC) {
				t.Errorf("the configured neighbor on A: %+v", nb)
			}
			if got := dst(r.one(r.send(1, f.viaPinned()), ldData, "through the configured neighbor on A")); got != ldPinMAC {
				t.Errorf("through the configured neighbor: sent to %x", got)
			}
			if nb, ok := f.state(dp, 1); !ok || nb.State != NeighborReachable || nb.MAC != ldOldMAC {
				t.Errorf("the neighbor learned on B: present %v, %+v", ok, nb)
			}
			if got := dst(r.one(r.send(0, f.hostB()), ldData, "host on B")); got != ldOldMAC {
				t.Errorf("host on B: sent to %x", got)
			}
			// The silent next hop answers late: nothing is waiting for it.
			if tx := r.send(0, f.answer(3, ldOldMAC)); len(tx) != 0 {
				t.Errorf("a late answer released %d packets parked before the link went down", len(tx))
			}

			r.now = r.now.Add(5 * time.Second)
			dp.ReconcileConnected(r.plan(false)) // the link returns

			// Whoever is there now is asked: nothing goes to the old address.
			ask := r.one(r.send(1, f.host()), ldAsk, "host on A after the link returned")
			if f.name == "IPv4" && binary.BigEndian.Uint32(ask[EthHeaderLen+24:]) != soHost {
				t.Errorf("the request is for %x", ask[EthHeaderLen+24:EthHeaderLen+28])
			}
			if got := dst(r.one(r.send(0, f.answer(0, ldNewMAC)), ldData, "the new station answers")); got != ldNewMAC {
				t.Errorf("host on A: sent to %x, want the station that answered %x", got, ldNewMAC)
			}
			r.one(r.send(1, f.viaGw()), ldAsk, "through the next hop on A after the link returned")
			if got := dst(r.one(r.send(0, f.answer(2, ldNewMAC)), ldData, "the new next hop answers")); got != ldNewMAC {
				t.Errorf("through the next hop on A: sent to %x, want %x", got, ldNewMAC)
			}
			if a := &dp.Adj[mpls]; a.L2Len == 0 || [6]byte(a.L2[:6]) != ldNewMAC {
				t.Errorf("the MPLS adjacency did not resolve to the new next hop")
			}
		})
	}
}

// A plan that keeps an interface down forgets nothing more: only the change
// to down does. (The engine re-sends the plan for every other change, and a
// station may be learned while the up hold time runs.)
func TestLinkStillDownKeepsWhatItLearns(t *testing.T) {
	r := newLdRig(t)
	dp := r.dp
	dp.ReconcileConnected(r.plan(true))
	dp.neighborUpdate(0, soHost, ldNewMAC, NeighborReachable, r.now.Add(neighborTTL))
	again := r.plan(true)
	delete(again.Slots, connected4(0, ldNetB, 24)) // another plan, A still down
	dp.ReconcileConnected(again)
	if nb, ok := dp.LookupNeighbor(0, soHost); !ok || nb.MAC != ldNewMAC {
		t.Fatalf("a neighbor learned while the link was down was dropped by a plan that changed nothing for it: %v %+v", ok, nb)
	}
}

// A plan that changes nothing for an interface that is up forgets nothing,
// however the plan spells "up" (absent from Down, or false in it).
func TestLinkUpKeepsItsNeighbors(t *testing.T) {
	r := newLdRig(t)
	dp := r.dp
	dp.neighborUpdate(0, soHost, ldOldMAC, NeighborReachable, r.now.Add(neighborTTL))
	for _, down := range []map[uint16]bool{{0: false, 1: true}, {1: true}, {0: false}, nil} {
		p := r.plan(false)
		p.Down = down
		dp.ReconcileConnected(p)
		if nb, ok := dp.LookupNeighbor(0, soHost); !ok || nb.MAC != ldOldMAC {
			t.Fatalf("plan with Down %v dropped a neighbor of an interface that is up: %v %+v", down, ok, nb)
		}
	}
}

// A neighbor imported from the kernel belongs to the kernel: it stays until
// netlink withdraws it.
func TestLinkDownKeepsKernelNeighbors(t *testing.T) {
	r := newLdRig(t)
	dp := r.dp
	dp.AddNeighborLCP(0, ldGw, ldOldMAC)
	dp.AddNeighbor6LCP(0, ldGw6, ldOldMAC)
	dp.ReconcileConnected(r.plan(true))
	nb4, _ := dp.LookupNeighbor(0, ldGw)
	nb6, _ := dp.LookupNeighbor6(0, ldGw6)
	if nb4.State != NeighborLCP || nb4.MAC != ldOldMAC || nb6.State != NeighborLCP || nb6.MAC != ldOldMAC {
		t.Fatalf("kernel neighbors after the link went down: %+v, %+v", nb4, nb6)
	}
	if dp.Adj[dp.ifFib(0).Lookup(0x01000007)].L2Len == 0 {
		t.Fatal("the route through a kernel neighbor lost its rewrite")
	}
}

// Many outages, each with a host and a next hop learned in both families:
// the adjacency pool, the neighbor tables, the learn budget and the buffer
// pool end where they began.
func TestLinkFlapAccounting(t *testing.T) {
	r := newLdRig(t)
	dp := r.dp
	fams := ldFamilies()
	round := func() {
		for _, f := range fams {
			r.send(1, f.host())
			r.send(0, f.answer(0, ldOldMAC))
			r.send(1, f.viaGw())
			r.send(0, f.answer(2, ldOldMAC))
			r.send(1, f.viaSlow()) // parked across the outage
		}
		r.now = r.now.Add(2 * time.Second)
		dp.ReconcileConnected(r.plan(true))
		dp.ReconcileConnected(r.plan(false))
	}
	round()
	used, _ := dp.AdjInUse()
	pool, n4, n6 := len(dp.Adj), len(dp.neighbors), len(dp.neighbors6)
	for i := 0; i < 1000; i++ {
		round()
	}
	if u, _ := dp.AdjInUse(); u != used || len(dp.Adj) != pool {
		t.Errorf("adjacencies in use %d -> %d, pool %d -> %d", used, u, pool, len(dp.Adj))
	}
	if len(dp.neighbors) != n4 || len(dp.neighbors6) != n6 {
		t.Errorf("neighbor entries %d/%d -> %d/%d", n4, n6, len(dp.neighbors), len(dp.neighbors6))
	}
	if len(dp.learnedPerIf) != 0 {
		t.Errorf("learn budget in use after the last outage: %v", dp.learnedPerIf)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Errorf("%d buffers leaked", dp.Pool.Cap()-dp.Pool.NumFree())
	}
	if want := uint64(1001 * len(fams)); dp.Drops[ErrArpPending] != want {
		t.Errorf("%d parked packets counted as dropped, want %d (one per family and outage)", dp.Drops[ErrArpPending], want)
	}
}

// A loss the worker was never shown as Down is cleaned up after all: the plan
// it is given has the interface up, as before, with a loss stamp greater than
// the one it last applied. The same stamp again is no new loss, and an older
// one, or none, is not one either. A fresh worker that is given a stamp it
// never applied forgets what little it has, once.
func TestLinkLossStampForgets(t *testing.T) {
	r := newLdRig(t)
	dp := r.dp
	learn := func(mac [6]byte) {
		t.Helper()
		dp.neighborUpdate(0, soHost, mac, NeighborReachable, r.now.Add(neighborTTL))
		dp.neighborUpdate(1, ldHostB, mac, NeighborReachable, r.now.Add(neighborTTL))
	}
	stamped := func(down bool, rev map[uint16]uint64) ConnectedPlan {
		p := r.plan(down)
		p.LossRev = rev
		return p
	}
	has := func(ifID uint16, ip uint32, mac [6]byte) bool {
		nb, ok := dp.LookupNeighbor(ifID, ip)
		return ok && nb.State == NeighborReachable && nb.MAC == mac
	}

	learn(ldOldMAC)
	dp.ReconcileConnected(stamped(false, map[uint16]uint64{0: 7})) // lost and back, unseen
	if _, ok := dp.LookupNeighbor(0, soHost); ok {
		t.Fatal("A was lost and back in one plan: its learned neighbor is still in the table")
	}
	if !has(1, ldHostB, ldOldMAC) {
		t.Fatal("B was not lost, and forgot its neighbor")
	}

	learn(ldNewMAC)
	for _, rev := range []map[uint16]uint64{{0: 7}, {0: 3}, nil, {0: 7, 1: 0}} {
		dp.ReconcileConnected(stamped(false, rev))
		if !has(0, soHost, ldNewMAC) {
			t.Fatalf("a plan with stamps %v forgot a neighbor learned after the loss it last applied (7)", rev)
		}
	}
	dp.ReconcileConnected(stamped(true, map[uint16]uint64{0: 7})) // shown Down now: the edge forgets as ever
	learn(ldNewMAC)
	dp.ReconcileConnected(stamped(false, map[uint16]uint64{0: 7}))
	if !has(0, soHost, ldNewMAC) {
		t.Fatal("the recovery from a loss already cleaned up after forgot again")
	}
	dp.ReconcileConnected(stamped(false, map[uint16]uint64{0: 8, 1: 8})) // another loss of each
	if _, ok := dp.LookupNeighbor(0, soHost); ok {
		t.Fatal("a second unseen loss of A: its neighbor is still in the table")
	}
	if _, ok := dp.LookupNeighbor(1, ldHostB); ok {
		t.Fatal("an unseen loss of B: its neighbor is still in the table")
	}
}

// An event a peer learned before a loss this replica has cleaned up after is
// refused, a refresh too, while the link is down and once it is back: the
// route through the next hop stays unresolved. What the replica learns after
// the loss is published with the stamp it applied, and a peer's event with
// that stamp is taken. Another interface's events are not touched, nor a
// neighbor imported from the kernel.
func TestStaleNeighborEventAfterALoss(t *testing.T) {
	r := newLdRig(t)
	dp := r.dp
	var published []NeighborEvent
	dp.NeighborPublish = func(ev NeighborEvent) { published = append(published, ev) }
	r.one(r.send(1, ldFamilies()[0].viaGw()), ldAsk, "first packet through the next hop on A")
	r.one(r.send(0, ldFamilies()[0].answer(2, ldOldMAC)), ldData, "its answer releases the packet")
	if len(published) != 1 || published[0].LossRev != 0 {
		t.Fatalf("rig: published %+v", published)
	}
	stale := published[0]
	refresh := stale
	refresh.RefreshOnly = true
	gw := func() Neighbor { nb, _ := dp.LookupNeighbor(0, ldGw); return nb }
	plan := func(down bool) ConnectedPlan {
		p := r.plan(down)
		p.LossRev = map[uint16]uint64{0: 3}
		return p
	}

	dp.ReconcileConnected(plan(true))
	for _, phase := range []bool{true, false} {
		dp.ReconcileConnected(plan(phase))
		for _, ev := range []NeighborEvent{stale, refresh} {
			dp.ApplyNeighborEvent(ev)
			if nb := gw(); nb.State != NeighborIncomplete {
				t.Fatalf("down %v: an event (refresh %v) learned before the loss made the next hop %+v", phase, ev.RefreshOnly, nb)
			}
		}
	}
	other := NeighborEvent{IfID: 1, IP4: ldHostB, MAC: ldOldMAC, State: NeighborReachable, Expires: r.now.Add(neighborTTL)}
	dp.ApplyNeighborEvent(other) // B was never lost
	if nb, _ := dp.LookupNeighbor(1, ldHostB); nb.MAC != ldOldMAC {
		t.Fatalf("an event of another interface was refused: %+v", nb)
	}
	dp.AddNeighborLCP(0, ldSilent, ldOldMAC)
	if nb, _ := dp.LookupNeighbor(0, ldSilent); nb.State != NeighborLCP {
		t.Fatalf("a kernel neighbor after the loss: %+v", nb)
	}

	published = nil
	r.one(r.send(1, ldFamilies()[0].viaGw()), ldAsk, "through the next hop after the loss")
	r.one(r.send(0, ldFamilies()[0].answer(2, ldNewMAC)), ldData, "the new next hop answers")
	if len(published) != 1 || published[0].LossRev != 3 {
		t.Fatalf("learned after the loss, published %+v; want the stamp applied (3)", published)
	}
	fresh := published[0]
	fresh.MAC = ldPinMAC
	dp.ApplyNeighborEvent(fresh)
	if nb := gw(); nb.State != NeighborReachable || nb.MAC != ldPinMAC {
		t.Fatalf("a peer's event learned after the loss was refused: %+v", nb)
	}
}
