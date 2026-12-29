package engine

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"io"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/hoststack"
	"github.com/atoonk/teraplane/internal/runner"
)

// A packet of the host stack that only the forwarding graph can send (to a
// neighbor on an irb unit, through a tunnel, by a port with no netdev) is
// looked up again by the graph. For a BGP neighbor that lookup is in the
// neighbor's table, whatever address the session is sourced from; for
// everything else it is in the table of the packet's source address.

var (
	hstGwMAC   = [6]byte{0x02, 0xbb, 0, 0, 0, 0x01}
	hstPeerMAC = [6]byte{0x02, 0xaa, 0, 0, 0, 0x05}
)

// hstSYN is a bare TCP packet to port 179.
func hstSYN(src, dst [4]byte, sport uint16) []byte {
	p := []byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		byte(sport >> 8), byte(sport), 0, 179, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0}
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	return p
}

func hstEngine(r *runner.Runner, peers map[string]string) (*Engine, *hostEgressState) {
	e := &Engine{}
	e.run.Store(r)
	if peers != nil {
		m := map[netip.Addr]string{}
		for ip, table := range peers {
			m[netip.MustParseAddr(ip)] = table
		}
		e.peerTable.Store(&m)
	}
	return e, &hostEgressState{cache: map[egressKey]egressL2{}, warned: map[egressKey]bool{}}
}

// hstPort sends one packet and reports the port it left by, or -1.
func hstPort(e *Engine, st *hostEgressState, tx chan uint16, pkt []byte) int {
	for len(tx) > 0 {
		<-tx
	}
	e.sendHostPkt(hostPkt{ip: pkt}, st)
	select {
	case port := <-tx:
		return int(port)
	case <-time.After(time.Second):
		return -1
	}
}

// Two speakers bring a session up through the dataplane, and one of them
// receives the other's route. The router's speaker is the host stack of a
// forwarder; its neighbor sits behind an irb unit.
//
// In the cross-table layouts the irb unit and the neighbor are in one table
// and the session is sourced from the address of a routed port in the other,
// with a next-table leak for the way back: every packet the router sends to
// the neighbor has a source address of one table and must be looked up in
// the other, where main's default route (or nothing) would take it instead.
// Each layout runs with the router opening the connection (its SYN is the
// first packet that needs the neighbor's table) and with the neighbor
// opening it (its SYN-ACK is).
func TestHostStackBGPSessionToANeighborOfAnotherTable(t *testing.T) {
	type layout struct {
		name         string
		member, wan  uint16 // ports: the bridge domain's member, the routed port
		tag          wire.VLAN
		localAddress string
		irbFib       dataplane.FibID // the irb unit's and the neighbor's table
		wanFib       dataplane.FibID // the routed port's
		peerTable    string          // what the configuration says of the neighbor
	}
	layouts := []layout{
		{"neighbor in blue, local-address of main, untagged member on the first port", 0, 1, 0, "192.0.2.1", 1, 0, "blue"},
		{"neighbor in blue, local-address of main, untagged member on the second port", 1, 0, 0, "192.0.2.1", 1, 0, "blue"},
		{"neighbor in blue, local-address of main, VLAN member on the first port", 0, 1, 100, "192.0.2.1", 1, 0, "blue"},
		{"neighbor in blue, local-address of main, VLAN member on the second port", 1, 0, 100, "192.0.2.1", 1, 0, "blue"},
		{"neighbor in main by name, local-address of blue", 1, 0, 0, "192.0.2.1", 0, 1, "main"},
		{"neighbor in main for want of a table, local-address of blue", 0, 1, 100, "192.0.2.1", 0, 1, ""},
		{"local address in the neighbor's table, untagged member", 1, 0, 0, "10.0.0.1", 1, 0, "blue"},
		{"local address in the neighbor's table, VLAN member", 0, 1, 100, "10.0.0.1", 1, 0, "blue"},
	}
	for _, c := range layouts {
		for _, routerOpens := range []bool{true, false} {
			name := c.name + ", the neighbor connects"
			if routerOpens {
				name = c.name + ", the router connects"
			}
			t.Run(name, func(t *testing.T) {
				const peerIP = "10.0.0.5"
				dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
				dp.SetInterfaceL2Bridge(dp.AddInterface(c.member, c.tag), 1)
				wan := dp.AddInterface(c.wan, 0)
				dp.SetPortMAC(c.wan, [6]byte{0x02, 0x0d, 0x57, 0, 0, 0x02})
				dp.BindInterfaceV4Fib(wan, c.wanFib)
				dp.SetInterfaceAddr(wan, 0xc0000201) // 192.0.2.1/24
				dp.AddConnectedV4(0xc0000200, 24, wan)
				dp.AddNeighborStatic(wan, 0xc0000202, [6]byte{0x02, 0x44, 0, 0, 0, 0x09})
				dp.AddRouteV4(0, 0, 0xc0000202, wan) // its table's default: where a wrong lookup sends the packet
				bvi := dp.AddBVI(1, hstGwMAC)
				dp.BindInterfaceV4Fib(bvi, c.irbFib)
				dp.SetInterfaceAddr(bvi, 0x0a000001) // 10.0.0.1/24
				dp.AddConnectedV4(0x0a000000, 24, bvi)
				dp.AddNeighborStatic(bvi, 0x0a000005, hstPeerMAC)
				dp.AddRouteV4NextTable(c.irbFib, c.wanFib, 0xc0000201, 32) // the way back to the local-address

				type sent struct{ ip []byte }
				fromRouter, fromPeer := make(chan sent, 512), make(chan sent, 512)
				newStack := func(out chan sent, addrs ...string) *hoststack.Stack {
					var nets []netip.Prefix
					for _, a := range addrs {
						nets = append(nets, netip.MustParsePrefix(a+"/24"))
					}
					s, err := hoststack.New(nets, 1500, false, func(ip []byte, _ hoststack.GSOInfo) {
						select {
						case out <- sent{append([]byte(nil), ip...)}:
						default:
						}
					})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(s.Close)
					return s
				}
				routerStack := newStack(fromRouter, "192.0.2.1", "10.0.0.1")
				peerStack := newStack(fromPeer, peerIP)
				dp.SetLocalStack(routerStack)

				// What the dataplane transmits is the wire to the neighbor: only a
				// frame for the neighbor, from the gateway, by the member port and
				// with the member's tag, is delivered.
				var wrong, syns, synAcks atomic.Int32
				var firstWrong atomic.Pointer[string]
				dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, f []byte) {
					l3 := 14
					ok := m.OutputIf == c.member && [6]byte(f[:6]) == hstPeerMAC && [6]byte(f[6:12]) == hstGwMAC
					if c.tag != 0 {
						l3 = 18
						ok = ok && f[12] == 0x81 && f[13] == 0 && wire.VLAN(f[14])<<8|wire.VLAN(f[15]) == c.tag
					} else {
						ok = ok && f[12] == 0x08 && f[13] == 0
					}
					if !ok {
						if wrong.Add(1) == 1 {
							s := fmt.Sprintf("port %d, to %x", m.OutputIf, f[:6])
							firstWrong.Store(&s)
						}
						return
					}
					if ip := f[l3:]; len(ip) >= 40 && ip[9] == 6 {
						switch tcp := ip[int(ip[0]&0x0f)*4:]; tcp[13] & 0x12 {
						case 0x02:
							syns.Add(1)
						case 0x12:
							synAcks.Add(1)
						}
					}
					peerStack.InjectInbound(f[l3:])
				}
				r, stop := runner.NewTestRunner(dp)
				defer stop()
				r.FibIDs = map[string]dataplane.FibID{"main": 0, "blue": 1}
				e, st := hstEngine(r, map[string]string{peerIP: c.peerTable})

				learned := make(chan struct{}, 1)
				log := slog.New(slog.NewTextHandler(io.Discard, nil))
				permit := []config.BGPFilterRule{{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"}}
				speaker := func(s *hoststack.Stack, local, peer string, as, peerAS uint32, onBest func([]bgp.Route)) *bgp.Manager {
					m, err := bgp.Start(&config.BGPConfig{
						LocalAS: as, RouterID: netip.MustParseAddr(local),
						Filters: map[string]*config.BGPFilter{"any": {Rules: permit}},
						Neighbors: map[netip.Addr]*config.BGPNeighbor{netip.MustParseAddr(peer): {
							LocalAddress: netip.MustParseAddr(local), PeerAS: peerAS,
							Import: []string{"any"}, Export: []string{"any"}}},
					}, []netip.Prefix{netip.MustParsePrefix(local + "/24")}, s, log, onBest)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(m.Stop)
					return m
				}
				startRouter := func() *bgp.Manager {
					return speaker(routerStack, c.localAddress, peerIP, 65001, 65002, func([]bgp.Route) {})
				}
				startPeer := func() {
					speaker(peerStack, peerIP, c.localAddress, 65002, 65001, func(rs []bgp.Route) {
						for _, rt := range rs {
							if rt.Prefix.String() == "10.99.0.0/24" {
								select {
								case learned <- struct{}{}:
								default:
								}
							}
						}
					})
				}
				// Every speaker of a process dials through the stack of the one
				// started last (each listens on its own): the last started is
				// the only one whose connection attempts can arrive.
				var router *bgp.Manager
				if routerOpens {
					startPeer()
					router = startRouter()
				} else {
					router = startRouter()
					startPeer()
				}
				if err := router.Announce(netip.MustParsePrefix("10.99.0.0/24"), netip.IPv4Unspecified()); err != nil {
					t.Fatal(err)
				}

				deadline := time.After(25 * time.Second)
				var out, in int
				for {
					select {
					case p := <-fromRouter: // the engine's own egress, as its pump runs it
						out++
						e.sendHostPkt(hostPkt{ip: p.ip}, st)
					case p := <-fromPeer: // the neighbor's frame arrives on the member port
						in++
						frame := make([]byte, 0, 18+len(p.ip))
						frame = append(frame, hstGwMAC[:]...)
						frame = append(frame, hstPeerMAC[:]...)
						if c.tag != 0 {
							frame = append(frame, 0x81, 0, byte(c.tag>>8), byte(c.tag))
						}
						frame = append(frame, 0x08, 0)
						frame = append(frame, p.ip...)
						r.Exec(func(dp *dataplane.Dataplane) {
							id, ok := dp.Pool.Alloc()
							if !ok {
								return
							}
							copy(dp.Pool.Data(id)[dataplane.Headroom:], frame)
							dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(frame)), c.member)
							f := dp.GetFrame()
							f.Buffers[0], f.N = id, 1
							dp.SendFrame(dp.EthernetInput, f)
						})
					case <-learned:
						if n := wrong.Load(); n != 0 {
							t.Errorf("the session came up, but %d frames left another way (the first: %s)", n, *firstWrong.Load())
						}
						if routerOpens && (syns.Load() == 0 || synAcks.Load() != 0) {
							t.Errorf("the router sent %d SYNs and %d SYN-ACKs: the session is not the one it opened", syns.Load(), synAcks.Load())
						}
						if !routerOpens && (synAcks.Load() == 0 || syns.Load() != 0) {
							t.Errorf("the router sent %d SYN-ACKs and %d SYNs: the session is not the one the neighbor opened", synAcks.Load(), syns.Load())
						}
						var panics uint64
						r.Exec(func(dp *dataplane.Dataplane) { panics = dp.Panics })
						if panics != 0 {
							t.Errorf("%d dataplane panics", panics)
						}
						return
					case <-deadline:
						first := "none"
						if s := firstWrong.Load(); s != nil {
							first = *s
						}
						t.Fatalf("the neighbor never learned the route: the router sent %d packets, %d of them not to the neighbor "+
							"(the first: %s); the neighbor sent %d", out, wrong.Load(), first, in)
					}
				}
			})
		}
	}
}

// hstThreePorts is a forwarder with three routed ports that have no netdev
// (everything the host stack sends by them is injected): port 0 in main with
// the address sessions are sourced from, port 1 in table blue (FibID 1) and
// port 2 in main, each with a next hop.
func hstThreePorts(t *testing.T) (*runner.Runner, chan uint16) {
	t.Helper()
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 3})
	for i := uint16(0); i < 3; i++ {
		dp.SetPortMAC(i, [6]byte{2, 1, 1, 1, 1, byte(i)})
		dp.BindInterfaceV4Fib(i, 0)
	}
	dp.BindInterfaceV4Fib(1, 1)
	dp.SetInterfaceAddr(0, 0xc0000201) // 192.0.2.1
	dp.SetInterfaceAddr(1, 0x0a000101) // 10.0.1.1
	dp.SetInterfaceAddr(2, 0x0a000201) // 10.0.2.1
	dp.AddNeighborStatic(1, 0x0a000102, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddNeighborStatic(2, 0x0a000202, [6]byte{2, 2, 2, 2, 2, 2})
	tx := make(chan uint16, 16)
	dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, _ []byte) {
		select {
		case tx <- m.OutputIf:
		default:
		}
	}
	r, stop := runner.NewTestRunner(dp)
	t.Cleanup(stop)
	r.SetTestGraphOnlyPorts(1, 2)
	r.IfIDs = map[config.LogicalIf]uint16{{Device: "port0"}: 0, {Device: "port1"}: 1, {Device: "port2"}: 2}
	r.FibIDs = map[string]dataplane.FibID{"main": 0, "blue": 1}
	return r, tx
}

// The pump remembers that a neighbor is reached through the graph, and
// nothing about where: an interface that moves to another table afterwards
// takes the neighbor's packets with it or not as the tables now say, with
// the remembered answer and with a fresh one alike.
func TestHostStackPeerFollowsItsTableAcrossARebind(t *testing.T) {
	src, peer := [4]byte{192, 0, 2, 1}, [4]byte{10, 0, 0, 5}

	// The neighbor is in blue, by port 1. Port 1 then leaves blue for a
	// third table and port 2 joins blue with the route: the neighbor is by
	// port 2.
	r, tx := hstThreePorts(t)
	r.Exec(func(dp *dataplane.Dataplane) { dp.AddRouteV4(0x0a000005, 32, 0x0a000102, 1) })
	e, st := hstEngine(r, map[string]string{"10.0.0.5": "blue"})
	if got := hstPort(e, st, tx, hstSYN(src, peer, 40001)); got != 1 {
		t.Fatalf("before the rebind the packet left port %d, want 1", got)
	}
	r.Rebind("port1", 0, "red", []netip.Prefix{netip.MustParsePrefix("10.0.1.1/24")})
	r.Rebind("port2", 0, "blue", []netip.Prefix{netip.MustParsePrefix("10.0.2.1/24")})
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.AddNeighborStatic(1, 0x0a000102, [6]byte{2, 2, 2, 2, 2, 1})
		dp.AddNeighborStatic(2, 0x0a000202, [6]byte{2, 2, 2, 2, 2, 2})
		dp.AddRouteV4(0, 0, 0x0a000102, 1)           // red's default, by port 1
		dp.AddRouteV4(0x0a000005, 32, 0x0a000202, 2) // blue's route to the neighbor, now by port 2
	})
	got := hstPort(e, st, tx, hstSYN(src, peer, 40002))
	clear(st.cache)
	fresh := hstPort(e, st, tx, hstSYN(src, peer, 40003))
	if got != 2 || fresh != 2 {
		t.Errorf("after the rebind the packet left port %d, and %d once resolved again; want 2 both times", got, fresh)
	}

	// The neighbor is in main, by port 1. Port 1 then moves to blue and
	// main's route to the neighbor is by port 2.
	r, tx = hstThreePorts(t)
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.BindInterfaceV4Fib(1, 0)
		dp.AddNeighborStatic(1, 0x0a000102, [6]byte{2, 2, 2, 2, 2, 1})
		dp.AddRouteV4(0x0a000005, 32, 0x0a000102, 1)
	})
	e, st = hstEngine(r, map[string]string{"10.0.0.5": ""})
	if got := hstPort(e, st, tx, hstSYN(src, peer, 40001)); got != 1 {
		t.Fatalf("neighbor in main: before the rebind the packet left port %d, want 1", got)
	}
	r.Exec(func(dp *dataplane.Dataplane) { dp.AddRouteV4(0x0a000005, 32, 0x0a000202, 2) })
	r.Rebind("port1", 0, "blue", []netip.Prefix{netip.MustParsePrefix("10.0.1.1/24")})
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.AddNeighborStatic(1, 0x0a000102, [6]byte{2, 2, 2, 2, 2, 1})
		dp.AddRouteV4(0, 0, 0x0a000102, 1) // blue's default, by port 1
	})
	got = hstPort(e, st, tx, hstSYN(src, peer, 40002))
	clear(st.cache)
	fresh = hstPort(e, st, tx, hstSYN(src, peer, 40003))
	if got != 2 || fresh != 2 {
		t.Errorf("neighbor in main: after the rebind the packet left port %d, and %d once resolved again; want 2 both times", got, fresh)
	}
	var panics uint64
	r.Exec(func(dp *dataplane.Dataplane) { panics = dp.Panics })
	if panics != 0 {
		t.Errorf("%d dataplane panics", panics)
	}
}

// A runner that replaces another numbers its interfaces and its tables
// afresh. What the pump remembered of the old one names neither, so the
// neighbor's packets leave the right port of the new one at once.
func TestHostStackPeerSurvivesAReplacedRunner(t *testing.T) {
	e, st := hstEngine(nil, map[string]string{"10.0.0.5": "blue"})
	tx := make(chan uint16, 16)
	var last *runner.Runner
	start := func(first bool) func() {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
		blue := dataplane.FibID(1)
		fibs := map[string]dataplane.FibID{"main": 0, "blue": 1}
		member := uint16(0)
		if first {
			// More interfaces and one more table than the second runner
			// has: the irb unit and the table have higher numbers here.
			dp.AddInterface(0, 123)
			dp.AddInterface(0, 124)
			blue, fibs = 2, map[string]dataplane.FibID{"main": 0, "red": 1, "blue": 2}
			dp.V4FibIndex(1)
			member = 1
		}
		dp.SetInterfaceL2Bridge(dp.AddInterface(member, 0), 1)
		wan := dp.AddInterface(1-member, 0)
		dp.SetPortMAC(1-member, [6]byte{2, 1, 1, 1, 1, 1})
		dp.BindInterfaceV4Fib(wan, 0)
		dp.SetInterfaceAddr(wan, 0xc0000201)
		dp.AddConnectedV4(0xc0000200, 24, wan)
		dp.AddNeighborStatic(wan, 0xc0000202, [6]byte{2, 4, 4, 4, 4, 4})
		dp.AddRouteV4(0, 0, 0xc0000202, wan)
		bvi := dp.AddBVI(1, hstGwMAC)
		dp.BindInterfaceV4Fib(bvi, blue)
		dp.SetInterfaceAddr(bvi, 0x0a000001)
		dp.AddConnectedV4(0x0a000000, 24, bvi)
		dp.AddNeighborStatic(bvi, 0x0a000005, hstPeerMAC)
		dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, f []byte) {
			port := m.OutputIf
			if [6]byte(f[:6]) != hstPeerMAC {
				port += 100 // not to the neighbor
			}
			select {
			case tx <- port:
			default:
			}
		}
		r, stop := runner.NewTestRunner(dp)
		r.FibIDs = fibs
		e.run.Store(r)
		last = r
		return stop
	}
	src, peer := [4]byte{192, 0, 2, 1}, [4]byte{10, 0, 0, 5}
	stop := start(true)
	if got := hstPort(e, st, tx, hstSYN(src, peer, 40001)); got != 1 {
		stop()
		t.Fatalf("on the first runner the packet left port %d, want 1 (the member), to the neighbor", got)
	}
	stop()
	stop = start(false)
	defer stop()
	got := hstPort(e, st, tx, hstSYN(src, peer, 40002))
	clear(st.cache)
	fresh := hstPort(e, st, tx, hstSYN(src, peer, 40003))
	var panics uint64
	last.Exec(func(dp *dataplane.Dataplane) { panics = dp.Panics })
	if got != 0 || fresh != 0 || panics != 0 {
		t.Errorf("on the replacing runner the packet left port %d, and %d once resolved again, with %d panics; want port 0 (the member) both times",
			got, fresh, panics)
	}
}

// Only the packets of a BGP session are given a table. A reply of another
// service from an address of a VRF leaves by that VRF as it always has, to a
// client the configuration says nothing about and to one that is also a BGP
// neighbor of another table: main, where the first is resolved for want of
// anything better and the second because it is a neighbor there, has another
// route to it.
func TestHostStackReplyOfAnotherServiceKeepsItsSourceTable(t *testing.T) {
	r, tx := hstThreePorts(t)
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.AddRouteV4(0x0a000005, 32, 0x0a000102, 1) // blue: the client, by port 1
		dp.AddRouteV4(0, 0, 0x0a000202, 2)           // main: a default, by port 2
	})
	fromBlue, client := [4]byte{10, 0, 1, 1}, [4]byte{10, 0, 0, 5}
	reply := hstSYN(fromBlue, client, 80)
	reply[22], reply[23], reply[33] = 0xab, 0x01, 0x12 // port 80 -> 43777, SYN|ACK
	bgpOut, bgpIn := hstSYN(fromBlue, client, 43777), hstSYN(fromBlue, client, 179)
	bgpIn[22], bgpIn[23], bgpIn[33] = 0xab, 0x01, 0x12 // port 179 -> 43777, SYN|ACK

	for _, c := range []struct {
		name  string
		peers map[string]string
		pkt   []byte
		want  int
	}{
		{"no neighbors configured: another service's reply", nil, reply, 1},
		{"another address is a neighbor: another service's reply", map[string]string{"10.0.0.9": "main"}, reply, 1},
		{"the client is a neighbor of main: another service's reply", map[string]string{"10.0.0.5": ""}, reply, 1},
		{"the client is a neighbor of main by name: another service's reply", map[string]string{"10.0.0.5": "main"}, reply, 1},
		{"a neighbor of main: the session's SYN", map[string]string{"10.0.0.5": ""}, bgpOut, 2},
		{"a neighbor of main: the session's SYN-ACK", map[string]string{"10.0.0.5": ""}, bgpIn, 2},
		{"a neighbor of main by name: the session's SYN", map[string]string{"10.0.0.5": "main"}, bgpOut, 2},
		{"a neighbor of main by name: the session's SYN-ACK", map[string]string{"10.0.0.5": "main"}, bgpIn, 2},
		{"a neighbor of blue: the session's SYN", map[string]string{"10.0.0.5": "blue"}, bgpOut, 1},
		{"a neighbor of blue: another service's reply", map[string]string{"10.0.0.5": "blue"}, reply, 1},
		{"not a neighbor: a packet to port 179", nil, bgpOut, 1},
	} {
		e, st := hstEngine(r, c.peers)
		if got := hstPort(e, st, tx, c.pkt); got != c.want {
			t.Errorf("%s, from blue's address, left port %d, want %d (1 is blue's, 2 is main's)", c.name, got, c.want)
		}
	}
}

// What counts as a packet of a BGP session: TCP to or from port 179, with
// the ports found past IPv4 options and IPv6 extension headers, and never in
// a fragment that does not carry them.
func TestIsBGPPacket(t *testing.T) {
	v4 := func(ihlWords int, proto byte, frag uint16, sport, dport uint16) []byte {
		p := make([]byte, ihlWords*4+20)
		p[0], p[9] = 0x40|byte(ihlWords), proto
		p[6], p[7] = byte(frag>>8), byte(frag)
		l4 := p[ihlWords*4:]
		l4[0], l4[1], l4[2], l4[3] = byte(sport>>8), byte(sport), byte(dport>>8), byte(dport)
		return p
	}
	v6 := func(sport, dport uint16, chain ...byte) []byte { // chain: extension header types, then the L4 protocol
		p := make([]byte, 40)
		p[0], p[6] = 0x60, chain[0]
		for i, h := range chain[:len(chain)-1] {
			ext := make([]byte, 8)
			ext[0] = chain[i+1]
			if h == 44 && sport == 0 { // sport 0 marks "a later fragment"
				ext[2], ext[3] = 0x05, 0xb1
			}
			p = append(p, ext...)
		}
		return append(p, byte(sport>>8), byte(sport), byte(dport>>8), byte(dport), 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0)
	}
	// Another session's packet, with options whose bytes are 179 at the
	// offset the ports have in a header without options.
	optsAsPorts := v4(8, 6, 0, 40000, 80)
	optsAsPorts[20], optsAsPorts[21], optsAsPorts[22], optsAsPorts[23] = 0, 179, 0, 179
	for _, c := range []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"IPv4 to port 179", v4(5, 6, 0, 40000, 179), true},
		{"IPv4 from port 179", v4(5, 6, 0, 179, 40000), true},
		{"IPv4 with options", v4(8, 6, 0x4000, 40000, 179), true},
		{"IPv4 with options that read as port 179 where the ports would be without them", optsAsPorts, false},
		{"IPv4 another port", v4(5, 6, 0, 40000, 80), false},
		{"IPv4 UDP port 179", v4(5, 17, 0, 40000, 179), false},
		{"IPv4 first fragment", v4(5, 6, 0x2000, 40000, 179), true},
		{"IPv4 later fragment", v4(5, 6, 0x2001, 40000, 179), false},
		{"IPv4 with a truncated L4 header", v4(5, 6, 0, 40000, 179)[:22], false},
		{"IPv4 header longer than the packet", v4(8, 6, 0, 40000, 179)[:24:24], false},
		{"IPv6 to port 179", v6(40000, 179, 6), true},
		{"IPv6 from port 179", v6(179, 40000, 6), true},
		{"IPv6 another port", v6(40000, 80, 6), false},
		{"IPv6 UDP port 179", v6(40000, 179, 17), false},
		{"IPv6 behind destination options and a routing header", v6(40000, 179, 60, 43, 6), true},
		{"IPv6 first fragment", v6(40000, 179, 44, 6), true},
		{"IPv6 later fragment", v6(0, 179, 44, 6), false},
		{"IPv6 truncated in an extension header", v6(40000, 179, 60, 6)[:44], false},
		{"IPv6 header only", v6(40000, 179, 6)[:40], false},
	} {
		if got := isBGPPacket(c.pkt); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Injected counts what the dataplane took. A packet it had no buffer for is
// a drop of its own name (the queue was not full), for a BGP session's packet
// (given its table) and for any other (given none) alike; one sent after the
// workers stopped is a no-dataplane drop.
func TestHostStackInjectedCountsOnlyWhatTheDataplaneTook(t *testing.T) {
	r, tx := hstThreePorts(t)
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.AddRouteV4(0x0a000005, 32, 0x0a000102, 1) // blue: the neighbor, by port 1
		dp.AddRouteV4(0x0a000005, 32, 0x0a000202, 2) // main: the same address, by port 2
	})
	src, dst := [4]byte{192, 0, 2, 1}, [4]byte{10, 0, 0, 5}
	other := hstSYN(src, dst, 40000)
	other[22], other[23] = 0, 80
	for _, c := range []struct {
		name  string
		peers map[string]string
		pkt   []byte
		port  int
	}{
		{"a BGP session's packet", map[string]string{"10.0.0.5": "blue"}, hstSYN(src, dst, 40000), 1},
		{"another packet", nil, other, 2},
	} {
		e, st := hstEngine(r, c.peers)
		injected, refused, full := hsInjected.Load(), hsDropRefused.Load(), hsDropQueueFull.Load()
		if got := hstPort(e, st, tx, c.pkt); got != c.port {
			t.Fatalf("%s left port %d, want %d", c.name, got, c.port)
		}
		if d := hsInjected.Load() - injected; d != 1 || hsDropRefused.Load() != refused {
			t.Fatalf("%s, taken: injected +%d, want +1 and no drop", c.name, d)
		}

		// Every buffer is held: the dataplane refuses the next packet.
		var held []dataplane.BufferID
		var noBuffer uint64
		r.Exec(func(dp *dataplane.Dataplane) {
			for {
				id, ok := dp.Pool.Alloc()
				if !ok {
					break
				}
				held = append(held, id)
			}
			noBuffer = dp.Drops[dataplane.ErrNoBuffer]
		})
		injected, refused = hsInjected.Load(), hsDropRefused.Load()
		e.sendHostPkt(hostPkt{ip: c.pkt}, st)
		r.Exec(func(dp *dataplane.Dataplane) {
			noBuffer = dp.Drops[dataplane.ErrNoBuffer] - noBuffer
			dp.Pool.FreeN(held)
		})
		if noBuffer != 1 {
			t.Fatalf("%s: the dataplane counted %d no-buffer drops, want 1: the pool was not empty", c.name, noBuffer)
		}
		if i, f := hsInjected.Load()-injected, hsDropRefused.Load()-refused; i != 0 || f != 1 {
			t.Errorf("%s the dataplane had no buffer for: injected +%d, refused +%d; want +0 and +1", c.name, i, f)
		}
		if f := hsDropQueueFull.Load() - full; f != 0 {
			t.Errorf("%s the dataplane had no buffer for: queue-full +%d, and the queue had room", c.name, f)
		}
	}

	// After the workers stopped, with the way out still remembered.
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(1, [6]byte{2, 1, 1, 1, 1, 1})
	dp.BindInterfaceV4Fib(1, 0)
	dp.SetInterfaceAddr(1, 0x0a000101)
	dp.AddNeighborStatic(1, 0x0a000102, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddRouteV4(0x0a000005, 32, 0x0a000102, 1)
	sr, stop := runner.NewTestRunner(dp)
	sr.SetTestGraphOnlyPorts(1)
	sr.FibIDs = map[string]dataplane.FibID{"main": 0}
	stop()
	for _, c := range []struct {
		name  string
		peers map[string]string
		pkt   []byte
	}{
		{"a BGP session's packet", map[string]string{"10.0.0.5": "main"}, hstSYN(src, dst, 40000)},
		{"another packet", nil, other},
	} {
		e, st := hstEngine(sr, c.peers)
		st.cache[egressKey{dst: netip.MustParseAddr("10.0.0.5"), table: "main"}] = egressL2{ifIndex: runner.TunnelIfIndex}
		injected, gone := hsInjected.Load(), hsDropNoRunner.Load()
		e.sendHostPkt(hostPkt{ip: c.pkt}, st)
		if i, g := hsInjected.Load()-injected, hsDropNoRunner.Load()-gone; i != 0 || g != 1 {
			t.Errorf("%s after the workers stopped: injected +%d, no-dataplane drops +%d; want +0 and +1", c.name, i, g)
		}
	}
}

// While a port restart replaces the runner the pump can still hold the old
// one, its workers stopped. A destination it has not resolved yet is not
// resolved against that runner: the packet is a no-dataplane drop and the
// pump remembers nothing, so the next packet asks the runner that replaced
// it.
func TestHostStackRemembersNothingFromAStoppedRunner(t *testing.T) {
	start := func() (*runner.Runner, func(), chan uint16) {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
		for i := uint16(0); i < 2; i++ {
			dp.SetPortMAC(i, [6]byte{2, 1, 1, 1, 1, byte(i)})
			dp.BindInterfaceV4Fib(i, 0)
		}
		dp.SetInterfaceAddr(0, 0xc0000201)
		dp.SetInterfaceAddr(1, 0x0a000101)
		dp.AddNeighborStatic(1, 0x0a000102, [6]byte{2, 2, 2, 2, 2, 1})
		dp.AddRouteV4(0x0a000005, 32, 0x0a000102, 1)
		tx := make(chan uint16, 16)
		dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, _ []byte) {
			select {
			case tx <- m.OutputIf:
			default:
			}
		}
		r, stop := runner.NewTestRunner(dp)
		r.SetTestGraphOnlyPorts(0, 1)
		r.FibIDs = map[string]dataplane.FibID{"main": 0}
		return r, stop, tx
	}
	pkt := hstSYN([4]byte{192, 0, 2, 1}, [4]byte{10, 0, 0, 5}, 40000)
	for _, peers := range []map[string]string{{"10.0.0.5": "main"}, nil} {
		old, stop, _ := start()
		stop()
		e, st := hstEngine(old, peers)
		injected, gone := hsInjected.Load(), hsDropNoRunner.Load()
		e.sendHostPkt(hostPkt{ip: pkt}, st)
		if len(st.cache) != 0 {
			t.Errorf("neighbors %v: the pump remembered %v from a runner with no workers", peers, st.cache)
		}
		if i, g := hsInjected.Load()-injected, hsDropNoRunner.Load()-gone; i != 0 || g != 1 {
			t.Errorf("neighbors %v, runner stopped: injected +%d, no-dataplane drops +%d; want +0 and +1", peers, i, g)
		}
		fresh, stopFresh, tx := start()
		e.run.Store(fresh)
		if got := hstPort(e, st, tx, pkt); got != 1 {
			t.Errorf("neighbors %v: on the runner that replaced it the packet left port %d, want 1", peers, got)
		}
		stopFresh()
	}
}
