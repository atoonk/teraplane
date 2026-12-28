package dataplane

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

// Admission where the packet that leaves does not carry the tuple it came
// with (flow_admit.go).
//
// Every case runs behind three kinds of exit, because each admits in a place
// of its own: a stateful output filter, a stateless one, and none at all (with
// a filter elsewhere, so the router does have output filters).

var admitExits = []string{"open", "all", ""}

// natAdmitRig is newAdmitRig with inside on if0, outside on if1 and the given
// translations. `track` puts the flow table on both inputs.
func natAdmitRig(t *testing.T, cfg NATConfig, at map[uint16]ACLAttach) (*admitRig, *CGStoreHandle) {
	t.Helper()
	res := map[uint32][]uint16{}
	for _, p := range cfg.PortForward {
		res[p.ExtAddr] = append(res[p.ExtAddr], p.ExtPort)
	}
	store := NewCGStore(1024, wholeRange(natExt), res)
	cfg.Roles = map[uint16]uint8{0: natInside, 1: natOutside}
	cfg.SetCGStore(store)
	r := newAdmitRig(t, nil, elsewhere(at))
	r.dp.SetNAT(cfg)
	return r, store
}

var admitMasq = []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}}

func withExit(a ACLAttach, exit string) ACLAttach {
	if exit != "" {
		a.Egress = []string{exit}
	}
	return a
}

func eachExit(t *testing.T, fn func(t *testing.T, exit string)) {
	for _, e := range admitExits {
		name := e
		if e == "" {
			name = "no filter"
		}
		t.Run("exit "+name, func(t *testing.T) { fn(t, e) })
	}
}

func (r *admitRig) flows(what string, want int) {
	r.t.Helper()
	if n := r.h.Stats().Active; n != want {
		fl, _ := r.h.Snapshot(FlowFilter{}, 1_000_000)
		r.t.Fatalf("%s: %d records, want %d: %+v", what, n, want, fl)
	}
}

// A subscriber behind CGNAT.
func TestAdmitThroughCGNAT(t *testing.T) {
	eachExit(t, func(t *testing.T, exit string) {
		r, _ := natAdmitRig(t, NATConfig{Masquerade: admitMasq}, map[uint16]ACLAttach{
			0: {Ingress: []string{"open-in"}, Egress: []string{"est-out"}},
			1: withExit(aclIn("est"), exit)})
		o := r.send("UDP opener", 0, mkUDPPol(lanHost, wanHost, 7000, 53), true)
		if src, _, _, _ := tuple(o); src != natExt {
			t.Fatalf("setup: left untranslated (%08x)", src)
		}
		ext := sportOf(o)
		r.send("another remote", 1, mkUDPPol(0xcb00710a, natExt, 53, ext), false)
		r.send("UDP answer", 1, mkUDPPol(wanHost, natExt, 53, ext), true)
		r.send("UDP again", 0, mkUDPPol(lanHost, wanHost, 7000, 53), true)
		r.flows("UDP", 1)
		if exit == "open" {
			r.hits("UDP", "open", "new", 1)
			r.hits("UDP", "open", "est", 1)
		}

		o = r.send("echo", 0, mkICMPEchoReq(lanHost, wanHost, 4321, 1), true)
		id := binary.BigEndian.Uint16(o[EthHeaderLen+IPv4HeaderLen+4:])
		r.send("echo reply", 1, mkICMPEchoRep(wanHost, natExt, id, 1), true)
		r.send("a reply nobody asked for", 1, mkICMPEchoRep(wanHost, natExt, id+1, 1), false)
		r.flows("UDP and an echo", 2)

		o = r.send("SYN", 0, mkTCPFlagsPkt(lanHost, wanHost, 40000, 443, tcpFlagSYN), true)
		ext = sportOf(o)
		r.send("SYN-ACK", 1, mkTCPFlagsPkt(wanHost, natExt, 443, ext, tcpFlagSYN|tcpFlagACK), true)
		r.send("ACK", 0, mkTCPFlagsPkt(lanHost, wanHost, 40000, 443, tcpFlagACK), true)
		r.send("data", 1, mkTCPFlagsPkt(wanHost, natExt, 443, ext, tcpFlagACK), true)
		r.hits("answers at the outside", "est", "est", 4)
		r.hits("answers at the inside", "est-out", "est", 4)
		r.flows("three conversations", 3)
	})
}

// Two subscribers with one address in two tables, and a masquerade rule that
// names the outside interface, so NAT sends the lookup to that table. The
// record is in the table the packet arrived in.
func TestAdmitOverlappingAddressesInTwoTables(t *testing.T) {
	eachExit(t, func(t *testing.T, exit string) {
		dp := admitForwarder()
		for i, id := range []uint16{0, 2} { // two inside interfaces, a table each
			fib := FibID(10 + i)
			dp.V4FibIndex(fib)
			dp.BindInterfaceV4Fib(id, fib)
			dp.AddNeighborStatic(id, lanHost, [6]byte{2, 2, 2, 2, byte(id), 5})
			dp.AddRouteV4(0x0a000000, 24, lanHost, id)
		}
		store := NewCGStore(1024, wholeRange(natExt), nil)
		nat := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside, 2: natInside},
			Masquerade: []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt, OutIf: 1, HasOutIf: true}}}
		nat.SetCGStore(store)
		dp.SetNAT(nat)
		inside := ACLAttach{Ingress: []string{"open-in"}, Egress: []string{"est-out"}}
		dp.SetACL(admitACL(nil, map[uint16]ACLAttach{0: inside, 2: inside, 1: withExit(aclIn("est"), exit)}))
		h := NewFlowTable(4096, 1_000_000)
		dp.InitFlowsFromHandle(h)
		r := &admitRig{t: t, dp: dp, h: h}

		var ext [2]uint16
		for i, port := range []uint16{0, 2} {
			ext[i] = sportOf(r.send("opener", port, mkUDPPol(lanHost, wanHost, 7000, 53), true))
		}
		if ext[0] == ext[1] {
			t.Fatal("setup: one external port for two subscribers")
		}
		r.flows("two openers", 2)
		for i := range ext {
			r.send(fmt.Sprintf("answer %d", i), 1, mkUDPPol(wanHost, natExt, 53, ext[i]), true)
		}
		r.hits("answers", "est-out", "est", 2)
		r.flows("answered", 2)
		if exit == "open" {
			r.hits("openers", "open", "new", 2)
		}
	})
}

// A server published by a port forward and one published 1:1, dialled from
// outside.
func TestAdmitToAPublishedServer(t *testing.T) {
	const oneExt = uint32(0xc6336406)
	cfg := NATConfig{
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP, ExtAddr: natExt, ExtPort: 8080, IntAddr: hpServer, IntPort: 80}},
		Static:      []NATStaticRule{{Name: "one", Internal: adfB, External: oneExt}},
		Masquerade:  admitMasq}
	for _, tc := range []struct {
		name string
		addr uint32
		port uint16
		in   uint32
	}{{"port forward", natExt, 8080, hpServer}, {"1:1", oneExt, 80, adfB}} {
		t.Run(tc.name, func(t *testing.T) {
			for _, exit := range []string{"server", "all", ""} {
				t.Run("exit "+exit, func(t *testing.T) {
					r, _ := natAdmitRig(t, cfg, map[uint16]ACLAttach{
						0: withExit(aclIn("est"), exit),
						1: {Ingress: []string{"open-in"}, Egress: []string{"est-out"}}})
					r.send("SYN", 1, mkTCPFlagsPkt(wanHost, tc.addr, 40000, tc.port, tcpFlagSYN), true)
					r.send("SYN-ACK", 0, mkTCPFlagsPkt(tc.in, wanHost, 80, 40000, tcpFlagSYN|tcpFlagACK), true)
					r.send("ACK", 1, mkTCPFlagsPkt(wanHost, tc.addr, 40000, tc.port, tcpFlagACK), true)
					r.send("data", 0, mkTCPFlagsPkt(tc.in, wanHost, 80, 40000, tcpFlagACK), true)
					r.hits("server", "est", "est", 2)
					r.hits("server", "est-out", "est", 2)
					r.flows("one connection", 1)
				})
			}
			// And an output that permits no opening keeps it out.
			r, _ := natAdmitRig(t, cfg, map[uint16]ACLAttach{0: aclOut("est"), 1: aclIn("open-in")})
			r.send("SYN", 1, mkTCPFlagsPkt(wanHost, tc.addr, 40000, tc.port, tcpFlagSYN), false)
			r.hits("SYN", "est", "est", 0)
		})
	}
}

// The first packet of a new remote to a pinned mapping (PCP). It has no session
// until nat44 makes one, after the input has recorded the packet. It is recorded
// as what nat44 will make of it, a conversation with the inside host, so the
// answer to that very packet is established, and there is one record.
func TestAdmitFirstPacketToAPinnedMapping(t *testing.T) {
	for _, exit := range admitExits {
		t.Run("exit "+exit, func(t *testing.T) {
			rig := func(outIn string) (*admitRig, func(proto uint8) CGPinResult) {
				r, store := natAdmitRig(t, NATConfig{Masquerade: admitMasq}, map[uint16]ACLAttach{
					0: withExit(aclIn("open-in"), exit),
					1: {Ingress: []string{outIn}, Egress: []string{"est-out"}}})
				store.SetFiltering(true)
				return r, func(proto uint8) CGPinResult {
					res, st := store.PinMapping(CGPinReq{Proto: proto, InAddr: lanHost, InPort: 5000, PreferPort: 40000})
					if st != CGPinOK {
						t.Fatalf("setup: pin refused: %v", st)
					}
					return res
				}
			}
			in := "open"
			if exit == "open" {
				in = "open-new" // a filter of its own, so the counters are the outside's
			}
			t.Run("UDP", func(t *testing.T) {
				r, pin := rig(in)
				res := pin(protoUDP)
				// One question from each of several ports, one answer each.
				for i := uint16(0); i < 3; i++ {
					r.send("question", 1, mkUDPPol(wanHost, res.ExtAddr, 9000+i, res.ExtPort), true)
					o := r.send("answer", 0, mkUDPPol(lanHost, wanHost, 5000, 9000+i), true)
					if src, _, sp, _ := tuple(o); src != res.ExtAddr || sp != res.ExtPort {
						t.Fatalf("setup: the answer left as %08x:%d", src, sp)
					}
				}
				r.hits("questions", in, "new", 3)
				r.hits("answers", "est-out", "est", 3)
				r.flows("three conversations", 3)
			})
			t.Run("TCP", func(t *testing.T) {
				r, pin := rig(in)
				res := pin(protoTCP)
				cl := func(f uint8) []byte { return mkTCPFlagsPkt(wanHost, res.ExtAddr, 9999, res.ExtPort, f) }
				sv := func(f uint8) []byte { return mkTCPFlagsPkt(lanHost, wanHost, 5000, 9999, f) }
				r.send("SYN", 1, cl(tcpFlagSYN), true)
				r.send("SYN-ACK", 0, sv(tcpFlagSYN|tcpFlagACK), true)
				r.send("ACK", 1, cl(tcpFlagACK), true)
				r.send("data", 0, sv(tcpFlagACK), true)
				r.hits("the server's side", "est-out", "est", 2)
				r.flows("one connection", 1)
			})
			t.Run("needs a permit for new", func(t *testing.T) {
				r, pin := rig("est")
				res := pin(protoUDP)
				r.send("question", 1, mkUDPPol(wanHost, res.ExtAddr, 9999, res.ExtPort), false)
				r.hits("question", "est", "est", 0)
				r.flows("a refused question", 0)
			})
		})
	}
	t.Run("an inside output that permits no opening", func(t *testing.T) {
		r, store := natAdmitRig(t, NATConfig{Masquerade: admitMasq}, map[uint16]ACLAttach{
			0: aclOut("est"), 1: {Ingress: []string{"open"}, Egress: []string{"est-out"}}})
		store.SetFiltering(true)
		res, _ := store.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 5000, PreferPort: 40000})
		for i := 0; i < 2; i++ { // the second has a session
			r.send("question", 1, mkUDPPol(wanHost, res.ExtAddr, 9999, res.ExtPort), false)
		}
		r.send("from the inside", 0, mkUDPPol(lanHost, wanHost, 5000, 9999), false)
		r.hits("nothing", "est", "est", 0)
		r.hits("nothing", "est-out", "est", 0)
	})
}

// The subscriber behind the mapping is in a table of its own: the record is in
// that table, as if the subscriber had spoken first.
func TestAdmitFirstPacketToAMappingInAnotherTable(t *testing.T) {
	eachExit(t, func(t *testing.T, exit string) {
		dp := admitForwarder()
		dp.V4FibIndex(10)
		dp.BindInterfaceV4Fib(0, 10)
		dp.AddNeighborStatic(0, lanHost, [6]byte{2, 2, 2, 2, 2, 5})
		dp.AddRouteV4(0x0a000000, 24, lanHost, 0)
		store := NewCGStore(1024, wholeRange(natExt), nil)
		store.SetFiltering(true)
		nat := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
			Masquerade: []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt,
				Table: 10, Scoped: true, OutIf: 1, HasOutIf: true}}}
		nat.SetCGStore(store)
		dp.SetNAT(nat)
		dp.SetACL(admitACL(nil, elsewhere(map[uint16]ACLAttach{
			0: withExit(aclIn("open-in"), exit), 1: {Ingress: []string{"open-new"}, Egress: []string{"est-out"}}})))
		h := NewFlowTable(4096, 1_000_000)
		dp.InitFlowsFromHandle(h)
		r := &admitRig{t: t, dp: dp, h: h}
		res, st := store.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 5000, VRF: 10, RetIf: 0, PreferPort: 40000})
		if st != CGPinOK {
			t.Fatalf("setup: pin refused: %v", st)
		}
		r.send("question", 1, mkUDPPol(wanHost, res.ExtAddr, 9999, res.ExtPort), true)
		r.send("answer", 0, mkUDPPol(lanHost, wanHost, 5000, 9999), true)
		if f := oneFlow(t, h); f.Scope != 10 || f.Packets != 2 || !f.SeenReply {
			t.Fatalf("the record: %+v", f)
		}
	})
}

// nat44 can decide otherwise than the input foresaw. What was recorded is then
// not what the packet became, and is not admitted by it, whether the router has
// output filters, and the exit decides, or none, and the input's permit would.
func TestAdmitMappingThatDoesNotDeliver(t *testing.T) {
	pin := func(t *testing.T, store *CGStoreHandle, host uint32, port uint16) CGPinResult {
		t.Helper()
		res, st := store.PinMapping(CGPinReq{Proto: protoUDP, InAddr: host, InPort: port, PreferPort: 40000})
		if st != CGPinOK || res.ExtPort != 40000 {
			t.Fatalf("setup: pin: %v, port %d", st, res.ExtPort)
		}
		return res
	}
	q := mkUDPPol(wanHost, natExt, 9999, 40000)
	back := mkUDPPol(lanHost, wanHost, 5000, 9999)
	for _, filters := range []string{"output filters", "no output filter"} {
		// The outside may open, the inside may only answer.
		at := map[uint16]ACLAttach{1: aclIn("open-new"), 0: aclIn("est")}
		if filters == "output filters" {
			at = elsewhere(at)
		}
		rig := func(t *testing.T, sessions uint32, extra ...Feature) (*admitRig, *CGStoreHandle) {
			t.Helper()
			var dp *Dataplane
			if len(extra) != 0 {
				dp = admitForwarderWith(extra[0])
			} else {
				dp = admitForwarder()
			}
			store := NewCGStore(sessions, wholeRange(natExt), nil)
			store.SetFiltering(true)
			nat := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside}, Masquerade: admitMasq}
			nat.SetCGStore(store)
			dp.SetACL(admitACL(nil, at))
			if filters == "no output filter" { // as the runner has it
				dp.SetFeature("acl-output", false)
			}
			dp.SetNAT(nat)
			h := NewFlowTable(4096, 1_000_000)
			dp.InitFlowsFromHandle(h)
			return &admitRig{t: t, dp: dp, h: h}, store
		}
		// refused checks that nothing was established: the inside host's packet
		// of the predicted conversation is no answer to anything.
		refused := func(t *testing.T, r *admitRig) {
			t.Helper()
			noKeys(t, "after nat44", r.dp.Pool)
			r.send("from the inside host", 0, back, false)
			r.hits("from the inside host", "est", "est", 0)
			flows, _ := r.h.Snapshot(FlowFilter{}, 1_000_000)
			for _, f := range flows {
				if f.Scope == 0 && f.Dst.String() == "10.0.0.5" && f.Packets == 1 && f.Admission == "observed" {
					return
				}
			}
			t.Fatalf("the record that stays, observed: %+v", flows)
		}
		t.Run(filters, func(t *testing.T) {
			t.Run("control: it delivers", func(t *testing.T) {
				r, store := rig(t, 1024)
				pin(t, store, lanHost, 5000)
				r.send("question", 1, q, true)
				noKeys(t, "delivered", r.dp.Pool)
				r.send("answer", 0, back, true)
				r.hits("question", "open-new", "new", 1)
				r.hits("answer", "est", "est", 1)
				r.flows("one conversation", 1)
			})
			for _, local := range []bool{false, true} {
				name := "the subscriber's quota is used up"
				if local {
					name += ", delivered to the router"
				}
				t.Run(name, func(t *testing.T) {
					r, store := rig(t, 1024)
					store.SetLimits(1, 0) // the pin counts as one
					pin(t, store, lanHost, 5000)
					stack := &recordingStack{}
					if local {
						// The external address is the router's own, as with a
						// masquerade address: what nat44 leaves alone is
						// delivered here.
						r.dp.SetInterfaceAddr(1, natExt)
						r.dp.SetLocalStack(stack)
					}
					r.send("question", 1, q, false)
					if local != (len(stack.pkts) == 1) {
						t.Fatalf("setup: the router was given %d packets (drops %v)", len(stack.pkts), r.dp.Drops)
					}
					store.SetLimits(0, 0)
					refused(t, r)
				})
			}
			t.Run("no session is left in the store", func(t *testing.T) {
				r, store := rig(t, 8)
				pin(t, store, lanHost, 5000)
				for i, full := uint16(1), store.st.full.Load(); store.st.full.Load() == full; i++ {
					if i > 100 {
						t.Fatal("setup: the store does not fill")
					}
					store.st.create(cgCreateReq{Proto: protoUDP, InAddr: adfB, InPort: 1, RemAddr: 1, RemPort: i, ExtAddr: natExt})
				}
				r.send("question", 1, q, false)
				refused(t, r)
			})
			// Each differs from the prediction in one respect only.
			for _, to := range []struct {
				name string
				CGPinReq
			}{
				{"another host", CGPinReq{InAddr: adfB, InPort: 5000}},
				{"another port of the host", CGPinReq{InAddr: lanHost, InPort: 6000}},
				{"the same address in another table", CGPinReq{InAddr: lanHost, InPort: 5000, VRF: 10, RetIf: 2}},
			} {
				t.Run("the mapping changes hands on the way, "+to.name, func(t *testing.T) {
					var first CGPinResult
					var store *CGStoreHandle
					var r *admitRig
					r, store = rig(t, 1024, Feature{Name: "swap", Fn: func(dp *Dataplane, n *Node, in *Frame) {
						if first.ExtPort != 0 {
							store.UnpinMapping(first.MapIdx, first.SubIdx)
							first = CGPinResult{}
							req := to.CGPinReq
							req.Proto, req.PreferPort = protoUDP, 40000
							if res, st := store.PinMapping(req); st != CGPinOK || res.ExtPort != 40000 {
								t.Errorf("setup: pin: %v, port %d", st, res.ExtPort)
							}
						}
						var nexts [MaxFrame]uint8
						dp.EnqueueByNext(n, in, &nexts)
					}})
					r.dp.BindInterfaceV4Fib(2, 10)
					r.dp.AddNeighborStatic(2, lanHost, [6]byte{2, 2, 2, 2, 2, 5})
					r.dp.AddRouteV4(0x0a000000, 24, lanHost, 2)
					first = pin(t, store, lanHost, 5000)
					o, m := inject(t, r.dp, 1, q)
					if o == nil {
						t.Fatalf("setup: not delivered (drops %v)", r.dp.Drops)
					}
					if _, dst, _, dport := tuple(o); dst != to.InAddr || dport != to.InPort || m.OutputIf != to.RetIf {
						t.Fatalf("setup: delivered to %08x:%d on %d", dst, dport, m.OutputIf)
					}
					refused(t, r)
				})
			}
		})
	}
	t.Run("the subscriber's quota is used up, at the inside output", func(t *testing.T) {
		r, store := natAdmitRig(t, NATConfig{Masquerade: admitMasq}, map[uint16]ACLAttach{0: aclOut("est"), 1: aclIn("open")})
		r.dp.SetInterfaceAddr(1, natExt)
		r.dp.SetLocalStack(&recordingStack{})
		store.SetFiltering(true)
		store.SetLimits(1, 0)
		pin(t, store, lanHost, 5000)
		inject(t, r.dp, 1, q)
		store.SetLimits(0, 0)
		r.send("the same packet, delivered now", 1, q, false)
		r.hits("it opens at the inside output", "est", "est", 0)
	})
	t.Run("no rule covers the host any more", func(t *testing.T) {
		r, store := natAdmitRig(t, NATConfig{Masquerade: admitMasq}, map[uint16]ACLAttach{1: aclIn("open")})
		store.SetFiltering(true)
		pin(t, store, 0xac100005, 5000)
		inject(t, r.dp, 1, mkUDPPol(wanHost, natExt, 9999, 40000))
		if f := oneFlow(t, r.h); f.Dst.String() != "198.51.100.5" {
			t.Fatalf("recorded as a conversation with %s, which nat44 did not make", f.Dst)
		}
	})
	t.Run("address-dependent filtering", func(t *testing.T) {
		r, store := natAdmitRig(t, NATConfig{Masquerade: admitMasq}, map[uint16]ACLAttach{1: aclIn("open")})
		store.SetFiltering(false)
		pin(t, store, lanHost, 5000)
		inject(t, r.dp, 1, mkUDPPol(wanHost, natExt, 9999, 40000))
		if f := oneFlow(t, r.h); f.Dst.String() != "198.51.100.5" {
			t.Fatalf("recorded as a conversation with %s, which nat44 did not make", f.Dst)
		}
	})
}

// One client, one source port, two ways to one server: its published address
// and its own. Behind the translation both are the same packet. The first is
// refused, the second passes, and that says nothing about the first.
func TestAdmitOnlyTheConversationThatPassed(t *testing.T) {
	run := func(t *testing.T, r *admitRig, port uint16, published, direct []byte) {
		t.Helper()
		acl := func(input, output string) {
			at := elsewhere(map[uint16]ACLAttach{0: aclOut(output)})
			a := at[port]
			a.Ingress = []string{input}
			at[port] = a
			r.dp.SetACL(admitACL(nil, at))
		}
		acl("open-in", "none")
		r.send("to the published address, refused", port, published, false)
		acl("open-in", "server")
		o := r.send("to the server itself", port, direct, true)
		if _, dst, _, dport := tuple(o); dst != aLan && dst != hpServer || dport != 80 {
			t.Fatalf("setup: left for %08x:%d", dst, dport)
		}
		acl("est", "server")
		r.send("the published address again", port, published, false)
		r.hits("the published address", "est", "est", 0)
		r.send("the server itself again", port, direct, true)
		r.hits("the server itself", "est", "est", 1)
	}
	t.Run("a hairpin", func(t *testing.T) {
		r, _ := natAdmitRig(t, NATConfig{Masquerade: admitMasq,
			PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP, ExtAddr: natExt, ExtPort: 8080, IntAddr: hpServer, IntPort: 80}}}, map[uint16]ACLAttach{})
		run(t, r, 0, mkTCPFlagsPkt(hpClient, natExt, 40000, 8080, tcpFlagSYN), mkTCPFlagsPkt(hpClient, hpServer, 40000, 80, tcpFlagSYN))
	})
	t.Run("a DNAT load balancer", func(t *testing.T) {
		r := newAdmitRig(t, nil, elsewhere(map[uint16]ACLAttach{}))
		r.dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{Addr: natExt, Proto: protoTCP, Port: 80, Mode: LBModeDNAT,
			Backends: []LBBackendConfig{{Addr: aLan, Weight: 1}}}}})
		run(t, r, 1, mkTCPFlagsPkt(aWan, natExt, 40000, 80, tcpFlagSYN), mkTCPFlagsPkt(aWan, aLan, 40000, 80, tcpFlagSYN))
	})
}

// Only the outputs track, and NAT sends the lookup to another table. The record
// is in the subscriber's table and says the packet came in on the subscriber's
// interface, which is what flow export reports; and a record the return
// direction makes, on the outside one.
func TestRecordNamesTheArrivalInterface(t *testing.T) {
	dp := admitForwarder()
	dp.V4FibIndex(10)
	dp.BindInterfaceV4Fib(0, 10)
	dp.AddNeighborStatic(0, lanHost, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddRouteV4(0x0a000000, 24, lanHost, 0)
	store := NewCGStore(1024, wholeRange(natExt), nil)
	nat := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt, OutIf: 1, HasOutIf: true}}}
	nat.SetCGStore(store)
	dp.SetNAT(nat)
	both := admitACL(nil, map[uint16]ACLAttach{0: aclOut("open"), 1: aclOut("open")})
	dp.SetACL(both)
	h := NewFlowTable(4096, 1_000_000)
	exp := NewFlowExporter(16)
	h.SetExporter(exp)
	dp.InitFlowsFromHandle(h)
	r := &admitRig{t: t, dp: dp, h: h}
	check := func(what string, inIf uint16) {
		t.Helper()
		if f := oneFlow(t, h); f.Scope != 10 {
			t.Fatalf("%s: recorded in table %d, want the subscriber's, 10", what, f.Scope)
		}
		h.Clear(FlowFilter{}, 1_000_000)
		recs := exp.Drain(nil)
		if len(recs) != 1 || recs[0].InIf != inIf {
			t.Fatalf("%s: exported %+v, want input interface %d", what, recs, inIf)
		}
	}
	ext := sportOf(r.send("out", 0, mkUDPPol(lanHost, wanHost, 7000, 53), true))
	check("out", 0)
	// The record is gone, the session is not: the answer makes the record.
	r.send("back", 1, mkUDPPol(wanHost, natExt, 53, ext), true)
	check("back", 1)
}

// Inside to inside through a public address. The client's packet and the
// server's have both ends translated, so the conversation has two records: one
// under what the client says, one under what the server says.
func TestAdmitHairpin(t *testing.T) {
	pf := NATConfig{
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP, ExtAddr: natExt, ExtPort: 8080, IntAddr: hpServer, IntPort: 80}},
		Static: []NATStaticRule{{Name: "one", Internal: adfB, External: 0xc6336406},
			{Name: "two", Internal: 0x0a000007, External: 0xc6336407}},
		Masquerade: admitMasq}
	for _, tc := range []struct {
		name         string
		client, dial uint32
		port         uint16
		server       uint32
	}{
		{"to a port forward", hpClient, natExt, 8080, hpServer},
		{"to a 1:1 address", hpClient, 0xc6336406, 80, adfB},
		{"between two 1:1 hosts", 0x0a000007, 0xc6336406, 80, adfB},
		{"to the server's own address", hpClient, hpServer, 80, hpServer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, exit := range []string{"server", "all", ""} {
				t.Run("exit "+exit, func(t *testing.T) {
					r, _ := natAdmitRig(t, pf, map[uint16]ACLAttach{0: withExit(aclIn("open-in"), exit)})
					o := r.send("SYN", 0, mkTCPFlagsPkt(tc.client, tc.dial, 40000, tc.port, tcpFlagSYN), true)
					src, dst, sp, dp := tuple(o)
					if dst != tc.server || dp != 80 || src == tc.client {
						t.Fatalf("setup: left as %08x:%d -> %08x:%d", src, sp, dst, dp)
					}
					r.send("SYN-ACK", 0, mkTCPFlagsPkt(tc.server, src, 80, sp, tcpFlagSYN|tcpFlagACK), true)
					for i := 0; i < 2; i++ {
						r.send("ACK", 0, mkTCPFlagsPkt(tc.client, tc.dial, 40000, tc.port, tcpFlagACK), true)
						r.send("data", 0, mkTCPFlagsPkt(tc.server, src, 80, sp, tcpFlagACK), true)
					}
					r.hits("no segment", "open-in", "inv", 0)
					if exit == "server" {
						r.hits("the opener", "server", "new80", 1)
						r.hits("the rest", "server", "est", 5)
					}
				})
			}
			r, _ := natAdmitRig(t, pf, map[uint16]ACLAttach{0: {Ingress: []string{"open-in"}, Egress: []string{"est"}}})
			for i := 0; i < 2; i++ {
				r.send("SYN to an output that permits no opening", 0, mkTCPFlagsPkt(tc.client, tc.dial, 40000, tc.port, tcpFlagSYN), false)
			}
		})
	}
	t.Run("between two mappings", func(t *testing.T) {
		for _, exit := range admitExits {
			t.Run("exit "+exit, func(t *testing.T) {
				r, store := natAdmitRig(t, NATConfig{Masquerade: admitMasq}, map[uint16]ACLAttach{0: withExit(aclIn("open-in"), exit)})
				store.SetFiltering(true)
				res, st := store.PinMapping(CGPinReq{Proto: protoTCP, InAddr: adfB, InPort: 80, PreferPort: 40001})
				if st != CGPinOK {
					t.Fatalf("setup: pin refused: %v", st)
				}
				o := r.send("SYN", 0, mkTCPFlagsPkt(hpClient, natExt, 40000, res.ExtPort, tcpFlagSYN), true)
				src, dst, sp, _ := tuple(o)
				if dst != adfB || src != natExt {
					t.Fatalf("setup: left as %08x -> %08x", src, dst)
				}
				r.send("SYN-ACK", 0, mkTCPFlagsPkt(adfB, src, 80, sp, tcpFlagSYN|tcpFlagACK), true)
				for i := 0; i < 2; i++ {
					r.send("ACK", 0, mkTCPFlagsPkt(hpClient, natExt, 40000, res.ExtPort, tcpFlagACK), true)
					r.send("data", 0, mkTCPFlagsPkt(adfB, src, 80, sp, tcpFlagACK), true)
				}
				r.hits("no segment", "open-in", "inv", 0)
			})
		}
	})
}

// A load balancer that rewrites the destination: the client talks to the
// service address, the backend to the client.
func TestAdmitThroughADNATLoadBalancer(t *testing.T) {
	for _, exit := range []string{"server", "all", ""} {
		for _, target := range []uint16{0, 80} {
			t.Run(fmt.Sprintf("exit %s, target port %d", exit, target), func(t *testing.T) {
				r := newAdmitRig(t, nil, elsewhere(map[uint16]ACLAttach{
					0: withExit(aclIn("open-in"), exit),
					1: {Ingress: []string{"open"}, Egress: []string{"est-out"}}}))
				port := uint16(80)
				if target != 0 {
					port = 8080
				}
				r.dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{Addr: natExt, Proto: protoTCP, Port: port, Mode: LBModeDNAT,
					Backends: []LBBackendConfig{{Addr: aLan, Port: target, Weight: 1}}}}})
				cl := func(f uint8) []byte { return mkTCPFlagsPkt(aWan, natExt, 40000, port, f) }
				be := func(f uint8) []byte { return mkTCPFlagsPkt(aLan, aWan, 80, 40000, f) }
				r.send("SYN", 1, cl(tcpFlagSYN), true)
				o := r.send("SYN-ACK", 0, be(tcpFlagSYN|tcpFlagACK), true)
				if src, _, sp, _ := tuple(o); src != natExt || sp != port {
					t.Fatalf("setup: the answer left as %08x:%d", src, sp)
				}
				for i := 0; i < 2; i++ {
					r.send("ACK", 1, cl(tcpFlagACK), true)
					r.send("data", 0, be(tcpFlagACK), true)
				}
				r.hits("no segment", "open", "inv", 0)
				r.hits("no segment", "open-in", "inv", 0)
				r.hits("the backend's side", "est-out", "est", 3)
			})
		}
	}
	r := newAdmitRig(t, nil, map[uint16]ACLAttach{0: aclOut("est"), 1: {Ingress: []string{"open"}, Egress: []string{"est-out"}}})
	r.dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{Addr: natExt, Proto: protoTCP, Port: 80, Mode: LBModeDNAT,
		Backends: []LBBackendConfig{{Addr: aLan, Weight: 1}}}}})
	r.send("SYN to an output that permits no opening", 1, mkTCPFlagsPkt(aWan, natExt, 40000, 80, tcpFlagSYN), false)
	r.send("again", 1, mkTCPFlagsPkt(aWan, natExt, 40000, 80, tcpFlagSYN), false)
}

// ICMP that is not an echo is not tracked and reads as new.
func TestAdmitICMPErrorIsUntracked(t *testing.T) {
	r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("open")})
	pkt := mkICMPEchoReq(aLan, aWan, 1, 1)
	pkt[EthHeaderLen+IPv4HeaderLen] = 3
	r.send("an error out", 0, pkt, true)
	r.send("another", 0, pkt, true)
	r.hits("errors", "open", "new", 2)
	r.flows("errors", 0)
	back := mkICMPEchoReq(aWan, aLan, 1, 1)
	back[EthHeaderLen+IPv4HeaderLen] = 3
	r.send("an error in", 1, back, false)
}

// A session that is there when the input asks and another one when nat44 does:
// it ended in between, and its external port went to a new session with the same
// remote. The packet is delivered to the new owner, and the conversation it was
// recorded under is not admitted by that. The controls show that it is admitted,
// in its own table, if nothing changes. TestAdmitMappingThatDoesNotDeliver is
// the same for a remote that has no session yet.
func TestAdmitSessionChangesHandsOnTheWay(t *testing.T) {
	type owner struct {
		addr uint32
		port uint16
		ifID uint16 // the inside interface; 2 is in table 10
	}
	first, inTable := owner{lanHost, 5000, 0}, owner{lanHost, 5000, 2}
	for _, tc := range []struct {
		name     string
		from, to owner
	}{
		{"control", first, first},
		{"control, in another table", inTable, inTable},
		{"another host", first, owner{adfB, 5000, 0}},
		{"another port of the host", first, owner{lanHost, 6000, 0}},
		{"the same address in another table", first, inTable},
		{"the same address, from another table", inTable, first},
	} {
		for _, out := range []string{"output filters", "no output filter"} {
			for _, proto := range []uint8{protoUDP, protoTCP} {
				t.Run(fmt.Sprintf("%s, %s, protocol %d", tc.name, out, proto), func(t *testing.T) {
					store := NewCGStore(1024, wholeRange(natExt), nil)
					// open gives o the external port 40000 and a session with the
					// remote, as an answered one, without the filters' knowledge.
					open := func(o owner) {
						req := cgCreateReq{Proto: proto, InAddr: o.addr, InPort: o.port, RemAddr: wanHost, RemPort: 9999, RetIf: o.ifID, ExtAddr: natExt,
							NowSec: store.st.nowSec(time.Now().UnixNano())}
						if o.ifID == 2 {
							req.VRF = 10
						}
						pin, res := store.PinMapping(CGPinReq{Proto: proto, InAddr: o.addr, InPort: o.port, VRF: req.VRF, RetIf: o.ifID, PreferPort: 40000})
						if res != CGPinOK || pin.ExtPort != 40000 {
							t.Fatalf("setup: pin: %v, port %d", res, pin.ExtPort)
						}
						se, _ := store.st.create(req)
						store.UnpinMapping(pin.MapIdx, pin.SubIdx)
						if se == nil || se.extPort != 40000 {
							t.Fatal("setup: no session at the port")
						}
						if proto == protoTCP {
							se.state.Store(se.state.Load()&^cgStateTCPMask | cgTCPEstablished)
						}
					}
					swapped := false
					dp := admitForwarderWith(Feature{Name: "swap", Fn: func(dp *Dataplane, n *Node, in *Frame) {
						if !swapped && tc.from != tc.to {
							if store.Clear(0, nil) != 1 {
								t.Error("setup: the session is not there")
							}
							open(tc.to)
						}
						swapped = true
						var nexts [MaxFrame]uint8
						dp.EnqueueByNext(n, in, &nexts)
					}})
					dp.V4FibIndex(10)
					dp.BindInterfaceV4Fib(2, 10)
					dp.AddNeighborStatic(2, lanHost, [6]byte{2, 2, 2, 2, 2, 5})
					dp.AddRouteV4(0x0a000000, 24, lanHost, 2)
					nat := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside, 2: natInside}, Masquerade: admitMasq}
					nat.SetCGStore(store)
					dp.SetNAT(nat)
					at := map[uint16]ACLAttach{1: aclIn("resume-in")}
					if out == "output filters" { // on an interface that this packet does not use
						at[2-tc.to.ifID] = aclOut("all")
					}
					dp.SetACL(admitACL(nil, at))
					dp.SetFeature("acl-output", dp.hasOutFilter)
					h := NewFlowTable(4096, 1_000_000)
					dp.InitFlowsFromHandle(h)

					open(tc.from)
					q := mkUDPPol(wanHost, natExt, 9999, 40000)
					if proto == protoTCP {
						q = mkTCPFlagsPkt(wanHost, natExt, 9999, 40000, tcpFlagACK)
					}
					o, m := inject(t, dp, 1, q)
					if o == nil {
						t.Fatalf("not delivered (drops %v)", dp.Drops)
					}
					if _, dst, _, dport := tuple(o); dst != tc.to.addr || dport != tc.to.port || m.OutputIf != tc.to.ifID {
						t.Fatalf("delivered to %08x:%d on %d", dst, dport, m.OutputIf)
					}
					if dp.natVec.short != 1 {
						t.Fatal("it did not take the short path through NAT")
					}
					noKeys(t, "delivered", dp.Pool)
					f := oneFlow(t, h) // the one the input foresaw, whatever became of it
					scope := uint32(0)
					if tc.from.ifID == 2 {
						scope = 10
					}
					if f.Dst.String() != "10.0.0.5" || f.DstPort != 5000 || f.Scope != scope || f.Packets != 1 {
						t.Fatalf("the record: %+v", f)
					}
					if admitted := f.Admission != "observed"; admitted != (tc.from == tc.to) {
						t.Fatalf("the record is %q", f.Admission)
					}
				})
			}
		}
	}
}
