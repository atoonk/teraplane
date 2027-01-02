package dataplane

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

// TestAnswerKeepsOrder: packets of one flow leave in the order they came in when
// the answer for their next hop arrives among them, and none is lost. The
// answer may take a longer or a shorter way through the graph than they do.
func TestAnswerKeepsOrder(t *testing.T) {
	const burst = MaxFrame - 1 // with those that wait, more than a frame holds
	host4, host6 := uint32(hostIP), gwV6
	host6[15] = 0x77
	far := gwV6
	far[0]++
	for _, bridged := range []bool{false, true} {
		for _, v6 := range []bool{false, true} {
			for _, at := range []int{0, 1, burst / 2, burst} { // the answer's place in the frame
				t.Run(fmt.Sprintf("bridged=%v/v6=%v/at=%d", bridged, v6, at), func(t *testing.T) {
					dp, gwMAC := answerRig(t, bridged)
					num := uint16(0)
					next := func() []byte {
						num++
						var p []byte
						if v6 {
							p = mkV6L4(far, host6, 17, 1, 2)
						} else {
							p = mkL4(wanDst, host4, 17, 1, 2)
						}
						binary.BigEndian.PutUint16(p[len(p)-2:], num) // the UDP checksum
						copy(p, wanMAC[:])
						return p
					}
					answer := mkArp(0, arpOpReply, hostA, host4, gwIP, gwMAC)
					if v6 {
						answer = mkNA(0, host6, hostA, gwV6)
						copy(answer, gwMAC[:])
						copy(answer[6:], hostA[:])
					}
					var got []uint16
					dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
						if l4 := 34; [6]byte(b) == hostA {
							if v6 {
								l4 = 54
							}
							got = append(got, binary.BigEndian.Uint16(b[l4+6:]))
						}
					}
					run := func(pkts [][]byte, ports []uint16) {
						f := dp.GetFrame()
						for i, p := range pkts {
							id, ok := dp.Pool.Alloc()
							if !ok {
								t.Fatal("no buffer")
							}
							copy(dp.Pool.Data(id)[Headroom:], p)
							dp.Pool.Meta(id).Reset(Headroom, uint16(len(p)), ports[i])
							f.Buffers[f.N] = id
							f.N++
						}
						dp.SendFrame(dp.EthernetInput, f)
						dp.RunPending()
					}
					for range adjPendCap {
						run([][]byte{next()}, []uint16{2})
					}
					if len(got) != 0 || dp.parked != adjPendCap {
						t.Fatalf("rig: %d sent and %d wait, want %d to wait", len(got), dp.parked, adjPendCap)
					}
					var pkts [][]byte
					var ports []uint16
					for i := 0; i <= burst; i++ {
						if i == at {
							pkts, ports = append(pkts, answer), append(ports, 0)
						} else {
							pkts, ports = append(pkts, next()), append(ports, 2)
						}
					}
					for i := range dp.Adj {
						dp.Adj[i].lastArpReq = 0 // it is time to ask again, for whoever finds no answer
					}
					asked := dp.Arp.RequestsSent + dp.Nd.SolSent
					run(pkts, ports)
					if n := dp.Arp.RequestsSent + dp.Nd.SolSent - asked; n != 0 && at == 0 && !bridged {
						t.Errorf("asked %d times after the answer", n)
					}
					run([][]byte{next()}, []uint16{2})
					if len(dp.answered) != 0 {
						t.Errorf("%d adjacencies still noted", len(dp.answered))
					}
					wrong := 0
					for i, n := range got {
						if int(n) != i+1 {
							wrong++
						}
					}
					if wrong != 0 || len(got) != int(num) || dp.parked != 0 {
						t.Errorf("%d of %d sent, %d out of place, %d wait (first %v)", len(got), num, wrong, dp.parked, got[:min(len(got), 12)])
					}
				})
			}
		}
	}
}

// answerRig routes from port 2 to a subnet on port 0, which is a bridge member
// or has the addresses itself.
func answerRig(t *testing.T, bridged bool) (dp *Dataplane, gwMAC [6]byte) {
	t.Helper()
	if bridged {
		dp, _ = irbHome6(t, 0)
		gwMAC = bviMAC
	} else {
		dp = NewForwarder(Config{Routes: -1, Outputs: 3})
		gwMAC = [6]byte{2, 0, 0, 0, 0, 1}
		dp.SetPortMAC(0, gwMAC)
		dp.SetPortMAC(2, wanMAC)
		dp.SetInterfaceAddr(0, gwIP)
		dp.AddConnectedV4(0x0a000000, 24, 0)
		dp.SetInterfaceAddr6(0, gwV6)
		dp.AddConnected6(mask6(gwV6, 64), 64, 0)
		dp.SetInterfaceAddr(2, 0xc0a80001)
	}
	far := gwV6
	far[0]++
	dp.SetInterfaceAddr6(2, far)
	return dp, gwMAC
}

// TestAnnouncedBeforeReap: a silent address that is let go, and announces itself
// before its turn to be removed, is a host from then on and keeps its route.
func TestAnnouncedBeforeReap(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(fmt.Sprintf("v6=%v", v6), func(t *testing.T) {
			dp, gwMAC := answerRig(t, false)
			now := time.Unix(1000, 0)
			dp.Clock = func() time.Time { return now }
			tick := func(after time.Duration) {
				now = now.Add(after)
				dp.NeighborTick(now)
				dp.NeighborTick6(now)
			}
			far, host := gwV6, gwV6
			far[0]++
			const hosts = 40
			for i := range hosts {
				host[15] = byte(0x80 + i)
				p := mkL4(wanDst, hostIP+uint32(i), 17, 1, 2)
				if v6 {
					p = mkV6L4(far, host, 17, 1, 2)
				}
				copy(p, wanMAC[:])
				inject(t, dp, 2, p)
			}
			if len(dp.neighbors)+len(dp.neighbors6) != hosts {
				t.Fatalf("rig: %d and %d neighbors, drops %v", len(dp.neighbors), len(dp.neighbors6), dp.Drops)
			}
			tick(time.Second)
			tick(time.Minute) // all are let go, and the first are removed
			left, ip := len(dp.neighbors)+len(dp.neighbors6), uint32(0)
			for k := range dp.neighbors {
				ip = k.ip
			}
			for k := range dp.neighbors6 {
				host = k.ip
			}
			if left == 0 || left == hosts {
				t.Fatalf("rig: %d of %d neighbors left, want some", left, hosts)
			}
			if v6 {
				p := mkNA(0, host, hostA, gwV6)
				copy(p, gwMAC[:])
				copy(p[6:], hostA[:])
				inject(t, dp, 0, p)
			} else {
				inject(t, dp, 0, mkArp(0, arpOpRequest, hostA, ip, ip, bcast))
			}
			known := func() (all, answered int) {
				for _, nb := range dp.neighbors {
					if all++; nb.State == NeighborReachable {
						answered++
					}
				}
				for _, nb := range dp.neighbors6 {
					if all++; nb.State == NeighborReachable {
						answered++
					}
				}
				return
			}
			if all, answered := known(); all != left || answered != 1 {
				t.Fatalf("%d neighbors, %d have answered, want %d and 1", all, answered, left)
			}
			for range 4 {
				dp.ReapGleans()
			}
			if all, answered := known(); all != 1 || answered != 1 {
				t.Errorf("%d neighbors left, %d have answered, want the one that did", all, answered)
			}
			p := mkL4(wanDst, ip, 17, 1, 2)
			if v6 {
				p = mkV6L4(far, host, 17, 1, 2)
			}
			copy(p, wanMAC[:])
			if out, _ := inject(t, dp, 2, p); out == nil || [6]byte(out) != hostA {
				t.Errorf("a packet to it is not sent")
			}
		})
	}
}

// TestAnswerLeavesRoomToWait: packets that wait for no more than the end of the run
// take no room from those that wait for a neighbor.
func TestAnswerLeavesRoomToWait(t *testing.T) {
	dp, gwMAC := answerRig(t, false)
	to := func(host uint32) []byte {
		p := mkL4(wanDst, host, 17, 1, 2)
		copy(p, wanMAC[:])
		return p
	}
	room := dp.Pool.Cap() / parkedShare
	const first, last = hostIP + 1, hostIP + 2
	for range adjPendCap {
		injectAll(t, dp, 2, to(first))
	}
	dp.parked += room/2 - adjPendCap - 1 // others wait, and there is room for one more before it gets tight
	f := dp.GetFrame()
	add := func(port uint16, p []byte) {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("no buffer")
		}
		copy(dp.Pool.Data(id)[Headroom:], p)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(p)), port)
		f.Buffers[f.N] = id
		f.N++
	}
	add(0, mkArp(0, arpOpReply, hostA, first, gwIP, gwMAC))
	for range 100 {
		add(2, to(first))
	}
	for range adjPendCap {
		add(2, to(last))
	}
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	if got, want := dp.parked-(room/2-adjPendCap-1), adjPendCap; got != want || dp.parkedLate != 0 {
		t.Errorf("%d packets wait for the second host, want %d; %d counted as late", got, want, dp.parkedLate)
	}
}

// TestAnswersThatPanicDoNotComeBack: a panic while a noted adjacency is completed
// happens once, and the ones noted after it are completed by the next run. The
// list outlives ResetAfterPanic, and a run that found the same entry again
// would panic in every turn from then on.
func TestAnswersThatPanicDoNotComeBack(t *testing.T) {
	dp, gwMAC := answerRig(t, false)
	run := func(p []byte, port uint16) {
		f := dp.GetFrame()
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("no buffer")
		}
		copy(dp.Pool.Data(id)[Headroom:], p)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(p)), port)
		f.Buffers[0], f.N = id, 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	// A packet asks for the host, and the host answers: its adjacency is complete.
	p := mkL4(wanDst, uint32(hostIP), 17, 1, 2)
	copy(p, wanMAC[:])
	run(p, 2)
	run(mkArp(0, arpOpReply, hostA, uint32(hostIP), gwIP, gwMAC), 0)
	host := -1
	for i := range dp.Adj {
		if a := &dp.Adj[i]; !a.V6 && a.NextHopIP == uint32(hostIP) && a.L2Len != 0 {
			host = i
		}
	}
	if host < 0 || dp.parked != 0 || len(dp.answered) != 0 {
		t.Fatalf("rig: adjacency %d, %d wait, %d noted", host, dp.parked, len(dp.answered))
	}
	// As it was when the answer had come and the run had not yet ended, behind one
	// that is no adjacency at all: completing that one panics.
	dp.Adj[host].L2Len = 0
	dp.answered = append(dp.answered, uint32(len(dp.Adj))+7, uint32(host))
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("rig: completing an adjacency that is not there did not panic")
			}
		}()
		dp.completeAnswered()
	}()
	dp.ResetAfterPanic()
	if len(dp.answered) != 1 || dp.answered[0] != uint32(host) {
		t.Fatalf("noted after the panic: %v, want the host's adjacency %d alone", dp.answered, host)
	}
	dp.completeAnswered()
	if len(dp.answered) != 0 || dp.Adj[host].L2Len == 0 {
		t.Errorf("after the next run %d are noted and the host's header has %d bytes", len(dp.answered), dp.Adj[host].L2Len)
	}
}
