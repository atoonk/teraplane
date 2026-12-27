package pktio

import (
	"slices"
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// waiting is n frames of ln bytes each.
func waiting(n, ln int) (d []packetio.Desc) {
	for i := 0; i < n; i++ {
		d = append(d, packetio.Desc{Addr: uint64(i%299*loopStride + 128), Len: uint32(ln)})
	}
	return d
}

// TestReceiveCalls: how often a port's queue is asked in one turn, and what
// comes of it.
func TestReceiveCalls(t *testing.T) {
	for _, c := range []struct {
		name                string
		burst, wait, have   int // the driver's cap, frames waiting, packets already in the vector
		max                 int
		wantCalls, wantPkts int
	}{
		{"nothing waits", 32, 0, 0, 256, 1, 0},
		{"one packet", 32, 1, 0, 256, 1, 1},
		{"light traffic", 32, 31, 0, 256, 1, 31},
		{"just a burst", 32, 32, 0, 256, 2, 32},
		{"a little more", 32, 40, 0, 256, 2, 40},
		{"two bursts", 32, 64, 0, 256, 2, 64},
		{"never a third call", 32, 1000, 0, 256, 2, 64},
		{"room for one burst", 32, 1000, 224, 32, 1, 32},
		{"room for one and a half", 32, 1000, 208, 48, 2, 48},
		{"a driver without a cap, 33", 0, 33, 0, 256, 1, 33},
		{"a driver without a cap, 40", 0, 40, 0, 256, 1, 40},
		{"a driver without a cap, 64", 0, 64, 0, 256, 1, 64},
		{"a driver without a cap, all", 0, 1000, 0, 256, 1, 256},
		{"a driver that gives 64", 64, 1000, 0, 256, 1, 64},
		{"a driver that gives 16", 16, 1000, 0, 256, 1, 16},
	} {
		g := newLoopRig(1, 700, 2048)
		p, q := g.ports[0], g.rx[0]
		q.burst, q.next = c.burst, waiting(c.wait, 60)
		f := &dataplane.Frame{N: c.have}
		n := p.readBatch(g.dp, f, c.max)
		if n != c.wantPkts || q.calls != c.wantCalls || f.N != c.have+n || p.Sweeps != 1 || len(q.recycled) != n {
			t.Errorf("%s: %d packets in %d calls (vector of %d, %d sweeps, %d frames recycled), want %d in %d",
				c.name, n, q.calls, f.N, p.Sweeps, len(q.recycled), c.wantPkts, c.wantCalls)
		}
	}
}

// TestSecondCallKeepsTheLimit: a driver without a cap that happened to give
// just a burst may give any number in the second call.
func TestSecondCallKeepsTheLimit(t *testing.T) {
	g := newLoopRig(1, 700, 2048)
	p, q := g.ports[0], g.rx[0]
	q.next, q.later = waiting(32, 60), waiting(200, 60)
	if n := p.readBatch(g.dp, &dataplane.Frame{}, dataplane.MaxFrame); n != 64 || q.calls != 2 {
		t.Errorf("%d packets in %d calls, want 64 in 2", n, q.calls)
	}
}

// TestDroppedFramesEndATurn: a flood of oversized frames gets the same two
// calls as any other traffic.
func TestDroppedFramesEndATurn(t *testing.T) {
	g := newLoopRig(1, 700, 2048)
	p, q := g.ports[0], g.rx[0]
	q.burst, q.next = 32, waiting(1000, 3000)
	if n := p.readBatch(g.dp, &dataplane.Frame{}, dataplane.MaxFrame); n != 0 || q.calls != 2 || p.RxOversize != 64 {
		t.Errorf("%d packets, %d calls, %d too long; want 0, 2 and 64", n, q.calls, p.RxOversize)
	}
}

// TestSecondCallLeavesBuffers: it is made only when the pool has a buffer for all
// that the vector can still take. Frames that find none are lost, those that
// wait in the ring are not.
func TestSecondCallLeavesBuffers(t *testing.T) {
	for _, c := range []struct{ buffers, have, calls, pkts, lost int }{
		{0, 0, 1, 0, 32}, {20, 0, 1, 20, 12}, {32, 0, 1, 32, 0}, {64, 0, 1, 32, 0}, {255, 0, 1, 32, 0}, {256, 0, 2, 64, 0},
		{155, 100, 1, 32, 0}, {156, 100, 2, 64, 0}, // 100 packets of other ports are in the vector
	} {
		g := newLoopRig(1, 700, 2048)
		p, q := g.ports[0], g.rx[0]
		for g.dp.Pool.NumFree() > c.buffers {
			g.dp.Pool.Alloc()
		}
		q.burst, q.next = 32, waiting(100, 60)
		n := p.readBatch(g.dp, &dataplane.Frame{N: c.have}, dataplane.MaxFrame-c.have)
		if n != c.pkts || q.calls != c.calls || int(p.RxNoBuffer) != c.lost {
			t.Errorf("%d buffers, %d packets there: %d packets in %d calls, %d lost; want %d in %d and %d lost",
				c.buffers, c.have, n, q.calls, p.RxNoBuffer, c.pkts, c.calls, c.lost)
		}
	}
}

// TestPortsLeaveEachOtherBuffers: what one call a port could take without a loss
// is still taken without one.
func TestPortsLeaveEachOtherBuffers(t *testing.T) {
	for buffers := 96; buffers <= 300; buffers++ {
		g := newLoopRig(3, buffers, 2048)
		mp := NewMultiPort(g.ports...)
		for _, q := range g.rx {
			q.burst, q.next = 32, waiting(64, 60)
		}
		f := &dataplane.Frame{}
		mp.Sweep(g.dp, f, dataplane.MaxFrame)
		for i, p := range g.ports {
			if p.RxNoBuffer != 0 || p.RxPackets < 32 {
				t.Fatalf("%d buffers: port %d got %d packets and lost %d", buffers, i, p.RxPackets, p.RxNoBuffer)
			}
		}
	}
}

// TestManyPortsGetOneCall: with more than four ports on a worker each is asked
// once a turn, also when the fifth comes and goes while the router runs.
func TestManyPortsGetOneCall(t *testing.T) {
	g := newLoopRig(6, 2000, 2048)
	mp := NewMultiPort(slices.Clone(g.ports[:4])...) // it empties the slot of a port that goes
	check := func(what string, want int) {
		t.Helper()
		for i, q := range g.rx {
			q.burst, q.next, q.calls = 32, waiting(100, 60), 0
			g.ports[i].RxPackets = 0
		}
		f := &dataplane.Frame{}
		mp.Sweep(g.dp, f, dataplane.MaxFrame)
		g.dp.Pool.FreeN(f.Buffers[:f.N])
		for i, p := range mp.Ports {
			if p != nil && p.Receives() && (g.rx[i].calls != want || p.RxPackets != uint64(32*want)) {
				t.Errorf("%s: port %d was asked %d times and gave %d packets, want %d times", what, i, g.rx[i].calls, p.RxPackets, want)
			}
		}
	}
	check("four ports", 2)
	mp.AddPort(g.ports[4], 4)
	check("five", 1)
	mp.RemovePort(2)
	check("one of five gone", 2)
	mp.AddPort(g.ports[2], 2)
	check("and back", 1)
	mp.RemovePort(4)
	g.ports[5].rxq = nil // only transmits: it is not read
	mp.AddPort(g.ports[5], 4)
	check("a fifth that only transmits", 2)
}

type loopWaiter struct{}

func (loopWaiter) Waiting(int) bool { return true }

// TestHeldPortIsReadOnce: the receive hold has gathered the batch already.
func TestHeldPortIsReadOnce(t *testing.T) {
	g := newLoopRig(1, 700, 2048)
	p, q := g.ports[0], g.rx[0]
	p.hold.waiter = loopWaiter{}
	q.burst, q.next = 32, waiting(100, 60)
	if n := p.readBatch(g.dp, &dataplane.Frame{}, dataplane.MaxFrame); n != 32 || q.calls != 1 {
		t.Errorf("%d packets in %d calls, want 32 in 1", n, q.calls)
	}
}

// TestBusyPortsShareAWorker: with every port full each gets the same, and
// waits for fewer turns than there are ports. A light port beside full ones
// gets all of its packets.
func TestBusyPortsShareAWorker(t *testing.T) {
	for _, ports := range []int{1, 2, 3, 4, 5, 9, 17} {
		for _, light := range []bool{false, true} {
			g := newLoopRig(ports, 700, 2048)
			mp := NewMultiPort(g.ports...)
			wait := make([]int, ports)
			sent := uint64(0)
			for turn := 1; turn <= 40*ports; turn++ {
				for i, q := range g.rx {
					q.burst = 32
					if q.recycled = q.recycled[:0]; i == 0 && light {
						if turn%ports == 0 { // as often as it is sure to be reached
							q.next = append(q.next, waiting(3, 60)...)
							sent += 3
						}
					} else if len(q.next) < 64 {
						q.next = waiting(290, 60)
					}
				}
				before := make([]uint64, ports)
				for i, p := range g.ports {
					before[i] = p.RxPackets
				}
				f := &dataplane.Frame{}
				mp.Sweep(g.dp, f, dataplane.MaxFrame)
				for i, p := range g.ports {
					if p.RxPackets != before[i] || (i == 0 && light) {
						wait[i] = 0
					} else if wait[i]++; wait[i] >= ports {
						t.Fatalf("%d ports: port %d got nothing in %d turns", ports, i, wait[i])
					}
				}
				g.dp.Pool.FreeN(f.Buffers[:f.N])
			}
			if light {
				if p := g.ports[0]; p.RxPackets+uint64(len(g.rx[0].next)) != sent || len(g.rx[0].next) > 6 {
					t.Errorf("%d ports: %d of %d packets of the light port, %d still wait", ports, p.RxPackets, sent, len(g.rx[0].next))
				}
				continue
			}
			for i, p := range g.ports {
				if p.RxPackets != g.ports[0].RxPackets {
					t.Errorf("%d ports: %d packets of port %d, %d of port 0", ports, p.RxPackets, i, g.ports[0].RxPackets)
				}
			}
		}
	}
}
