package pktio

import (
	"math/rand"
	"slices"
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// ringLoad is what arrives at one port before each sweep.
type ringLoad func(sweep int, r *rand.Rand) int

// ringSim lets the same packets arrive at a set of ports, each with a receive ring of depth
// packets, and returns what each port received, what did not fit its ring, and the queues of
// the ports that may still receive with ReceiveInto, nil for the others. With long, one
// packet of fifty is too long for a buffer, so a turn can leave some places free.
func ringSim(ports, depth, sweeps int, burst func(port, sweep int) int, load func(port int) ringLoad, copies, long bool) (got, lost []int, in []*intoRx) {
	g, in := newIntoRig(ports, 1200, 2048)
	if !copies {
		for _, p := range g.ports {
			p.into = nil
		}
	}
	mp := &MultiPort{Ports: g.ports, RX: g.ports}
	mp.refresh()
	got, lost = make([]int, ports), make([]int, ports)
	r := rand.New(rand.NewSource(1))
	ring := waiting(depth+50, 60)
	for i := 0; long && i < len(ring); i += 50 {
		ring[i].Len = 3000
	}
	loads := make([]ringLoad, ports)
	for i := range loads {
		loads[i] = load(i)
	}
	for sweep := range sweeps {
		for i, q := range g.rx {
			q.burst, q.eights, q.recycled = burst(i, sweep), true, q.recycled[:0]
			n := loads[i](sweep, r)
			fits := min(n, depth-len(q.next))
			lost[i] += n - fits
			// The same places of the ring in the same sweep, whatever the port took before.
			q.next = ring[sweep%50:][:len(q.next)+fits]
		}
		f := &dataplane.Frame{}
		mp.sweep(g.dp, f, dataplane.MaxFrame)
		for _, id := range f.Buffers[:f.N] {
			got[g.dp.Pool.Meta(id).InputIf-1]++
		}
		g.dp.Pool.FreeN(f.Buffers[:f.N])
	}
	for i, p := range g.ports {
		if p.into == nil {
			in[i] = nil
		}
	}
	return got, lost, in
}

func steady(n int) ringLoad { return func(int, *rand.Rand) int { return n } }

// TestTheTurnsOfSeveralPortsLoseNothing: together the ports lose no more than with ordinary
// turns only, whether their drivers stop at 32 or fill the vector. A port may lose more only
// if it got more than its part of the vector all the same: another then gets its own.
func TestTheTurnsOfSeveralPortsLoseNothing(t *testing.T) {
	// It is about turns, over very many sweeps. With gaps between the buffers and the
	// checks that go with them it takes eight minutes and finds nothing more.
	t.Setenv("TERAPLANE_POOL_GAP", "")
	const sweeps = 6500
	loads := map[string]func(port, ports int) ringLoad{
		// The last port begins with exactly 32. Later the others leave room for no more when
		// they come first, and with five ports every 65th sweep has the same order.
		"in step": func(port, ports int) ringLoad {
			return func(sweep int, _ *rand.Rand) int {
				switch {
				case port < ports-1 && sweep > 0:
					return 224 / (ports - 1)
				case port < ports-1:
					return 0
				case sweep == 0:
					return 32
				}
				return 64
			}
		},
		"32 for long, then more": func(port, ports int) ringLoad {
			return func(sweep int, _ *rand.Rand) int {
				if sweep%1000 < 900 {
					return 32 / ports * min(port+1, 2)
				}
				return 200 / ports
			}
		},
		"exactly 32, then more": func(port, ports int) ringLoad {
			return func(sweep int, _ *rand.Rand) int {
				if port == 0 && sweep%1000 > 900 {
					return 100
				}
				return 32 * (1 - min(port, 1))
			}
		},
		"idle, and wakes up": func(port, _ int) ringLoad {
			if port == 0 {
				return func(sweep int, _ *rand.Rand) int {
					if sweep%300 < 280 {
						return 0
					}
					return 90
				}
			}
			return steady(15)
		},
		// Two of five sweeps bring packets. The ports in front take 32 each and leave room for
		// the last, which needs it.
		"two of five": func(port, ports int) ringLoad {
			return func(sweep int, _ *rand.Rand) int {
				switch {
				case port < ports-1 && sweep%5 == 0:
					return 64
				case port == ports-1 && sweep%5 < 2:
					return 192
				}
				return 0
			}
		},
		"too much for all": func(int, int) ringLoad { return steady(100) },
		"uneven": func(port, ports int) ringLoad {
			return func(_ int, r *rand.Rand) int { return r.Intn(2*400/ports/(port+1)) / 2 }
		},
		"bursts": func(int, int) ringLoad {
			return func(_ int, r *rand.Rand) int {
				if r.Intn(20) == 0 {
					return 200
				}
				return r.Intn(12)
			}
		},
	}
	for name, load := range loads {
		for ports := range 18 {
			ports, long := 1+ports%9, ports >= 9
			for drivers, burst := range map[string]func(port, sweep int) int{
				"no limit":                  func(int, int) int { return 0 },
				"limit 32":                  func(int, int) int { return 32 },
				"limit 32, the last none":   func(port, _ int) int { return 32 * min(ports-1-port, 1) },
				"limit 32, the first none":  func(port, _ int) int { return 32 * min(port, 1) },
				"limit 32, every other one": func(port, _ int) int { return 32 * (port % 2) },
			} {
				run := func(copies bool) ([]int, []int, []*intoRx) {
					return ringSim(ports, 256, sweeps, burst, func(port int) ringLoad { return load(port, ports) }, copies, long)
				}
				got, lost, _ := run(true)
				want, wantLost, _ := run(false)
				sum, wantSum := 0, 0
				for i := range got {
					sum, wantSum = sum+lost[i], wantSum+wantLost[i]
				}
				for i := range got {
					// What one got more early on another may still have in its ring at the end.
					if lost[i] > wantLost[i] && (sum > wantSum || got[i] <= sweeps*dataplane.MaxFrame/ports) {
						t.Errorf("%s, %d ports, long %v, %s: port %d got %d and lost %d, with ordinary turns only %d and %d",
							name, ports, long, drivers, i, got[i], lost[i], want[i], wantLost[i])
					}
				}
			}
		}
	}
}

// TestAPortsPartFollowsTheOthers: a busy port has its part of the vector as soon as its worker
// reads another one too, and more again without it.
func TestAPortsPartFollowsTheOthers(t *testing.T) {
	g, in := newIntoRig(1, 700, 2048)
	p, q := g.ports[0], g.rx[0]
	q.burst, q.next, p.intoLeft, p.light, p.ask = 32, waiting(1500, 60), recheckTurns, false, 256
	for _, ports := range []int{1, 2, 3, 1, 1} {
		p.SharesWorker(ports)
		f := &dataplane.Frame{}
		p.readBatch(g.dp, f, 256)
		g.dp.Pool.FreeN(f.Buffers[:f.N])
	}
	if want := []int{256, 128, 64, 128, 256}; !slices.Equal(in[0].offers, want) {
		t.Errorf("offered %v, want %v", in[0].offers, want)
	}
}

// TestAPortGrowsAgainAfterATightTurn: a busy port that once had little room beside another
// asks for its whole part again as soon as there is room. A driver is asked for a multiple of
// eight, so it never fills an odd number of buffers.
func TestAPortGrowsAgainAfterATightTurn(t *testing.T) {
	for room, first := range map[int]int{1: 1, 7: 7, 40: 40, 63: 63, 65: 64, 71: 64, 100: 96, 127: 96} {
		g, in := newIntoRig(1, 1200, 2048)
		p, q := g.ports[0], g.rx[0]
		q.burst, in[0].groups, q.next = 32, true, waiting(1000, 60)
		p.intoLeft, p.trust, p.light, p.ask = recheckTurns, recheckTurns, false, 128
		p.SharesWorker(2)
		f := &dataplane.Frame{N: 256 - room}
		p.readBatch(g.dp, f, room)
		g.dp.Pool.FreeN(f.Buffers[256-room : f.N])
		for range 3 { // after fewer than 16 packets it starts over
			f = &dataplane.Frame{}
			p.readBatch(g.dp, f, 256)
			g.dp.Pool.FreeN(f.Buffers[:f.N])
		}
		if o := in[0].offers; o[0] != first || o[len(o)-1] != 128 {
			t.Errorf("room for %d: offered %v, want %d at first and 128 in the end", room, o, first)
		}
	}
}

// TestTwoBusyPortsFillTheVector: each gets half of it, but for the few turns in which a port
// looks how its driver receives. So it is with a smaller vector, too, and then also if the
// driver of the other gives 64 a call.
func TestTwoBusyPortsFillTheVector(t *testing.T) {
	const sweeps = 5000
	for _, vector := range []int{128, 256} {
		for _, second := range []int{32, 64} {
			if vector == 256 && second == 64 {
				continue // it takes 64 in every turn, as it always has, and the first one 128
			}
			g, _ := newIntoRig(2, 1200, 2048)
			mp := &MultiPort{Ports: g.ports, RX: g.ports}
			mp.refresh()
			g.rx[0].burst, g.rx[1].burst = 32, second
			got, none := make([]int, 2), make([]int, 2)
			for range sweeps {
				for _, q := range g.rx {
					q.next, q.recycled = waiting(300, 60), q.recycled[:0]
				}
				f, now := &dataplane.Frame{}, make([]int, 2)
				mp.sweep(g.dp, f, vector)
				for _, id := range f.Buffers[:f.N] {
					now[g.dp.Pool.Meta(id).InputIf-1]++
				}
				g.dp.Pool.FreeN(f.Buffers[:f.N])
				for i, n := range now {
					if got[i] += n; n == 0 {
						none[i]++
					}
				}
			}
			for i, n := range got {
				if part := sweeps * vector / 2; n < part*97/100 || none[i] > 0 {
					t.Errorf("vector of %d, second driver %d a call: port %d got %d packets of its part of %d, and none in %d sweeps",
						vector, second, i, n, part, none[i])
				}
			}
		}
	}
}

func TestAPortsPartOfTheVector(t *testing.T) {
	p := NewPort("nic0", newFakeDevice(1, packetio.Capabilities{Backend: "fake", MaxFrameSize: 128}))
	if n := p.part(256); n != 256 {
		t.Errorf("a port on its own takes %d packets a turn, want 256", n)
	}
	for _, c := range [][3]int{{0, 256, 256}, {1, 256, 256}, {2, 256, 128}, {3, 256, 64}, {4, 256, 64}, {100, 256, 64},
		{1, 128, 128}, {2, 128, 64}, {1, 200, 192}, {1, 32, 64}} {
		if p.SharesWorker(c[0]); p.part(c[1]) != c[2] {
			t.Errorf("one of %d ports takes %d packets of %d a turn, want %d", c[0], p.part(c[1]), c[1], c[2])
		}
	}
}

// TestOneOfManyPortsAsksTwiceOnlyToSee: such a port gets one call a turn, and a second only
// when that can show how its driver receives and it is the last in the sweep.
func TestOneOfManyPortsAsksTwiceOnlyToSee(t *testing.T) {
	for _, c := range []struct {
		room, left int
		last       bool
		calls      int
	}{
		{256, 0, true, 2}, {40, 0, true, 2}, {39, 0, true, 1}, {256, 5, true, 1}, {256, 0, false, 1},
	} {
		g, _ := newIntoRig(1, 700, 2048)
		p, q := g.ports[0], g.rx[0]
		p.SharesWorker(moreCallPorts + 1)
		q.burst, q.next, p.intoLeft = 32, waiting(200, 60), c.left
		if c.last {
			p.ReadLast()
		}
		p.readBatch(g.dp, &dataplane.Frame{}, c.room)
		if q.calls != c.calls {
			t.Errorf("room for %d, %d turns left, last %v: %d calls, want %d", c.room, c.left, c.last, q.calls, c.calls)
		}
	}
}

// TestLastIsForOneTurn: being last in one sweep says nothing about the next, whatever the
// port did in that turn.
func TestLastIsForOneTurn(t *testing.T) {
	for name, turn := range map[string]func(p *Port, q *loopRx){
		"by ReceiveInto": func(p *Port, q *loopRx) { p.intoLeft, p.light = 1, false },
		"nothing there":  func(p *Port, q *loopRx) { q.next = nil },
		"no room":        func(p *Port, q *loopRx) {},
	} {
		g, _ := newIntoRig(1, 700, 2048)
		p, q := g.ports[0], g.rx[0]
		p.SharesWorker(moreCallPorts + 1)
		q.burst, q.next = 32, waiting(200, 60)
		turn(p, q)
		p.ReadLast()
		f, room := &dataplane.Frame{}, 256
		if name == "no room" {
			f.N = dataplane.MaxFrame
		}
		p.readBatch(g.dp, f, room)
		p.intoLeft, p.light = 0, true
		q.next, q.calls = waiting(200, 60), 0
		p.readBatch(g.dp, &dataplane.Frame{}, 256)
		if q.calls != 1 {
			t.Errorf("%s: %d calls in the next turn, want 1", name, q.calls)
		}
	}
}

// TestADriverThatChanges: one that stopped at 32 and then fills the vector is found out
// after recheckTurns turns by ReceiveInto at most, wherever the port stands in the sweep.
// One that goes on stopping there keeps its turns. Only of eight busy ports none ever takes
// one: the seven before the last leave it 32 places, and that does not show it anything.
func TestADriverThatChanges(t *testing.T) {
	const change = 2000
	for ports := 1; ports <= 8; ports++ {
		run := func(sweeps, then int) []*intoRx {
			_, _, in := ringSim(ports, 256, sweeps, func(_, sweep int) int {
				if sweep < change {
					return 32
				}
				return then
			}, func(int) ringLoad { return steady(100) }, true, false)
			return in
		}
		before := run(change, 0)
		// The ports in front may fill the whole vector, and then a port waits for the sweep
		// that begins with it.
		for i, q := range run(change+ports*(recheckTurns+2), 0) {
			if q != nil {
				t.Errorf("%d ports: port %d still takes turns", ports, i)
			}
			if before[i] == nil || len(before[i].offers) == 0 != (ports == 8) {
				t.Errorf("%d ports: port %d: is it right that it took turns, or not, with a driver that stops at 32?", ports, i)
			}
		}
		if ports == 8 {
			continue // see above
		}
		for i, q := range run(2*change, 32) {
			// At most one ordinary turn in recheckTurns, and the first looks.
			if turns := 2 * change; q == nil || len(q.offers) < turns*9/10 {
				t.Errorf("%d ports: port %d does not go on with its turns", ports, i)
			}
		}
	}
}
