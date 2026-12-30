package pktio

import (
	"math/rand"
	"testing"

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

// TestTheTurnsOfSeveralPortsLoseNothing: no port loses more than with ordinary turns only,
// whether its driver stops at 32 or fills the vector, and whatever the drivers of the
// others do.
func TestTheTurnsOfSeveralPortsLoseNothing(t *testing.T) {
	// It is about turns, over very many sweeps. With gaps between the buffers and the
	// checks that go with them it takes eight minutes and finds nothing more.
	t.Setenv("TERAPLANE_POOL_GAP", "")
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
					return ringSim(ports, 256, 6500, burst, func(port int) ringLoad { return load(port, ports) }, copies, long)
				}
				got, lost, _ := run(true)
				want, wantLost, _ := run(false)
				for i := range got {
					// What one got more early on another may still have in its ring at the end.
					if lost[i] > wantLost[i] {
						t.Errorf("%s, %d ports, long %v, %s: port %d got %d and lost %d, with ordinary turns only %d and %d",
							name, ports, long, drivers, i, got[i], lost[i], want[i], wantLost[i])
					}
				}
			}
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
