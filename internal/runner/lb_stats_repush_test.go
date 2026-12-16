package runner

// Regression (physical repro, PE1/P/PE2 rig): `show loadbalancer` reported zero
// packets for a VIP that was forwarding ~50 kpps, because the standalone
// lb-health-agent re-syncs its (unchanged) backend set once a second and every
// sync rebuilt the workers' LB program — the per-backend counters live in that
// program. This drives the real path: engine -> SetLBBackends -> pushLB ->
// dp.SetLB, with traffic in between.

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

const (
	repushVIP     = "198.51.100.10"
	repushBackend = "10.0.0.11"
)

// lbRepushRunner builds a one-worker runner whose dataplane runs the lb4 node,
// with the VIP's backend reachable (static neighbor) on port 0.
func lbRepushRunner(t *testing.T) (*Runner, *Worker, func()) {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
loadbalancer { vip web { address `+repushVIP+`; protocol udp; port 9000; } }`)
	if err != nil {
		t.Fatal(err)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2,
		IPv4Features: []dataplane.Feature{dataplane.LBFeature(), dataplane.LBRevFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.AddNeighborStatic(0, be32(netip.MustParseAddr(repushBackend)), [6]byte{2, 2, 2, 2, 0, 0x11})
	w, stop := runWorker(dp, &spinIO{})
	r := &Runner{Workers: []*Worker{w}, IfIDs: map[config.LogicalIf]uint16{{Device: "lan"}: 0}}
	r.lbCfg = cfg
	return r, w, stop
}

// udpToVIP builds one UDP packet from a client to the VIP.
func udpToVIP(sport uint16) []byte {
	p := make([]byte, dataplane.EthHeaderLen+dataplane.IPv4HeaderLen+8+10)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1}) // the port's MAC
	binary.BigEndian.PutUint16(p[12:14], dataplane.EtherTypeIPv4)
	h := p[dataplane.EthHeaderLen:]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(len(p)-dataplane.EthHeaderLen))
	h[8] = 64
	h[9] = 17 // UDP
	binary.BigEndian.PutUint32(h[12:16], be32(netip.MustParseAddr("203.0.113.7")))
	binary.BigEndian.PutUint32(h[16:20], be32(netip.MustParseAddr(repushVIP)))
	binary.BigEndian.PutUint16(h[10:12], dataplane.ChecksumIPv4(h[:dataplane.IPv4HeaderLen]))
	l4 := h[dataplane.IPv4HeaderLen:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], 9000)
	binary.BigEndian.PutUint16(l4[4:6], uint16(len(l4)))
	return p
}

// sendVIP injects n packets (distinct flows) on the worker goroutine.
func sendVIP(t *testing.T, w *Worker, base uint16, n int) {
	t.Helper()
	ask(w, func(dp *dataplane.Dataplane) {
		for i := 0; i < n; i++ {
			pkt := udpToVIP(base + uint16(i))
			id, ok := dp.Pool.Alloc()
			if !ok {
				t.Error("pool exhausted")
				return
			}
			copy(dp.Pool.Data(id)[dataplane.Headroom:], pkt)
			dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pkt)), 0)
			f := dp.GetFrame()
			f.Buffers[0] = id
			f.N = 1
			dp.SendFrame(dp.EthernetInput, f)
			dp.RunPending()
		}
	})
}

func lbPkts(r *Runner) (pkts, bytes uint64) {
	for _, v := range r.LBStats() {
		for _, b := range v.Backends {
			pkts += b.Pkts
			bytes += b.Bytes
		}
	}
	return
}

// TestLBStatsSurviveHealthAgentResync: the health agent's once-a-second
// identical sync must leave the counters alone; they stay monotonic and
// nonzero while traffic keeps flowing.
func TestLBStatsSurviveHealthAgentResync(t *testing.T) {
	r, w, stop := lbRepushRunner(t)
	defer stop()

	sync := func() {
		r.SetLBBackends(map[string][]LBBackendEntry{
			"web": {{Address: netip.MustParseAddr(repushBackend), Weight: 1}},
		})
	}
	sync() // the agent's first sync: the backend appears

	const rounds, perRound = 10, 25
	var last uint64
	for i := 0; i < rounds; i++ {
		sendVIP(t, w, uint16(20000+i*perRound), perRound)
		sync() // the same set again, exactly as the agent re-sends it
		got, gotBytes := lbPkts(r)
		if got < last {
			t.Fatalf("round %d: counters went backwards: %d -> %d (a re-sync reset them)", i, last, got)
		}
		if want := uint64((i + 1) * perRound); got != want {
			t.Fatalf("round %d: %d packets counted, want %d", i, got, want)
		}
		if gotBytes == 0 {
			t.Fatalf("round %d: %d packets but zero bytes", i, got)
		}
		last = got
	}
}

// TestLBIdenticalResyncIsNoOp: a sync that changes nothing must not re-program
// the workers at all (no Maglev rebuild, no adjacency refcount churn), while a
// real change must still reach them.
func TestLBIdenticalResyncIsNoOp(t *testing.T) {
	r, _, stop := lbRepushRunner(t)
	defer stop()

	sync := func(bes ...LBBackendEntry) {
		r.SetLBBackends(map[string][]LBBackendEntry{"web": bes})
	}
	b1 := LBBackendEntry{Address: netip.MustParseAddr(repushBackend), Weight: 1}
	b2 := LBBackendEntry{Address: netip.MustParseAddr("10.0.0.12"), Weight: 1}

	sync(b1)
	first := r.lbPushed
	if first == nil {
		t.Fatal("the first sync did not program the workers")
	}
	for i := 0; i < 5; i++ {
		sync(b1)
		if r.lbPushed != first {
			t.Fatalf("re-sync #%d re-programmed the workers for an unchanged backend set", i+1)
		}
	}
	// the agents can hand the same set in any order (the engine merges them by
	// map iteration): still the same effective program.
	r.SetLBBackends(map[string][]LBBackendEntry{"web": {b2, b1}})
	reordered := r.lbPushed
	if reordered == first {
		t.Fatal("adding a backend did not re-program the workers")
	}
	r.SetLBBackends(map[string][]LBBackendEntry{"web": {b1, b2}})
	if r.lbPushed != reordered {
		t.Fatal("the same backend set in a different order re-programmed the workers")
	}
	// a weight change (drain) is a real change and must be pushed
	r.SetLBBackends(map[string][]LBBackendEntry{"web": {b1, {Address: b2.Address, Weight: 0}}})
	if r.lbPushed == reordered {
		t.Fatal("draining a backend (weight 0) did not re-program the workers")
	}
}

// TestLBStatsFollowBackendChange: when the set really changes, the surviving
// backend keeps its history, the one that left disappears, and the new one
// starts counting.
func TestLBStatsFollowBackendChange(t *testing.T) {
	r, w, stop := lbRepushRunner(t)
	defer stop()
	b1 := netip.MustParseAddr(repushBackend)
	b2 := netip.MustParseAddr("10.0.0.12")

	r.SetLBBackends(map[string][]LBBackendEntry{"web": {{Address: b1, Weight: 1}}})
	sendVIP(t, w, 20000, 20)
	if got, _ := lbPkts(r); got != 20 {
		t.Fatalf("%d packets counted, want 20", got)
	}

	// b2 joins: b1 keeps its 20, b2 starts at zero
	r.SetLBBackends(map[string][]LBBackendEntry{"web": {{Address: b1, Weight: 1}, {Address: b2, Weight: 1}}})
	st := r.LBStats()
	if len(st) != 1 || len(st[0].Backends) != 2 {
		t.Fatalf("want 1 VIP with 2 backends, got %+v", st)
	}
	for _, b := range st[0].Backends {
		switch b.Addr {
		case b1.String():
			if b.Pkts != 20 {
				t.Fatalf("surviving backend: %d packets, want 20", b.Pkts)
			}
		case b2.String():
			if b.Pkts != 0 {
				t.Fatalf("joining backend: %d packets, want 0", b.Pkts)
			}
		default:
			t.Fatalf("unexpected backend %s", b.Addr)
		}
	}

	// b1 leaves: its counters go with it, b2 remains
	r.SetLBBackends(map[string][]LBBackendEntry{"web": {{Address: b2, Weight: 1}}})
	st = r.LBStats()
	if len(st) != 1 || len(st[0].Backends) != 1 || st[0].Backends[0].Addr != b2.String() {
		t.Fatalf("withdrawn backend still present: %+v", st)
	}
	if st[0].Backends[0].Pkts != 0 {
		t.Fatalf("remaining backend inherited counters: %d, want 0", st[0].Backends[0].Pkts)
	}
}
