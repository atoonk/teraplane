package dataplane

import (
	"testing"
	"time"
)

// Dynamic-neighbor ECMP across worker replicas. Each replica is an independent
// Dataplane (shared-nothing); an ARP reply reaches only the replica whose queue
// RSS-hashed it, so that replica LEARNS and emits a NeighborEvent, which the
// runner fans to every peer. This test drives that end to end with the runner's
// fan-out simulated inline (ApplyNeighborEvent), covering learn, MAC change,
// expiry/withdrawal, and re-learn while multipath traffic flows.

// ecmpReplica builds one replica: 3 interfaces, an ECMP route over three
// next hops, but NO neighbors (adjacencies start incomplete). clk is the shared
// controllable clock. Returns the replica and the three next-hop IPs.
func ecmpReplica(t *testing.T, clk *time.Time) (*Dataplane, [3]uint32) {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.Clock = func() time.Time { return *clk }
	var nh [3]uint32
	for i := 0; i < 3; i++ {
		dp.SetPortMAC(uint16(i), [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
		dp.SetInterfaceAddr(uint16(i), 0x0a000001+uint32(i)<<8) // 10.0.i.1
		nh[i] = 0x0a000002 + uint32(i)<<8                       // 10.0.i.2
	}
	dp.AddRouteV4Multi(0x01000000, 8, nh[:], []uint16{0, 1, 2})
	return dp, nh
}

// forwardMACs sends N varied flows and returns the egress-MAC histogram (empty
// MAC entry counts drops).
func forwardMACs(t *testing.T, dp *Dataplane, n int) map[[6]byte]int {
	t.Helper()
	h := map[[6]byte]int{}
	for i := 0; i < n; i++ {
		out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, flowSrc(i), uint16(1024+i), 80, 6))
		var m [6]byte
		// count only a genuine forward (EtherType IPv4). An unresolved packet
		// diverts to ARP, whose broadcast REQUEST would otherwise be captured as
		// egress — that is a drop of the data packet, so bucket it as empty.
		if len(out) >= 14 && out[12] == 0x08 && out[13] == 0x00 {
			copy(m[:], out[0:6])
		}
		h[m]++
	}
	return h
}

func TestDynNeighborECMPMultiReplica(t *testing.T) {
	clk := time.Unix(1000, 0)
	const replicas = 3
	reps := make([]*Dataplane, replicas)
	var nh [3]uint32
	for w := range reps {
		reps[w], nh = ecmpReplica(t, &clk)
	}
	peerMAC := [3][6]byte{{2, 0xaa, 0, 0, 0, 1}, {2, 0xaa, 0, 0, 0, 2}, {2, 0xaa, 0, 0, 0, 3}}

	// simulate the runner: replica 0 is the only one that receives ARP replies;
	// its NeighborPublish captures the events, which we fan to every replica.
	var events []NeighborEvent
	reps[0].NeighborPublish = func(ev NeighborEvent) { events = append(events, ev) }
	fanOut := func() {
		for _, ev := range events {
			for _, dp := range reps {
				dp.ApplyNeighborEvent(ev)
			}
		}
		events = nil
	}

	// before resolution: every replica drops ECMP traffic (incomplete adjacencies).
	for w, dp := range reps {
		if h := forwardMACs(t, dp, 60); h[[6]byte{}] != 60 {
			t.Fatalf("replica %d forwarded before resolution: %v", w, h)
		}
	}

	// LEARN: ARP replies for all three next hops arrive on replica 0 only.
	for i := 0; i < 3; i++ {
		inject(t, reps[0], uint16(i), mkArp(0, arpOpReply, peerMAC[i], nh[i], 0x0a000001+uint32(i)<<8, [6]byte{2, 0, 0, 0, 0, byte(i + 1)}))
	}
	if len(events) != 3 {
		t.Fatalf("replica 0 emitted %d neighbor events, want 3", len(events))
	}
	fanOut()

	// now EVERY replica forwards and distributes across the three learned paths,
	// and a given flow lands on the same path on all replicas.
	for w, dp := range reps {
		h := forwardMACs(t, dp, 300)
		if h[[6]byte{}] != 0 {
			t.Fatalf("replica %d still dropping after publish: %d drops", w, h[[6]byte{}])
		}
		for i := 0; i < 3; i++ {
			if h[peerMAC[i]] == 0 {
				t.Fatalf("replica %d: path %d unused after publish", w, i)
			}
		}
	}
	assertSameFlowPaths(t, reps)

	// MAC CHANGE: next hop 1 moves (new MAC), learned on replica 0, fanned out.
	newMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	inject(t, reps[0], 1, mkArp(0, arpOpReply, newMAC, nh[1], 0x0a000101, [6]byte{2, 0, 0, 0, 0, 2}))
	fanOut()
	for w, dp := range reps {
		h := forwardMACs(t, dp, 300)
		if h[peerMAC[1]] != 0 {
			t.Fatalf("replica %d still using the old MAC after a move", w)
		}
		if h[newMAC] == 0 {
			t.Fatalf("replica %d did not pick up the new MAC", w)
		}
	}

	// EXPIRY / WITHDRAWAL: advance past the neighbor TTL; every replica's own
	// NeighborTick ages the entries out (consistent Expires), so all drop again.
	clk = clk.Add(neighborTTL + time.Second)
	for _, dp := range reps {
		dp.NeighborTick(clk)
	}
	for w, dp := range reps {
		if h := forwardMACs(t, dp, 60); h[[6]byte{}] != 60 {
			t.Fatalf("replica %d forwarding after neighbor expiry: %v", w, h)
		}
	}

	// RE-LEARN: a fresh reply on replica 0 restores forwarding everywhere.
	for i := 0; i < 3; i++ {
		inject(t, reps[0], uint16(i), mkArp(0, arpOpReply, peerMAC[i], nh[i], 0x0a000001+uint32(i)<<8, [6]byte{2, 0, 0, 0, 0, byte(i + 1)}))
	}
	fanOut()
	for w, dp := range reps {
		if h := forwardMACs(t, dp, 90); h[[6]byte{}] != 0 {
			t.Fatalf("replica %d not restored after re-learn: %d drops", w, h[[6]byte{}])
		}
	}
	// pools clean on every replica.
	for w, dp := range reps {
		if dp.Pool.NumFree() != dp.Pool.Cap() {
			t.Fatalf("replica %d buffer leak", w)
		}
	}
}

// assertSameFlowPaths: a given flow egresses the same MAC on every replica.
func assertSameFlowPaths(t *testing.T, reps []*Dataplane) {
	t.Helper()
	for i := 0; i < 120; i++ {
		pkt := mkV4Flow(0x01020304, flowSrc(i), uint16(1024+i), 80, 6)
		var first [6]byte
		for w, dp := range reps {
			out, _ := inject(t, dp, 0, pkt)
			if out == nil {
				t.Fatalf("replica %d dropped flow %d", w, i)
			}
			var m [6]byte
			copy(m[:], out[0:6])
			if w == 0 {
				first = m
			} else if m != first {
				t.Fatalf("flow %d diverged: w0=%x w%d=%x", i, first, w, m)
			}
		}
	}
}
