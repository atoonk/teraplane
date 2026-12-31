package dataplane

import (
	"encoding/binary"
	"testing"
	"time"
)

// Packets for many neighbors that nobody answers for leave most buffers to other traffic, which goes on, and a neighbor that
// does answer gets the packet that waited for it. They are freed as before, and then others may wait.
func TestParkedPacketsLeaveBuffers(t *testing.T) {
	dp, clock := arpTestRig(t)
	ourMAC := [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}
	known := func(when string) {
		t.Helper()
		out, _ := inject(t, dp, 0, mkVlanPacket(0, 0x01000007))
		if out == nil || [6]byte(out[:6]) != peerMACTest || out[12] != 8 || out[13] != 0 {
			t.Errorf("%s: a packet for a known neighbor is not sent: %x", when, out)
		}
	}
	inject(t, dp, 0, mkVlanPacket(0, 0x01000007))
	inject(t, dp, 0, mkArp(0, arpOpReply, peerMACTest, peerIPTest, 0x0a020001, ourMAC))
	if dp.parked != 0 {
		t.Fatalf("%d buffers wait, and the neighbor has answered", dp.parked)
	}
	known("before")
	const silent = 2000
	for i := range uint32(silent) {
		dp.AddRouteVia(uint16(0x2000+i), 0x0a030001+i, 0)
	}
	for round := range 2 {
		drops := dp.Drops[ErrArpPending]
		for i := range uint32(silent) {
			for k := range adjPendCap {
				out, _ := inject(t, dp, 0, mkVlanPacket(0, (0x2000+i)<<16|7))
				// Each is asked for, whether or not its packets may wait.
				if k == 0 && round == 0 && (len(out) < 42 || out[13] != 6 || binary.BigEndian.Uint32(out[38:42]) != 0x0a030001+i) {
					t.Fatalf("neighbor %d is not asked for: %x", i, out)
				}
			}
		}
		if round == 0 {
			waiting := map[uint32]int{}
			for i := range dp.Adj {
				waiting[dp.Adj[i].NextHopIP] += len(dp.Adj[i].pending)
			}
			for i, want := range map[uint32]int{0: 8, 63: 8, 64: 1, 575: 1, 576: 0, 1999: 0} {
				if n := waiting[0x0a030001+i]; n != want {
					t.Errorf("%d packets wait for neighbor %d, want %d", n, i, want)
				}
			}
		}
		// Of a pool of 8192 there are 1024: 64 neighbors with eight packets, and 512 with one.
		if held := dp.Pool.Cap() - dp.Pool.NumFree(); dp.Pool.Cap() != 8192 || held != 1024 || dp.parked != held {
			t.Errorf("round %d: %d of %d buffers are held, %d by count", round, held, dp.Pool.Cap(), dp.parked)
		}
		// In the second round two of them have answered.
		if n := dp.Drops[ErrArpPending] - drops; n != uint64((silent-2*round)*adjPendCap-1024) {
			t.Errorf("round %d: %d packets are counted as dropped", round, n)
		}
		known("with many waiting")
		if round == 0 {
			// The 500th has one packet waiting, and gets it when it answers.
			const late = 0x0a030001 + 499
			mac := [6]byte{2, 0xee, 0, 0, 5, 0}
			out, _ := inject(t, dp, 0, mkArp(0, arpOpReply, mac, late, 0x0a020001, ourMAC))
			if out == nil || [6]byte(out[:6]) != mac || dp.parked != 1023 {
				t.Errorf("the neighbor has answered, and %x is sent; %d wait", out, dp.parked)
			}
			// The 2000th has none, but it was asked for, and is found.
			inject(t, dp, 0, mkArp(0, arpOpReply, mac, 0x0a030001+1999, 0x0a020001, ourMAC))
			if out, _ := inject(t, dp, 0, mkVlanPacket(0, (0x2000+1999)<<16|7)); out == nil || [6]byte(out[:6]) != mac {
				t.Errorf("a neighbor whose packets were dropped is not found: %x", out)
			}
			*clock = clock.Add(pendSweepAfter + time.Millisecond)
			dp.NeighborTick(*clock)
			if dp.parked != 0 || dp.Pool.NumFree() != dp.Pool.Cap() {
				t.Errorf("%d buffers wait after the sweep, %d of %d are free", dp.parked, dp.Pool.NumFree(), dp.Pool.Cap())
			}
		}
	}
	dp.ResetAfterPanic()
	if dp.parked != 0 {
		t.Errorf("%d buffers wait after a reset", dp.parked)
	}
}

// A packet in several buffers counts with all of them.
func TestParkedChainCounts(t *testing.T) {
	dp, _ := arpTestRig(t)
	inject(t, dp, 0, mkVlanPacket(0, 0x01000007)) // makes the adjacency
	one := dp.parked
	id, ok := dp.Pool.AllocChainFrom(make([]byte, 5000))
	if !ok {
		t.Fatal("pool exhausted")
	}
	var ai uint32
	for i := range dp.Adj {
		if len(dp.Adj[i].pending) != 0 {
			ai = uint32(i)
		}
	}
	want := one + dp.Pool.ChainCapacity(5000)
	if !dp.parkPending(ai, id) || one != 1 || dp.parked != want {
		t.Errorf("%d buffers, then %d, want 1 and %d", one, dp.parked, want)
	}
	dp.dropPending(&dp.Adj[ai])
	if dp.parked != 0 {
		t.Errorf("%d buffers wait", dp.parked)
	}
	// One that has more buffers than there is room for does not wait, and the caller goes on having it.
	dp.parked = dp.Pool.Cap()/parkedShare - 2
	if id, ok = dp.Pool.AllocChainFrom(make([]byte, 5000)); !ok || dp.parkPending(ai, id) || dp.parked != dp.Pool.Cap()/parkedShare-2 {
		t.Errorf("%d buffers wait", dp.parked)
	}
	if dp.Pool.FreeChain(id); dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Errorf("%d of %d buffers are free", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}
