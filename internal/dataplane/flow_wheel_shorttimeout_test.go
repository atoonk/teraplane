package dataplane

import "testing"

// A flow whose idle timeout is shorter than one wheel tick is filed, when it
// is created early in a tick, into the slot the clock is in. The control-plane
// cursor walks that slot shard by shard through the tick, so in the shards it
// has already visited the record sits behind the cursor and is not looked at
// again until the datapath cursor happens to reach it (it advances only with
// traffic) or the wheel comes round, 8192 seconds later. Lab 400 configures
// `icmp 5` and saw exactly this once in about thirty runs: an ICMP flow still
// listed 40 seconds after its last packet.
//
// Every second of a tick is tried, with enough keys to land in every shard,
// and the clock is stepped a second at a time the way the ticker steps it.
func TestFlowShortTimeoutExpiresWhereverInTheTickItStarts(t *testing.T) {
	for phase := int64(0); phase < flowTickSec; phase++ {
		ft := newTestFlowTable(t, 4096)
		ft.timeouts.icmp = 5
		base := ft.epoch
		now := base
		ft.sweepControlPlane(now) // the ticker's first tick starts the schedule
		for now < base+3*flowTickSec+phase {
			now++
			ft.sweepControlPlane(now)
		}
		// Created after this second's sweep, as a packet between two ticks is.
		const n = 512
		for i := uint32(0); i < n; i++ {
			mustCreate(t, ft, fk(flowProtoICMP, 0x0a000001+i, 0x0b000001, uint16(i), 0), ft.nowSec(now))
		}
		// Timeout 5 s, plus the tick the deadline falls in, plus one tick of
		// slack for a record visited just before its deadline: 21 s. Give 30.
		for s := 0; s < 30; s++ {
			now++
			ft.sweepControlPlane(now)
		}
		if got := ft.active(); got != 0 {
			t.Errorf("created %d s into a tick: %d of %d flows with a 5 s timeout are still live 30 s later", phase, got, n)
		}
		verifyClean(t, ft, "after short-timeout expiry")
	}
}
