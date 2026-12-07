package dataplane

// Regression: an idempotent LB re-program must not erase the per-backend
// forwarding counters. A health agent re-syncs its (unchanged) backend set
// every second; each sync rebuilt the lbTable, and pkts/bytes live on the
// lbBackend objects inside it, so `show loadbalancer` read ~zero for a VIP that
// was forwarding hundreds of thousands of packets a second.

import "testing"

// lbConfigFor rebuilds the same LBConfig lbRig programmed, so a test can push
// it again verbatim (what the health agent's repeated sync does).
func lbConfigFor(vipPort uint16, backends ...uint32) LBConfig {
	bes := make([]LBBackendConfig, len(backends))
	for i, b := range backends {
		bes[i] = LBBackendConfig{Addr: b, Weight: 1, IfID: 0}
	}
	return LBConfig{VIPs: []LBVIPConfig{{
		Addr: lbVIP4, Proto: protoTCP, Port: vipPort, Mode: LBModeDSRL2, Backends: bes}}}
}

func lbTotalPkts(t *testing.T, dp *Dataplane) (pkts, bytes uint64) {
	t.Helper()
	for _, v := range dp.LBStats() {
		for _, b := range v.Backends {
			pkts += b.Pkts
			bytes += b.Bytes
		}
	}
	return
}

// TestLBCountersSurviveIdenticalRebuild: re-pushing the identical program keeps
// the counters, and traffic after it keeps adding to them (monotonic).
func TestLBCountersSurviveIdenticalRebuild(t *testing.T) {
	dp := lbRig(t, 80, lbB1, lbB2)
	const flows = 40
	send := func(base uint16) {
		for sp := base; sp < base+flows; sp++ {
			if out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sp, 80)); out == nil {
				t.Fatalf("flow sport %d dropped", sp)
			}
		}
	}
	send(20000)
	before, beforeBytes := lbTotalPkts(t, dp)
	if before != flows {
		t.Fatalf("before rebuild: %d packets counted, want %d", before, flows)
	}

	// the health agent re-syncs the same backend set, ten times over
	for i := 0; i < 10; i++ {
		dp.SetLB(lbConfigFor(80, lbB1, lbB2))
		got, gotBytes := lbTotalPkts(t, dp)
		if got != before || gotBytes != beforeBytes {
			t.Fatalf("idempotent re-sync #%d reset the counters: %d pkts/%d bytes, want %d/%d",
				i+1, got, gotBytes, before, beforeBytes)
		}
	}

	send(30000)
	after, _ := lbTotalPkts(t, dp)
	if after != 2*flows {
		t.Fatalf("after rebuild: %d packets counted, want %d (counters must stay cumulative)", after, 2*flows)
	}
}

// TestLBCountersCarryAcrossBackendChange: when the set genuinely changes, the
// backends that stay keep their history; a new one starts at zero and a
// removed one's counters go with it.
func TestLBCountersCarryAcrossBackendChange(t *testing.T) {
	dp := lbRig(t, 80, lbB1)
	const flows = 20
	for sp := uint16(20000); sp < 20000+flows; sp++ {
		if out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sp, 80)); out == nil {
			t.Fatalf("flow sport %d dropped", sp)
		}
	}
	dp.SetLB(lbConfigFor(80, lbB1, lbB2)) // b2 joins
	for _, v := range dp.LBStats() {
		for _, b := range v.Backends {
			switch b.Addr {
			case v4str(lbB1):
				if b.Pkts != flows {
					t.Fatalf("surviving backend lost its counters: %d, want %d", b.Pkts, flows)
				}
			case v4str(lbB2):
				if b.Pkts != 0 {
					t.Fatalf("new backend started at %d packets, want 0", b.Pkts)
				}
			}
		}
	}
}
