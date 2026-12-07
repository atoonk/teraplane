package dataplane

// The hairpinned-packets counter (`show nat`, teraplane_nat_hairpin_packets_total)
// counts every packet the NAT turns back to an inside host.
//
// It used to count only the packets that found no session to restore them.
// Between two subscribers that is the first packet: its answer is restored by
// the session the first packet opened, and from then on each side's packets
// are restored by the other side's session. A conversation of any length read
// as one hairpinned packet.

import "testing"

// hairpinned is the number `show nat` reports: the worker's count and the
// store's, added.
func hairpinned(dp *Dataplane, h *CGStoreHandle) uint64 {
	return dp.Nat.Hairpin + h.st.hairpin.Load()
}

// Two subscribers talking through their public mappings: every packet of the
// conversation is counted, once.
func TestHairpinCountsEveryPacket(t *testing.T) {
	dp, h, extA, extB := adfRig(t, false)
	if got := hairpinned(dp, h); got != 0 {
		t.Fatalf("setup: %d hairpinned before any packet between the two", got)
	}
	for i := 1; i <= 3; i++ {
		insideTurn(t, dp, mkUDPPol(adfA, natExt, 7000, extB), "request")
		if got, want := hairpinned(dp, h), uint64(2*i-1); got != want {
			t.Fatalf("round %d: hairpinned %d after the request, want %d", i, got, want)
		}
		insideTurn(t, dp, mkUDPPol(adfB, natExt, 6000, extA), "answer")
		if got, want := hairpinned(dp, h), uint64(2*i); got != want {
			t.Fatalf("round %d: hairpinned %d after the answer, want %d", i, got, want)
		}
	}
}

// A one-way stream to another subscriber's mapping, which no session ever
// restores, is counted by the store alone: still once per packet.
func TestHairpinCountsOneWayStream(t *testing.T) {
	dp, h, _, extB := adfRig(t, false)
	for i := 1; i <= 4; i++ {
		insideTurn(t, dp, mkUDPPol(adfA, natExt, 7000, extB), "packet")
	}
	if got := hairpinned(dp, h); got != 4 {
		t.Fatalf("hairpinned %d, want 4", got)
	}
}

// The answer of a port-forwarded server to an inside client that dialled the
// public address is turned back as well, and counted with the request.
func TestHairpinCountsPortForwardAnswer(t *testing.T) {
	dp, h := hairpinRig(t)
	out, _ := natInject(t, dp, 0, mkTCP(hpClient, hpVIP, 5000, 80))
	if out == nil {
		t.Fatalf("hairpinned request dropped: %v", dp.Drops)
	}
	_, _, sport, _ := tuple(out)
	if got := hairpinned(dp, h); got != 1 {
		t.Fatalf("hairpinned %d after the request, want 1", got)
	}
	if back, _ := natInject(t, dp, 0, mkTCP(hpServer, hpVIP, 80, sport)); back == nil {
		t.Fatalf("hairpinned answer dropped: %v", dp.Drops)
	}
	if got := hairpinned(dp, h); got != 2 {
		t.Fatalf("hairpinned %d after the answer, want 2", got)
	}
}

// Traffic that is not hairpinned moves the counter nowhere: a flow to the
// internet with its answer, and a flow sent straight to another inside host's
// own address with its answer (which arrives addressed to the public address,
// the shape of a hairpinned answer).
func TestHairpinCountIgnoresOrdinaryFlows(t *testing.T) {
	dp, h, extA, _ := adfRig(t, false)
	if back, _ := natInject(t, dp, 1, mkUDPPol(wanHost, natExt, 53, extA)); back == nil {
		t.Fatalf("answer from the internet dropped: %v", dp.Drops)
	}
	_, _, p, _ := insideTurn(t, dp, mkUDPPol(adfA, adfB, 7100, 6100), "direct request")
	insideTurn(t, dp, mkUDPPol(adfB, natExt, 6100, p), "direct answer")
	if got := hairpinned(dp, h); got != 0 {
		t.Fatalf("hairpinned %d for flows that were not, want 0", got)
	}
}
