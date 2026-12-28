package dataplane

// `filtering address-dependent` between two subscribers of the same router.
//
// A packet from one inside host to another inside host's public mapping is
// turned back in (hairpinned). To the host it is addressed to it is an inbound
// packet like any other, from the sender's public address, and the filter the
// operator asked for has to hold for it as it does for a packet from the
// internet: delivered only when that host has itself sent to the sender.
//
// It used to be delivered always. The hairpin path never looked at the
// setting, so a subscriber the target had never contacted reached it on any
// port it had open, which is what the keyword exists to prevent.

import (
	"testing"
)

const (
	adfA = lanHost            // 10.0.0.5
	adfB = uint32(0x0a000006) // 10.0.0.6
)

// adfRig is cgRig with address-dependent filtering, and both hosts holding a
// mapping: A's socket 7000 and B's socket 6000 have each sent to the internet.
func adfRig(t *testing.T, addressDependent bool) (dp *Dataplane, h *CGStoreHandle, extA, extB uint16) {
	t.Helper()
	dp, h = cgRig(t, 1024)
	h.st.SetFiltering(!addressDependent)
	extA = extPortOf(t, dp, mkUDPPol(adfA, wanHost, 7000, 53))
	extB = extPortOf(t, dp, mkUDPPol(adfB, wanHost, 6000, 53))
	if extA == extB {
		t.Fatalf("setup: both sockets were given external port %d", extA)
	}
	return dp, h, extA, extB
}

// adfRefused sends one packet in on the inside interface and requires that it
// is dropped as filtered, and that nothing is counted as hairpinned.
func adfRefused(t *testing.T, dp *Dataplane, h *CGStoreHandle, pkt []byte, what string) {
	t.Helper()
	drops, hairpins := dp.Drops[ErrFiltered], h.st.hairpin.Load()
	if out, _ := natInject(t, dp, 0, pkt); out != nil {
		src, dst, sport, dport := tuple(out)
		t.Fatalf("%s: delivered as %08x:%d -> %08x:%d, want it refused", what, src, sport, dst, dport)
	}
	if got := dp.Drops[ErrFiltered] - drops; got != 1 {
		t.Fatalf("%s: counted %d filtered drops, want 1 (drops %v)", what, got, dp.Drops)
	}
	if got := h.st.hairpin.Load() - hairpins; got != 0 {
		t.Fatalf("%s: a refused packet was counted as hairpinned (%d)", what, got)
	}
}

// The lead: B has a mapping and has never sent to A. A's packet to B's public
// address and port is refused, every time it is sent.
func TestADFHairpinFromStrangerRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		mk   func(src, dst uint32, sport, dport uint16) []byte
	}{{"udp", mkUDPPol}, {"tcp", mkTCP}} {
		t.Run(tc.name, func(t *testing.T) {
			dp, h := cgRig(t, 1024)
			h.st.SetFiltering(false)
			extB := extPortOf(t, dp, tc.mk(adfB, wanHost, 6000, 53))
			for i := 1; i <= 3; i++ {
				adfRefused(t, dp, h, tc.mk(adfA, natExt, 7000, extB), "packet from a stranger")
			}
			// ... and B's own conversation is untouched.
			if back, _ := natInject(t, dp, 1, tc.mk(wanHost, natExt, 53, extB)); back == nil {
				t.Fatalf("the answer B was waiting for was dropped: %v", dp.Drops)
			}
		})
	}
}

// Control: with the default (endpoint-independent) filtering the same packet
// is delivered, and nothing is counted as filtered.
func TestADFHairpinDeliveredUnderEndpointIndependent(t *testing.T) {
	dp, h, extA, extB := adfRig(t, false)
	src, dst, sport, dport := insideTurn(t, dp, mkUDPPol(adfA, natExt, 7000, extB), "hairpinned request")
	wantTuple(t, "hairpinned request", src, dst, sport, dport, natExt, adfB, extA, 6000)
	if dp.Drops[ErrFiltered] != 0 || h.st.hairpin.Load() != 1 {
		t.Fatalf("filtered %d, hairpinned %d, want 0 and 1", dp.Drops[ErrFiltered], h.st.hairpin.Load())
	}
}

// Two subscribers can still reach each other the way two hosts behind two
// address-dependent NATs do: each sends to the other's public address. The
// first packet is refused, and it is what lets the other side's packet in.
func TestADFHairpinHolePunch(t *testing.T) {
	dp, h, extA, extB := adfRig(t, true)

	adfRefused(t, dp, h, mkUDPPol(adfA, natExt, 7000, extB), "A's first packet")

	// B sends to A's public address. A has sent to B, so it is delivered, from
	// B's public address.
	src, dst, sport, dport := insideTurn(t, dp, mkUDPPol(adfB, natExt, 6000, extA), "B's packet")
	wantTuple(t, "B's packet", src, dst, sport, dport, natExt, adfA, extB, 7000)

	// Now B has sent to A, and A's packets are delivered as well.
	for i := 1; i <= 2; i++ {
		src, dst, sport, dport = insideTurn(t, dp, mkUDPPol(adfA, natExt, 7000, extB), "A's next packet")
		wantTuple(t, "A's next packet", src, dst, sport, dport, natExt, adfB, extA, 6000)
		src, dst, sport, dport = insideTurn(t, dp, mkUDPPol(adfB, natExt, 6000, extA), "B's next packet")
		wantTuple(t, "B's next packet", src, dst, sport, dport, natExt, adfA, extB, 7000)
	}
	if dp.Drops[ErrFiltered] != 1 {
		t.Fatalf("%d filtered drops, want only A's first packet", dp.Drops[ErrFiltered])
	}
	// Five packets were delivered and the refused one is not among them.
	if got := hairpinned(dp, h); got != 5 {
		t.Fatalf("hairpinned %d, want the 5 packets that were delivered", got)
	}
}

// The filter is per conversation, as it is for a packet from the internet: B
// has sent to A's socket 7000, which opens nothing for A's socket 7001.
func TestADFHairpinOtherSocketStillRefused(t *testing.T) {
	dp, h, extA, extB := adfRig(t, true)
	adfRefused(t, dp, h, mkUDPPol(adfA, natExt, 7000, extB), "A's first packet")
	insideTurn(t, dp, mkUDPPol(adfB, natExt, 6000, extA), "B's packet")
	insideTurn(t, dp, mkUDPPol(adfA, natExt, 7000, extB), "A's next packet")

	adfRefused(t, dp, h, mkUDPPol(adfA, natExt, 7001, extB), "A's other socket")
	// A third subscriber is a stranger too.
	adfRefused(t, dp, h, mkUDPPol(0x0a000007, natExt, 7000, extB), "a third subscriber")
}

// A refused packet opens the sender's side and nothing else: one session for
// the sender, no port beyond the mapping its socket already had, and no
// session on the target's mapping.
func TestADFHairpinRefusalCostsOneSession(t *testing.T) {
	dp, h, _, extB := adfRig(t, true)
	sessions, mappings := h.Active(), h.st.mappings.live()
	used := h.st.ports.used()[natExt].Used
	for i := 1; i <= 5; i++ {
		adfRefused(t, dp, h, mkUDPPol(adfA, natExt, 7000, extB), "A's packet")
	}
	if got := h.Active() - sessions; got != 1 {
		t.Fatalf("five refused packets of one conversation left %d sessions, want 1", got)
	}
	if got := h.st.mappings.live() - mappings; got != 0 {
		t.Fatalf("a refused packet from a socket that had a mapping created %d more", got)
	}
	if got := h.st.ports.used()[natExt].Used - used; got != 0 {
		t.Fatalf("a refused packet took %d external ports", got)
	}
	if v := h.verifyAtRest(); len(v) != 0 {
		t.Fatalf("the store is inconsistent after refusals: %v", v)
	}
	// Clearing takes every index lock for writing: a refusal that returned
	// with one still held would stop here.
	if n := h.Clear(0, nil); n != sessions+1 || h.Active() != 0 {
		t.Fatalf("clear removed %d sessions and left %d, want %d and 0", n, h.Active(), sessions+1)
	}
}

// Traffic sent straight to another inside host's real address is not a
// hairpin and not inbound to a mapping: it and its answer pass as before.
func TestADFInsideDirectUnaffected(t *testing.T) {
	dp, _, _, _ := adfRig(t, true)
	src, dst, p, dport := insideTurn(t, dp, mkUDPPol(adfA, adfB, 7100, 6100), "direct request")
	if src != natExt || dst != adfB || dport != 6100 {
		t.Fatalf("direct request left as %08x -> %08x:%d", src, dst, dport)
	}
	src, dst, sport, dport := insideTurn(t, dp, mkUDPPol(adfB, natExt, 6100, p), "answer")
	wantTuple(t, "answer", src, dst, sport, dport, adfB, adfA, 6100, 7100)
	if dp.Drops[ErrFiltered] != 0 {
		t.Fatalf("%d filtered drops on a direct conversation", dp.Drops[ErrFiltered])
	}
}
