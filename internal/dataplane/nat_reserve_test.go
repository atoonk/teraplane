package dataplane

import (
	"encoding/binary"
	"testing"
)

// A port-forward, or a UDP port the dataplane listens on, reserves its port on
// the external address so no dynamic mapping is ever placed in front of it.
// These tests cover making and dropping such a reservation on a store that is
// carrying traffic, which is what a commit adding or removing a port-forward
// does.

// sportOf returns the transport source port of a transmitted frame.
func sportOf(frame []byte) uint16 {
	return binary.BigEndian.Uint16(frame[EthHeaderLen+IPv4HeaderLen:])
}

// dstOf returns the IPv4 destination address of a transmitted frame.
func dstOf(frame []byte) uint32 {
	return binary.BigEndian.Uint32(frame[EthHeaderLen+16 : EthHeaderLen+20])
}

func TestReservePortBookkeeping(t *testing.T) {
	ps := newCGPortSpace([]CGPoolSpec{{Addrs: []uint32{natExt}, NoBlocks: true}}, nil)
	ap := ps.byIP[natExt]
	free := ap.n

	// A free port: the reservation owns it, and gives it back.
	ap.reserve(8080)
	if ap.resv[8080] != cgResvOwned || ap.n != free+1 {
		t.Fatalf("reserving a free port: state %d, used %d (want owned, %d)", ap.resv[8080], ap.n, free+1)
	}
	if ap.take(8080) {
		t.Fatal("a reserved port was handed out")
	}
	ap.release(8080) // a stray release must not open the port
	if ap.take(8080) {
		t.Fatal("releasing a reserved port opened it to dynamic allocation")
	}
	ap.unreserve(8080)
	if ap.n != free || ap.resv != nil {
		t.Fatalf("unreserve left used=%d resv=%v (want %d, nil)", ap.n, ap.resv, free)
	}
	if !ap.take(8080) {
		t.Fatal("the port did not return to the dynamic range")
	}

	// A port a mapping holds: reserved all the same, counted once, and the
	// reservation inherits it when the mapping lets go.
	ap.reserve(8080)
	if ap.resv[8080] != cgResvShared || ap.n != free+1 {
		t.Fatalf("reserving a held port: state %d, used %d (want shared, %d)", ap.resv[8080], ap.n, free+1)
	}
	ap.release(8080)
	if ap.resv[8080] != cgResvOwned || ap.n != free+1 {
		t.Fatalf("after the mapping released: state %d, used %d (want owned, %d)", ap.resv[8080], ap.n, free+1)
	}
	if ap.take(8080) {
		t.Fatal("the port was handed out after its old mapping released it")
	}

	// A reservation dropped while the old mapping still holds the port leaves
	// the port with the mapping.
	ap.unreserve(8080)
	if !ap.take(9090) {
		t.Fatal("9090 should be free")
	}
	ap.reserve(9090)
	ap.unreserve(9090)
	if ap.take(9090) {
		t.Fatal("dropping a reservation freed a port its mapping still holds")
	}
	ap.release(9090)
	if ap.n != free {
		t.Fatalf("used=%d after everything was released, want %d", ap.n, free)
	}
}

// TestSetReservedKeepsSessions is the port-forward commit: the reservation is
// made on the live store, the one mapping standing on that port is closed, and
// every other session is left exactly as it was.
func TestSetReservedKeepsSessions(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	})
	h := cgHandleOf(dp)

	// 40 conversations, one of them from source port 8080. The masquerade
	// keeps the source port when it is free, so that one sits on natExt:8080.
	ext := map[uint16]uint16{} // inside source port -> external port
	for i := 0; i < 40; i++ {
		sport := uint16(8060 + i)
		out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, sport, 80))
		if out == nil {
			t.Fatalf("conversation %d dropped: %v", i, dp.Drops)
		}
		ext[sport] = sportOf(out)
	}
	if ext[8080] != 8080 {
		t.Fatalf("the masquerade did not preserve source port 8080 (got %d): "+
			"this test needs a mapping on the port it reserves", ext[8080])
	}
	if got := h.Active(); got != 40 {
		t.Fatalf("%d sessions before the reservation, want 40", got)
	}

	if !h.AddReserved(map[uint32][]uint16{natExt: {8080}}) {
		t.Fatal("a reservation on a masquerade external was refused: the caller would rebuild the store")
	}
	if got := h.Active(); got != 39 {
		t.Fatalf("%d sessions after reserving one port, want 39 (only the mapping on that port closes)", got)
	}
	// Every other conversation still translates both ways on its old port.
	for sport, eport := range ext {
		if sport == 8080 {
			continue
		}
		out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, sport, 80))
		if out == nil || sportOf(out) != eport {
			t.Fatalf("conversation from port %d lost its mapping", sport)
		}
		back, _ := natInject(t, dp, 1, mkTCP(wanHost, natExt, 80, eport))
		if back == nil || dstOf(back) != lanHost {
			t.Fatalf("return traffic for port %d no longer reaches the inside host", sport)
		}
	}
	// The reserved port is never handed out again, to this host or another.
	for _, src := range []uint32{lanHost, lanHost + 1} {
		out, _ := natInject(t, dp, 0, mkTCP(src, wanHost, 8080, 80))
		if out == nil {
			t.Fatalf("a new conversation from port 8080 was dropped: %v", dp.Drops)
		}
		if sportOf(out) == 8080 {
			t.Fatalf("host %08x was translated onto the reserved port", src)
		}
	}

	// Removing the port-forward: the same store, the same sessions, and the
	// port is dynamic again.
	before := h.Active()
	if !h.AddReserved(nil) {
		t.Fatal("an empty reservation set was refused")
	}
	// Until the rules have left the workers the port stays reserved.
	if out, _ := natInject(t, dp, 0, mkTCP(lanHost+3, wanHost, 8080, 80)); out == nil || sportOf(out) == 8080 {
		t.Fatal("the port was handed out before the reservation was trimmed")
	}
	before = h.Active()
	h.TrimReserved(nil)
	if got := h.Active(); got != before {
		t.Fatalf("dropping a reservation changed the session count: %d -> %d", before, got)
	}
	out, _ := natInject(t, dp, 0, mkTCP(lanHost+2, wanHost, 8080, 80))
	if out == nil || sportOf(out) != 8080 {
		t.Fatal("port 8080 did not return to the dynamic range")
	}
}

// TestSetReservedRefusesBlockManagedAddress: a cgnat pool address cannot take
// a reservation live (the block grid is sealed at construction), so the change
// is refused whole and the caller builds a new store. An unchanged set is not
// a change, and is accepted. A reservation that is no longer wanted there is
// kept rather than refused: its grid slot is sealed either way.
func TestSetReservedRefusesBlockManagedAddress(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{
			{Name: "lan-out", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt},
			{Name: "subs", Prefix: cgSubA, Mask: 0xffc00000,
				Pool: []NATExtRange{{Lo: cgPoolA, Hi: cgPoolA}}},
		},
	})
	h := cgHandleOf(dp)
	if !h.AddReserved(nil) {
		t.Fatal("an unchanged (empty) reservation set was refused")
	}
	if h.AddReserved(map[uint32][]uint16{natExt: {8080}, cgPoolA: {5351}}) {
		t.Fatal("a reservation on a cgnat pool address was accepted on a live store")
	}
	// Refused whole: the masquerade half must not have been applied.
	ap := h.st.ports.byIP[natExt]
	ap.mu.Lock()
	n := len(ap.resv)
	ap.mu.Unlock()
	if n != 0 {
		t.Fatal("a refused change left a reservation behind")
	}
	// A store built with a reservation on its pool address keeps it when the
	// rule goes away, and takes it back without a rebuild.
	ps := newCGPortSpace([]CGPoolSpec{{Addrs: []uint32{cgPoolA}}}, map[uint32][]uint16{cgPoolA: {5351}})
	if ok, _ := ps.setReserved(nil, false); !ok {
		t.Fatal("dropping a reservation on a pool address was refused")
	}
	ps.setReserved(nil, true)
	if ps.byIP[cgPoolA].resv[5351] != cgResvOwned {
		t.Fatal("a pool address lost a reservation its block grid is sealed around")
	}
	if ok, _ := ps.setReserved(map[uint32][]uint16{cgPoolA: {5351}}, false); !ok {
		t.Fatal("re-adding a reservation the pool address still holds was refused")
	}
	// An address the store does not have reserves nothing and refuses nothing.
	if !h.AddReserved(map[uint32][]uint16{pfExt: {80}}) {
		t.Fatal("a port-forward on an address outside the port space was refused")
	}
}
