package dataplane

// The CGNAT store behind the real nat44 node (M1, docs/DESIGN-CGNAT.md).
// nat_cgstore_test.go tests the store in isolation; these drive actual packets
// through the graph, so they cover the wiring: rewrite, checksums, VRF
// steering, TCP state tracking, and the counters an operator reads.

import (
	"encoding/binary"
	"testing"
)

// cgRig is masqRig on the CGNAT engine.
func cgRig(t *testing.T, maxSessions uint32) (*Dataplane, *CGStoreHandle) {
	t.Helper()
	h := NewCGStore(maxSessions, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	return natRig(t, cfg), h
}

// The round trip: an inside flow is translated behind the external address,
// and the reply is restored to the exact original inside address and port.
func TestCGNATRoundTrip(t *testing.T) {
	dp, h := cgRig(t, 1024)

	out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if out == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if src := binary.BigEndian.Uint32(ip[12:16]); src != natExt {
		t.Fatalf("source not translated: %08x", src)
	}
	extPort := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])
	if extPort == 0 {
		t.Fatal("no external port allocated")
	}
	if !ChecksumValid(ip) {
		t.Fatal("IP checksum invalid after translation")
	}
	if !tcpChecksumValid(ip, out[EthHeaderLen+IPv4HeaderLen:]) {
		t.Fatal("TCP checksum invalid after translation")
	}
	if dp.Nat.SNAT != 1 || dp.Nat.SessCreated != 1 {
		t.Fatalf("counters: SNAT=%d created=%d", dp.Nat.SNAT, dp.Nat.SessCreated)
	}

	// The reply, addressed to the external mapping, comes back restored.
	back, _ := natInject(t, dp, 1, mkTCP(wanHost, natExt, 80, extPort))
	if back == nil {
		t.Fatalf("return dropped: %v", dp.Drops)
	}
	rip := back[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if dst := binary.BigEndian.Uint32(rip[16:20]); dst != lanHost {
		t.Fatalf("return destination not restored: %08x want %08x", dst, lanHost)
	}
	if dport := binary.BigEndian.Uint16(back[EthHeaderLen+IPv4HeaderLen+2:]); dport != 1234 {
		t.Fatalf("return port not restored: %d want 1234", dport)
	}
	if !ChecksumValid(rip) || !tcpChecksumValid(rip, back[EthHeaderLen+IPv4HeaderLen:]) {
		t.Fatal("checksum invalid after reverse translation")
	}
	if dp.Nat.DNAT != 1 {
		t.Fatalf("reverse translation not counted: %d", dp.Nat.DNAT)
	}
	if h.Active() != 1 {
		t.Fatalf("expected 1 session, got %d", h.Active())
	}
}

// Distinct flows get distinct external ports; the same flow reuses its own.
func TestCGNATPortStickiness(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	p := func(pkt []byte) uint16 {
		out, _ := natInject(t, dp, 0, pkt)
		if out == nil {
			t.Fatal("flow dropped")
		}
		return binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])
	}
	p1 := p(mkTCP(lanHost, wanHost, 1111, 80))
	p2 := p(mkTCP(lanHost, wanHost, 2222, 80))
	p3 := p(mkTCP(lanHost, wanHost, 1111, 80)) // same flow as p1
	if p1 == p2 {
		t.Fatalf("distinct flows shared external port %d", p1)
	}
	if p3 != p1 {
		t.Fatalf("an established flow was re-mapped: %d -> %d", p1, p3)
	}
	if dp.Nat.SessCreated != 2 {
		t.Fatalf("expected 2 sessions, got %d", dp.Nat.SessCreated)
	}
}

// Unsolicited inbound must not be translated: no session, no way in.
func TestCGNATUnsolicitedInbound(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	natInject(t, dp, 1, mkTCP(wanHost, natExt, 80, 4000))
	if dp.Nat.DNAT != 0 {
		t.Fatal("unsolicited inbound was translated")
	}
	if dp.Nat.Passthrough != 1 {
		t.Fatalf("expected 1 passthrough, got %d", dp.Nat.Passthrough)
	}
}

// ICMP echo: the query id is the demux key, and the reply comes home.
func TestCGNATICMPEcho(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	out, _ := natInject(t, dp, 0, mkICMP(lanHost, wanHost, 8, 0x1234, 1))
	if out == nil {
		t.Fatalf("echo request dropped: %v", dp.Drops)
	}
	icmp := out[EthHeaderLen+IPv4HeaderLen:]
	extID := binary.BigEndian.Uint16(icmp[4:6])
	if !icmpChecksumValid(icmp) {
		t.Fatal("ICMP checksum invalid after id rewrite")
	}
	back, _ := natInject(t, dp, 1, mkICMP(wanHost, natExt, 0, extID, 1))
	if back == nil {
		t.Fatalf("echo reply dropped: %v", dp.Drops)
	}
	rip := back[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if dst := binary.BigEndian.Uint32(rip[16:20]); dst != lanHost {
		t.Fatalf("echo reply not restored to the inside host: %08x", dst)
	}
	if id := binary.BigEndian.Uint16(back[EthHeaderLen+IPv4HeaderLen+4:]); id != 0x1234 {
		t.Fatalf("original echo id not restored: %04x", id)
	}
}

// TCP state tracking: a session starts SYN-sent, becomes established when the
// handshake is complete, and goes to closed on RST — which is what lets the port
// come back in seconds instead of ten minutes.
func TestCGNATTCPStateTracking(t *testing.T) {
	dp, h := cgRig(t, 1024)
	st := h.st

	out, _ := natInject(t, dp, 0, mkTCPFlags(lanHost, wanHost, 1234, 80, 0x02)) // SYN
	extPort := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])
	var sess *cgSession
	st.eachSession(func(_ uint32, se *cgSession) bool { sess = se; return false })
	if sess == nil {
		t.Fatal("no session created")
	}
	if got := cgTCPOf(sess.state.Load()); got != cgTCPSynSent {
		t.Fatalf("a SYN should create a syn-sent session, got state %d", got)
	}

	natInject(t, dp, 1, mkTCPFlags(wanHost, natExt, 80, extPort, 0x12)) // SYN-ACK
	if got := cgTCPOf(sess.state.Load()); got != cgTCPSynSent {
		t.Fatalf("a SYN-ACK should wait for the last ACK, got state %d", got)
	}
	natInject(t, dp, 0, mkTCPFlags(lanHost, wanHost, 1234, 80, 0x10)) // ACK
	if got := cgTCPOf(sess.state.Load()); got != cgTCPEstablished {
		t.Fatalf("the last ACK should establish the session, got state %d", got)
	}

	natInject(t, dp, 0, mkTCPFlags(lanHost, wanHost, 1234, 80, 0x04)) // RST
	if got := cgTCPOf(sess.state.Load()); got != cgTCPClosed {
		t.Fatalf("a RST should close the session, got state %d", got)
	}
	if st.expedited.Load() == 0 {
		t.Fatal("a closed session was not queued for early reclaim")
	}

	// The closed timeout is 10s, so a sweep shortly after takes it — where an
	// established session would have lived for 600s.
	sweepAll(st, 100)
	if h.Active() != 0 {
		t.Fatalf("a reset connection was not reclaimed: %d live", h.Active())
	}
}

// A FIN in both directions closes the session too.
func TestCGNATTCPBothFins(t *testing.T) {
	dp, h := cgRig(t, 1024)
	st := h.st
	out, _ := natInject(t, dp, 0, mkTCPFlags(lanHost, wanHost, 1234, 80, 0x02))
	extPort := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])
	natInject(t, dp, 1, mkTCPFlags(wanHost, natExt, 80, extPort, 0x12))

	var sess *cgSession
	st.eachSession(func(_ uint32, se *cgSession) bool { sess = se; return false })

	natInject(t, dp, 0, mkTCPFlags(lanHost, wanHost, 1234, 80, 0x11)) // FIN,ACK out
	if got := cgTCPOf(sess.state.Load()); got != cgTCPClosing {
		t.Fatalf("one FIN should mean closing, got %d", got)
	}
	natInject(t, dp, 1, mkTCPFlags(wanHost, natExt, 80, extPort, 0x11)) // FIN,ACK back
	if got := cgTCPOf(sess.state.Load()); got != cgTCPClosed {
		t.Fatalf("both FINs should mean closed, got %d", got)
	}
	sweepAll(st, 100)
	if h.Active() != 0 {
		t.Fatalf("a cleanly closed connection was not reclaimed: %d live", h.Active())
	}
}

// A packet that cannot get a session is dropped, counted, and — this is the
// part that matters at 3am — counted under the RIGHT reason. Running out of
// table and running out of ports have different fixes (raise max-sessions, or
// add addresses to the pool), and folding them together sends an operator to
// look at pool utilization while the pool sits at 6%.
func TestCGNATRefusalsAreCountedByReason(t *testing.T) {
	t.Run("session table full", func(t *testing.T) {
		dp, _ := cgRig(t, 2) // room for two sessions
		natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1111, 80))
		natInject(t, dp, 0, mkTCP(lanHost, wanHost, 2222, 80))
		out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 3333, 80))
		if out != nil {
			ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
			t.Fatalf("a packet escaped with source %08x when no session was available",
				binary.BigEndian.Uint32(ip[12:16]))
		}
		if dp.Nat.TableFull == 0 {
			t.Fatal("a full session table was not counted as such")
		}
		if dp.Nat.OutOfPorts != 0 {
			t.Fatal("a full session table was counted as port exhaustion, which would " +
				"send an operator to look at the wrong thing")
		}
	})

	t.Run("port pool exhausted", func(t *testing.T) {
		// A store with plenty of table but a port space of four.
		h := NewCGStore(1024, wholeRange(natExt), nil)
		h.st.ports.addrs[0].mu.Lock()
		for p := cgPortMin; p < 65536-4; p++ { // leave four ports free
			h.st.ports.addrs[0].take(uint16(p))
		}
		h.st.ports.addrs[0].mu.Unlock()

		cfg := NATConfig{
			Roles: map[uint16]uint8{0: natInside, 1: natOutside},
			Masquerade: []NATMasqRule{{Name: "lan-out",
				Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
		}
		cfg.SetCGStore(h)
		dp := natRig(t, cfg)

		for i := 0; i < 10; i++ {
			natInject(t, dp, 0, mkTCP(lanHost, wanHost, uint16(1111+i), 80))
		}
		if dp.Nat.OutOfPorts == 0 {
			t.Fatal("port exhaustion was not counted")
		}
		if dp.Nat.TableFull != 0 {
			t.Fatal("port exhaustion was counted as a full table")
		}
	})
}

// Traffic to the router's own addresses is never translated, whichever engine
// is running: the reply would go to the external address and never come back.
func TestCGNATSkipsLocalDestination(t *testing.T) {
	const gw = 0x0a000001 // 10.0.0.1, the router's own inside address
	dp, h := cgRig(t, 1024)
	dp.SetInterfaceAddr(0, gw) // the router owns the gateway -> AdjLocal /32
	out, _ := natInject(t, dp, 0, mkTCP(lanHost, gw, 1234, 179))
	if out != nil {
		ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
		if src := binary.BigEndian.Uint32(ip[12:16]); src != lanHost {
			t.Fatalf("traffic to the router itself was translated: source became %08x", src)
		}
	}
	if h.Active() != 0 {
		t.Fatalf("a session was created for router-local traffic: %d", h.Active())
	}
}

// mkTCPFlags is mkTCP with explicit TCP flags, for state-machine tests.
func mkTCPFlags(src, dst uint32, sport, dport uint16, flags byte) []byte {
	p := mkTCP(src, dst, sport, dport)
	tcp := p[EthHeaderLen+IPv4HeaderLen:]
	tcp[13] = flags
	ip := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	setTCPChecksum(ip, tcp)
	return p
}
