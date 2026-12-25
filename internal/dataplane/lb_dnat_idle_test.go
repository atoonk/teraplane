package dataplane

// Regression (two-node k3s in VMs): a TCP connection through a ClusterIP that
// sat idle for 150 s and then had the server send first never delivered the
// data. Every reverse session was reaped after 120 idle seconds whatever it
// was, so the server's packet reached the client from the pod's own address.
// The same connection made straight to the pod address worked.
//
// These drive the real nodes for the packets and step the sweep with a clock
// of their own.

import (
	"encoding/binary"
	"testing"
	"time"
)

const (
	idleBackend = 0x0a00000b // 10.0.0.11
	idleCliPort = 40000
	idleSvcPort = 443
	idleTgtPort = 8443
)

type idleRig struct {
	t     *testing.T
	dp    *Dataplane
	store *LBDNATStore
	// now is the session clock: the nodes stamp sessions with it and the
	// sweep is asked with it, so an idle period counts from the last packet.
	now int64
}

func newIdleRig(t *testing.T, proto uint8) *idleRig {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, IPv4Features: []Feature{LBFeature(), LBRevFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, idleBackend, [6]byte{2, 2, 2, 2, 0, 0x0b})
	dp.AddNeighborStatic(0, lbClient, [6]byte{2, 2, 2, 2, 0, 0x07})
	dp.AddRouteV4(idleBackend, 32, idleBackend, 1)
	dp.AddRouteV4(lbClient, 32, lbClient, 0)
	dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{
		Addr: lbVIP4, Proto: proto, Port: idleSvcPort, Mode: LBModeDNAT,
		Backends: []LBBackendConfig{{Addr: idleBackend, Port: idleTgtPort, Weight: 1}}}}})
	// The rig's time is the session clock: the nodes stamp with it and the
	// sweeps are asked with it.
	r := &idleRig{t: t, dp: dp, store: dp.lb4.dnat, now: SessionNowNS()}
	dp.SessionClock = func() int64 { return r.now }
	return r
}

// client sends one TCP packet to the VIP.
func (r *idleRig) client(flags uint8) {
	r.t.Helper()
	if out, _ := inject(r.t, r.dp, 0, mkTCPFlags(lbClient, lbVIP4, idleCliPort, idleSvcPort, flags)); out == nil {
		r.t.Fatalf("client packet (flags %#x) dropped: %v", flags, r.dp.Drops)
	}
}

// backend sends one TCP packet to the client and reports whether it left with
// the VIP as its source, which is what the client's connection needs.
func (r *idleRig) backend(flags uint8) bool {
	r.t.Helper()
	return r.fromVIP(mkTCPFlags(idleBackend, lbClient, idleTgtPort, idleCliPort, flags))
}

func (r *idleRig) fromVIP(pkt []byte) bool {
	r.t.Helper()
	out, _ := inject(r.t, r.dp, 1, pkt)
	if out == nil {
		r.t.Fatalf("backend packet dropped: %v", r.dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	return binary.BigEndian.Uint32(ip[12:16]) == lbVIP4 &&
		binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:]) == idleSvcPort
}

// idle lets d pass with no traffic and runs the sweep.
func (r *idleRig) idle(d time.Duration) {
	r.now += int64(d)
	r.store.sweep(r.now)
}

func (r *idleRig) handshake() {
	r.t.Helper()
	r.client(tcpFlagSYN)
	if !r.backend(tcpFlagSYN | tcpFlagACK) {
		r.t.Fatal("SYN-ACK not translated back to the VIP")
	}
	r.client(tcpFlagACK)
}

// TestLBDNATEstablishedTCPSurvivesIdle is the failure itself: an established
// connection idle for longer than the short limit, then the server speaks.
func TestLBDNATEstablishedTCPSurvivesIdle(t *testing.T) {
	r := newIdleRig(t, protoTCP)
	r.handshake()

	r.idle(150 * time.Second)
	if !r.backend(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("after 150 idle seconds the server's data left with the backend's own address: " +
			"the session of an established connection was reaped")
	}
	r.idle(time.Hour)
	if !r.backend(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("an established connection was reaped after an idle hour")
	}
	if n := r.store.Active(); n != 1 {
		t.Fatalf("store holds %d sessions, want 1", n)
	}
	// It is not kept for ever: past its limit, counted from its last packet.
	r.idle(time.Duration(lbDNATTCPIdleNs) + time.Second)
	if n := r.store.Active(); n != 0 {
		t.Fatalf("store still holds %d sessions past the established limit", n)
	}
}

// TestLBDNATShortLivedSessionsAgeFast: only a completed, open connection earns
// the long limit. Everything else is gone after a short one, so a scan, a
// SYN flood or a burst of finished connections cannot fill the table for
// hours: two minutes for a SYN nobody answered and for a connection a FIN
// has closed, one for a handshake that was answered and not completed, ten
// seconds after a RST.
func TestLBDNATShortLivedSessionsAgeFast(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int // seconds of silence it is kept for
		do    func(r *idleRig)
	}{
		{"SYN with no answer", 120, func(r *idleRig) { r.client(tcpFlagSYN) }},
		{"SYN-ACK the client never acknowledged", 60, func(r *idleRig) {
			r.client(tcpFlagSYN)
			r.backend(tcpFlagSYN | tcpFlagACK)
		}},
		{"closed by the server", 120, func(r *idleRig) {
			r.handshake()
			r.backend(tcpFlagFIN | tcpFlagACK)
			r.client(tcpFlagACK) // the ACK of the FIN must not reopen it
		}},
		{"closed by the client", 120, func(r *idleRig) {
			r.handshake()
			r.client(tcpFlagFIN | tcpFlagACK)
			r.backend(tcpFlagACK)
		}},
		{"reset by the client", 10, func(r *idleRig) {
			r.handshake()
			r.client(tcpFlagRST)
		}},
		{"reset by the server", 10, func(r *idleRig) {
			r.handshake()
			r.backend(tcpFlagRST | tcpFlagACK)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newIdleRig(t, protoTCP)
			tc.do(r)
			if n := r.store.Active(); n != 1 {
				t.Fatalf("store holds %d sessions before the idle period, want 1", n)
			}
			r.idle(time.Duration(tc.limit-2) * time.Second)
			if n := r.store.Active(); n != 1 {
				t.Fatalf("session reaped after %d s, inside its limit of %d (%d left)", tc.limit-2, tc.limit, n)
			}
			r.idle(4 * time.Second)
			if n := r.store.Active(); n != 0 {
				t.Fatalf("session still held after %d idle seconds, past its limit of %d (%d left)", tc.limit+2, tc.limit, n)
			}
		})
	}
}

// TestLBDNATUDPKeepsTheShortLimit: UDP has no handshake to trust, so a session
// that saw traffic both ways is still a two-minute session.
func TestLBDNATUDPKeepsTheShortLimit(t *testing.T) {
	r := newIdleRig(t, protoUDP)
	if out, _ := inject(t, r.dp, 0, mkL4(lbClient, lbVIP4, protoUDP, idleCliPort, idleSvcPort)); out == nil {
		t.Fatalf("client datagram dropped: %v", r.dp.Drops)
	}
	reply := func() bool { return r.fromVIP(mkL4(idleBackend, lbClient, protoUDP, idleTgtPort, idleCliPort)) }
	if !reply() {
		t.Fatal("reply not translated back to the VIP")
	}
	r.idle(100 * time.Second)
	if !reply() {
		t.Fatal("UDP session reaped inside the short limit")
	}
	// That reply was its last packet: the limit counts from there.
	r.idle(time.Duration(lbDNATIdleNs) + time.Second)
	if n := r.store.Active(); n != 0 {
		t.Fatalf("UDP session still held a second past its idle limit (%d left)", n)
	}
}
