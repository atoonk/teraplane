package dataplane

// Regression (two-node k3s in VMs): a pod under a deny-all-ingress
// NetworkPolicy opened a TCP connection, both sides stayed silent for eleven
// minutes, and then the server's data never arrived. Every TCP session was
// reaped after ten idle minutes whatever it was, so the server's packet was
// judged as a new connection into the pod and denied. Kernel connection
// tracking keeps an established connection for days.
//
// These drive the real node for the packets and step the sweep with a clock
// of their own.

import (
	"testing"
	"time"
)

const (
	polIdleCliPort = 40000
	polIdleSrvPort = 8080
)

// polIdleRig: pod A is the client and is under deny-all ingress, so anything
// pod B sends reaches it only as the reply of a connection A opened.
type polIdleRig struct {
	t  *testing.T
	dp *Dataplane
	ct *PolConntrack
	// now is the sweep's clock. The node stamps sessions with the wall clock,
	// which does not move during a test, so every packet counts as sent at
	// the start and idle periods add up from there.
	now int64
}

func newPolIdleRig(t *testing.T) *polIdleRig {
	t.Helper()
	dp := polRig(t)
	dp.SetEndpointPolicy(0, podA, true, nil, false, nil)
	return &polIdleRig{t: t, dp: dp, ct: dp.pol.ct, now: time.Now().UnixNano()}
}

// client sends one TCP packet from pod A to pod B.
func (r *polIdleRig) client(flags uint8) {
	r.t.Helper()
	if out, _ := inject(r.t, r.dp, 0, mkTCPFlags(podA, podB, polIdleCliPort, polIdleSrvPort, flags)); out == nil {
		r.t.Fatalf("client packet (flags %#x) dropped: %v", flags, r.dp.Drops)
	}
}

// server sends one TCP packet from pod B to pod A and reports whether it
// was delivered.
func (r *polIdleRig) server(flags uint8) bool {
	r.t.Helper()
	out, _ := inject(r.t, r.dp, 1, mkTCPFlags(podB, podA, polIdleSrvPort, polIdleCliPort, flags))
	return out != nil
}

// idle lets d pass with no traffic and runs the sweep.
func (r *polIdleRig) idle(d time.Duration) {
	r.now += int64(d)
	r.ct.MaybeSweep(r.now)
}

func (r *polIdleRig) handshake() {
	r.t.Helper()
	r.client(tcpFlagSYN)
	if !r.server(tcpFlagSYN | tcpFlagACK) {
		r.t.Fatal("SYN-ACK denied")
	}
	r.client(tcpFlagACK)
}

// TestPolicyEstablishedTCPSurvivesIdle is the failure itself: an established
// connection idle for longer than the short limit, then the server speaks.
func TestPolicyEstablishedTCPSurvivesIdle(t *testing.T) {
	r := newPolIdleRig(t)
	r.handshake()

	r.idle(660 * time.Second)
	if !r.server(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("after 11 idle minutes the server's data was denied: " +
			"the session of an established connection was reaped")
	}
	r.idle(time.Hour)
	if !r.server(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("an established connection was reaped after an idle hour")
	}
	if n := r.ct.Active(); n != 1 {
		t.Fatalf("table holds %d sessions, want 1", n)
	}
	// It is not kept for ever.
	r.idle(time.Duration(polDefIdleTCPEstNs))
	if n := r.ct.Active(); n != 0 {
		t.Fatalf("table still holds %d sessions past the established limit", n)
	}
	if r.server(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("a server packet passed deny-all ingress with no session behind it")
	}
}

// TestPolicyConnectionPickedUpMidStream: the table starts empty after a
// daemon restart while connections stay open. One that carries on (client
// data, server ACK, client ACK) is an established connection again.
func TestPolicyConnectionPickedUpMidStream(t *testing.T) {
	r := newPolIdleRig(t)
	r.client(tcpFlagPSH | tcpFlagACK)
	if !r.server(tcpFlagACK) {
		t.Fatal("the ACK of a picked-up connection was denied")
	}
	r.client(tcpFlagACK)

	r.idle(660 * time.Second)
	if !r.server(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("a connection picked up mid-stream was reaped at the short limit")
	}
}

// TestPolicyShortLivedTCPSessionsAgeAtTheShortLimit: only an open connection
// earns the long limit. Sessions of connections that never completed, or
// that have ended, must not pile up for two hours each.
func TestPolicyShortLivedTCPSessionsAgeAtTheShortLimit(t *testing.T) {
	cases := []struct {
		name string
		run  func(r *polIdleRig)
	}{
		{"unanswered SYN", func(r *polIdleRig) { r.client(tcpFlagSYN) }},
		{"data nobody answers", func(r *polIdleRig) {
			r.client(tcpFlagPSH | tcpFlagACK)
			r.client(tcpFlagPSH | tcpFlagACK)
		}},
		{"SYN-ACK never acknowledged", func(r *polIdleRig) {
			r.client(tcpFlagSYN)
			r.server(tcpFlagSYN | tcpFlagACK)
		}},
		{"closed by the client", func(r *polIdleRig) {
			r.handshake()
			r.client(tcpFlagFIN | tcpFlagACK)
			r.server(tcpFlagFIN | tcpFlagACK)
			r.client(tcpFlagACK)
		}},
		{"closed by the server", func(r *polIdleRig) {
			r.handshake()
			r.server(tcpFlagFIN | tcpFlagACK)
			r.client(tcpFlagFIN | tcpFlagACK)
			r.server(tcpFlagACK)
		}},
		{"reset by the client", func(r *polIdleRig) {
			r.handshake()
			r.client(tcpFlagRST)
		}},
		{"reset by the server", func(r *polIdleRig) {
			r.handshake()
			r.server(tcpFlagRST | tcpFlagACK)
		}},
		{"refused", func(r *polIdleRig) {
			r.client(tcpFlagSYN)
			r.server(tcpFlagRST | tcpFlagACK)
		}},
		{"the 5-tuple is used again by a SYN", func(r *polIdleRig) {
			r.handshake()
			r.client(tcpFlagSYN)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newPolIdleRig(t)
			tc.run(r)
			if n := r.ct.Active(); n != 1 {
				t.Fatalf("table holds %d sessions, want 1", n)
			}
			r.idle(500 * time.Second)
			if n := r.ct.Active(); n != 1 {
				t.Fatalf("session gone after 500 s, before the short limit (%d left)", n)
			}
			r.idle(150 * time.Second)
			if n := r.ct.Active(); n != 0 {
				t.Fatalf("session kept past the short limit (%d left): it was given the long one", n)
			}
		})
	}
}

// TestPolicyUDPKeepsItsLimit: nothing about UDP changed.
func TestPolicyUDPKeepsItsLimit(t *testing.T) {
	r := newPolIdleRig(t)
	if out, _ := inject(t, r.dp, 0, mkL4(podA, podB, protoUDP, polIdleCliPort, 53)); out == nil {
		t.Fatalf("UDP request dropped: %v", r.dp.Drops)
	}
	if out, _ := inject(t, r.dp, 1, mkL4(podB, podA, protoUDP, 53, polIdleCliPort)); out == nil {
		t.Fatal("UDP reply denied")
	}
	r.idle(250 * time.Second)
	if n := r.ct.Active(); n != 1 {
		t.Fatalf("UDP session gone after 250 s (%d left)", n)
	}
	r.idle(100 * time.Second)
	if n := r.ct.Active(); n != 0 {
		t.Fatalf("UDP session kept past 5 minutes (%d left)", n)
	}
}
