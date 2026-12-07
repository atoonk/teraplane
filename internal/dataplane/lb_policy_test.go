package dataplane

// Regression for the LB-DNAT-reverse vs endpoint-policy ordering bug found by
// the NetworkPolicy conformance suite (cyclonus): a client reaching a policied
// backend THROUGH a ClusterIP must have its reply pass the backend's policy
// via the established session. That only holds if the reply's un-DNAT happens
// AFTER the policy node — otherwise policy sees the VIP tuple, misses the
// session, and re-evaluates (and drops) the reply as a fresh flow.
//
// Chain under test: lb4 -> endpoint-policy -> lb4-rev.

import "testing"

const (
	lbpVIP    = 0xc6336402 // 198.51.100.2
	lbpClient = 0x0a2a0014 // 10.42.0.20 (a policied endpoint on port 0)
	lbpBack   = 0x0a2a000b // 10.42.0.11 (backend = podB, policied, on port 1)
)

// lbPolRig: client on port 0, backend on port 1; lb4 + endpoint-policy +
// lb4-rev spliced in the conformance order; a DNAT VIP -> backend:8080.
func lbPolRig(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features: []Feature{LBFeature(), PolicyFeature(), LBRevFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(0, lbpClient, [6]byte{2, 2, 2, 2, 2, 0x14})
	dp.AddNeighborStatic(1, lbpBack, [6]byte{2, 2, 2, 2, 2, 0xb})
	dp.AddRouteV4(lbpClient, 32, lbpClient, 0)
	dp.AddRouteV4(lbpBack, 32, lbpBack, 1)
	dp.AddRouteV4(lbpVIP, 32, lbpVIP, 1) // VIP routes toward the backend port after DNAT
	dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{
		Addr: lbpVIP, Proto: protoTCP, Port: 80, Mode: LBModeDNAT,
		Backends: []LBBackendConfig{{Addr: lbpBack, Port: 8080, Weight: 1}}}}})
	dp.InitPolicy(NewPolConntrack(0, 0))
	return dp
}

// TestPolicyLBReverseEstablished: backend has ingress deny-all + an allow for
// the client; the client's request via the VIP is DNAT'd and permitted, and
// the backend's reply passes deny-all via established because the un-DNAT runs
// after the policy node.
func TestPolicyLBReverseEstablished(t *testing.T) {
	dp := lbPolRig(t)
	// backend (podB) ingress: allow the client on the TARGET port 8080 (policy
	// sees the post-DNAT tuple), egress deny-all
	dp.SetEndpointPolicy(1, lbpBack, true, []PolRuleSpec{
		{Net: lbpClient, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080},
	}, true, nil)

	// forward: client:40000 -> VIP:80  => DNAT to backend:8080, policy allows
	if out, _ := inject(t, dp, 0, mkTCP(lbpClient, lbpVIP, 40000, 80)); out == nil {
		t.Fatalf("forward via VIP dropped: %v", dp.Drops)
	}
	if dp.Pol.Sessions != 1 {
		t.Fatalf("sessions = %d, want 1 (post-DNAT flow)", dp.Pol.Sessions)
	}
	// reply: backend:8080 -> client:40000. Enters on port 1. endpoint-policy
	// runs BEFORE lb4-rev, so it sees src=backend/8080 dst=client/40000 — the
	// mirror of the forward key — and passes it as established despite the
	// backend's egress deny-all. Then lb4-rev restores the VIP source.
	out, _ := inject(t, dp, 1, mkTCP(lbpBack, lbpClient, 8080, 40000))
	if out == nil {
		t.Fatalf("reply dropped (policy saw VIP tuple, missed the session): %v", dp.Drops)
	}
	// the reply's source is restored to the VIP (client expects VIP:80)
	rip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if got := be32From(rip[12:16]); got != lbpVIP {
		t.Fatalf("reply src not restored to VIP: %08x", got)
	}
	rl4 := out[EthHeaderLen+IPv4HeaderLen:]
	if sp := uint16(rl4[0])<<8 | uint16(rl4[1]); sp != 80 {
		t.Fatalf("reply src port = %d, want 80 (VIP port)", sp)
	}
	if dp.Drops[ErrNetPolDeny] != 0 {
		t.Fatalf("netpol-deny drops = %d, want 0", dp.Drops[ErrNetPolDeny])
	}
}

func be32From(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}
