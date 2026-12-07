package dataplane

import (
	"encoding/binary"
	"testing"
)

// TestLBDNATTargetPortRemap: a ClusterIP-style service where the VIP port
// differs from the backend targetPort. Forward rewrites dst addr AND port;
// the reverse restores the VIP addr AND the original service port (so the
// client sees replies from VIP:servicePort).
func TestLBDNATTargetPortRemap(t *testing.T) {
	const backend = 0x0a00000b // 10.0.0.11
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, IPv4Features: []Feature{LBFeature(), LBRevFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, backend, [6]byte{2, 2, 2, 2, 0, 0x0b})
	dp.AddNeighborStatic(0, lbClient, [6]byte{2, 2, 2, 2, 0, 0x07})
	dp.AddRouteV4(backend, 32, backend, 1)
	dp.AddRouteV4(lbClient, 32, lbClient, 0)
	// service :443 -> backend :8443 (the kubernetes-service shape)
	dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{
		Addr: lbVIP4, Proto: protoTCP, Port: 443, Mode: LBModeDNAT,
		Backends: []LBBackendConfig{{Addr: backend, Port: 8443, Weight: 1}}}}})

	// forward: client:40000 -> VIP:443  =>  backend:8443
	fwd, fmeta := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, 40000, 443))
	if fwd == nil {
		t.Fatalf("forward dropped: %v", dp.Drops)
	}
	fip := fwd[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	l4 := fwd[EthHeaderLen+IPv4HeaderLen:]
	if binary.BigEndian.Uint32(fip[16:20]) != backend {
		t.Fatalf("dst not DNAT'd to backend: %08x", binary.BigEndian.Uint32(fip[16:20]))
	}
	if dport := binary.BigEndian.Uint16(l4[2:4]); dport != 8443 {
		t.Fatalf("dst port not remapped to targetPort: got %d want 8443", dport)
	}
	if fmeta.OutputIf != 1 {
		t.Fatalf("not forwarded to backend (egress %d)", fmeta.OutputIf)
	}
	if !ChecksumValid(fip) || !tcpChecksumValid(fip, l4) {
		t.Fatal("checksums invalid after DNAT+port remap")
	}

	// return: backend:8443 -> client:40000  =>  src restored to VIP:443
	rev, _ := inject(t, dp, 1, mkTCP(backend, lbClient, 8443, 40000))
	if rev == nil {
		t.Fatalf("return dropped: %v (reverse session must key on the targetPort)", dp.Drops)
	}
	rip := rev[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	rl4 := rev[EthHeaderLen+IPv4HeaderLen:]
	if binary.BigEndian.Uint32(rip[12:16]) != lbVIP4 {
		t.Fatalf("return src not restored to VIP: %08x", binary.BigEndian.Uint32(rip[12:16]))
	}
	if sport := binary.BigEndian.Uint16(rl4[0:2]); sport != 443 {
		t.Fatalf("return src port not restored to the service port: got %d want 443", sport)
	}
	if !ChecksumValid(rip) || !tcpChecksumValid(rip, rl4) {
		t.Fatal("checksums invalid after un-DNAT+port restore")
	}
}

// TestLBDNATNoRemapUnchanged: Port==0 (no targetPort) must behave exactly as
// before the remap feature: dst addr rewritten, ports untouched both ways.
func TestLBDNATNoRemapUnchanged(t *testing.T) {
	const backend = 0x0a00000b
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, IPv4Features: []Feature{LBFeature(), LBRevFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, backend, [6]byte{2, 2, 2, 2, 0, 0x0b})
	dp.AddNeighborStatic(0, lbClient, [6]byte{2, 2, 2, 2, 0, 0x07})
	dp.AddRouteV4(backend, 32, backend, 1)
	dp.AddRouteV4(lbClient, 32, lbClient, 0)
	dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{
		Addr: lbVIP4, Proto: protoTCP, Port: 80, Mode: LBModeDNAT,
		Backends: []LBBackendConfig{{Addr: backend, Weight: 1}}}}}) // Port unset

	fwd, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, 40000, 80))
	if fwd == nil {
		t.Fatal("forward dropped")
	}
	if dport := binary.BigEndian.Uint16(fwd[EthHeaderLen+IPv4HeaderLen+2:]); dport != 80 {
		t.Fatalf("dst port changed without a targetPort: %d", dport)
	}
	rev, _ := inject(t, dp, 1, mkTCP(backend, lbClient, 80, 40000))
	if rev == nil {
		t.Fatal("return dropped")
	}
	if sport := binary.BigEndian.Uint16(rev[EthHeaderLen+IPv4HeaderLen:]); sport != 80 {
		t.Fatalf("return src port changed without a targetPort: %d", sport)
	}
}
