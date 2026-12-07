package dataplane

import "testing"

func TestCaptureFilterMatch(t *testing.T) {
	// eth+IPv4+UDP: src 10.0.0.1 -> dst 10.0.0.2, sport 1000 dport 53.
	udp := mkV4Flow(0x0a000002, 0x0a000001, 1000, 53, 17)
	icmp := mkV4Flow(0x0a000002, 0x0a000001, 0, 0, 1)
	arp := make([]byte, 14)
	arp[12], arp[13] = 0x08, 0x06

	cases := []struct {
		name  string
		f     CaptureFilter
		frame []byte
		want  bool
	}{
		{"empty matches all", CaptureFilter{}, udp, true},
		{"proto udp matches udp", CaptureFilter{Proto: 17}, udp, true},
		{"proto tcp rejects udp", CaptureFilter{Proto: 6}, udp, false},
		{"proto icmp matches icmp", CaptureFilter{Proto: 1}, icmp, true},
		{"host matches dst", CaptureFilter{HasHost: true, HostV4: 0x0a000002}, udp, true},
		{"host matches src", CaptureFilter{HasHost: true, HostV4: 0x0a000001}, udp, true},
		{"host rejects other", CaptureFilter{HasHost: true, HostV4: 0x0a0000ff}, udp, false},
		{"v6 host rejects v4 frame", CaptureFilter{HasHost: true, HostIsV6: true}, udp, false},
		{"port matches dport", CaptureFilter{Port: 53}, udp, true},
		{"port matches sport", CaptureFilter{Port: 1000}, udp, true},
		{"port rejects other", CaptureFilter{Port: 80}, udp, false},
		{"port on icmp rejects", CaptureFilter{Port: 53}, icmp, false},
		{"arp matches arp", CaptureFilter{Arp: true}, arp, true},
		{"arp rejects ip", CaptureFilter{Arp: true}, udp, false},
		{"proto+port combined", CaptureFilter{Proto: 17, Port: 53}, udp, true},
		{"proto+port wrong port", CaptureFilter{Proto: 17, Port: 80}, udp, false},
	}
	for _, tc := range cases {
		if got := tc.f.match(tc.frame); got != tc.want {
			t.Errorf("%s: match = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestCaptureFilterMatchInner checks the raw-IP matcher used for tunnel (GRE)
// inner packets: the same filter fields, but against a bare IP packet with no
// Ethernet header (the L2 frame minus its first 14 bytes).
func TestCaptureFilterMatchInner(t *testing.T) {
	udp := mkV4Flow(0x0a000002, 0x0a000001, 1000, 53, 17)[14:] // strip Ethernet
	icmp := mkV4Flow(0x0a000002, 0x0a000001, 0, 0, 1)[14:]
	cases := []struct {
		name  string
		f     CaptureFilter
		inner []byte
		want  bool
	}{
		{"empty matches all", CaptureFilter{}, udp, true},
		{"proto icmp matches inner icmp", CaptureFilter{Proto: 1}, icmp, true},
		{"proto icmp rejects inner udp", CaptureFilter{Proto: 1}, udp, false},
		{"host matches inner dst", CaptureFilter{HasHost: true, HostV4: 0x0a000002}, udp, true},
		{"host rejects other", CaptureFilter{HasHost: true, HostV4: 0x0a0000ff}, udp, false},
		{"port matches inner dport", CaptureFilter{Port: 53}, udp, true},
		{"arp never matches inside a tunnel", CaptureFilter{Arp: true}, icmp, false},
	}
	for _, tc := range cases {
		if got := tc.f.matchInner(tc.inner); got != tc.want {
			t.Errorf("%s: matchInner = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCaptureFilterDir(t *testing.T) {
	if (CaptureFilter{}).dir() != CapIn|CapOut {
		t.Error("zero Dir should mean both")
	}
	if (CaptureFilter{Dir: CapIn}).dir() != CapIn {
		t.Error("CapIn should stay CapIn")
	}
}
