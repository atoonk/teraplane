package config

import (
	"strings"
	"testing"
)

// TestLBParseValidatePrint: a load-balancer VIP parses, validates, serializes,
// and round-trips.
func TestLBParseValidatePrint(t *testing.T) {
	src := `interfaces {
	    lan { driver afpacket; address 10.0.0.1/24; }
	}
	routing { table main { } }
	loadbalancer {
	    vip web {
	        address 198.51.100.10;
	        protocol tcp;
	        port 80;
	        mode dsr-l2;
	        backend 10.0.0.11;
	        backend 10.0.0.12 weight 3;
	    }
	}`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	v := cfg.LoadBalancer.VIPs["web"]
	if v == nil || v.Address.String() != "198.51.100.10" || v.Protocol != "tcp" || v.Port != 80 || v.Mode != "dsr-l2" {
		t.Fatalf("vip not parsed: %+v", v)
	}
	if len(v.Backends) != 2 || v.Backends[0].Weight != 1 || v.Backends[1].Weight != 3 {
		t.Fatalf("backends not parsed: %+v", v.Backends)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid load balancer rejected: %v", err)
	}
	text := Print(cfg)
	for _, want := range []string{"loadbalancer {", "vip web {", "address 198.51.100.10;",
		"protocol tcp;", "port 80;", "mode dsr-l2;", "backend 10.0.0.11;", "backend 10.0.0.12 weight 3;"} {
		if !strings.Contains(text, want) {
			t.Fatalf("canonical text missing %q:\n%s", want, text)
		}
	}
	if cfg2, err := Parse("canon", text); err != nil || Print(cfg2) != text {
		t.Fatalf("round trip not stable: %v", err)
	}
}

// TestLBDSREncapConfig: a dsr-encap VIP with an encap source parses, validates,
// and round-trips; the source is required for dsr-encap and forbidden otherwise.
func TestLBDSREncapConfig(t *testing.T) {
	base := "interfaces { lan { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n"
	src := base + `loadbalancer {
	    vip web {
	        address 198.51.100.10;
	        protocol tcp;
	        port 80;
	        mode dsr-encap;
	        encap { source 203.0.113.2; }
	        backend 172.16.0.5;
	    }
	}`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if v := cfg.LoadBalancer.VIPs["web"]; v == nil || v.Mode != "dsr-encap" || v.EncapSource.String() != "203.0.113.2" {
		t.Fatalf("dsr-encap not parsed: %+v", cfg.LoadBalancer.VIPs["web"])
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid dsr-encap vip rejected: %v", err)
	}
	text := Print(cfg)
	if !strings.Contains(text, "mode dsr-encap;") || !strings.Contains(text, "encap { source 203.0.113.2; }") {
		t.Fatalf("canonical text missing encap:\n%s", text)
	}
	if cfg2, err := Parse("canon", text); err != nil || Print(cfg2) != text {
		t.Fatalf("round trip not stable: %v", err)
	}

	// dsr-encap requires an encap source; dsr-l2 must not have one.
	for bad, want := range map[string]string{
		base + `loadbalancer { vip w { address 1.1.1.1; protocol tcp; port 80; mode dsr-encap; } }`:                        "requires an IPv4 encap",
		base + `loadbalancer { vip w { address 1.1.1.1; protocol tcp; port 80; mode dsr-l2; encap { source 2.2.2.2; } } }`: "encap source is only for mode dsr-encap",
	} {
		c, err := Parse("t", bad)
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(c); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got: %v", want, err)
		}
	}
}

// TestLBv6Config: an IPv6 dsr-l2 VIP with v6 backends parses, validates, and
// round-trips; v6 rejects dsr-encap/dnat and family-mismatched backends.
func TestLBv6Config(t *testing.T) {
	base := "interfaces { lan { driver afpacket; address 2001:db8:1::1/64; } }\nrouting { table main { } }\n"
	src := base + `loadbalancer {
	    vip web6 {
	        address 2001:db8:ff::1;
	        protocol tcp;
	        port 80;
	        mode dsr-l2;
	        backend 2001:db8:1::11;
	        backend 2001:db8:1::12 weight 3;
	    }
	}`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	v := cfg.LoadBalancer.VIPs["web6"]
	if v == nil || v.Address.String() != "2001:db8:ff::1" || len(v.Backends) != 2 {
		t.Fatalf("v6 vip not parsed: %+v", v)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid v6 vip rejected: %v", err)
	}
	text := Print(cfg)
	if cfg2, err := Parse("canon", text); err != nil || Print(cfg2) != text {
		t.Fatalf("v6 round trip not stable: %v", err)
	}

	for bad, want := range map[string]string{
		base + `loadbalancer { vip w { address 2001:db8:ff::1; protocol tcp; port 80; mode dnat; } }`:                      "IPv6 VIPs support only mode dsr-l2",
		base + `loadbalancer { vip w { address 2001:db8:ff::1; protocol tcp; port 80; mode dsr-l2; backend 10.0.0.11; } }`: "family must match",
	} {
		c, err := Parse("t", bad)
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(c); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got: %v", want, err)
		}
	}
}

func TestLBValidation(t *testing.T) {
	base := "interfaces { lan { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n"
	// a plain dnat VIP is valid (no encap source)
	if cfg, err := Parse("t", base+`loadbalancer { vip v { address 1.1.1.1; protocol tcp; port 80; mode dnat; } }`); err != nil {
		t.Fatal(err)
	} else if err := Validate(cfg); err != nil {
		t.Fatalf("valid dnat vip rejected: %v", err)
	}
	cases := map[string]string{
		base + `loadbalancer { vip v { address 1.1.1.1; protocol tcp; port 80; mode bogus; } }`: "unknown mode",
		base + `loadbalancer {
		     vip a { address 1.1.1.1; protocol tcp; port 80; }
		     vip b { address 1.1.1.1; protocol tcp; port 80; }
		 }`: "already defined",
	}
	for src, want := range cases {
		cfg, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse %q: %v", want, err)
		}
		if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got: %v", want, err)
		}
	}
}

// TestLBSetPath: a VIP and its static backends can be built with Junos-style
// set/delete one-liners, and the result validates and round-trips.
func TestLBSetPath(t *testing.T) {
	cfg := New()
	// a base so validate has interfaces + a table
	if err := ApplySetLines(cfg, `set interfaces lan driver afpacket
set interfaces lan address 10.0.0.1/24
set routing table main`); err != nil {
		t.Fatal(err)
	}
	lines := `set loadbalancer vip web address 198.51.100.10
set loadbalancer vip web protocol tcp
set loadbalancer vip web port 80
set loadbalancer vip web mode dnat
set loadbalancer vip web backend 10.0.0.11
set loadbalancer vip web backend 10.0.0.12 weight 3`
	if err := ApplySetLines(cfg, lines); err != nil {
		t.Fatal(err)
	}
	v := cfg.LoadBalancer.VIPs["web"]
	if v == nil || v.Address.String() != "198.51.100.10" || v.Port != 80 || v.Mode != "dnat" {
		t.Fatalf("vip not built: %+v", v)
	}
	if len(v.Backends) != 2 || v.Backends[0].Weight != 1 || v.Backends[1].Weight != 3 {
		t.Fatalf("backends: %+v", v.Backends)
	}
	// upsert: re-setting an existing backend overwrites its weight, no duplicate
	if err := ApplySet(cfg, "set loadbalancer vip web backend 10.0.0.11 weight 5"); err != nil {
		t.Fatal(err)
	}
	if len(v.Backends) != 2 || v.Backends[0].Weight != 5 {
		t.Fatalf("upsert failed: %+v", v.Backends)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("set-built LB rejected: %v", err)
	}
	// delete one backend, keep the VIP
	if err := ApplySet(cfg, "delete loadbalancer vip web backend 10.0.0.12"); err != nil {
		t.Fatal(err)
	}
	if len(v.Backends) != 1 || v.Backends[0].Address.String() != "10.0.0.11" {
		t.Fatalf("backend delete failed: %+v", v.Backends)
	}
	// the whole VIP can be deleted
	if err := ApplySet(cfg, "delete loadbalancer vip web"); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.LoadBalancer.VIPs["web"]; ok {
		t.Fatal("vip not deleted")
	}
}

// TestLBParseErrors: malformed VIP statements are rejected at parse time.
func TestLBParseErrors(t *testing.T) {
	cases := map[string]string{
		`loadbalancer { vip v { address 1.1.1.1; protocol sctp; port 80; } }`:   "protocol must be tcp or udp",
		`loadbalancer { vip v { address 1.1.1.1; protocol tcp; port 99999; } }`: "bad port",
		`loadbalancer { widget { } }`:                                           "unknown loadbalancer statement",
		`loadbalancer { vip v { address 1.1.1.1; protocol tcp; } }`:             "address, protocol, and port are required",
	}
	for src, want := range cases {
		if _, err := Parse("t", src); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected parse error %q, got: %v", want, err)
		}
	}
}
