package config

// Clone builds a fresh Config and copies field by field, so every new config
// field needs a new line there. A field that is forgotten is not a compile
// error and not a parse error: the value survives Parse and Print, and then
// vanishes when the engine takes Effective() (which is Clone plus pruning) on
// its way to the dataplane.
//
// That is exactly how `nat { max-sessions N; }` was lost. The config file said
// twelve million, `show config` said twelve million, and the session table
// silently used its default of one — which the 100G run then reported as
// "only 1048576 of 5046272 expected sessions materialized". This test exists
// so the next forgotten field is caught here instead of on a benchmark rig.

import (
	"net/netip"
	"reflect"
	"testing"
)

// A NAT section using every feature the grammar has.
const natEverything = `interfaces {
    eno1 { driver afpacket; address 10.0.0.1/24; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    static-nat host5 { internal 10.0.0.5; external 198.51.100.5; }
    port-forward web { protocol tcp; external 203.0.113.1 port 8080; internal 10.0.0.80 port 80; }
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    pool public {
        prefix 198.51.100.64/29;
        range 198.51.100.80-198.51.100.90;
        address 198.51.100.100;
        exclude 198.51.100.65/32;
        port-range 2048-60000;
    }
    cgnat subs {
        from 100.64.0.0/10;
        pool public;
        max-sessions-per-subscriber 4096;
        max-ports-per-subscriber 128;
        filtering address-dependent;
    }
    cgnat det {
        from 100.65.0.0/22;
        pool public;
        mode deterministic;
        ports-per-subscriber 512;
    }
    max-sessions 5000000;
    timeouts { tcp-established 7440; tcp-transitory 120; tcp-closed 5; udp 120; icmp 30; }
}
`

func TestNATSurvivesClone(t *testing.T) {
	cfg, err := Parse("t.conf", natEverything)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	clone := cfg.Clone()
	if !reflect.DeepEqual(cfg.NAT, clone.NAT) {
		t.Fatalf("Clone dropped or altered part of the nat section.\n original: %+v\n clone:    %+v",
			cfg.NAT, clone.NAT)
	}
	// Effective() is what the engine actually hands the dataplane.
	if !reflect.DeepEqual(cfg.NAT, cfg.Effective().NAT) {
		t.Fatal("Effective() dropped part of the nat section: the dataplane would run a " +
			"different configuration than the one show config prints")
	}
}

// The clone must be a real copy: a candidate edit must not reach into the
// active config.
func TestNATCloneDoesNotAlias(t *testing.T) {
	cfg, err := Parse("t.conf", natEverything)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	c := cfg.Clone()
	c.NAT.MaxSessions = 1
	c.NAT.Timeouts.UDP = 1
	c.NAT.Pools["public"].PortLow = 1
	c.NAT.Pools["public"].Prefixes[0] = netip.MustParsePrefix("10.0.0.0/8")
	c.NAT.CGNAT["subs"].MaxSessions = 1
	c.NAT.CGNAT["subs"].From[0] = netip.MustParsePrefix("10.0.0.0/8")
	c.NAT.Masquerade["lan"].To = netip.MustParseAddr("10.0.0.1")
	c.NAT.Masquerade["lan"].From[0] = netip.MustParsePrefix("10.9.0.0/16")

	if cfg.NAT.MaxSessions != 5000000 || cfg.NAT.Timeouts.UDP != 120 ||
		cfg.NAT.Pools["public"].PortLow != 2048 ||
		cfg.NAT.Pools["public"].Prefixes[0].Bits() != 29 ||
		cfg.NAT.CGNAT["subs"].MaxSessions != 4096 ||
		cfg.NAT.CGNAT["subs"].From[0].Bits() != 10 ||
		cfg.NAT.Masquerade["lan"].To.String() != "203.0.113.1" ||
		cfg.NAT.Masquerade["lan"].From[0].Bits() == 16 {
		t.Fatal("editing the clone changed the original: a candidate edit would mutate " +
			"the running configuration in place")
	}
}

// And the canonical printer must round-trip everything too, or a commit
// persists less than it applied.
func TestNATSurvivesPrintRoundTrip(t *testing.T) {
	cfg, err := Parse("t.conf", natEverything)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	back, err := Parse("printed.conf", Print(cfg))
	if err != nil {
		t.Fatalf("reparse printed config: %v\n%s", err, Print(cfg))
	}
	if !reflect.DeepEqual(cfg.NAT, back.NAT) {
		t.Fatalf("print/parse round trip lost part of the nat section.\n before: %+v\n after:  %+v\n%s",
			cfg.NAT, back.NAT, Print(cfg))
	}
}
