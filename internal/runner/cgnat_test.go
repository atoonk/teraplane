package runner

// The cgnat config path (M3, docs/DESIGN-CGNAT.md §5): a pool and a rule
// reaching the dataplane as external addresses, subscriber limits, and a
// filtering mode — without disturbing what plain masquerade does.

import (
	"net/netip"
	"strconv"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

const cgnatBase = `interfaces {
    eno1 { driver afpacket; address 100.64.0.1/10; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
`

func TestCGNATPoolReachesTheStore(t *testing.T) {
	r := &Runner{}
	r.buildNATStore(mustParse(t, cgnatBase+`nat {
    pool wan { prefix 203.0.113.64/29; }
    cgnat subs { from 100.64.0.0/10; pool wan; }
}
`))
	if r.natCGStore == nil {
		t.Fatal("a cgnat rule did not build a store")
	}
	// A /29 is 8 addresses. A pool prefix is routed to the box, so there is no
	// broadcast domain on it and the ends are ordinary usable addresses.
	st := r.natCGStore.Stats()
	if len(st.Ports) != 8 {
		t.Fatalf("pool programmed %d addresses, want 8: %v", len(st.Ports), st.Ports)
	}
}

func TestCGNATLimitsReachTheStore(t *testing.T) {
	r := &Runner{}
	r.buildNATStore(mustParse(t, cgnatBase+`nat {
    pool wan { prefix 203.0.113.64/29; }
    cgnat subs {
        from 100.64.0.0/10;
        pool wan;
        max-sessions-per-subscriber 4096;
        max-ports-per-subscriber 128;
        filtering address-dependent;
    }
}
`))
	sess, ports := r.natCGStore.Limits()
	if sess != 4096 || ports != 128 {
		t.Fatalf("limits %d/%d, want 4096/128", sess, ports)
	}
}

// Unset limits get the defaults rather than "unlimited": a CGN with no
// per-subscriber cap is one broken host away from an outage.
func TestCGNATDefaultLimits(t *testing.T) {
	r := &Runner{}
	r.buildNATStore(mustParse(t, cgnatBase+`nat {
    pool wan { prefix 203.0.113.64/29; }
    cgnat subs { from 100.64.0.0/10; pool wan; }
}
`))
	sess, ports := r.natCGStore.Limits()
	if sess != dataplane.CGDefaultSubSessions || ports != dataplane.CGDefaultSubPorts {
		t.Fatalf("defaults not applied: %d/%d", sess, ports)
	}
}

// Plain masquerade must NOT acquire subscriber limits just because the engine
// underneath grew a subscriber concept. Someone masquerading a home lab did
// not ask to be rate-limited.
func TestMasqueradeHasNoSubscriberLimits(t *testing.T) {
	r := &Runner{}
	r.buildNATStore(mustParse(t, natBase+`nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
}
`))
	sess, ports := r.natCGStore.Limits()
	if sess != 0 || ports != 0 {
		t.Fatalf("plain masquerade picked up limits %d/%d", sess, ports)
	}
}

// Editing a limit is a live change: the store, and every session in it,
// survives.
func TestCGNATLimitChangeKeepsSessions(t *testing.T) {
	r := &Runner{}
	src := func(maxSess int) string {
		return cgnatBase + `nat {
    pool wan { prefix 203.0.113.64/29; }
    cgnat subs { from 100.64.0.0/10; pool wan; max-sessions-per-subscriber ` +
			strconv.Itoa(maxSess) + `; }
}
`
	}
	r.buildNATStore(mustParse(t, src(1000)))
	before := r.natStoreIdentity()
	r.buildNATStore(mustParse(t, src(2000)))
	if r.natStoreIdentity() != before {
		t.Fatal("changing a subscriber limit rebuilt the store and dropped every session")
	}
	if sess, _ := r.natCGStore.Limits(); sess != 2000 {
		t.Fatalf("new limit not applied: %d", sess)
	}
}

// Growing the pool is a real change to the port space, so the store is rebuilt
// — but that is the only kind of pool edit that should cost sessions.
func TestCGNATPoolGrowthRebuilds(t *testing.T) {
	r := &Runner{}
	r.buildNATStore(mustParse(t, cgnatBase+`nat {
    pool wan { prefix 203.0.113.64/29; }
    cgnat subs { from 100.64.0.0/10; pool wan; }
}
`))
	before := r.natStoreIdentity()
	r.buildNATStore(mustParse(t, cgnatBase+`nat {
    pool wan { prefix 203.0.113.64/28; }
    cgnat subs { from 100.64.0.0/10; pool wan; }
}
`))
	if r.natStoreIdentity() == before {
		t.Fatal("the pool grew but the store kept the old address set")
	}
}

// `mode deterministic` reaches the store, and the mapping it installs is the
// one the config describes. This is the whole M5 promise seen from the config
// file: an operator writes four lines and gets an abuse-desk answer that needs
// no logs.
func TestCGNATDeterministicReachesTheStore(t *testing.T) {
	r := &Runner{}
	r.buildNATStore(mustParse(t, cgnatBase+`nat {
    pool wan { prefix 203.0.113.0/24; port-range 2048-63487; }
    cgnat subs {
        from 100.64.0.0/22;
        pool wan;
        mode deterministic;
        ports-per-subscriber 2048;
    }
}
`))
	if r.natCGStore == nil {
		t.Fatal("a deterministic cgnat rule did not build a store")
	}
	subs, addrs, blocks, pps, ok := r.NATDeterministic()
	if !ok {
		t.Fatal("the store is not deterministic: `show nat forward` would answer nothing")
	}
	// A /24 is 256 addresses; 61440 ports / 2048 = 30 blocks each = 7680 seats
	// for 1024 subscribers.
	if subs != 1024 || addrs != 256 || blocks != 30 || pps != 2048 {
		t.Fatalf("plan is %d subscribers, %d addresses, %d per address, %d ports each",
			subs, addrs, blocks, pps)
	}

	// The first subscriber's block, forward and back.
	const first = 0x64400000 // 100.64.0.0
	ext, lo, hi, ok := r.NATDetForward(first)
	if !ok {
		t.Fatal("the first subscriber has no block")
	}
	if lo != 2048 || hi != 2048+2047 {
		t.Fatalf("first subscriber got ports %d-%d, want 2048-4095", lo, hi)
	}
	if got, ok := r.NATDetReverse(ext, lo+7); !ok || got != first {
		t.Fatalf("reverse named %08x, want %08x", got, first)
	}

	// Dropping the mode clears the assignment rather than leaving a stale one.
	r.buildNATStore(mustParse(t, cgnatBase+`nat {
    pool wan { prefix 203.0.113.0/24; port-range 2048-63487; }
    cgnat subs { from 100.64.0.0/22; pool wan; }
}
`))
	if _, _, _, _, ok := r.NATDeterministic(); ok {
		t.Fatal("removing `mode deterministic` left the assignment in force")
	}
}

// A shared NAT gateway gives several masquerade rules ONE external address and
// tells them apart by ingress VRF. Keying the session-to-rule lookup on the
// address alone collapses them, and every session gets labelled with whichever
// rule sorts last.
//
// Found on the /how-to/vpc-nat-gateway lab: three VPCs sharing 203.0.113.2, and
// `show nat sessions` reported every flow as the last VPC, including flows from
// the first. The per-rule hit counters were correct throughout, so nothing else
// gave it away, and the published page showed per-VPC names in that column that
// the code could not produce.
func TestNATRuleNamerSeparatesRulesSharingOneExternalAddress(t *testing.T) {
	r := &Runner{FibIDs: map[string]dataplane.FibID{
		"main": 0, "vpc-a": 1, "vpc-b": 2, "vpc-c": 3,
	}}
	r.lastNATConfig = mustParse(t, `interfaces {
    eno1 { driver afpacket; address 172.31.0.1/24; table vpc-a; nat inside; }
    eno2 { driver afpacket; address 203.0.113.2/24; table wan; nat outside; }
}
nat {
    masquerade vpc-a { from 172.31.0.0/24; to 203.0.113.2; in-table vpc-a; }
    masquerade vpc-b { from 172.31.0.0/24; to 203.0.113.2; in-table vpc-b; }
    masquerade vpc-c { from 172.31.0.0/24; to 203.0.113.2; in-table vpc-c; }
}`)

	namer := r.natExtRuleNamer()
	ext := be32(netip.MustParseAddr("203.0.113.2"))
	for _, tc := range []struct {
		vrf  uint32
		want string
	}{{1, "vpc-a"}, {2, "vpc-b"}, {3, "vpc-c"}} {
		if got := namer(ext, tc.vrf); got != tc.want {
			t.Errorf("vrf %d: rule %q, want %q. Rules sharing an external address "+
				"are being collapsed, so sessions are attributed to the wrong VPC",
				tc.vrf, got, tc.want)
		}
	}
}
