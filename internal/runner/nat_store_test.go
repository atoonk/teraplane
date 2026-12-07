package runner

// M0 (docs/DESIGN-CGNAT.md): a commit must not drop every connection on the
// box. The shared PAT store is rebuilt only when the port space it owns
// actually changed; everything else — new rules, edited roles, retuned
// timeouts — reuses it, and its sessions survive.

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

func mustParse(t *testing.T, src string) *config.Config {
	t.Helper()
	cfg, err := config.Parse("test.conf", src)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	return cfg
}

const natBase = `interfaces {
    eno1 { driver afpacket; address 10.0.0.1/24; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
`

func TestNATStoreShapeReuse(t *testing.T) {
	base := natBase + `nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
}
`
	cases := []struct {
		name  string
		src   string
		reuse bool // true = the store (and its sessions) must survive
		// reserved is how many ports of 203.0.113.1 must be out of the dynamic
		// range afterwards, whichever way the store got there.
		reserved int
	}{{
		name:  "identical config",
		src:   base,
		reuse: true,
	}, {
		name: "unrelated static-nat added",
		src: natBase + `nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    static-nat host5 { internal 10.0.0.5; external 198.51.100.5; }
}
`,
		reuse: true,
	}, {
		name: "masquerade source prefix widened",
		src: natBase + `nat {
    masquerade lan { from 10.0.0.0/16; to 203.0.113.1; }
}
`,
		reuse: true, // same external address: the port space is untouched
	}, {
		name: "timeouts retuned",
		src: natBase + `nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    timeouts { udp 120; icmp 30; }
}
`,
		reuse: true,
	}, {
		name: "masquerade external changed",
		src: natBase + `nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.2; }
}
`,
		reuse: false, // different address = a different port pool
	}, {
		name: "second masquerade external added",
		src: natBase + `nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    masquerade lan2 { from 10.1.0.0/24; to 203.0.113.2; }
}
`,
		reuse: false, // a new pool has to exist before it can hand out ports
	}, {
		name: "port-forward added on the masquerade address",
		src: natBase + `nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    port-forward web { protocol tcp; external 203.0.113.1 port 8080; internal 10.0.0.80 port 80; }
}
`,
		// 8080 must be reserved out of the dynamic pool, and it is: on the
		// store that is already there. Rebuilding for it dropped every
		// connection through the box on the commit that published a service.
		reuse:    true,
		reserved: 1,
	}, {
		name: "wireguard listener added on the masquerade address",
		src: `interfaces {
    eno1 { driver afpacket; address 10.0.0.1/24; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
    wg0 { driver wireguard; wireguard { listen-port 51820; listen-address 203.0.113.1; private-key "EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA="; } address 10.9.0.1/24; }
}
nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
}
`,
		// 51820 must be reserved so no mapping lands in front of the listener.
		reuse:    true,
		reserved: 1,
	}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runner{}
			r.buildNATStore(mustParse(t, base))
			before := r.natStoreIdentity()
			if before == nil {
				t.Fatal("no store built for the base config")
			}
			r.buildNATStore(mustParse(t, tc.src))
			if tc.reuse && r.natStoreIdentity() != before {
				t.Fatal("store was rebuilt: every session on the box would have been dropped")
			}
			if !tc.reuse && r.natStoreIdentity() == before {
				t.Fatal("store was reused although the port space changed")
			}
			if tc.reuse {
				if got := r.natCGStore.Stats().Ports[0xcb007101].Used; got != tc.reserved {
					t.Fatalf("%d ports reserved on the masquerade address, want %d", got, tc.reserved)
				}
			}
		})
	}
}

// A port-forward comes and goes on the same store: the commit that publishes a
// service and the one that withdraws it both leave every session alone, and
// the port is reserved exactly while the rule exists.
func TestNATStorePortForwardRoundTrip(t *testing.T) {
	plain := natBase + "nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }\n"
	withPF := natBase + `nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    port-forward web { protocol tcp; external 203.0.113.1 port 8080; internal 10.0.0.80 port 80; }
    port-forward dns { protocol udp; external 203.0.113.1 port 5353; internal 10.0.0.53 port 53; }
}
`
	r := &Runner{}
	r.buildNATStore(mustParse(t, plain))
	store := r.natStoreIdentity()
	used := func() int { return r.natCGStore.Stats().Ports[0xcb007101].Used }
	// Ports held by live mappings, standing in for the connections a rebuild
	// would have dropped.
	held := r.natCGStore.AllocPortsForTest(0x0a000005, 25)
	if held != 25 || used() != 25 {
		t.Fatalf("setup: %d ports allocated, %d in use", held, used())
	}
	for i, step := range []struct {
		src  string
		want int
	}{{withPF, 27}, {plain, 25}, {withPF, 27}} {
		r.buildNATStore(mustParse(t, step.src))
		if step.want == 25 && used() != 27 {
			t.Fatalf("step %d: the ports were given back before the workers had the new rules", i)
		}
		r.trimNATReservations() // what SetNAT does once every worker has the rules
		if r.natStoreIdentity() != store {
			t.Fatalf("step %d: the store was rebuilt: every session on the box would have been dropped", i)
		}
		if got := used(); got != step.want {
			t.Fatalf("step %d: %d ports in use on the masquerade address, want %d", i, got, step.want)
		}
	}
}

// A cgnat pool address is block-managed, and its block grid is sealed around
// the reserved ports when the store is built. A new reservation there (PCP's
// port on a pool address that is also the router's own) cannot be made on the
// live store, so that one change still builds a new one. Taking the
// reservation away again keeps the store: the slot stays sealed, one port
// stays idle, and no session is lost for it.
func TestNATStoreReservationOnPoolAddressRebuilds(t *testing.T) {
	base := natBase + `nat {
    cgnat subs { from 10.0.0.0/24; pool wan; }
    pool wan { address 203.0.113.1; }
}
`
	r := &Runner{}
	r.buildNATStore(mustParse(t, base))
	before := r.natStoreIdentity()
	if before == nil {
		t.Fatal("no store built for the base config")
	}
	r.buildNATStore(mustParse(t, strings.Replace(base, "pool wan {", "pcp { }\n    pool wan {", 1)))
	t.Cleanup(func() { r.stopPCP() })
	if r.natStoreIdentity() == before {
		t.Fatal("a reservation on a block-managed address was applied to the live store")
	}
	if got := r.natCGStore.Stats().Ports[0xcb007101].Used; got != 1 {
		t.Fatalf("%d ports reserved on the pool address after the rebuild, want 1 (PCP's)", got)
	}
	withPCP := r.natStoreIdentity()
	r.buildNATStore(mustParse(t, base))
	r.trimNATReservations()
	if r.natStoreIdentity() != withPCP {
		t.Fatal("disabling pcp rebuilt the store, dropping every subscriber session")
	}
}

// A dataplane listener is only reserved on an external address that is the
// router's own. Enabling PCP (which claims 5351) on a box whose masquerade
// address is not a local one leaves the store, and every session, alone.
func TestNATStoreListenerOffExternalKeepsSessions(t *testing.T) {
	base := natBase + `nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.2; }
    cgnat subs { from 10.0.0.0/24; pool wan; }
    pool wan { prefix 198.51.100.0/30; }
}
`
	r := &Runner{}
	r.buildNATStore(mustParse(t, base))
	before := r.natStoreIdentity()
	r.buildNATStore(mustParse(t, strings.Replace(base, "pool wan {", "pcp { }\n    pool wan {", 1)))
	if r.natStoreIdentity() != before {
		t.Fatal("enabling pcp rebuilt a store none of whose externals are local")
	}
	t.Cleanup(func() { r.stopPCP() })
}

// Removing the last masquerade rule drops the store (there is nothing left to
// allocate ports for), and adding one back builds a fresh one.
func TestNATStoreLifecycle(t *testing.T) {
	r := &Runner{}
	withMasq := natBase + "nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }\n"
	noMasq := natBase + "nat { static-nat h { internal 10.0.0.5; external 198.51.100.5; } }\n"

	r.buildNATStore(mustParse(t, withMasq))
	if r.natStoreIdentity() == nil || r.natStoreKey == "" {
		t.Fatal("expected a store for a masquerade config")
	}
	r.buildNATStore(mustParse(t, noMasq))
	if r.natStoreIdentity() != nil || r.natStoreKey != "" {
		t.Fatal("store should be released when no masquerade rule remains")
	}
	r.buildNATStore(mustParse(t, withMasq))
	if r.natStoreIdentity() == nil {
		t.Fatal("store should come back with the rule")
	}
}

// Timeouts from config reach the store, and retuning them keeps sessions.
func TestNATStoreTimeoutsApplied(t *testing.T) {
	r := &Runner{}
	r.buildNATStore(mustParse(t, natBase+`nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    timeouts { tcp-established 7440; tcp-transitory 120; tcp-closed 5; udp 120; icmp 30; }
}
`))
	to := r.NATTimeouts()
	if to.UDP != 120 || to.TCPEstablished != 7440 || to.ICMP != 30 {
		t.Fatalf("configured timeouts not applied: %+v", to)
	}
	if to.TCPTransitory != 120 || to.TCPClosed != 5 {
		t.Fatalf("TCP transitory/closed timeouts not applied: %+v", to)
	}

	// Retune: same store, new values.
	before := r.natStoreIdentity()
	r.buildNATStore(mustParse(t, natBase+`nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    timeouts { udp 60; }
}
`))
	if r.natStoreIdentity() != before {
		t.Fatal("retuning a timeout rebuilt the store")
	}
	to = r.NATTimeouts()
	if to.UDP != 60 {
		t.Fatalf("new udp timeout not applied: %d", to.UDP)
	}
	// Unset values fall back to the defaults rather than to zero.
	if to.TCPEstablished != 600 || to.ICMP != 60 {
		t.Fatalf("unset timeouts should be defaults, got %+v", to)
	}
	if to.TCPTransitory != 240 || to.TCPClosed != 10 {
		t.Fatalf("dropping a TCP timeout must restore its default, got %+v", to)
	}
}
