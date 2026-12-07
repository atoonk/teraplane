package config

// Every config snippet published on the Mintlify Stateful firewall and
// Application firewall pages must parse and validate. A doc example that does
// not is worse than no example.
//
// These are the snippets verbatim, with only the surrounding context a
// standalone config needs (interfaces, a routing table) added. If a page is
// edited, edit the case here with it.

import "testing"

func TestPublishedStatefulFirewallExamplesParse(t *testing.T) {
	tail := `
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24;    ingress-acl [ lan-out ]; }
    wan0 { driver afxdp; address 203.0.113.1/30; ingress-acl [ wan-in ]; }
}
routing { table main { } }
`
	cases := map[string]string{
		"stateful policy": `acl {
    filter lan-out {
        term allow-web { protocol tcp; destination-port [ 80 443 ]; state new; action permit; }
        term allow-dns { protocol udp; destination-port 53;         state new; action permit; }
        term keep      { state established; action permit; }
        default-action deny;
    }
    filter wan-in {
        term drop-stray { protocol tcp; state invalid; action deny; }
        term returns    { state established; action permit; }
        default-action deny;
    }
}` + tail,
		"state list": `acl {
    filter lan-out {
        term both { state [ new established ]; action permit; }
        default-action deny;
    }
    filter wan-in { term returns { state established; action permit; } default-action deny; }
}` + tail,
		"sizing and timeouts": `system {
    flows {
        enable;
        max-flows 2m;
        tcp-established 600;
        tcp-transitory 60;
        tcp-closed 10;
        udp 300;
        icmp 60;
    }
}
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`,
		"export block": `system {
    flows {
        enable;
        export {
            collector 198.51.100.9;
            port 4739;
            queue-depth 8192;
            observation-domain 1;
        }
    }
}
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`,
	}
	checkParsesAndValidates(t, cases)
}

func TestPublishedApplicationFirewallExamplesParse(t *testing.T) {
	cases := map[string]string{
		"dpi block": `system {
    flows { enable; }
    dpi {
        enable;
        max-classifying 32768;
        packet-budget 8;
        classify-timeout 3;
    }
}
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`,
		"application policy": `system { flows { enable; } dpi { enable; } }
acl {
    filter lan-out {
        term hard-block    { protocol tcp; destination-port 4444; action deny; }
        term block-bad     { application badware; count blocked-app; action deny; }
        term throttle      { application streaming; action rate-limit 5m; }
        term allow-work    { protocol tcp; destination-port [ 80 443 ];
                             application [ github slack office365 ]; state new; action permit; }
        term keep          { state established; action permit; }
        default-action deny;
    }
}
interfaces { lan0 { driver afxdp; address 10.0.0.1/24; ingress-acl [ lan-out ]; } }
routing { table main { } }
`,
		"protocols file": `system {
    dpi {
        enable;
        protocols-file /etc/teraplane/protocols.txt;
    }
    flows { enable; }
}
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`,
	}
	checkParsesAndValidates(t, cases)
}

// checkParsesAndValidates runs each snippet through the real parser and the
// real validator, with no escape hatch: a published snippet either validates
// or the page is wrong.
//
// The test binary carries no classifier, so `dpi enable` would be refused for
// a reason that has nothing to do with the snippet. The availability hook is
// flipped for the duration rather than the failure being tolerated, because a
// tolerated failure also hides the real ones.
func checkParsesAndValidates(t *testing.T, cases map[string]string) {
	t.Helper()
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return true }
	t.Cleanup(func() { ClassifierAvailable = orig })
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := Parse("docs.conf", src)
			if err != nil {
				t.Fatalf("published snippet does not parse: %v\n%s", err, src)
			}
			if err := Validate(c); err != nil {
				t.Fatalf("published snippet does not validate: %v\n%s", err, src)
			}
		})
	}
}

// The headline example from docs/RESULTS-DPI-FINAL.md, verbatim. It is the
// config most likely to be copied, so it is the one most worth pinning.
func TestFinalSummaryExampleParses(t *testing.T) {
	checkParsesAndValidates(t, map[string]string{"final summary": `system {
    flows {
        enable;
        max-flows 2m;
        tcp-established 600;
        udp 300;
        export { collector 198.51.100.9; port 4739; observation-domain 1; }
    }
    dpi {
        enable;
        max-classifying 32768;
        packet-budget 8;
        classify-timeout 3;
        protocols-file /etc/teraplane/protocols.txt;
    }
}
policers {
    work-cap { rate-limit 5m; burst 256k; }
}
acl {
    filter lan-out {
        term hard-block  { protocol tcp; destination-port 4444; action deny; }
        term block-bad   { application badware; count blocked-app; action deny; }
        term throttle    { application streaming; action rate-limit work-cap; }
        term open-web    { protocol tcp; destination-port [ 80 443 ]; state new; action permit; }
        term established { state established; action permit; }
        default-action deny;
    }
    filter wan-in {
        term returns { state established; action permit; }
        default-action deny;
    }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; address 2001:db8:1::1/64; ingress-acl [ lan-out ]; }
    wan0 { driver afxdp; address 203.0.113.1/30; ingress-acl [ wan-in ]; }
}
routing { table main { } }
`})
}
