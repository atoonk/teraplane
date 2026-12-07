package config

// Every config snippet published on the Mintlify CGNAT and NAT pages must parse
// and validate. A doc example that does not is worse than no example.

import "testing"

func TestPublishedCGNATExamplesParse(t *testing.T) {
	base := `interfaces {
    subs { driver afxdp; address 100.64.0.1/10; nat inside; }
    wan  { driver afxdp; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
`
	cases := map[string]string{
		"minimal cgnat": `nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subscribers {
        from 100.64.0.0/10;
        pool public;
    }
}`,
		"full pool": `nat {
    pool public {
        prefix  198.51.100.0/24;
        range   203.0.113.10-203.0.113.40;
        address 192.0.2.5;
        exclude 198.51.100.1/32;
        port-range 2048-63487;
    }
    cgnat subscribers { from 100.64.0.0/10; pool public; }
}`,
		"fairness limits": `nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subscribers {
        from 100.64.0.0/10;
        pool public;
        max-sessions-per-subscriber 8192;
        max-ports-per-subscriber 512;
    }
}`,
		"deterministic": `nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subscribers {
        from 100.64.0.0/22;
        pool public;
        mode deterministic;
        ports-per-subscriber 2048;
    }
}`,
		"address-dependent filtering": `nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subscribers { from 100.64.0.0/10; pool public; filtering address-dependent; }
}`,
		"attribution logging": `nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subscribers {
        from 100.64.0.0/10;
        pool public;
        port-block-size 128;
    }
    logging {
        collector 10.0.0.5;
    }
}`,
		"two collectors, different events": `nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subscribers { from 100.64.0.0/10; pool public; port-block-size 128; }
    logging {
        collector 10.0.0.5 { format ipfix;  events port-blocks; }
        collector 10.0.0.6 { format syslog; events quota, exhaustion; }
    }
}`,
		"timeouts": `nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subscribers { from 100.64.0.0/10; pool public; }
    timeouts {
        tcp-established 7440;
        tcp-transitory  240;
        tcp-closed      10;
        udp             300;
        icmp            60;
    }
}`,
		"four rule kinds": `nat {
    static-nat host5 { internal 10.0.0.5; external 198.51.100.5; }
    port-forward web { protocol tcp; external 203.0.113.1 port 8080; internal 10.0.0.80 port 80; }
    masquerade lan-out { from 10.0.0.0/24; to 203.0.113.1; }
    pool public { prefix 192.0.2.0/24; }
    cgnat subscribers { from 100.64.0.0/10; pool public; }
}`,
	}
	for name, nat := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse("docs.conf", base+nat+"\n")
			if err != nil {
				t.Fatalf("published example does not parse: %v", err)
			}
			if err := Validate(cfg); err != nil {
				t.Fatalf("published example does not validate: %v", err)
			}
		})
	}
}

// The geo snippets published on the application-aware firewalling page. A
// country term is refused without a geoip block, so every case carries one —
// which is itself the thing the page tells readers.
func TestPublishedGeoExamplesParse(t *testing.T) {
	base := `system {
    geoip {
        country-database /var/lib/teraplane/geoip/dbip-country-lite.mmdb;
        asn-database     /var/lib/teraplane/geoip/dbip-asn-lite.mmdb;
    }
}
interfaces {
    lan { driver afxdp; address 10.0.0.1/24; }
    wan { driver afxdp; address 203.0.113.1/30; }
}
routing { table main { } }
`
	cases := map[string]string{
		"block and throttle a country": `acl {
    filter lan-out {
        term block-russia    { destination-country ru; action deny; }
        term throttle-canada { destination-country ca; action rate-limit 200m; }
        default-action permit;
    }
}`,
		"country lists and asn on ingress": `acl {
    filter wan-in {
        term drop-hostile   { source-country [ ru kp ]; count hostile; action deny; }
        term drop-scanner   { source-asn 64500; action deny; }
        term web            { protocol tcp; destination-port [ 80 443 ]; action permit; }
        default-action deny;
    }
}`,
		"composed with every other match field": `acl {
    filter lan-out {
        term work { protocol tcp; destination-port [ 80 443 ];
                    destination-country [ us gb de ]; state new; action permit; }
        default-action permit;
    }
}`,
		"as-prefixed numbers": `acl {
    filter lan-out {
        term by-as { destination-asn [ AS64500 64501 ]; action deny; }
        default-action permit;
    }
}`,
	}
	for name, acl := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse("docs.conf", base+acl+"\n")
			if err != nil {
				t.Fatalf("published example does not parse: %v", err)
			}
			if err := Validate(cfg); err != nil {
				t.Fatalf("published example does not validate: %v", err)
			}
		})
	}
}

// The page tells readers to point both keywords at one IPinfo file. That has
// to validate, including the ASN-database shape check.
func TestPublishedGeoIPinfoSingleFile(t *testing.T) {
	src := `system {
    geoip {
        country-database /var/lib/teraplane/geoip/ipinfo-lite.mmdb;
        asn-database     /var/lib/teraplane/geoip/ipinfo-lite.mmdb;
    }
}
interfaces { lan { driver afxdp; address 10.0.0.1/24; } }
acl { filter f { term t { source-asn 64500; action deny; } default-action permit; } }
routing { table main { } }
`
	cfg, err := Parse("docs.conf", src)
	if err != nil {
		t.Fatalf("does not parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("does not validate: %v", err)
	}
}
