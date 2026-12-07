package config

import "testing"

// The site-to-site how-to's ACL example: an ingress filter attached to a
// wireguard interface must parse and validate exactly as documented.
func TestDocsWireguardIngressACL(t *testing.T) {
	text := `
system { hostname t; }
interfaces {
    wan0 { driver afpacket; address 192.0.2.10/24; }
    lan0 { driver afpacket; address 10.1.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA=;
            listen-port 51820;
            listen-address 192.0.2.10;
            peer site-b {
                public-key c93dX8kSAKZoqvQyx7b9hZyG7rkds4Wvf3OI3EuiBBo=;
                endpoint 192.0.2.20:51820;
                allowed-ips [ 10.9.0.2/32 10.2.0.0/24 ];
            }
        }
        address 10.9.0.1/24;
        ingress-acl [ from-site-b ];
    }
}
acl {
    filter from-site-b {
        default-action deny;
        term web-to-lan {
            source 10.2.0.0/24;
            destination 10.1.0.0/24;
            protocol tcp;
            destination-port 443;
            action permit;
        }
        term icmp { protocol icmp; action permit; }
    }
}
routing { table main { route 10.2.0.0/24 { tunnel wg0; } } }
`
	cfg, err := Parse("doc", text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
}
