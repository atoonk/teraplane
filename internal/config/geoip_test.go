package config

import (
	"strings"
	"testing"
)

// The geoip block and the geo match terms parse, validate, and survive the
// canonical printer.
func TestGeoIPRoundTrip(t *testing.T) {
	src := `system {
    hostname geo;
    geoip {
        country-database /var/lib/teraplane/dbip-country-lite.mmdb;
        asn-database /var/lib/teraplane/dbip-asn-lite.mmdb;
    }
}
acl {
    filter edge {
        term block-ru { destination-country ru; action deny; }
        term drop-scan { source-country [ ru kp ]; action deny; }
        term block-as { destination-asn 64500; action deny; }
        term throttle-ca { destination-country ca; action rate-limit 200m; }
        default-action permit;
    }
}
interfaces { eth0 { driver afpacket; address 192.0.2.1/24; ingress-acl edge; } }
routing { table main { } }
`
	c, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	g := c.System.GeoIP
	if g == nil || g.CountryDatabase == "" || g.ASNDatabase == "" {
		t.Fatalf("geoip block not bound: %+v", g)
	}
	term := c.ACL["edge"].Terms[0]
	if len(term.DstCountry) != 1 || term.DstCountry[0] != "ru" {
		t.Fatalf("destination-country not bound: %+v", term)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	out := Print(c)
	for _, want := range []string{
		"geoip {", "country-database /var/lib/teraplane/dbip-country-lite.mmdb;",
		"destination-country ru;", "source-country [ ru kp ];", "destination-asn 64500;",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("printer dropped %q:\n%s", want, out)
		}
	}
	c2, err := Parse("reprint.conf", out)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, out)
	}
	if !equalGeoTerms(c.ACL["edge"].Terms, c2.ACL["edge"].Terms) {
		t.Fatalf("round trip changed the terms:\n%s", out)
	}
}

func equalGeoTerms(a, b []*ACLTerm) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.Join(a[i].SrcCountry, ",") != strings.Join(b[i].SrcCountry, ",") ||
			strings.Join(a[i].DstCountry, ",") != strings.Join(b[i].DstCountry, ",") {
			return false
		}
	}
	return true
}

// The failures that must be refused at commit.
func TestGeoIPRejectsBadValues(t *testing.T) {
	tail := "\ninterfaces { eth0 { driver afpacket; address 192.0.2.1/24; ingress-acl edge; } }\nrouting { table main { } }\n"
	cases := map[string]string{
		"geo term without a geoip block": `acl { filter edge {
			term x { destination-country ru; action deny; }
			default-action permit; } }` + tail,
		"unknown country code": `system { geoip { country-database /x.mmdb; } }
			acl { filter edge { term x { destination-country zz; action deny; } default-action permit; } }` + tail,
		"empty geoip block": `system { geoip { } }
			acl { filter edge { term x { action permit; } } }` + tail,
		"asn term needs an asn database": `system { geoip { country-database /c.mmdb; } }
			acl { filter edge { term x { destination-asn 64500; action deny; } default-action permit; } }` + tail,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := Parse("t.conf", body)
			if err != nil {
				return // refused at parse is also fine
			}
			if err := Validate(c); err == nil {
				t.Fatalf("accepted: %s", body)
			}
		})
	}
}

// A country match is valid BEFORE any database is downloaded: the geoip block
// names files that need not exist yet at parse/validate time (the loader opens
// them). This is the deliberate difference from application names.
func TestGeoIPValidBeforeDownload(t *testing.T) {
	src := `system { geoip { country-database /not/here/yet.mmdb; } }
acl { filter edge { term block { destination-country ru; action deny; } default-action permit; } }
interfaces { eth0 { driver afpacket; address 192.0.2.1/24; ingress-acl edge; } }
routing { table main { } }
`
	c, err := Parse("t.conf", src)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("a country policy must validate before the database exists: %v", err)
	}
}
