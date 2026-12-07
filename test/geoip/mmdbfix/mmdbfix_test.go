package mmdbfix

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/atoonk/teraplane/internal/geoip"
)

// The fixture writer is only worth anything if the REAL reader accepts what it
// writes. This opens the file through internal/geoip — the same path a
// downloaded DB-IP file takes — and checks every answer, so a bug in the
// encoder shows up here rather than as a baffling failure in an e2e scenario.
func TestFixtureRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "country.mmdb")
	entries := []Entry{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Country: "RU"},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Country: "CA"},
		{Prefix: netip.MustParsePrefix("198.51.100.128/25"), Country: "US"}, // more specific wins
		{Prefix: netip.MustParsePrefix("2001:db8:2::/48"), Country: "RU"},
	}
	if err := Write(path, "Teraplane-Test-Country", 1700000000, entries); err != nil {
		t.Fatal(err)
	}
	db, err := geoip.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if k := db.Meta().Kind; k != geoip.KindCountry {
		t.Errorf("kind = %v, want country", k)
	}
	if b := db.Meta().Build.Unix(); b != 1700000000 {
		t.Errorf("build epoch = %d, want 1700000000", b)
	}

	for _, tc := range []struct{ ip, want string }{
		{"203.0.113.1", "RU"},
		{"203.0.113.255", "RU"},
		{"198.51.100.1", "CA"},
		{"198.51.100.200", "US"}, // the /25 beats the /24
		{"192.0.2.1", "--"},      // nothing covers it
		{"2001:db8:2::1", "RU"},
		{"2001:db8:3::1", "--"},
	} {
		cc, _ := db.LookupCountry(netip.MustParseAddr(tc.ip))
		if cc.String() != tc.want {
			t.Errorf("%s = %s, want %s", tc.ip, cc, tc.want)
		}
	}

	// The walk must see every network, which is what the compiled table is
	// built from — a file the reader can Lookup but not walk would compile empty.
	seen := map[string]string{}
	if err := db.EachCountry(func(p netip.Prefix, cc geoip.CountryCode) {
		seen[p.String()] = cc.String()
	}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct{ pfx, cc string }{
		{"203.0.113.0/24", "RU"}, {"198.51.100.0/25", "CA"},
		{"198.51.100.128/25", "US"}, {"2001:db8:2::/48", "RU"},
	} {
		if seen[want.pfx] != want.cc {
			t.Errorf("walk: %s = %q, want %s (saw %v)", want.pfx, seen[want.pfx], want.cc, seen)
		}
	}
}

func TestFixtureASN(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asn.mmdb")
	if err := Write(path, "Teraplane-Test-ASN", 1700000000, []Entry{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASN: 64500},
		{Prefix: netip.MustParsePrefix("2001:db8:2::/48"), ASN: 64501},
	}); err != nil {
		t.Fatal(err)
	}
	db, err := geoip.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if k := db.Meta().Kind; k != geoip.KindASN {
		t.Fatalf("kind = %v, want asn", k)
	}
	if asn, _ := db.LookupASN(netip.MustParseAddr("203.0.113.9")); asn != 64500 {
		t.Errorf("203.0.113.9 = AS%d, want AS64500", asn)
	}
	if asn, _ := db.LookupASN(netip.MustParseAddr("2001:db8:2::9")); asn != 64501 {
		t.Errorf("2001:db8:2::9 = AS%d, want AS64501", asn)
	}
}
