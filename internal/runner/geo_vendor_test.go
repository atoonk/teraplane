package runner

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/geoip"
	"github.com/atoonk/teraplane/test/geoip/mmdbfix"
)

// What a file that is not what it claims to be does to a router.
//
// All three vendors publish the same MMDB container, so "does it parse" is the
// wrong question — a file can parse perfectly and still be useless, because the
// RECORD schema differs per vendor and is chosen from the file's own
// database_type. These are the four ways that can go wrong, and none of them
// may end with a running router whose geo terms quietly match nothing.
func TestGeoVendorRobustness(t *testing.T) {
	dir := t.TempDir()
	cfgFor := func(path string) *config.Config {
		c := &config.Config{}
		c.System.GeoIP = &config.GeoIPConfig{CountryDatabase: path}
		return c
	}

	t.Run("garbage that is not an MMDB at all", func(t *testing.T) {
		// What a failed download looks like: an error page saved as a file.
		p := filepath.Join(dir, "garbage.mmdb")
		if err := os.WriteFile(p, []byte("<html>504 Gateway Timeout</html>"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := (&Runner{}).buildGeo(cfgFor(p))
		if err == nil {
			t.Fatal("a non-MMDB file was accepted")
		}
		if !strings.Contains(err.Error(), "invalid MaxMind DB") {
			t.Errorf("error does not say what is wrong with the file: %v", err)
		}
	})

	t.Run("truncated MMDB", func(t *testing.T) {
		full := filepath.Join(dir, "full.mmdb")
		if err := mmdbfix.Write(full, "Teraplane-Test-Country", 1700000000, []mmdbfix.Entry{
			{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Country: "RU"},
		}); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(full)
		if err != nil {
			t.Fatal(err)
		}
		cut := filepath.Join(dir, "cut.mmdb")
		if err := os.WriteFile(cut, b[:len(b)/2], 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := (&Runner{}).buildGeo(cfgFor(cut)); err == nil {
			t.Fatal("a truncated database was accepted")
		}
	})

	t.Run("a vendor we do not know", func(t *testing.T) {
		// Refused at open: the database_type is how the record schema is
		// chosen, so an unrecognised one cannot be decoded at all.
		p := filepath.Join(dir, "vendor.mmdb")
		if err := mmdbfix.Write(p, "SomeVendor-GeoStuff", 1700000000, []mmdbfix.Entry{
			{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Raw: map[string]string{"cc": "RU"}},
		}); err != nil {
			t.Fatal(err)
		}
		_, err := (&Runner{}).buildGeo(cfgFor(p))
		if err == nil {
			t.Fatal("an unrecognised vendor was accepted")
		}
		if !strings.Contains(err.Error(), "unrecognised database_type") {
			t.Errorf("error does not name the cause: %v", err)
		}
	})

	t.Run("right name, wrong record schema", func(t *testing.T) {
		// The dangerous one, and the reason for the zero-networks check: a
		// database_type containing "country" picks the country decoder, the
		// file opens, and every record decodes to nothing. Accepting it would
		// leave a router whose country terms match nothing, silently, forever.
		p := filepath.Join(dir, "schema.mmdb")
		if err := mmdbfix.Write(p, "SomeVendor-Country", 1700000000, []mmdbfix.Entry{
			{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Raw: map[string]string{"cc": "RU"}},
		}); err != nil {
			t.Fatal(err)
		}
		_, err := (&Runner{}).buildGeo(cfgFor(p))
		if err == nil {
			t.Fatal("a database that decoded to zero networks was accepted")
		}
		for _, want := range []string{"yielded no networks", "record format", "schema.mmdb"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention %q", err, want)
			}
		}
	})
}

// Two vendors at once: DB-IP for countries, IPinfo for AS numbers.
//
// IPinfo ships ONE file carrying both attributes, so a naive loader takes its
// countries too and merges them on top of DB-IP's. That is not a theoretical
// concern: with the real files it produced 1.9M country networks where DB-IP
// alone has 592k, and the vendors disagree on roughly 3% of addresses, so the
// blended table agreed with neither. A keyword names what a file is FOR.
func TestGeoTwoVendorsDoNotBlend(t *testing.T) {
	dir := t.TempDir()
	dbip := filepath.Join(dir, "dbip-country.mmdb")
	ipinfo := filepath.Join(dir, "ipinfo-lite.mmdb")

	// DB-IP-shaped: nested country.iso_code, and it says RU.
	if err := mmdbfix.Write(dbip, "DBIP-Country-Lite", 1700000000, []mmdbfix.Entry{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Country: "RU"},
	}); err != nil {
		t.Fatal(err)
	}
	// IPinfo-shaped: flat country_code and a STRING asn, and it says CA for
	// the same network. If its country data leaks in, this is what we would
	// see instead of RU.
	if err := mmdbfix.Write(ipinfo, "ipinfo test_lite.mmdb", 1700000000, []mmdbfix.Entry{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"),
			Raw: map[string]string{"country_code": "CA", "asn": "AS64501"}},
	}); err != nil {
		t.Fatal(err)
	}

	c := &config.Config{}
	c.System.GeoIP = &config.GeoIPConfig{CountryDatabase: dbip, ASNDatabase: ipinfo}
	set, err := (&Runner{}).buildGeo(c)
	if err != nil {
		t.Fatal(err)
	}
	tb := set.Table()
	ru, _ := geoip.ParseCountry("ru")
	if got := tb.CountryOf4(0xcb007101); got != ru {
		t.Errorf("203.0.113.1 = %s, want RU — the ASN file's countries leaked in", got)
	}
	if got := tb.ASNOf4(0xcb007101); got != 64501 {
		t.Errorf("203.0.113.1 = AS%d, want AS64501 from the ASN file", got)
	}
	if tb.NetsCountry4 != 1 {
		t.Errorf("country networks = %d, want 1 (only the country file contributes)", tb.NetsCountry4)
	}

	// The same IPinfo file named under BOTH keywords is the documented posture
	// and must give both attributes, from one load.
	c2 := &config.Config{}
	c2.System.GeoIP = &config.GeoIPConfig{CountryDatabase: ipinfo, ASNDatabase: ipinfo}
	set2, err := (&Runner{}).buildGeo(c2)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := geoip.ParseCountry("ca")
	if got := set2.Table().CountryOf4(0xcb007101); got != ca {
		t.Errorf("one-file posture: country = %s, want CA", got)
	}
	if got := set2.Table().ASNOf4(0xcb007101); got != 64501 {
		t.Errorf("one-file posture: AS%d, want AS64501", got)
	}
	if n := len(set2.Meta()); n != 1 {
		t.Errorf("one file named twice loaded %d times, want 1", n)
	}
}

// Which vendor wins when two are configured and they disagree?
//
// Neither, because they are never asked the same question. country-database is
// the only source of country and asn-database the only source of ASN, so there
// is no tie to break. This holds the property with two files that disagree on
// purpose, which is the only way to tell the difference between "resolved a
// conflict correctly" and "never had one".
func TestGeoTwoVendorsNeverBothAnswer(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "vendorA-country.mmdb")
	b := filepath.Join(dir, "vendorB-lite.mmdb")
	if err := mmdbfix.Write(a, "DBIP-Country-Lite", 1700000000, []mmdbfix.Entry{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Country: "RU"}}); err != nil {
		t.Fatal(err)
	}
	// Same network, different country, plus an AS number.
	if err := mmdbfix.Write(b, "ipinfo test_lite.mmdb", 1700000000, []mmdbfix.Entry{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"),
			Raw: map[string]string{"country_code": "CA", "asn": "AS222"}}}); err != nil {
		t.Fatal(err)
	}

	c := &config.Config{}
	c.System.GeoIP = &config.GeoIPConfig{CountryDatabase: a, ASNDatabase: b}
	set, err := (&Runner{}).buildGeo(c)
	if err != nil {
		t.Fatal(err)
	}
	ru, _ := geoip.ParseCountry("ru")
	if got := set.Table().CountryOf4(0xcb007101); got != ru {
		t.Errorf("country = %s, want RU: only country-database may answer country", got)
	}
	if got := set.Table().ASNOf4(0xcb007101); got != 222 {
		t.Errorf("asn = %d, want 222: only asn-database may answer ASN", got)
	}
	if n := set.Table().NetsCountry4; n != 1 {
		t.Errorf("country networks = %d, want 1 — the ASN file contributed countries", n)
	}
}

// Naming one single-attribute file under both keywords is refused, and the
// error must not blame a swapped pair — nothing is swapped, the file simply
// cannot answer both.
func TestGeoOneFileUnderBothKeywordsNeedsBoth(t *testing.T) {
	p := filepath.Join(t.TempDir(), "country-only.mmdb")
	if err := mmdbfix.Write(p, "DBIP-Country-Lite", 1700000000, []mmdbfix.Entry{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Country: "RU"}}); err != nil {
		t.Fatal(err)
	}
	c := &config.Config{}
	c.System.GeoIP = &config.GeoIPConfig{CountryDatabase: p, ASNDatabase: p}
	_, err := (&Runner{}).buildGeo(c)
	if err == nil {
		t.Fatal("a country-only file was accepted as both databases")
	}
	if strings.Contains(err.Error(), "wrong way round") {
		t.Errorf("error blames a swap, but nothing is swapped: %v", err)
	}
	for _, want := range []string{"under both", "answers country only", "drop the asn-database"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}
