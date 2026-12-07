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

// writeFixtures builds a country and an ASN database in a temp dir and returns
// the directory.
func writeFixtures(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := mmdbfix.Write(filepath.Join(dir, "country.mmdb"), "Teraplane-Test-Country", 1700000000,
		[]mmdbfix.Entry{
			{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Country: "RU"},
			{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Country: "CA"},
			{Prefix: netip.MustParsePrefix("2001:db8:2::/48"), Country: "RU"},
		}); err != nil {
		t.Fatal(err)
	}
	if err := mmdbfix.Write(filepath.Join(dir, "asn.mmdb"), "Teraplane-Test-ASN", 1700000000,
		[]mmdbfix.Entry{
			{Prefix: netip.MustParsePrefix("203.0.113.0/24"), ASN: 64500},
		}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func geoCfg(dir string, asn bool) *config.Config {
	g := &config.GeoIPConfig{CountryDatabase: filepath.Join(dir, "country.mmdb")}
	if asn {
		g.ASNDatabase = filepath.Join(dir, "asn.mmdb")
	}
	c := &config.Config{}
	c.System.GeoIP = g
	return c
}

// The loader merges the two files a DB-IP-shaped deployment has into one table
// with both attributes, and reports each source so `show geoip` can attribute
// the data as the licence requires.
func TestBuildGeoMergesSources(t *testing.T) {
	dir := writeFixtures(t)
	r := &Runner{}
	set, err := r.buildGeo(geoCfg(dir, true))
	if err != nil {
		t.Fatal(err)
	}
	if set == nil {
		t.Fatal("no geo set built from a configured geoip block")
	}
	if len(set.Meta()) != 2 {
		t.Fatalf("sources = %d, want 2", len(set.Meta()))
	}
	tbl := set.Table()
	ru, _ := geoip.ParseCountry("ru")
	if got := tbl.CountryOf4(0xcb007101); got != ru { // 203.0.113.1
		t.Errorf("203.0.113.1 = %s, want RU", got)
	}
	if got := tbl.ASNOf4(0xcb007101); got != 64500 {
		t.Errorf("203.0.113.1 = AS%d, want AS64500 (the second file must merge in)", got)
	}
	if tbl.Countries != 2 {
		t.Errorf("countries = %d, want 2", tbl.Countries)
	}
}

// No geoip block is not an error, it is "no table": a config that never
// mentions geo must not fail to start because of it.
func TestBuildGeoAbsent(t *testing.T) {
	set, err := (&Runner{}).buildGeo(&config.Config{})
	if err != nil || set != nil {
		t.Fatalf("buildGeo(no block) = %v, %v; want nil, nil", set, err)
	}
}

// The failure modes, all of which are the operator's: the error must name the
// keyword, the path, and the command that fetches the file. A geo database is
// something a human downloaded, and "no such file" about an unnamed path is
// the least useful thing this could say.
func TestBuildGeoFailures(t *testing.T) {
	dir := writeFixtures(t)

	t.Run("missing file", func(t *testing.T) {
		cfg := geoCfg(dir, false)
		cfg.System.GeoIP.CountryDatabase = filepath.Join(dir, "not-downloaded-yet.mmdb")
		_, err := (&Runner{}).buildGeo(cfg)
		if err == nil {
			t.Fatal("a missing database was accepted")
		}
		for _, want := range []string{"country-database", "not-downloaded-yet.mmdb", "teractl request geoip download"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not mention %q", err, want)
			}
		}
	})

	t.Run("corrupt file", func(t *testing.T) {
		bad := filepath.Join(dir, "corrupt.mmdb")
		if err := os.WriteFile(bad, []byte("<html>404 Not Found</html>"), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := geoCfg(dir, false)
		cfg.System.GeoIP.CountryDatabase = bad
		_, err := (&Runner{}).buildGeo(cfg)
		if err == nil {
			t.Fatal("a file that is not an MMDB was accepted")
		}
		if !strings.Contains(err.Error(), bad) {
			t.Errorf("error %q does not name the file", err)
		}
	})

	t.Run("wrong kind for the keyword", func(t *testing.T) {
		// An ASN file configured as the country database. Both files open,
		// so nothing else catches this — and a swapped pair is silent: every
		// country term would simply match nothing.
		cfg := geoCfg(dir, false)
		cfg.System.GeoIP.CountryDatabase = filepath.Join(dir, "asn.mmdb")
		_, err := (&Runner{}).buildGeo(cfg)
		if err == nil || !strings.Contains(err.Error(), "answers asn, not country") {
			t.Fatalf("err = %v, want a complaint that the file is the wrong kind", err)
		}
		if !strings.Contains(err.Error(), "wrong way round") {
			t.Errorf("error %q does not suggest the likely cause", err)
		}
	})
}

// A database deleted from under a running router keeps serving: the table is
// compiled in memory and owes the file nothing after load. Only the NEXT
// rebuild fails, and it fails without disturbing what is loaded.
func TestBuildGeoSurvivesFileDeletion(t *testing.T) {
	dir := writeFixtures(t)
	cfg := geoCfg(dir, false)
	set, err := (&Runner{}).buildGeo(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.System.GeoIP.CountryDatabase); err != nil {
		t.Fatal(err)
	}
	ru, _ := geoip.ParseCountry("ru")
	if got := set.Table().CountryOf4(0xcb007101); got != ru {
		t.Errorf("after the file was deleted the loaded table answered %s, want RU", got)
	}
	if _, err := (&Runner{}).buildGeo(cfg); err == nil {
		t.Error("a rebuild from a deleted file succeeded")
	}
}

// TestGeoReloadConcurrentWithReaders is the race the Go review flagged: SetGeo
// (a database download's live reload) publishing r.geo while show geoip reads
// it from another goroutine. With r.geo a plain field this raced; as an
// atomic.Pointer it does not. Run under -race; on a bare Runner ExecEach is a
// no-op, so this exercises exactly the pointer swap and the concurrent reads.
func TestGeoReloadConcurrentWithReaders(t *testing.T) {
	dir := writeFixtures(t)
	r := &Runner{}
	if err := r.SetGeo(geoCfg(dir, true)); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	// Readers: Geo() and GeoStats(), the two show-geoip paths.
	for i := 0; i < 4; i++ {
		go func() {
			for {
				select {
				case <-done:
					return
				default:
					if g := r.Geo(); g != nil {
						_ = g.Meta()
						_ = g.Table()
					}
				}
			}
		}()
	}
	// Writer: reload the table repeatedly, alternating with clearing it, which
	// is what a download and a config change do.
	cfgs := []*config.Config{geoCfg(dir, true), geoCfg(dir, false), {}}
	for i := 0; i < 300; i++ {
		if err := r.SetGeo(cfgs[i%len(cfgs)]); err != nil {
			t.Fatal(err)
		}
	}
	close(done)
}
