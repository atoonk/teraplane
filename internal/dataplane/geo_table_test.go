package dataplane

import (
	"math/rand"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/geoip"
)

// mkGeoTable builds a small table from literal prefixes: the fixture the ACL
// tests use, no database file required.
func mkGeoTable(t *testing.T, country map[string]string, asn map[string]uint32) *GeoTable {
	t.Helper()
	b := NewGeoBuilder()
	for pfx, cc := range country {
		p := netip.MustParsePrefix(pfx)
		c, ok := geoip.ParseCountry(cc)
		if !ok {
			t.Fatalf("bad country %q", cc)
		}
		b.country = append(b.country, geoEntry{p, uint32(c)})
	}
	for pfx, a := range asn {
		b.asn = append(b.asn, geoEntry{netip.MustParsePrefix(pfx), a})
	}
	return b.Build()
}

// Longest prefix wins, in both families, regardless of the order entries
// arrived: the builder's sort is what upholds this, so feed it worst-case
// order (longest first) and let the sort fix it.
func TestGeoTableLongestPrefixWins(t *testing.T) {
	g := mkGeoTable(t, map[string]string{
		"10.1.2.0/24":     "ca",
		"10.0.0.0/8":      "us",
		"10.1.0.0/16":     "ru",
		"10.1.2.128/25":   "nl",
		"2001:db8::/32":   "us",
		"2001:db8:2::/48": "ru",
	}, nil)

	cases := []struct{ ip, want string }{
		{"10.2.0.1", "US"},      // /8 only
		{"10.1.9.9", "RU"},      // /16 beats /8
		{"10.1.2.5", "CA"},      // /24 beats /16
		{"10.1.2.200", "NL"},    // /25 beats /24
		{"192.0.2.1", "--"},     // no coverage
		{"2001:db8:1::1", "US"}, // /32
		{"2001:db8:2::1", "RU"}, // /48 beats /32
		{"2001:db9::1", "--"},   // no coverage
	}
	for _, c := range cases {
		ip := netip.MustParseAddr(c.ip)
		var got geoip.CountryCode
		if ip.Is4() {
			b := ip.As4()
			got = g.CountryOf4(uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]))
		} else {
			var a IP6
			copy(a[:], ip.AsSlice())
			got = g.CountryOf6(&a)
		}
		if got.String() != c.want {
			t.Errorf("%s: got %s want %s", c.ip, got, c.want)
		}
	}
}

// A nil table answers unknown everywhere and never panics: "no database
// loaded" is a state, not an error.
func TestGeoTableNilIsUnknown(t *testing.T) {
	var g *GeoTable
	if g.CountryOf4(0x01020304) != geoip.CountryUnknown || g.ASNOf4(0x01020304) != 0 {
		t.Fatal("nil table did not answer unknown")
	}
	var a IP6
	if g.CountryOf6(&a) != geoip.CountryUnknown || g.ASNOf6(&a) != 0 {
		t.Fatal("nil table did not answer unknown for v6")
	}
}

// The compiled table must agree with the MMDB reader on every address, both
// families — the differential test against the source of truth. Runs only
// when real databases are present.
func TestGeoTableMatchesReader(t *testing.T) {
	dir := os.Getenv("GEO_DIR")
	if dir == "" {
		t.Skip("set GEO_DIR to run the differential test against real databases")
	}
	db, err := geoip.Open(dir + "/country.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b := NewGeoBuilder()
	if err := b.AddDatabase(db, geoip.KindCountry); err != nil {
		t.Fatal(err)
	}
	g := b.Build()
	t.Logf("compiled: %d v4 + %d v6 networks, %d countries",
		g.NetsCountry4, g.NetsCountry6, g.Countries)

	r := rand.New(rand.NewSource(2))
	miss := 0
	for i := 0; i < 50000; i++ {
		var b4 [4]byte
		r.Read(b4[:])
		ip := netip.AddrFrom4(b4)
		want, _ := db.LookupCountry(ip)
		got := g.CountryOf4(uint32(b4[0])<<24 | uint32(b4[1])<<16 | uint32(b4[2])<<8 | uint32(b4[3]))
		if got != want {
			if miss++; miss <= 3 {
				t.Errorf("v4 %s: table %s, reader %s", ip, got, want)
			}
		}
	}
	// IPv6: random addresses inside 2000::/3 (global unicast), where the
	// databases actually have coverage; fully random 128-bit addresses land in
	// unallocated space and prove nothing. Every fourth sample is forced into
	// one of the transition ranges (6to4, Teredo, v4-mapped), because those are
	// resolved through MMDB tree aliases the walk never emits, and the
	// lookup-time translation in GeoTable is exactly the code this test exists
	// to hold equal to the reader.
	for i := 0; i < 50000; i++ {
		var b16 [16]byte
		r.Read(b16[:])
		b16[0] = 0x20 | (b16[0] & 0x1f)
		switch i % 8 {
		case 1: // 6to4
			b16[0], b16[1] = 0x20, 0x02
		case 3: // Teredo
			b16[0], b16[1], b16[2], b16[3] = 0x20, 0x01, 0, 0
		case 5: // v4-mapped
			for j := 0; j < 10; j++ {
				b16[j] = 0
			}
			b16[10], b16[11] = 0xff, 0xff
		}
		ip := netip.AddrFrom16(b16)
		want, _ := db.LookupCountry(ip)
		var a IP6
		copy(a[:], b16[:])
		got := g.CountryOf6(&a)
		if got != want {
			if miss++; miss <= 6 {
				t.Errorf("v6 %s: table %s, reader %s", ip, got, want)
			}
		}
	}
	if miss > 0 {
		t.Fatalf("%d disagreements with the reader over 100000 addresses", miss)
	}
}

// The full-scale numbers: what a real country database costs, compiled. Run
// with GEO_DIR to record them.
func TestGeoTableScale(t *testing.T) {
	dir := os.Getenv("GEO_DIR")
	if dir == "" {
		t.Skip("set GEO_DIR")
	}
	db, err := geoip.Open(dir + "/country.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	adb, err := geoip.Open(dir + "/asn.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	t0 := time.Now()
	b := NewGeoBuilder()
	if err := b.AddDatabase(db, geoip.KindCountry); err != nil {
		t.Fatal(err)
	}
	if err := b.AddDatabase(adb, geoip.KindASN); err != nil {
		t.Fatal(err)
	}
	g := b.Build()
	build := time.Since(t0)
	b = nil
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("country+asn compiled in %v, %.1f MB resident", build.Round(time.Millisecond),
		float64(after.HeapAlloc-before.HeapAlloc)/(1<<20))
	t.Logf("country: %d v4 + %d v6 nets, %d countries | asn: %d v4 + %d v6 nets, %d AS",
		g.NetsCountry4, g.NetsCountry6, g.Countries, g.NetsASN4, g.NetsASN6, g.ASNs)

	// Lookup cost over addresses that resolve, the honest workload.
	r := rand.New(rand.NewSource(3))
	addrs := make([]uint32, 8192)
	n := 0
	for n < len(addrs) {
		a := r.Uint32()
		if g.CountryOf4(a) != geoip.CountryUnknown {
			addrs[n] = a
			n++
		}
	}
	t0 = time.Now()
	var sink uint32
	const iters = 2_000_000
	for i := 0; i < iters; i++ {
		sink ^= uint32(g.CountryOf4(addrs[i&8191])) ^ g.ASNOf4(addrs[i&8191])
	}
	t.Logf("country+asn double lookup: %.2f ns/op (sink=%d)",
		float64(time.Since(t0).Nanoseconds())/iters, sink)
}

// A non-canonical prefix (host bits set) must be masked before insertion. The
// insert routines index the trie by the raw address bytes, so trusting an
// unmasked prefix from file data misfiles the entry at best and writes past the
// root array at worst. compileTries masks first; this proves it, since an
// unmasked 203.0.113.130/17 files under the wrong node and the lookup misses.
func TestGeoTableNonCanonicalPrefixDoesNotPanic(t *testing.T) {
	b := NewGeoBuilder()
	ru, _ := geoip.ParseCountry("ru")
	b.country = append(b.country,
		geoEntry{netip.MustParsePrefix("203.0.113.130/17"), uint32(ru)},    // host bits set
		geoEntry{netip.MustParsePrefix("2001:db8:1:2:3::/33"), uint32(ru)}, // v6, host bits set
	)
	g := b.Build() // must not panic
	// The masked v4 prefix is 203.0.0.0/17, so 203.0.20.1 resolves.
	if got := g.CountryOf4(0xcb001401); got != ru {
		t.Errorf("203.0.20.1 = %s, want RU (the /17 should cover it after masking)", got)
	}
}
