package geoip

import (
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// Measure the real databases before choosing a lookup structure.
//
// The plan's first verification step: how many networks, at what prefix
// lengths, and how long a full walk takes. A 16-8-8 multibit trie (the shape
// the FIB already uses) is one memory load to /16, two to /24 and three to
// /32, so a histogram dominated by /17../24 says that shape fits; a long tail
// of /25../32 says each of those costs a third ply.
//
// Set GEO_DIR to a directory holding country.mmdb / asn.mmdb / ipinfo_lite.mmdb.
func TestDatabaseShape(t *testing.T) {
	dir := os.Getenv("GEO_DIR")
	if dir == "" {
		t.Skip("set GEO_DIR to measure real databases")
	}
	for _, name := range []string{"country.mmdb", "asn.mmdb", "ipinfo_lite.mmdb"} {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err != nil {
			continue
		}
		db, err := Open(path)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		m := db.Meta()
		t.Logf("%s: type=%q kind=%s build=%s nodes=%d",
			name, m.Type, m.Kind, m.Build.Format("2006-01-02"), m.Nodes)

		if m.Kind != KindASN {
			var v4, v6 int
			var hist4 [33]int
			seen := map[CountryCode]bool{}
			t0 := time.Now()
			if err := db.EachCountry(func(p netip.Prefix, c CountryCode) {
				if p.Addr().Is4() {
					v4++
					hist4[p.Bits()]++
				} else {
					v6++
				}
				seen[c] = true
			}); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			t.Logf("    country: %d IPv4 + %d IPv6 networks, %d countries, walk %v",
				v4, v6, len(seen), time.Since(t0).Round(time.Millisecond))
			t.Logf("    IPv4 prefix lengths: %s", histLine(hist4[:]))
		}
		if m.Kind != KindCountry {
			var v4, v6 int
			var hist4 [33]int
			seen := map[uint32]bool{}
			t0 := time.Now()
			if err := db.EachASN(func(p netip.Prefix, a uint32) {
				if p.Addr().Is4() {
					v4++
					hist4[p.Bits()]++
				} else {
					v6++
				}
				seen[a] = true
			}); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			t.Logf("    asn:     %d IPv4 + %d IPv6 networks, %d distinct AS, walk %v",
				v4, v6, len(seen), time.Since(t0).Round(time.Millisecond))
			t.Logf("    IPv4 prefix lengths: %s", histLine(hist4[:]))
		}
		db.Close()
	}
}

// histLine collapses the histogram to the buckets that decide trie depth.
func histLine(h []int) string {
	var le16, to24, to32 int
	for i, n := range h {
		switch {
		case i <= 16:
			le16 += n
		case i <= 24:
			to24 += n
		default:
			to32 += n
		}
	}
	total := le16 + to24 + to32
	if total == 0 {
		return "none"
	}
	pct := func(n int) float64 { return 100 * float64(n) / float64(total) }
	return fmt.Sprintf("<=/16 %d (%.1f%%, 1 load)  /17../24 %d (%.1f%%, 2 loads)  /25../32 %d (%.1f%%, 3 loads)",
		le16, pct(le16), to24, pct(to24), to32, pct(to32))
}

// Two providers, one address sample: where do they disagree?
//
// The plan asks for this number rather than an assumption, because both files
// are free, both are "the country of this address", and a policy written
// against one is not the same policy against the other. Country data is an
// assignment, not a fact about a packet, and the size of the disagreement is
// the honest measure of how much a country term can be trusted.
//
// Reports; never fails. There is no correct answer to assert against.
func TestProviderAgreement(t *testing.T) {
	dir := os.Getenv("GEO_DIR")
	if dir == "" {
		t.Skip("set GEO_DIR to compare providers")
	}
	a, err := Open(filepath.Join(dir, "country.mmdb"))
	if err != nil {
		t.Skip(err)
	}
	defer a.Close()
	b, err := Open(filepath.Join(dir, "ipinfo_lite.mmdb"))
	if err != nil {
		t.Skip(err)
	}
	defer b.Close()

	const n = 200000
	rng := rand.New(rand.NewSource(20260817))
	var both, agree, onlyA, onlyB, neither int
	diff := map[string]int{}
	// Per-country: how often the second provider confirms the first. This is
	// the number an operator actually needs — "if I write destination-country
	// ru, how much of that traffic would the other file also call RU?"
	saidA := map[CountryCode]int{}
	confirmed := map[CountryCode]int{}
	for i := 0; i < n; i++ {
		ip := netip.AddrFrom4([4]byte{byte(rng.Intn(224)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))})
		ca, _ := a.LookupCountry(ip)
		cb, _ := b.LookupCountry(ip)
		switch {
		case ca != CountryUnknown && cb != CountryUnknown:
			both++
			saidA[ca]++
			if ca == cb {
				agree++
				confirmed[ca]++
			} else {
				diff[ca.String()+"/"+cb.String()]++
			}
		case ca != CountryUnknown:
			onlyA++
		case cb != CountryUnknown:
			onlyB++
		default:
			neither++
		}
	}
	t.Logf("%d random IPv4 addresses: both answered %d, only %s %d, only %s %d, neither %d",
		n, both, a.Meta().Type, onlyA, b.Meta().Type, onlyB, neither)
	if both > 0 {
		t.Logf("where both answered: %d agree (%.2f%%), %d disagree (%.2f%%)",
			agree, 100*float64(agree)/float64(both), both-agree, 100*float64(both-agree)/float64(both))
	}
	type pair struct {
		k string
		n int
	}
	var top []pair
	for k, v := range diff {
		top = append(top, pair{k, v})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].n > top[j].n })
	for i, p := range top {
		if i == 10 {
			break
		}
		t.Logf("    %-8s %d", p.k, p.n)
	}

	type ccount struct {
		c CountryCode
		n int
	}
	var byCountry []ccount
	for c, n := range saidA {
		byCountry = append(byCountry, ccount{c, n})
	}
	sort.Slice(byCountry, func(i, j int) bool { return byCountry[i].n > byCountry[j].n })
	t.Log("per-country confirmation rate (of addresses the first file assigned, how many the second agreed on):")
	for i, c := range byCountry {
		if i == 20 {
			break
		}
		t.Logf("    %s  %6d addresses, %5.1f%% confirmed", c.c, c.n, 100*float64(confirmed[c.c])/float64(c.n))
	}
}
