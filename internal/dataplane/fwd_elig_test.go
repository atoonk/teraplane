package dataplane

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// The eligibility table: longest-prefix-match over a target bitmask, the pruning
// that makes it affordable at full-table scale, and the "covers everything" mask
// that lets established flows skip the lookup entirely.

func eligBuild(t *testing.T, entries ...struct {
	pfx  string
	mask uint32
}) *EligTable {
	t.Helper()
	b := NewEligBuilder(len(entries))
	for _, e := range entries {
		b.Add(netip.MustParsePrefix(e.pfx), e.mask)
	}
	return b.Build()
}

type eligEnt = struct {
	pfx  string
	mask uint32
}

func lookupStr(t *testing.T, tab *EligTable, addr string) uint32 {
	t.Helper()
	a := netip.MustParseAddr(addr)
	if a.Is4() {
		return tab.Lookup4(be32Addr(a))
	}
	var ip IP6
	copy(ip[:], a.AsSlice())
	return tab.Lookup6(&ip)
}

// TestEligLongestPrefixWins is the rule the whole feature rests on: eligibility
// is answered for the ACTUAL destination, not by asking whether a peer
// advertises anything at all.
func TestEligLongestPrefixWins(t *testing.T) {
	const a, b = uint32(1), uint32(2)
	tab := eligBuild(t,
		eligEnt{"0.0.0.0/0", a | b},
		eligEnt{"10.0.0.0/8", a},
		eligEnt{"10.1.0.0/16", b},
	)
	cases := []struct {
		addr string
		want uint32
	}{
		{"10.1.2.3", b},        // the /16 wins over the /8
		{"10.2.3.4", a},        // the /8 wins over the default
		{"203.0.113.5", a | b}, // only the default covers it
	}
	for _, c := range cases {
		if got := lookupStr(t, tab, c.addr); got != c.want {
			t.Errorf("%s -> mask %#b, want %#b", c.addr, got, c.want)
		}
	}
}

// TestEligPruningIsTransparent: an entry whose mask already matches its covering
// prefix is not inserted, because the value it would write is the value already
// there. That is what collapses a full table from several agreeing transits down
// to a default route plus the handful of prefixes they differ on — so it has to
// be provably answer-for-answer identical, not merely smaller.
func TestEligPruningIsTransparent(t *testing.T) {
	const a, b, c = uint32(1), uint32(2), uint32(4)
	all := a | b | c

	// The honest table: a default, and the two prefixes where members differ.
	lean := eligBuild(t,
		eligEnt{"0.0.0.0/0", all},
		eligEnt{"192.0.2.0/24", a | b},
		eligEnt{"198.51.100.0/24", c},
	)
	// The same table with a thousand redundant entries that agree with their
	// cover, which is what a real full-table feed looks like.
	fat := NewEligBuilder(0)
	fat.Add(netip.MustParsePrefix("0.0.0.0/0"), all)
	fat.Add(netip.MustParsePrefix("192.0.2.0/24"), a|b)
	fat.Add(netip.MustParsePrefix("198.51.100.0/24"), c)
	for i := 0; i < 1000; i++ {
		fat.Add(netip.MustParsePrefix(netip.AddrFrom4([4]byte{100, byte(i / 256), byte(i % 256), 0}).String()+"/24"), all)
	}
	ft := fat.Build()

	if ft.Pruned < 1000 {
		t.Fatalf("pruned %d redundant entries of 1000; the collapse is not happening", ft.Pruned)
	}
	if ft.Nets4 != lean.Nets4 {
		t.Fatalf("pruned table holds %d nets, the equivalent lean table %d", ft.Nets4, lean.Nets4)
	}
	// Answer-for-answer identical, including inside the pruned range.
	for _, addr := range []string{
		"10.0.0.1", "192.0.2.7", "198.51.100.9", "100.0.0.1", "100.3.17.200", "203.0.113.1",
	} {
		if g, w := lookupStr(t, ft, addr), lookupStr(t, lean, addr); g != w {
			t.Errorf("%s: pruned table says %#b, lean table says %#b", addr, g, w)
		}
	}
}

// TestEligAllMask is the gate that keeps pinned packets free. A target in the
// ALL mask holds a path to every destination, so a flow pinned to it can never
// become ineligible and never needs to look.
func TestEligAllMask(t *testing.T) {
	const a, b = uint32(1), uint32(2)
	// b is missing one prefix; a covers everything.
	tab := eligBuild(t,
		eligEnt{"0.0.0.0/0", a | b},
		eligEnt{"192.0.2.0/24", a},
	)
	if tab.AllMask4&a == 0 {
		t.Error("a holds a path everywhere and should be in the ALL mask")
	}
	if tab.AllMask4&b != 0 {
		t.Error("b is missing 192.0.2.0/24 and must not be in the ALL mask")
	}
}

// TestEligAllMaskNeedsADefaultRoute: without a default there are destinations no
// entry reaches, where the answer is "nobody has a path". Nobody may skip the
// lookup in that table, however complete their own coverage looks.
func TestEligAllMaskNeedsADefaultRoute(t *testing.T) {
	const a = uint32(1)
	tab := eligBuild(t, eligEnt{"10.0.0.0/8", a})
	if tab.AllMask4 != 0 {
		t.Fatalf("AllMask4 = %#b with no default route, want 0: %s is not covered by anything",
			tab.AllMask4, "203.0.113.1")
	}
	if got := lookupStr(t, tab, "203.0.113.1"); got != 0 {
		t.Fatalf("an address no entry covers returned %#b, want 0", got)
	}
}

// TestEligIPv6Parity: the same rules, one byte per level past the /16 root.
func TestEligIPv6Parity(t *testing.T) {
	const a, b = uint32(1), uint32(2)
	tab := eligBuild(t,
		eligEnt{"::/0", a | b},
		eligEnt{"2001:db8::/32", a},
		eligEnt{"2001:db8:1::/48", b},
	)
	cases := []struct {
		addr string
		want uint32
	}{
		{"2001:db8:1::5", b},
		{"2001:db8:2::5", a},
		{"2001:db9::1", a | b},
	}
	for _, c := range cases {
		if got := lookupStr(t, tab, c.addr); got != c.want {
			t.Errorf("%s -> mask %#b, want %#b", c.addr, got, c.want)
		}
	}
	// Neither target covers everything here: a is absent from the /48 and b
	// from the /32, so nobody may skip the per-packet lookup.
	if tab.AllMask6 != 0 {
		t.Errorf("AllMask6 = %#b, want 0: a is missing the /48 and b the /32", tab.AllMask6)
	}

	// The v6 twin of TestEligAllMask, where one target genuinely does cover
	// everything.
	full := eligBuild(t,
		eligEnt{"::/0", a | b},
		eligEnt{"2001:db8::/32", a},
	)
	if full.AllMask6&a == 0 {
		t.Error("a holds a path everywhere and should be in the v6 ALL mask")
	}
	if full.AllMask6&b != 0 {
		t.Error("b is missing 2001:db8::/32 and must not be in the v6 ALL mask")
	}
}

// TestEligEmptyTableGrantsNothing: a table with no entries answers 0 for every
// address. The dataplane must therefore treat "no table" and "empty table" as
// different things — a nil table means the feature is not ready and the gate is
// off, which is checked where it is enforced, not here.
func TestEligEmptyTableGrantsNothing(t *testing.T) {
	tab := NewEligBuilder(0).Build()
	if got := lookupStr(t, tab, "203.0.113.1"); got != 0 {
		t.Fatalf("empty table returned %#b, want 0", got)
	}
	if tab.AllMask4 != 0 || tab.AllMask6 != 0 {
		t.Fatal("an empty table cannot put any target in the ALL mask")
	}
}

// TestEligNilTableIsSafe: Lookup on a nil table must not panic — the pointer is
// swapped under running workers and a reader can hold nil before the first sync.
func TestEligNilTableIsSafe(t *testing.T) {
	var tab *EligTable
	if tab.Lookup4(0x0a000001) != 0 {
		t.Fatal("nil table should answer 0")
	}
	var ip IP6
	if tab.Lookup6(&ip) != 0 {
		t.Fatal("nil table should answer 0 for v6")
	}
}

// TestEligMaskFitsTheLeaf: the mask IS the trie leaf, and the leaf's low bit
// tags value-vs-ply. A 32nd target would shift a bit into the tag and corrupt
// the trie, which is why the config refuses more than EligMaxTargets.
func TestEligMaskFitsTheLeaf(t *testing.T) {
	top := uint32(1) << (EligMaxTargets - 1)
	if top<<1>>1 != top {
		t.Fatalf("the highest legal target bit %#x does not survive the leaf encoding", top)
	}
	if eligMaskAll != top|(top-1) {
		t.Fatalf("eligMaskAll = %#x, want every bit up to %#x", eligMaskAll, top)
	}
	tab := eligBuild(t, eligEnt{"0.0.0.0/0", eligMaskAll})
	if got := lookupStr(t, tab, "203.0.113.1"); got != eligMaskAll {
		t.Fatalf("a full mask round-tripped through the leaf as %#x, want %#x", got, eligMaskAll)
	}
}

// TestEligMaxTargetsAgreesWithConfig: the commit-time budget and the leaf width
// are the same number, and must stay so. If config ever allowed a 32nd target,
// its bit would shift into the leaf's value/ply tag and corrupt the trie.
func TestEligMaxTargetsAgreesWithConfig(t *testing.T) {
	if EligMaxTargets != config.EligMaxTargets {
		t.Fatalf("dataplane allows %d targets, config allows %d; the trie leaf carries "+
			"31 bits and config is what refuses more at commit time",
			EligMaxTargets, config.EligMaxTargets)
	}
}

// eligFullTable builds a table shaped like the real thing: `nets` prefixes, of
// which `differ` disagree with the default route. Everything else agrees, which
// is what a router with several transits each carrying a full table looks like.
func eligFullTable(nets, differ int, targets uint32) *EligTable {
	b := NewEligBuilder(nets + 1)
	b.Add(netip.MustParsePrefix("0.0.0.0/0"), targets)
	for i := 0; i < nets; i++ {
		// Spread over the /8-/24 space the way a real table does.
		a := netip.AddrFrom4([4]byte{byte(1 + i/65536%223), byte(i / 256 % 256), byte(i % 256), 0})
		mask := targets
		if i%max(1, nets/max(1, differ)) == 0 {
			mask = targets &^ 1 // one target is missing this prefix
		}
		b.Add(netip.PrefixFrom(a, 24), mask)
	}
	return b.Build()
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func BenchmarkEligTableBuild100k(b *testing.B) {
	for i := 0; i < b.N; i++ {
		eligFullTable(100_000, 2_000, 0b111)
	}
}

func BenchmarkEligTableBuild1M(b *testing.B) {
	for i := 0; i < b.N; i++ {
		eligFullTable(1_000_000, 20_000, 0b111)
	}
}

func BenchmarkEligLookup(b *testing.B) {
	tab := eligFullTable(1_000_000, 20_000, 0b111)
	// Addresses spread over the table, so the benchmark measures the trie and
	// not one hot cache line.
	addrs := make([]uint32, 4096)
	for i := range addrs {
		a := netip.AddrFrom4([4]byte{byte(1 + i*7/65536%223), byte(i * 13 % 256), byte(i * 29 % 256), 7})
		addrs[i] = be32Addr(a)
	}
	b.ReportAllocs()
	b.ResetTimer()
	var sink uint32
	for i := 0; i < b.N; i++ {
		sink |= tab.Lookup4(addrs[i&4095])
	}
	_ = sink
}

// TestEligCoverageClassifies pins the aggregate answer, which is what
// `show forwarding` reports. It deliberately says nothing about a particular
// destination — that is explain's job, and conflating the two would let a
// member reading "all" hide a prefix it does not carry.
func TestEligCoverageClassifies(t *testing.T) {
	const a, b, c = uint32(1), uint32(2), uint32(4)
	tab := eligBuild(t,
		eligEnt{"0.0.0.0/0", a | b}, // a and b everywhere
		eligEnt{"192.0.2.0/24", a},  // b missing here -> partial
	)
	cases := []struct {
		name string
		bit  uint32
		want EligCoverage
	}{
		{"covers everything", a, EligCoverAll},
		{"covers some", b, EligCoverPartial},
		{"covers nothing", c, EligCoverNone},
		{"not bound", 0, EligCoverUnbound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tab.EligCoverageOf(tc.bit, false); got != tc.want {
				t.Fatalf("coverage = %v, want %v", got, tc.want)
			}
		})
	}
	// A nil table holds nothing, but an unbound member is still unbound: the
	// distinction survives the feature being unavailable.
	var none *EligTable
	if got := none.EligCoverageOf(a, false); got != EligCoverNone {
		t.Fatalf("nil table coverage = %v, want none", got)
	}
	if got := none.EligCoverageOf(0, false); got != EligCoverUnbound {
		t.Fatalf("nil table, unbound member = %v, want unbound", got)
	}
}
