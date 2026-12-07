package dataplane

import (
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/geoip"
)

// The geo lookup table: address -> country and address -> AS number, on the
// packet path (docs: plan "Geo-IP matching").
//
// The structure is the FIB's 16-8-8 multibit trie (fib.go), verbatim in shape,
// because measurement against the real August 2026 databases said so: a
// 592k-network IPv4 country table answers in ~4.2 ns over addresses that
// resolve (2.5% one-load, 75% two-load, 22% three-load, matching the data's
// prefix histogram) and builds in ~100 ms. What is deliberately NOT reused is
// V4Fib itself. The FIB carries a control-plane routes map so single routes
// can be inserted and deleted; a geo table is never edited, it is compiled
// from a database file and REPLACED, so that map would be 600k entries of
// overhead serving no operation this table has. Build-only also removes the
// delete/re-cover machinery, which is where the FIB's subtlety lives.
//
// Insert order is load-bearing and the loader sorts for it: plies here have no
// per-slot plen priority (the FIB's plens array), so prefixes MUST be inserted
// shortest first, letting longer prefixes overwrite the covered slots of
// shorter ones. That is what makes longest-prefix-match fall out of plain
// stores. compileTries owns this invariant (it sorts shortest-first before
// inserting); the insert routines are not exported.
//
// Replacement is an atomic pointer swap (SetGeoTable): workers load the pointer
// and never see a half-built table.

// geoTrie is one address family's compiled trie. Leaves encode a value
// directly (even, value<<1) or a child ply (odd, index<<1|1) — the FIB's
// encoding, minus the plens arrays.
type geoTrie struct {
	root  []uint32 // 65536 slots on the top 16 bits
	plies []*geoPly
}

type geoPly struct{ leaves [256]uint32 }

func newGeoTrie() *geoTrie {
	return &geoTrie{root: make([]uint32, 1<<16)}
}

// lookup4 resolves an IPv4 address. 0 = unknown.
func (t *geoTrie) lookup4(dst uint32) uint32 {
	l := t.root[dst>>16]
	if l&1 == 0 {
		return l >> 1
	}
	l = t.plies[l>>1].leaves[(dst>>8)&0xff]
	if l&1 == 0 {
		return l >> 1
	}
	return t.plies[l>>1].leaves[dst&0xff] >> 1
}

// lookup6 resolves an IPv6 address, one byte per level past the /16 root.
func (t *geoTrie) lookup6(dst *IP6) uint32 {
	l := t.root[uint32(dst[0])<<8|uint32(dst[1])]
	for lvl := 2; l&1 == 1 && lvl < 16; lvl++ {
		l = t.plies[l>>1].leaves[dst[lvl]]
	}
	return l >> 1
}

// insert4 writes one value over a prefix's slots. Caller (compileTries) inserts
// shortest-prefix-first; see the package comment.
func (t *geoTrie) insert4(prefix uint32, plen uint8, val uint32) {
	leaf := val << 1
	switch {
	case plen <= 16:
		span := 1 << (16 - plen)
		base := prefix >> 16
		for i := 0; i < span; i++ {
			t.root[base+uint32(i)] = leaf
		}
	case plen <= 24:
		p := t.childPly(&t.root[prefix>>16])
		span := 1 << (24 - plen)
		base := (prefix >> 8) & 0xff
		for i := 0; i < span; i++ {
			p.leaves[base+uint32(i)] = leaf
		}
	default:
		p := t.childPly(&t.root[prefix>>16])
		p = t.childPly(&p.leaves[(prefix>>8)&0xff])
		span := 1 << (32 - plen)
		base := prefix & 0xff
		for i := 0; i < span; i++ {
			p.leaves[base+uint32(i)] = leaf
		}
	}
}

// insert6 writes one value over an IPv6 prefix's slots.
func (t *geoTrie) insert6(prefix IP6, plen uint8, val uint32) {
	leaf := val << 1
	if plen <= 16 {
		span := 1 << (16 - plen)
		base := uint32(prefix[0])<<8 | uint32(prefix[1])
		for i := 0; i < span; i++ {
			t.root[base+uint32(i)] = leaf
		}
		return
	}
	slot := &t.root[uint32(prefix[0])<<8|uint32(prefix[1])]
	lvl := 2
	for ; uint8(lvl+1)*8 < plen; lvl++ {
		p := t.childPly(slot)
		slot = &p.leaves[prefix[lvl]]
	}
	p := t.childPly(slot)
	span := 1 << (uint(lvl+1)*8 - uint(plen))
	base := int(prefix[lvl])
	for i := 0; i < span; i++ {
		p.leaves[base+i] = leaf
	}
}

// childPly returns the ply behind a slot, creating it if the slot holds a
// value. A pre-existing value is pushed down over the whole new ply, so the
// shorter prefix keeps covering everything the longer one does not overwrite —
// the leaf-push that makes LPM work without per-slot priorities.
func (t *geoTrie) childPly(slot *uint32) *geoPly {
	l := *slot
	if l&1 == 1 {
		return t.plies[l>>1]
	}
	p := &geoPly{}
	if l != 0 {
		for i := range p.leaves {
			p.leaves[i] = l
		}
	}
	t.plies = append(t.plies, p)
	*slot = uint32(len(t.plies)-1)<<1 | 1
	return p
}

// GeoTable is a compiled snapshot of the configured databases: country and ASN
// for both families, plus the metadata `show geoip` reports. Immutable after
// build; replaced whole.
type GeoTable struct {
	country4, country6 *geoTrie
	asn4, asn6         *geoTrie

	// The `show geoip` surface.
	Countries    int
	ASNs         int
	NetsCountry4 int
	NetsCountry6 int
	NetsASN4     int
	NetsASN6     int
	Sources      []geoip.Meta
}

// CountryOf4 returns the country for an IPv4 address, CountryUnknown if the
// table has no answer.
func (g *GeoTable) CountryOf4(addr uint32) geoip.CountryCode {
	if g == nil || g.country4 == nil {
		return geoip.CountryUnknown
	}
	return geoip.CountryCode(g.country4.lookup4(addr))
}

// CountryOf6 is the IPv6 twin.
func (g *GeoTable) CountryOf6(addr *IP6) geoip.CountryCode {
	if g == nil || g.country6 == nil {
		return geoip.CountryUnknown
	}
	if v4, ok := transitionV4(addr); ok {
		return g.CountryOf4(v4)
	}
	return geoip.CountryCode(g.country6.lookup6(addr))
}

// ASNOf4 returns the AS number for an IPv4 address, 0 if unknown.
func (g *GeoTable) ASNOf4(addr uint32) uint32 {
	if g == nil || g.asn4 == nil {
		return 0
	}
	return g.asn4.lookup4(addr)
}

// ASNOf6 is the IPv6 twin.
func (g *GeoTable) ASNOf6(addr *IP6) uint32 {
	if g == nil || g.asn6 == nil {
		return 0
	}
	if v4, ok := transitionV4(addr); ok {
		return g.ASNOf4(v4)
	}
	return g.asn6.lookup6(addr)
}

// transitionV4 extracts the embedded IPv4 address from the IPv6 transition
// ranges, mirroring the aliases MMDB files carry in their own search tree
// (geoip.EachCountry explains why the walk does not expand them for us):
//
//	2002::/16        6to4; the v4 sits in bytes 2..5
//	2001::/32        Teredo; the SERVER v4 sits in bytes 4..7, which is the
//	                 mapping the MMDB alias produces (the client address in
//	                 the low bytes is obfuscated and never aliased)
//	::ffff:0:0/96    v4-mapped; bytes 12..15
//
// Two or three compares on the v6 path only; the v4 path never gets here.
func transitionV4(a *IP6) (uint32, bool) {
	if a[0] == 0x20 && a[1] == 0x02 { // 2002::/16
		return uint32(a[2])<<24 | uint32(a[3])<<16 | uint32(a[4])<<8 | uint32(a[5]), true
	}
	if a[0] == 0x20 && a[1] == 0x01 && a[2] == 0 && a[3] == 0 { // 2001::/32
		return uint32(a[4])<<24 | uint32(a[5])<<16 | uint32(a[6])<<8 | uint32(a[7]), true
	}
	// ::ffff:0:0/96
	if a[0]|a[1]|a[2]|a[3]|a[4]|a[5]|a[6]|a[7]|a[8]|a[9] == 0 && a[10] == 0xff && a[11] == 0xff {
		return uint32(a[12])<<24 | uint32(a[13])<<16 | uint32(a[14])<<8 | uint32(a[15]), true
	}
	return 0, false
}

// geoEntry is one network from a database walk, held only during build.
type geoEntry struct {
	prefix netip.Prefix
	val    uint32
}

// geoBuilder accumulates walks from one or more database files (DB-IP and
// MaxMind ship country and ASN as two files; IPinfo ships one carrying both)
// and compiles them into a GeoTable.
type geoBuilder struct {
	country []geoEntry
	asn     []geoEntry
	sources []geoip.Meta
}

// NewGeoBuilder starts an empty build.
func NewGeoBuilder() *geoBuilder { return &geoBuilder{} }

// AddDatabase walks one database file, taking ONLY what the caller asked for.
//
// want is the attribute the config keyword named, not everything the file can
// answer, and that distinction is load-bearing. IPinfo ships one file carrying
// both country and ASN, so an operator running DB-IP for countries and IPinfo
// for AS numbers would otherwise get IPinfo's countries merged in on top of
// DB-IP's — 1.9M country networks where DB-IP alone has 592k, and a table that
// agrees with neither vendor on the roughly 3% of addresses where they differ.
// The keyword says what the file is for; this takes that and leaves the rest.
//
// A file that yields NOTHING for what was asked is refused rather than
// accepted as an empty table. All three vendors publish the same MMDB
// container but not the same record schema, and the schema is chosen from the
// file's own database_type — so a file from a fourth vendor whose type merely
// contains "country" opens cleanly, decodes to nothing, and would otherwise
// leave the router serving a table where every geo term silently matches
// nothing. That is precisely the failure this feature exists to make visible,
// so it fails the load instead. No real country or ASN database is empty.
func (b *geoBuilder) AddDatabase(db *geoip.DB, want geoip.Kind) error {
	m := db.Meta()
	if !m.Kind.Answers(want) {
		return fmt.Errorf("geoip database %s answers %s, not %s", m.Path, m.Kind, want)
	}
	nc, na := len(b.country), len(b.asn)
	if want == geoip.KindCountry || want == geoip.KindBoth {
		if err := db.EachCountry(func(p netip.Prefix, c geoip.CountryCode) {
			b.country = append(b.country, geoEntry{p, uint32(c)})
		}); err != nil {
			return err
		}
	}
	if want == geoip.KindASN || want == geoip.KindBoth {
		if err := db.EachASN(func(p netip.Prefix, a uint32) {
			b.asn = append(b.asn, geoEntry{p, a})
		}); err != nil {
			return err
		}
	}
	if len(b.country) == nc && len(b.asn) == na {
		return fmt.Errorf("geoip database %s (database_type %q) yielded no networks: "+
			"it opened as a valid MMDB file but Teraplane does not understand its record "+
			"format (supported: DB-IP, MaxMind and IPinfo)", m.Path, m.Type)
	}
	b.sources = append(b.sources, m)
	return nil
}

// Build compiles the accumulated networks. Sorting shortest-prefix-first is
// the LPM invariant the tries depend on (see the package comment).
func (b *geoBuilder) Build() *GeoTable {
	g := &GeoTable{Sources: b.sources}
	g.country4, g.country6, g.NetsCountry4, g.NetsCountry6 = compileTries(b.country)
	g.asn4, g.asn6, g.NetsASN4, g.NetsASN6 = compileTries(b.asn)
	g.Countries = distinct(b.country)
	g.ASNs = distinct(b.asn)
	return g
}

func compileTries(entries []geoEntry) (t4, t6 *geoTrie, n4, n6 int) {
	if len(entries) == 0 {
		return nil, nil, 0, 0
	}
	// Shortest first, stable so equal-length prefixes keep file order.
	sortGeoEntries(entries)
	t4, t6 = newGeoTrie(), newGeoTrie()
	for _, e := range entries {
		// Canonicalize before inserting. A real MMDB walk yields masked
		// prefixes, but the insert routines index t.root by the raw address
		// bytes, so a non-masked prefix (host bits set) would write past the
		// ply — the builder must never trust that invariant from file data.
		p := e.prefix.Masked()
		a := p.Addr()
		if a.Is4() {
			b := a.As4()
			t4.insert4(uint32(b[0])<<24|uint32(b[1])<<16|uint32(b[2])<<8|uint32(b[3]),
				uint8(p.Bits()), e.val)
			n4++
		} else {
			var ip IP6
			copy(ip[:], a.AsSlice())
			t6.insert6(ip, uint8(p.Bits()), e.val)
			n6++
		}
	}
	return t4, t6, n4, n6
}

func sortGeoEntries(entries []geoEntry) {
	// Counting sort on prefix length (0..128): the slices run to millions of
	// entries and the key has 129 possible values.
	var buckets [129][]geoEntry
	for _, e := range entries {
		buckets[e.prefix.Bits()] = append(buckets[e.prefix.Bits()], e)
	}
	out := entries[:0]
	for _, b := range buckets {
		out = append(out, b...)
	}
}

func distinct(entries []geoEntry) int {
	seen := make(map[uint32]struct{}, 256)
	for _, e := range entries {
		seen[e.val] = struct{}{}
	}
	return len(seen)
}

// --- attachment to the dataplane ---------------------------------------------

// geo is the dataplane's view of the table. An atomic pointer, nil when no
// database is configured: the prefixSet update model, where a swap never
// touches a compiled ACL program and workers can never see a half-built table.
type geoState struct {
	table atomic.Pointer[GeoTable]

	// Counters, one word each, plain adds from the owning worker only.
	Lookups uint64 // packets that resolved geo fields
	NoDB    uint64 // geo term evaluated with no table loaded
}

// SetGeoTable installs (or clears, with nil) the compiled table on this worker.
func (dp *Dataplane) SetGeoTable(g *GeoTable) { dp.geo.table.Store(g) }

// GeoTable returns the current table, nil when none is loaded.
func (dp *Dataplane) GeoTable() *GeoTable { return dp.geo.table.Load() }

// GeoStats is the per-worker geo counters, summed across workers by the runner.
type GeoStats struct {
	Lookups uint64
	NoDB    uint64
}

// GeoStats reports this worker's geo counters.
func (dp *Dataplane) GeoStats() GeoStats {
	return GeoStats{Lookups: dp.geo.Lookups, NoDB: dp.geo.NoDB}
}
