// Package geoip is the geo-IP database adapter: the ONLY Teraplane code that
// links or knows about the MaxMind DB (MMDB) reader.
//
// The boundary is the same one the nDPI adapter draws, and for the same reason.
// An MMDB lookup is a trie walk plus a record decode: benchmarks put it around
// 2.4 microseconds with allocations, against a per-packet budget of 22 ns for a
// stateless ACL. The reader is therefore a LOAD-TIME tool only. It is used once
// to walk every network in the file, and what the dataplane matches against is a
// compact table Teraplane builds and owns.
//
// Everything above this package speaks Teraplane types (a packed ISO 3166-1
// country code, a plain AS number), never MMDB records, so a different data
// source could replace this file without touching policy, config or the API.
package geoip

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// CountryCode is an ISO 3166-1 alpha-2 code packed into two bytes ('R'<<8|'U').
//
// There is no registry and no commit-time resolution against a loaded database,
// which is the deliberate difference from application identity: the set of
// country codes is a fixed published standard, so `destination-country ru` is a
// valid, portable term before any database has been downloaded. An application
// name cannot work that way because only the classifier knows its vocabulary.
type CountryCode uint16

// CountryUnknown is "no country for this address", the value every lookup
// returns when no database is loaded or an address is not in one.
const CountryUnknown CountryCode = 0

// MaxNetworks bounds a single database's walk. The MMDB search tree is a graph,
// not a tree, and the library's traversal keeps no visited set, so a few
// hundred bytes of crafted nodes that point at each other can enumerate an
// astronomical number of networks — a walk that never returns and a table that
// grows until the daemon is killed. A real country+ASN file is well under two
// million networks per family; eight million is far above anything legitimate
// and far below anything that hurts, so the walk stops there and reports the
// file as hostile rather than trusting it. This is the load-bearing defence
// against a compromised vendor file, since neither vendor signs its data.
const MaxNetworks = 8 << 20

// maxWalkSteps bounds the search-tree visits one walk may cost.
//
// MaxNetworks counts the networks a walk yields, and that is not the same
// thing: the library yields nothing for a record that says "no data" and
// nothing for an alias of the IPv4 subtree. A chain of 128 nodes whose two
// records both point at the next node is under a kilobyte, yields no network
// at all, and has 2^128 paths; the walk over it never returned, inside the
// commit that loaded the file. A real file's tree is visited once per node
// (the aliases are skipped, not followed), so the budget is a small multiple
// of the network cap.
const maxWalkSteps = 8 * MaxNetworks

// checkSearchTree walks the file's search tree the way the library's
// Networks() does, counting visits and decoding nothing, and refuses a file
// whose walk would not finish inside maxWalkSteps. It runs once per Open, on
// the raw tree bytes, before anything trusts the file.
func checkSearchTree(path string, md maxminddb.Metadata) error {
	rs, nc := md.RecordSize, uint64(md.NodeCount)
	if rs != 24 && rs != 28 && rs != 32 {
		return nil // the reader refuses to walk these itself
	}
	nodeBytes := uint64(rs / 4)
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("geoip database %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("geoip database %s: %w", path, err)
	}
	if nc > uint64(st.Size())/nodeBytes {
		return fmt.Errorf("geoip database %s: the metadata claims %d search-tree nodes, more than the file holds", path, nc)
	}
	tree := make([]byte, nc*nodeBytes)
	if _, err := io.ReadFull(f, tree); err != nil {
		return fmt.Errorf("geoip database %s: reading the search tree: %w", path, err)
	}
	child := func(n uint32, right bool) uint32 {
		b := tree[uint64(n)*nodeBytes:]
		switch rs {
		case 24:
			if right {
				b = b[3:]
			}
			return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		case 28:
			if right {
				return uint32(b[3]&0x0f)<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
			}
			return uint32(b[3]&0xf0)<<20 | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		if right {
			b = b[4:]
		}
		return binary.BigEndian.Uint32(b)
	}

	// An IPv6 file aliases ::ffff:0:0/96, 2002::/16 and 2001::/32 onto the node
	// that roots its IPv4 data, 96 zero bits down. The library does not follow
	// those aliases, so neither does the count.
	v6 := md.IPVersion == 6
	maxDepth, v4root, aliased := 32, uint32(0), false
	if v6 {
		maxDepth = 128
		n := uint32(0)
		for i := 0; i < 96 && uint64(n) < nc; i++ {
			n = child(n, false)
		}
		v4root, aliased = n, n != 0 && uint64(n) < nc
	}

	type visit struct {
		node  uint32
		depth uint8
		zero  bool // every bit so far, up to the 96th, was 0: still above or inside the IPv4 data
	}
	stack := make([]visit, 1, 160)
	stack[0] = visit{zero: true}
	steps := 0
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for {
			if steps++; steps > maxWalkSteps {
				return fmt.Errorf("geoip database %s: its %d-node search tree takes more than %d steps to walk: "+
					"refusing it as malformed or hostile (the nodes of a real database form a tree)", path, nc, maxWalkSteps)
			}
			if uint64(v.node) >= nc {
				break // a record, or "no data"
			}
			if aliased && v.node == v4root && !v.zero {
				break
			}
			if int(v.depth) >= maxDepth {
				return fmt.Errorf("geoip database %s: its search tree is deeper than an address is long: "+
					"refusing it as malformed or hostile", path)
			}
			stack = append(stack, visit{child(v.node, true), v.depth + 1, v.zero && !(v6 && v.depth < 96)})
			v = visit{child(v.node, false), v.depth + 1, v.zero}
		}
	}
	return nil
}

func errTooManyNetworks(path string) error {
	return fmt.Errorf("geoip database %s enumerates more than %d networks: "+
		"refusing it as malformed or hostile (a real database is far smaller)", path, MaxNetworks)
}

// ParseCountry converts a two-letter code to its packed form,
// case-insensitively so an operator may write `ru` or `RU`.
func ParseCountry(s string) (CountryCode, bool) {
	if len(s) != 2 {
		return CountryUnknown, false
	}
	hi, lo := upper(s[0]), upper(s[1])
	if hi < 'A' || hi > 'Z' || lo < 'A' || lo > 'Z' {
		return CountryUnknown, false
	}
	return CountryCode(uint16(hi)<<8 | uint16(lo)), true
}

func upper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - 32
	}
	return b
}

// String renders the code back to two letters, or "--" for unknown.
func (c CountryCode) String() string {
	if c == CountryUnknown {
		return "--"
	}
	return string([]byte{byte(c >> 8), byte(c)})
}

// Kind is what a database file can answer.
type Kind uint8

const (
	KindUnknown Kind = iota
	KindCountry      // country codes only
	KindASN          // AS numbers only
	KindBoth         // one file answering both (IPinfo Lite)
)

// Answers reports whether a file of this kind can serve what a caller wants.
// KindBoth serves anything; a single-attribute file serves only its own, and
// only a both-file can serve a request for both.
func (k Kind) Answers(want Kind) bool {
	if k == KindBoth {
		return true
	}
	return k == want
}

func (k Kind) String() string {
	switch k {
	case KindCountry:
		return "country"
	case KindASN:
		return "asn"
	case KindBoth:
		return "country+asn"
	}
	return "unknown"
}

// DB is an open MMDB file plus the schema Teraplane inferred for it.
type DB struct {
	r    *maxminddb.Reader
	path string
	kind Kind
	// ipinfo selects the record layout. The three vendors that publish free
	// data do not agree on it, and the differences are not guessable from
	// documentation: DB-IP and MaxMind use MaxMind's nested schema
	// (country.iso_code, autonomous_system_number as a NUMBER), while IPinfo
	// uses flat keys and encodes the AS number as the STRING "AS13335".
	ipinfo bool
}

// Meta describes a loaded file, for `show geoip` and for the operator's
// "is this thing current?" question.
type Meta struct {
	Path        string
	Type        string // the file's own database_type
	Kind        Kind
	Build       time.Time
	Nodes       uint
	IPVersion   uint
	Attribution string
}

// Open opens an MMDB file and works out what it can answer.
//
// The error is the operator's, so it names the path: a geo database is a file
// an operator fetched by hand or by command, and "no such file" about an
// unnamed path is the least useful thing this could say.
func Open(path string) (*DB, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("geoip database %s: %w", path, err)
	}
	if err := checkSearchTree(path, r.Metadata); err != nil {
		r.Close()
		return nil, err
	}
	db := &DB{r: r, path: path}
	t := r.Metadata.DatabaseType
	lt := strings.ToLower(t)
	switch {
	case strings.Contains(lt, "ipinfo"):
		// IPinfo Lite carries country and ASN in one file.
		db.ipinfo = true
		db.kind = KindBoth
	case strings.Contains(lt, "asn"):
		db.kind = KindASN
	case strings.Contains(lt, "country") || strings.Contains(lt, "city"):
		db.kind = KindCountry
	default:
		r.Close()
		return nil, fmt.Errorf("geoip database %s: unrecognised database_type %q "+
			"(expected a country or ASN database from DB-IP, MaxMind or IPinfo)", path, t)
	}
	return db, nil
}

func (d *DB) Close() error { return d.r.Close() }

// Meta reports what was loaded, including the attribution the data licence
// requires us to display.
func (d *DB) Meta() Meta {
	md := d.r.Metadata
	return Meta{
		Path: d.path, Type: md.DatabaseType, Kind: d.kind,
		Build:       time.Unix(int64(md.BuildEpoch), 0).UTC(),
		Nodes:       md.NodeCount,
		IPVersion:   md.IPVersion,
		Attribution: attributionFor(md.DatabaseType),
	}
}

// attributionFor returns the credit line the source's licence asks for. DB-IP
// is CC-BY and IPinfo is CC-BY-SA; both require attribution wherever the data
// is shown, which for a router means `show geoip`.
func attributionFor(dbType string) string {
	lt := strings.ToLower(dbType)
	switch {
	case strings.Contains(lt, "dbip"), strings.Contains(lt, "db-ip"):
		return "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
	case strings.Contains(lt, "ipinfo"):
		return "IP data by IPinfo (https://ipinfo.io), CC BY-SA 4.0"
	case strings.Contains(lt, "geolite"):
		return "This product includes GeoLite2 data created by MaxMind (https://www.maxmind.com)"
	}
	return ""
}

// EachCountry calls fn for every network that names a country.
//
// DecodePath rather than Decode is load-bearing: a DB-IP country record carries
// the country and continent names in ten languages, and decoding all of that to
// read two letters turns a one-off load into a slow one.
//
// The walk deliberately SKIPS aliased networks. MMDB files alias the IPv6
// transition ranges (::ffff:0:0/96, 6to4 2002::/16, Teredo 2001::/32) onto the
// IPv4 subtree; the reader's Lookup follows those aliases, so a consumer of
// this walk must do the same translation itself or it will answer unknown
// where the reader answers the embedded IPv4's country. Walking WITH aliases
// was tried and rejected: it emits the entire IPv4 data set two more times
// (1.2M extra v4-shaped networks, 1.2M extra v6 ones against the real 780k)
// and compiled to 253 MB where the alias-at-lookup table costs a third of
// that. The dataplane table translates the three ranges at lookup time, which
// is what the format itself does, and the differential test holds the two
// answers equal over the transition ranges specifically.
func (d *DB) EachCountry(fn func(netip.Prefix, CountryCode)) error {
	if d.kind == KindASN {
		return fmt.Errorf("geoip database %s is an ASN database and carries no countries", d.path)
	}
	path := []any{"country", "iso_code"}
	if d.ipinfo {
		path = []any{"country_code"}
	}
	n := 0
	for res := range d.r.Networks() {
		if n++; n > MaxNetworks {
			return errTooManyNetworks(d.path)
		}
		var iso string
		if err := res.DecodePath(&iso, path...); err != nil {
			return fmt.Errorf("geoip database %s: %w", d.path, err)
		}
		if iso == "" {
			continue
		}
		cc, ok := ParseCountry(iso)
		if !ok {
			continue // a code we cannot represent; skip rather than mis-file it
		}
		fn(unmap(res.Prefix()), cc)
	}
	return nil
}

// EachASN calls fn for every network that names an autonomous system.
func (d *DB) EachASN(fn func(netip.Prefix, uint32)) error {
	if d.kind == KindCountry {
		return fmt.Errorf("geoip database %s is a country database and carries no AS numbers", d.path)
	}
	n := 0
	for res := range d.r.Networks() {
		if n++; n > MaxNetworks {
			return errTooManyNetworks(d.path)
		}
		var asn uint32
		if d.ipinfo {
			// IPinfo writes the AS number as the string "AS13335".
			var s string
			if err := res.DecodePath(&s, "asn"); err != nil {
				return fmt.Errorf("geoip database %s: %w", d.path, err)
			}
			n, err := strconv.ParseUint(strings.TrimPrefix(s, "AS"), 10, 32)
			if err != nil {
				continue // absent or malformed: not every network has one
			}
			asn = uint32(n)
		} else {
			if err := res.DecodePath(&asn, "autonomous_system_number"); err != nil {
				return fmt.Errorf("geoip database %s: %w", d.path, err)
			}
		}
		if asn == 0 {
			continue
		}
		fn(unmap(res.Prefix()), asn)
	}
	return nil
}

// LookupCountry resolves one address through the reader itself.
//
// This is NOT the datapath path and must never become it: it is the slow,
// allocating library lookup. It exists for two jobs, both off the hot path:
// differential testing against the compiled table, and answering an operator's
// "what do you think this address is?" directly from the source file.
func (d *DB) LookupCountry(ip netip.Addr) (CountryCode, netip.Prefix) {
	res := d.r.Lookup(ip)
	if !res.Found() {
		return CountryUnknown, netip.Prefix{}
	}
	path := []any{"country", "iso_code"}
	if d.ipinfo {
		path = []any{"country_code"}
	}
	var iso string
	if err := res.DecodePath(&iso, path...); err != nil || iso == "" {
		return CountryUnknown, unmap(res.Prefix())
	}
	cc, _ := ParseCountry(iso)
	return cc, unmap(res.Prefix())
}

// LookupASN resolves one address to an AS number through the reader. Same
// caveat as LookupCountry: off the hot path only.
func (d *DB) LookupASN(ip netip.Addr) (uint32, netip.Prefix) {
	res := d.r.Lookup(ip)
	if !res.Found() {
		return 0, netip.Prefix{}
	}
	if d.ipinfo {
		var s string
		if err := res.DecodePath(&s, "asn"); err != nil {
			return 0, unmap(res.Prefix())
		}
		n, err := strconv.ParseUint(strings.TrimPrefix(s, "AS"), 10, 32)
		if err != nil {
			return 0, unmap(res.Prefix())
		}
		return uint32(n), unmap(res.Prefix())
	}
	var asn uint32
	if err := res.DecodePath(&asn, "autonomous_system_number"); err != nil {
		return 0, unmap(res.Prefix())
	}
	return asn, unmap(res.Prefix())
}

// unmap turns an IPv4-in-IPv6 prefix back into a real IPv4 prefix. A database
// with ip_version 6 holds both families in one tree and hands IPv4 networks
// back as ::ffff:a.b.c.0/120; the tables downstream are per family, so the
// distinction has to be restored here rather than guessed there.
func unmap(p netip.Prefix) netip.Prefix {
	a := p.Addr()
	if a.Is4In6() {
		bits := p.Bits() - 96
		if bits < 0 {
			bits = 0
		}
		return netip.PrefixFrom(a.Unmap(), bits)
	}
	return p
}
