// Package mmdbfix writes tiny MaxMind DB (MMDB) files for tests.
//
// A geo feature cannot be tested end to end without a database file, and the
// real ones are 130 MB downloads that change monthly — neither committable nor
// reproducible. So this builds the format directly: a handful of prefixes, a
// known answer for each, a few hundred bytes on disk.
//
// It is a WRITER ONLY, and deliberately lives under test/ rather than in
// internal/geoip: nothing that ships needs to write an MMDB, and the reader
// under test must stay the real library rather than a matched pair of our own
// encoder and decoder.
//
// The format (MaxMind DB spec v2.0) is three parts: a binary search tree over
// the address bits, a data section holding each distinct record once, and a
// metadata map after the marker. Records use MaxMind's own schema
// (country.iso_code, autonomous_system_number) so the files are indistinguishable
// to the reader from DB-IP's and MaxMind's own.
package mmdbfix

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"sort"
)

// Entry is one network and what it resolves to. Country is an ISO 3166-1
// alpha-2 code (empty to omit); ASN is an AS number (0 to omit).
//
// Raw replaces both with an arbitrary flat string record, for testing what the
// loader does with a vendor whose schema Teraplane does not know. A real file
// never looks like this; that is the point of being able to write one.
type Entry struct {
	Prefix  netip.Prefix
	Country string
	ASN     uint32
	Raw     map[string]string
}

// metadataMarker separates the data section from the metadata map.
var metadataMarker = []byte{0xAB, 0xCD, 0xEF, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'}

// MMDB data-section type codes (spec §"Data Field Format"). These are the type
// tags encCtrl writes; naming them is what lets the rest of this file read as
// "a map of two strings" rather than "encCtrl(7, ...)".
const (
	typeString = 2  // UTF-8 string
	typeUint16 = 5  // unsigned, 0..2 bytes
	typeUint32 = 6  // unsigned, 0..4 bytes
	typeMap    = 7  // key/value pairs, size = pair count
	typeUint64 = 9  // unsigned, 0..8 bytes
	typeArray  = 11 // size = element count
)

// recordSize is the tree record width in bits. The spec allows 24, 28 and 32;
// real files use 24 to save space, and this uses 32 because a fixture is a few
// hundred bytes either way and 32 needs no nibble packing.
const recordSize = 32

// Write builds an MMDB at path holding exactly these entries.
//
// dbType becomes the file's database_type, which is how the reader decides
// what a file can answer: a name containing "asn" is an ASN database, one
// containing "country" a country database. buildEpoch is the vendor build time
// the reader reports.
//
// The tree is IPv6 (ip_version 6), like every real file, with IPv4 networks
// living under ::/96 — the reader unmaps those back to real IPv4 prefixes.
// Aliases for the IPv6 transition ranges are NOT written; real files have them,
// but the compiled dataplane table translates those ranges at lookup time
// rather than trusting the walk, so a fixture without them tests the path that
// actually runs.
func Write(path, dbType string, buildEpoch int64, entries []Entry) error {
	t := &tree{root: &tnode{}}
	data := &dataSection{offsets: map[string]int{}}

	// Shortest prefix first, so a more specific entry always lands below a
	// less specific one and never has to split a record that is already data.
	sorted := append([]Entry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Prefix.Bits() < sorted[j].Prefix.Bits() })

	for _, e := range sorted {
		key, bits := treeKey(e.Prefix)
		off, err := data.put(e)
		if err != nil {
			return err
		}
		if err := t.insert(key, bits, off); err != nil {
			return fmt.Errorf("%s: %w", e.Prefix, err)
		}
	}

	nodes := t.number()
	nodeCount := len(nodes)

	var out []byte
	for _, n := range nodes {
		for _, r := range n.rec {
			out = binary.BigEndian.AppendUint32(out, r.value(nodeCount))
		}
	}
	out = append(out, make([]byte, 16)...) // the data section separator
	out = append(out, data.buf...)
	out = append(out, metadataMarker...)
	out = append(out, metadata(nodeCount, dbType, buildEpoch)...)
	return os.WriteFile(path, out, 0o644)
}

// treeKey turns a prefix into the 128-bit key and depth the tree indexes by.
// An IPv4 prefix becomes ::a.b.c.d at depth 96+bits, which is where a v6
// database keeps its IPv4 data.
func treeKey(p netip.Prefix) ([16]byte, int) {
	a := p.Addr()
	bits := p.Bits()
	if a.Is4() {
		var k [16]byte
		v4 := a.As4()
		copy(k[12:], v4[:]) // ::a.b.c.d — the v6 database's v4 subtree
		return k, 96 + bits
	}
	return a.As16(), bits
}

// ---- the search tree ----

const (
	recEmpty = iota
	recChild
	recData
)

type record struct {
	kind    int
	child   *tnode
	dataOff int
}

// value is the record as the file stores it: below node_count it is a node
// index, at node_count it is "no data", and above it addresses the data
// section (spec: value - node_count - 16 is the offset within it).
func (r record) value(nodeCount int) uint32 {
	switch r.kind {
	case recChild:
		return uint32(r.child.index)
	case recData:
		return uint32(nodeCount + 16 + r.dataOff)
	}
	return uint32(nodeCount)
}

type tnode struct {
	rec   [2]record
	index int
}

type tree struct{ root *tnode }

func (t *tree) insert(key [16]byte, bits, dataOff int) error {
	if bits == 0 {
		return fmt.Errorf("a /0 default route is not supported by this fixture writer")
	}
	cur := t.root
	for i := 0; i < bits; i++ {
		b := (key[i/8] >> (7 - uint(i%8))) & 1
		last := i == bits-1
		r := &cur.rec[b]
		if last {
			if r.kind == recChild {
				return fmt.Errorf("prefix contains an already-inserted more specific one")
			}
			r.kind, r.dataOff = recData, dataOff
			return nil
		}
		switch r.kind {
		case recEmpty:
			r.kind, r.child = recChild, &tnode{}
		case recData:
			// A less specific entry already claimed this record. Push it down
			// so both survive: the new child inherits it on both branches.
			off := r.dataOff
			n := &tnode{}
			n.rec[0] = record{kind: recData, dataOff: off}
			n.rec[1] = record{kind: recData, dataOff: off}
			r.kind, r.child = recChild, n
		}
		cur = r.child
	}
	return nil
}

// number assigns each node its file index, root first.
func (t *tree) number() []*tnode {
	var out []*tnode
	var walk func(n *tnode)
	walk = func(n *tnode) {
		n.index = len(out)
		out = append(out, n)
		for _, r := range n.rec {
			if r.kind == recChild {
				walk(r.child)
			}
		}
	}
	walk(t.root)
	return out
}

// ---- the data section ----

type dataSection struct {
	buf     []byte
	offsets map[string]int // record key -> offset, so identical records share
}

func (d *dataSection) put(e Entry) (int, error) {
	if len(e.Raw) > 0 {
		return d.putRaw(e)
	}
	key := fmt.Sprintf("%s|%d", e.Country, e.ASN)
	if off, ok := d.offsets[key]; ok {
		return off, nil
	}
	if e.Country == "" && e.ASN == 0 {
		return 0, fmt.Errorf("entry %s has neither a country nor an ASN", e.Prefix)
	}
	var pairs []byte
	n := 0
	if e.Country != "" {
		// MaxMind's nested schema: {"country": {"iso_code": "RU"}}.
		pairs = append(pairs, encString("country")...)
		inner := append(encString("iso_code"), encString(e.Country)...)
		pairs = append(pairs, encCtrl(typeMap, 1)...)
		pairs = append(pairs, inner...)
		n++
	}
	if e.ASN != 0 {
		pairs = append(pairs, encString("autonomous_system_number")...)
		pairs = append(pairs, encUint(typeUint32, uint64(e.ASN))...)
		n++
	}
	off := len(d.buf)
	d.buf = append(d.buf, encCtrl(typeMap, n)...)
	d.buf = append(d.buf, pairs...)
	d.offsets[key] = off
	return off, nil
}

// putRaw encodes an arbitrary flat string map as the record.
func (d *dataSection) putRaw(e Entry) (int, error) {
	keys := make([]string, 0, len(e.Raw))
	for k := range e.Raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	key := "raw|" + fmt.Sprint(keys) + fmt.Sprint(e.Raw)
	if off, ok := d.offsets[key]; ok {
		return off, nil
	}
	var pairs []byte
	for _, k := range keys {
		pairs = append(pairs, encString(k)...)
		pairs = append(pairs, encString(e.Raw[k])...)
	}
	off := len(d.buf)
	d.buf = append(d.buf, encCtrl(typeMap, len(keys))...)
	d.buf = append(d.buf, pairs...)
	d.offsets[key] = off
	return off, nil
}

// ---- the data format ----

// encCtrl writes a control byte for a type and a size, with the extended-type
// byte and any spilled size bytes the spec calls for.
func encCtrl(typ, size int) []byte {
	var b0 byte
	if typ < 8 {
		b0 = byte(typ) << 5
	}
	var tail []byte
	switch {
	case size < 29:
		b0 |= byte(size)
	case size < 285:
		b0 |= 29
		tail = []byte{byte(size - 29)}
	case size < 65821:
		b0 |= 30
		s := size - 285
		tail = []byte{byte(s >> 8), byte(s)}
	default:
		b0 |= 31
		s := size - 65821
		tail = []byte{byte(s >> 16), byte(s >> 8), byte(s)}
	}
	out := []byte{b0}
	if typ >= 8 {
		out = append(out, byte(typ-7)) // extended type follows the control byte
	}
	return append(out, tail...)
}

func encString(s string) []byte {
	return append(encCtrl(typeString, len(s)), s...)
}

// encUint encodes an unsigned value as the given type, big-endian with no
// leading zero bytes — the format's size field IS the byte count.
func encUint(typ int, v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	i := 0
	for i < 8 && b[i] == 0 {
		i++
	}
	return append(encCtrl(typ, 8-i), b[i:]...)
}

func encArray(items ...[]byte) []byte {
	out := encCtrl(typeArray, len(items))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

// metadata is the map the reader parses after the marker. Every key here is
// required; a missing one makes the file unopenable.
func metadata(nodeCount int, dbType string, buildEpoch int64) []byte {
	kv := func(k string, v []byte) []byte { return append(encString(k), v...) }
	desc := append(encCtrl(typeMap, 1), append(encString("en"), encString("Teraplane test fixture")...)...)

	var b []byte
	b = append(b, encCtrl(typeMap, 9)...)
	b = append(b, kv("binary_format_major_version", encUint(typeUint16, 2))...)
	b = append(b, kv("binary_format_minor_version", encUint(typeUint16, 0))...)
	b = append(b, kv("build_epoch", encUint(typeUint64, uint64(buildEpoch)))...)
	b = append(b, kv("database_type", encString(dbType))...)
	b = append(b, kv("description", desc)...)
	b = append(b, kv("ip_version", encUint(typeUint16, 6))...)
	b = append(b, kv("languages", encArray(encString("en")))...)
	b = append(b, kv("node_count", encUint(typeUint32, uint64(nodeCount)))...)
	b = append(b, kv("record_size", encUint(typeUint16, recordSize))...)
	return b
}
