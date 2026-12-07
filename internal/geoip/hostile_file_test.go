package geoip

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// A geo database is a file fetched from a vendor over the network, and neither
// vendor signs it. These tests hand the loader files no vendor would publish.
//
//	go test ./internal/geoip -run '^$' -fuzz FuzzMMDB -fuzztime 5m

// ---- a minimal MMDB writer (24-bit records), enough for seeds --------------

func mmStr(s string) []byte {
	if len(s) >= 29 {
		panic("long string")
	}
	return append([]byte{2<<5 | byte(len(s))}, s...)
}
func mmU16(v uint16) []byte { return []byte{5<<5 | 2, byte(v >> 8), byte(v)} }
func mmU32(v uint32) []byte {
	return []byte{6<<5 | 4, byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}
func mmU64(v uint64) []byte {
	b := []byte{8, 2} // extended type 9 = 7+2, size 8
	return binary.BigEndian.AppendUint64(b, v)
}
func mmMap(kv ...[]byte) []byte {
	b := []byte{7<<5 | byte(len(kv)/2)}
	for _, x := range kv {
		b = append(b, x...)
	}
	return b
}
func mmArr(items ...[]byte) []byte {
	b := []byte{byte(len(items)), 4} // extended type 11 = 7+4
	for _, x := range items {
		b = append(b, x...)
	}
	return b
}

func mmMeta(dbType string, ipVersion uint16, nodeCount uint32) []byte {
	b := []byte("\xab\xcd\xefMaxMind.com")
	return append(b, mmMap(
		mmStr("binary_format_major_version"), mmU16(2),
		mmStr("binary_format_minor_version"), mmU16(0),
		mmStr("build_epoch"), mmU64(1700000000),
		mmStr("database_type"), mmStr(dbType),
		mmStr("description"), mmMap(mmStr("en"), mmStr("test")),
		mmStr("ip_version"), mmU16(ipVersion),
		mmStr("languages"), mmArr(mmStr("en")),
		mmStr("node_count"), mmU32(nodeCount),
		mmStr("record_size"), mmU16(24),
	)...)
}

type mmNode struct {
	child [2]*mmNode
	data  int // -1: none; else offset in the data section
	idx   uint32
}

// mmBuild writes a database of the given type mapping each prefix to a record.
func mmBuild(dbType string, ipVersion uint16, entries map[string][]byte) []byte {
	root := &mmNode{data: -1}
	var data []byte
	for pfx, rec := range entries {
		p := netip.MustParsePrefix(pfx)
		off := len(data)
		data = append(data, rec...)
		a := p.Addr().AsSlice()
		n := root
		for i := 0; i < p.Bits(); i++ {
			bit := a[i/8] >> (7 - i%8) & 1
			if n.child[bit] == nil {
				n.child[bit] = &mmNode{data: -1}
			}
			n = n.child[bit]
		}
		n.data = off
	}
	var nodes []*mmNode
	queue := []*mmNode{root}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if n.data >= 0 {
			continue
		}
		n.idx = uint32(len(nodes))
		nodes = append(nodes, n)
		for _, c := range n.child {
			if c != nil {
				queue = append(queue, c)
			}
		}
	}
	nc := uint32(len(nodes))
	var out []byte
	rec := func(c *mmNode) uint32 {
		switch {
		case c == nil:
			return nc
		case c.data >= 0:
			return nc + 16 + uint32(c.data)
		}
		return c.idx
	}
	for _, n := range nodes {
		for _, c := range n.child {
			v := rec(c)
			out = append(out, byte(v>>16), byte(v>>8), byte(v))
		}
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, data...)
	return append(out, mmMeta(dbType, ipVersion, nc)...)
}

// mmEmptyDAG is a database of `depth` nodes where both records of node i point
// at node i+1 and the last node's records are both "no data". Every one of the
// 2^depth paths ends in an empty record, so a walk yields nothing.
func mmEmptyDAG(dbType string, ipVersion uint16, depth int) []byte {
	var out []byte
	for i := 0; i < depth; i++ {
		v := uint32(i + 1) // the last node points at node_count == depth: empty
		out = append(out, byte(v>>16), byte(v>>8), byte(v), byte(v>>16), byte(v>>8), byte(v))
	}
	out = append(out, make([]byte, 16)...)
	out = append(out, mmMap()...)
	return append(out, mmMeta(dbType, ipVersion, uint32(depth))...)
}

func handBuilt() map[string][]byte {
	country := func(cc string) []byte { return mmMap(mmStr("country"), mmMap(mmStr("iso_code"), mmStr(cc))) }
	asn := func(n uint32) []byte { return mmMap(mmStr("autonomous_system_number"), mmU32(n)) }
	ipinfo := func(cc, as string) []byte { return mmMap(mmStr("country_code"), mmStr(cc), mmStr("asn"), mmStr(as)) }
	return map[string][]byte{
		"country4": mmBuild("DBIP-Country-Lite", 4, map[string][]byte{
			"1.0.0.0/8": country("US"), "2.0.0.0/8": country("DE"), "10.1.0.0/16": country("NL")}),
		"country6": mmBuild("GeoLite2-Country", 6, map[string][]byte{
			"::1.0.0.0/104": country("US"), "2001:db8::/32": country("JP"), "2a00::/12": country("FR")}),
		"asn4": mmBuild("DBIP-ASN-Lite", 4, map[string][]byte{
			"1.0.0.0/8": asn(13335), "8.8.8.0/24": asn(15169)}),
		"ipinfo6": mmBuild("ipinfo generic_mmdb.mmdb", 6, map[string][]byte{
			"::8.8.8.0/120": ipinfo("US", "AS15169"), "2001:db8::/32": ipinfo("NL", "AS64500")}),
	}
}

func writeMMDB(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name+".mmdb")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// The control for everything below: the hand-built files are databases the
// loader accepts and answers from, so a refusal further down is about the
// shape of the tree and not about the writer.
func TestHandBuiltDatabasesLoad(t *testing.T) {
	for name, b := range handBuilt() {
		db, err := Open(writeMMDB(t, name, b))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		n := 0
		var werr error
		if db.Meta().Kind.Answers(KindCountry) {
			werr = db.EachCountry(func(netip.Prefix, CountryCode) { n++ })
		} else {
			werr = db.EachASN(func(netip.Prefix, uint32) { n++ })
		}
		if werr != nil || n < 2 {
			t.Errorf("%s: walk yielded %d networks, err %v", name, n, werr)
		}
		db.Close()
	}
	db, err := Open(writeMMDB(t, "c", handBuilt()["country4"]))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if cc, _ := db.LookupCountry(netip.MustParseAddr("2.3.4.5")); cc.String() != "DE" {
		t.Fatalf("lookup 2.3.4.5 = %v, want DE", cc)
	}
}

// MaxNetworks counts the networks a walk yields. A file whose nodes point at
// each other and whose every path ends in "no data" yields none: 128 nodes,
// under a kilobyte, 2^128 paths. Loading it never returned, and the load runs
// inside a commit.
func TestSearchTreeThatNeverEndsIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ipv   uint16
		depth int
	}{
		{"ipv6, 128 nodes", 6, 128}, // also 2^96 uncounted aliases of the IPv4 root
		{"ipv4, 32 nodes", 4, 32},
		{"ipv6, a loop past 128 bits", 6, 200},
	} {
		b := mmEmptyDAG("DBIP-Country-Lite", tc.ipv, tc.depth)
		p := writeMMDB(t, "dag", b)
		start := time.Now()
		db, err := Open(p)
		if err != nil {
			if !strings.Contains(err.Error(), "malformed or hostile") {
				t.Errorf("%s: refused, but not as a hostile file: %v", tc.name, err)
			}
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("%s: the refusal took %v", tc.name, d)
			}
			continue
		}
		done := make(chan error, 1)
		go func() { done <- db.EachCountry(func(netip.Prefix, CountryCode) {}) }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: a %d-byte file was accepted and walked without complaint", tc.name, len(b))
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s: a %d-byte file was accepted and its walk is still running after 10s without reaching MaxNetworks", tc.name, len(b))
		}
	}

	// A small graph of the same shape costs 2^12 visits and is nobody's
	// problem: the bound is on the work, not on the shape.
	db, err := Open(writeMMDB(t, "small", mmEmptyDAG("DBIP-Country-Lite", 4, 12)))
	if err != nil {
		t.Fatalf("a 12-node graph was refused: %v", err)
	}
	defer db.Close()
	if err := db.EachCountry(func(netip.Prefix, CountryCode) {}); err != nil {
		t.Errorf("a 12-node graph: %v", err)
	}
}

// The real vendor files pass the tree check. Set GEO_DIR as for
// TestDatabaseShape.
func TestRealDatabasesPassTheTreeCheck(t *testing.T) {
	dir := os.Getenv("GEO_DIR")
	if dir == "" {
		t.Skip("GEO_DIR not set")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.mmdb"))
	if len(files) == 0 {
		t.Fatalf("no .mmdb files in %s", dir)
	}
	for _, f := range files {
		start := time.Now()
		db, err := Open(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		t.Logf("%s: %d nodes, opened in %v", filepath.Base(f), db.Meta().Nodes, time.Since(start))
		db.Close()
	}
}

func FuzzMMDB(f *testing.F) {
	for _, b := range handBuilt() {
		f.Add(b)
	}
	f.Add(mmEmptyDAG("DBIP-Country-Lite", 4, 4))
	path := filepath.Join(f.TempDir(), "fuzz.mmdb")
	addrs := []netip.Addr{
		netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("255.255.255.255"),
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::ffff:1.2.3.4"), netip.MustParseAddr("2002:102:304::1"),
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Skip()
		}
		db, err := Open(path)
		if err != nil {
			return
		}
		defer db.Close()
		_ = db.Meta()
		for _, a := range addrs {
			db.LookupCountry(a)
			db.LookupASN(a)
		}
		// The same library calls EachCountry and EachASN make, with a small
		// budget so one input cannot spend the fuzzer's time on a legal but
		// large enumeration.
		steps := 0
		for res := range db.r.Networks(maxminddb.IncludeNetworksWithoutData()) {
			if steps++; steps > 20000 {
				break
			}
			if !res.Found() {
				continue
			}
			var iso, s string
			var asn uint32
			_ = res.DecodePath(&iso, "country", "iso_code")
			_ = res.DecodePath(&iso, "country_code")
			_ = res.DecodePath(&s, "asn")
			_ = res.DecodePath(&asn, "autonomous_system_number")
			_ = unmap(res.Prefix())
		}
	})
}
