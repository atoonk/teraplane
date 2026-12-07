package dataplane

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/geoip"
)

func cc(t *testing.T, s string) geoip.CountryCode {
	t.Helper()
	c, ok := geoip.ParseCountry(s)
	if !ok {
		t.Fatalf("bad country %q", s)
	}
	return c
}

// geoRig builds a dataplane with an attached geo table and one ingress filter.
func geoRig(t *testing.T, rules []ACLRuleSpec, defaultPermit bool) *Dataplane {
	t.Helper()
	dp := aclRig(t, ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: defaultPermit}},
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:   1, HasIn: true,
	})
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)
	// The fixture table: 203.0.113.0/24 is RU in AS 64500, 198.51.100.0/24 is
	// CA in AS 64501, 2001:db8:2::/48 is RU. Everything else is unknown.
	g := mkGeoTable(t, map[string]string{
		"203.0.113.0/24":  "ru",
		"198.51.100.0/24": "ca",
		"2001:db8:2::/48": "ru",
	}, map[string]uint32{
		"203.0.113.0/24":  64500,
		"198.51.100.0/24": 64501,
	})
	dp.SetGeoTable(g)
	return dp
}

// destination-country matches by the compiled table, first packet, both
// dispositions, and unknown addresses match nothing.
func TestACLDestinationCountry(t *testing.T) {
	dp := geoRig(t, []ACLRuleSpec{
		{Name: "block-ru", Proto: aclAnyProto, DstCountries: []geoip.CountryCode{cc(t, "ru")}, Disp: ACLDeny},
	}, true)

	if v := evalOne(dp, mkL4(0x0a000001, 0xcb007101, protoUDP, 1234, 53)); v != aclDrop {
		t.Fatalf("to RU: %v, want drop on the FIRST packet (no classification window)", v)
	}
	if v := evalOne(dp, mkL4(0x0a000001, 0xc6336401, protoUDP, 1234, 53)); v != aclContinue {
		t.Fatalf("to CA: %v, want permit (different country)", v)
	}
	if v := evalOne(dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 1234, 53)); v != aclContinue {
		t.Fatalf("to unknown: %v, want permit (unknown matches no list)", v)
	}
}

// source-country and the list form.
func TestACLSourceCountryList(t *testing.T) {
	dp := geoRig(t, []ACLRuleSpec{
		{Name: "drop-in", Proto: aclAnyProto,
			SrcCountries: []geoip.CountryCode{cc(t, "ru"), cc(t, "ca")}, Disp: ACLDeny},
	}, true)
	if v := evalOne(dp, mkL4(0xcb007105, 0x0a000001, protoUDP, 53, 1234)); v != aclDrop {
		t.Fatalf("from RU: %v, want drop", v)
	}
	if v := evalOne(dp, mkL4(0xc6336405, 0x0a000001, protoUDP, 53, 1234)); v != aclDrop {
		t.Fatalf("from CA: %v, want drop (list member)", v)
	}
	if v := evalOne(dp, mkL4(0x0a000009, 0x0a000001, protoUDP, 53, 1234)); v != aclContinue {
		t.Fatalf("from unknown: %v, want permit", v)
	}
}

// ASN matching, and geo composed with protocol and ports in one term.
func TestACLASNAndComposition(t *testing.T) {
	dp := geoRig(t, []ACLRuleSpec{
		{Name: "block-as-web", Proto: uint16(protoTCP), DPLo: 443, DPHi: 443, MatchDP: true,
			DstASNs: []uint32{64500}, Disp: ACLDeny},
	}, true)
	if v := evalOne(dp, mkL4(0x0a000001, 0xcb007101, protoTCP, 1234, 443)); v != aclDrop {
		t.Fatalf("tcp/443 to AS64500: %v, want drop", v)
	}
	if v := evalOne(dp, mkL4(0x0a000001, 0xcb007101, protoTCP, 1234, 80)); v != aclContinue {
		t.Fatalf("tcp/80 to AS64500: %v, want permit (port differs)", v)
	}
	if v := evalOne(dp, mkL4(0x0a000001, 0xc6336401, protoTCP, 1234, 443)); v != aclContinue {
		t.Fatalf("tcp/443 to AS64501: %v, want permit (AS differs)", v)
	}
}

// The same policy over IPv6, no family qualifier anywhere.
func TestACLCountryIPv6(t *testing.T) {
	dp := geoRig(t, []ACLRuleSpec{
		{Name: "block-ru", Proto: aclAnyProto, DstCountries: []geoip.CountryCode{cc(t, "ru")}, Disp: ACLDeny},
	}, true)
	ruDst := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}
	if v := eval6(dp, mkV6UDP(v6A, ruDst, 1234, 53, []byte("x"))); v != aclDrop {
		t.Fatalf("v6 to RU: %v, want drop", v)
	}
	okDst := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 3}, 64, nh6, 1)
	if v := eval6(dp, mkV6UDP(v6A, okDst, 1234, 53, []byte("x"))); v != aclContinue {
		t.Fatalf("v6 to unknown: %v, want permit", v)
	}
}

// An allow-list must not open up when the database is missing: with no table
// loaded, geo terms match nothing and the default decides.
func TestACLCountryNoDatabaseFailsClosed(t *testing.T) {
	dp := geoRig(t, []ACLRuleSpec{
		{Name: "allow-ca", Proto: aclAnyProto, DstCountries: []geoip.CountryCode{cc(t, "ca")}, Disp: ACLPermit},
	}, false) // default deny
	dp.SetGeoTable(nil) // the database never loaded
	if v := evalOne(dp, mkL4(0x0a000001, 0xc6336401, protoUDP, 1234, 53)); v != aclDrop {
		t.Fatalf("allow-list with no database: %v, want drop (fail closed)", v)
	}
	if dp.geo.NoDB == 0 {
		t.Fatal("the missing database was not counted")
	}
}

// The TSS classifier and the linear scan agree on geo terms — the shared
// aclRecheck is what should make this true; this test is what proves it.
// Above tssThreshold the filter compiles to TSS, below it stays linear, and
// both must produce identical verdicts for identical packets.
func TestACLGeoTSSAgreesWithLinear(t *testing.T) {
	mkRules := func(pad int) []ACLRuleSpec {
		rules := []ACLRuleSpec{
			{Name: "block-ru", Proto: aclAnyProto, DstCountries: []geoip.CountryCode{cc(t, "ru")}, Disp: ACLDeny},
			{Name: "block-as-ca", Proto: aclAnyProto, SrcASNs: []uint32{64501}, Disp: ACLDeny},
		}
		for i := 0; i < pad; i++ { // dummies that never match 10.x/203.x/198.x traffic
			rules = append(rules, ACLRuleSpec{Name: fmt.Sprintf("d%d", i), Family: aclFamV4,
				SrcNet: 0xf0000000, SrcMask: 0xff000000, Proto: aclAnyProto, Disp: ACLDeny})
		}
		return rules
	}
	pkts := [][]byte{
		mkL4(0x0a000001, 0xcb007101, protoUDP, 1, 2), // to RU -> deny
		mkL4(0xc6336405, 0x0a000001, protoUDP, 1, 2), // from AS64501 -> deny
		mkL4(0x0a000001, 0xc6336401, protoTCP, 1, 2), // to CA -> permit
		mkL4(0x0a000001, 0x0a000002, protoTCP, 1, 2), // unknown -> permit
		mkL4(0xcb007105, 0xc6336401, protoUDP, 9, 9), // RU->CA: src not in list, dst CA -> permit
	}
	linear := geoRig(t, mkRules(0), true)
	tss := geoRig(t, mkRules(60), true)
	if tss.acl.byName["f"].tss == nil {
		t.Fatal("padded filter did not compile to TSS")
	}
	if linear.acl.byName["f"].tss != nil {
		t.Fatal("small filter unexpectedly compiled to TSS")
	}
	for i, pkt := range pkts {
		lv := evalOne(linear, pkt)
		tv := evalOne(tss, pkt)
		if lv != tv {
			t.Errorf("packet %d: linear=%v tss=%v — the two evaluation paths diverged", i, lv, tv)
		}
	}
}

// The cost of a geo term in the node, against the stateless baseline.
func BenchmarkACLNodeGeo(b *testing.B) {
	rules := []ACLRuleSpec{
		{Name: "block-ru", Proto: aclAnyProto,
			DstCountries: []geoip.CountryCode{'R'<<8 | 'U'}, Disp: ACLDeny},
		{Name: "all", Proto: aclAnyProto, Disp: ACLPermit},
	}
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
	dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: true}}})
	// A realistic table: the full DB-IP fixture is not available in a bench,
	// so build one large enough to have real trie depth.
	gb := NewGeoBuilder()
	for i := 0; i < 200000; i++ {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(10 + i%200), byte(i >> 8), byte(i), 0}), 24)
		gb.country = append(gb.country, geoEntry{p, uint32('X'<<8 | 'X')})
	}
	gb.country = append(gb.country, geoEntry{netip.MustParsePrefix("203.0.113.0/24"), uint32('R'<<8 | 'U')})
	dp.SetGeoTable(gb.Build())

	pkt := mkL4(0x0a000001, 0xcb007101, protoUDP, 1234, 53) // hits block-ru
	frame := make([][]byte, 256)
	for i := range frame {
		frame[i] = pkt
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, p := range frame {
			id, _ := dp.Pool.Alloc()
			m := &dp.Pool.meta[id]
			copy(dp.Pool.Data(id)[Headroom:], p)
			m.Reset(Headroom, uint16(len(p)), 0)
			m.L3Off = EthHeaderLen
			dp.aclEval(dp.acl.ingress[0], nil, m, dp.Pool.Bytes(id, m), aclIngress)
			dp.Pool.Free(id)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*256), "ns/pkt")
}

// Both databases loaded, which is the deployment the docs describe, measured
// against how many geo fields the POLICY actually reads.
//
// A chain resolves only the attributes some term matches on, so a one-field
// policy walks one trie and a four-field policy walks four. Before that
// gating, every geo policy paid all four regardless. These two are the same
// packet through the same table; the only difference is the terms.
func benchGeoFields(b *testing.B, rules []ACLRuleSpec) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
	dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: true}}})

	// Country AND ASN populated, at a scale with real trie depth.
	gb := NewGeoBuilder()
	for i := 0; i < 200000; i++ {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(10 + i%200), byte(i >> 8), byte(i), 0}), 24)
		gb.country = append(gb.country, geoEntry{p, uint32('X'<<8 | 'X')})
		gb.asn = append(gb.asn, geoEntry{p, uint32(64512 + i%1000)})
	}
	gb.country = append(gb.country, geoEntry{netip.MustParsePrefix("203.0.113.0/24"), uint32('R'<<8 | 'U')})
	gb.asn = append(gb.asn, geoEntry{netip.MustParsePrefix("203.0.113.0/24"), 64500})
	dp.SetGeoTable(gb.Build())

	pkt := mkL4(0x0a000001, 0xcb007101, protoUDP, 1234, 53)
	frame := make([][]byte, 256)
	for i := range frame {
		frame[i] = pkt
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, p := range frame {
			id, _ := dp.Pool.Alloc()
			m := &dp.Pool.meta[id]
			copy(dp.Pool.Data(id)[Headroom:], p)
			m.Reset(Headroom, uint16(len(p)), 0)
			m.L3Off = EthHeaderLen
			dp.aclEval(dp.acl.ingress[0], nil, m, dp.Pool.Bytes(id, m), aclIngress)
			dp.Pool.Free(id)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*256), "ns/pkt")
}

// One field: `destination-country ru`, the policy people actually write.
func BenchmarkACLNodeGeoOneField(b *testing.B) {
	benchGeoFields(b, []ACLRuleSpec{
		{Name: "block-ru", Proto: aclAnyProto,
			DstCountries: []geoip.CountryCode{'R'<<8 | 'U'}, Disp: ACLDeny},
		{Name: "all", Proto: aclAnyProto, Disp: ACLPermit},
	})
}

// All four, which is what every geo policy used to cost.
func BenchmarkACLNodeGeoAllFields(b *testing.B) {
	benchGeoFields(b, []ACLRuleSpec{
		{Name: "src-cc", Proto: aclAnyProto, SrcCountries: []geoip.CountryCode{'Z'<<8 | 'Z'}, Disp: ACLDeny},
		{Name: "src-as", Proto: aclAnyProto, SrcASNs: []uint32{1}, Disp: ACLDeny},
		{Name: "dst-as", Proto: aclAnyProto, DstASNs: []uint32{1}, Disp: ACLDeny},
		{Name: "block-ru", Proto: aclAnyProto,
			DstCountries: []geoip.CountryCode{'R'<<8 | 'U'}, Disp: ACLDeny},
		{Name: "all", Proto: aclAnyProto, Disp: ACLPermit},
	})
}

// TestGeoTableSwapUnderTraffic: the live-reload property. A new database is
// one atomic pointer swap — verdicts flip immediately, the compiled filter
// object is untouched, and its accumulated hit counters survive. This is the
// difference from DPI, where a config change restarts the ports.
//
// Run under -race: the swap happens while a packet is being evaluated.
func TestGeoTableSwapUnderTraffic(t *testing.T) {
	dp := geoRig(t, []ACLRuleSpec{
		{Name: "block-ru", Proto: aclAnyProto, DstCountries: []geoip.CountryCode{cc(t, "ru")}, Disp: ACLDeny},
	}, true)
	chain := dp.acl.ingress[0]
	prog := chain[0] // the compiled filter object; a reload must not replace it

	toRU := mkL4(0x0a000001, 0xcb007101, protoUDP, 1234, 53) // 203.0.113.1
	toCA := mkL4(0x0a000001, 0xc6336401, protoUDP, 1234, 53) // 198.51.100.1
	if v := evalOne(dp, toRU); v != aclDrop {
		t.Fatalf("before the swap, RU: %v, want drop", v)
	}
	if v := evalOne(dp, toCA); v != aclContinue {
		t.Fatalf("before the swap, CA: %v, want permit", v)
	}
	hitsBefore := prog.hits[0]
	if hitsBefore != 1 {
		t.Fatalf("hits = %d, want 1", hitsBefore)
	}

	// The new month's file moves 198.51.100.0/24 from CA to RU and drops
	// 203.0.113.0/24 entirely — geo data is an assignment, and assignments
	// change.
	g2 := mkGeoTable(t, map[string]string{"198.51.100.0/24": "ru"}, nil)
	dp.SetGeoTable(g2)

	if dp.acl.ingress[0][0] != prog {
		t.Fatal("the compiled filter was replaced by a database reload (recompile!)")
	}
	if v := evalOne(dp, toCA); v != aclDrop {
		t.Fatalf("after the swap, 198.51.100.1 (now RU): %v, want drop", v)
	}
	if v := evalOne(dp, toRU); v != aclContinue {
		t.Fatalf("after the swap, 203.0.113.1 (now unknown): %v, want permit", v)
	}
	if prog.hits[0] != hitsBefore+1 {
		t.Fatalf("hits = %d, want %d (counters must survive a reload)", prog.hits[0], hitsBefore+1)
	}

	// Clearing the table is a valid state, not a crash: every lookup answers
	// unknown, so a country term matches nothing and the NoDB counter climbs.
	noDB := dp.geo.NoDB
	dp.SetGeoTable(nil)
	if v := evalOne(dp, toCA); v != aclContinue {
		t.Fatalf("with no table: %v, want permit (unknown matches no list)", v)
	}
	if dp.geo.NoDB != noDB+1 {
		t.Fatalf("NoDB = %d, want %d — a geo term with no table must be visible", dp.geo.NoDB, noDB+1)
	}
}

// The swap itself must be safe against a worker mid-evaluation. Under -race
// this is the whole point: an atomic.Pointer is what makes a reload a reload
// rather than a port restart.
func TestGeoTableSwapRace(t *testing.T) {
	dp := geoRig(t, []ACLRuleSpec{
		{Name: "block-ru", Proto: aclAnyProto, DstCountries: []geoip.CountryCode{cc(t, "ru")}, Disp: ACLDeny},
	}, true)
	tables := []*GeoTable{
		mkGeoTable(t, map[string]string{"203.0.113.0/24": "ru"}, nil),
		mkGeoTable(t, map[string]string{"203.0.113.0/24": "ca"}, nil),
		nil,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 3000; i++ {
			dp.SetGeoTable(tables[i%len(tables)])
		}
	}()
	pkt := mkL4(0x0a000001, 0xcb007101, protoUDP, 1234, 53)
	for i := 0; i < 3000; i++ {
		// Either verdict is correct depending on which table is live; what
		// must not happen is a torn read or a crash.
		if v := evalOne(dp, pkt); v != aclDrop && v != aclContinue {
			t.Fatalf("unexpected verdict %v during a table swap", v)
		}
	}
	<-done
}
