package dataplane

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/geoip"
)

// One firewall language, not three.
//
// country, asn and application arrived as separate features, and the thing
// worth pinning is that they did NOT arrive as separate engines: they are
// ordinary match fields in the same term, resolved by the same aclRecheck, and
// composable with every field that came before them and every existing action.
//
// These tests are the guard rail for that. Each one builds a term carrying a
// mix of prefix, protocol, port, state, country, ASN and application, then
// flips ONE field at a time and requires the verdict to change. A field that
// can be flipped without changing the verdict is not really being matched, and
// that is the failure mode a "geo firewall" bolted alongside the ACL would
// have.

// composeRig is appRig plus a geo table: DPI, flow state and geo all live on
// the same worker, which is the arrangement a real policy needs.
func composeRig(t *testing.T, rules []ACLRuleSpec, defaultPermit bool, reg **AppRegistry) (*Dataplane, *dpiWorker) {
	t.Helper()
	cls := NewTestClassifier(map[string]string{
		".work.test":    "WorkApp",
		".torrent.test": "TorrentApp",
	})
	r := NewAppRegistry(cls.Catalog())
	cls.Bind(r)
	*reg = r
	sh := &dpiShared{reg: r, cfg: DPIConfig{MaxClassifying: 256, PacketBudget: 4, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 256, 0)

	dp := aclRig(t, ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: defaultPermit}},
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:   1, HasIn: true,
	})
	dp.InitFlowsFromHandle(NewFlowTable(4096, time.Now().Unix()))
	dp.InitDPI(w)
	// 203.0.113.0/24 is RU in AS64500; 198.51.100.0/24 is CA in AS64501.
	dp.SetGeoTable(mkGeoTable(t, map[string]string{
		"203.0.113.0/24":  "ru",
		"198.51.100.0/24": "ca",
	}, map[string]uint32{
		"203.0.113.0/24":  64500,
		"198.51.100.0/24": 64501,
	}))
	return dp, w
}

// classify drives a flow to a completed classification and returns the verdict
// on the first packet AFTER identification — the packet an application term
// actually decides.
func classify(t *testing.T, dp *Dataplane, src, dst uint32, sport, dport uint16, host string) aclVerdict {
	t.Helper()
	evalOne(dp, mkTCPFlagsPkt(src, dst, sport, dport, tcpFlagSYN))
	evalOne(dp, mkPayloadPkt(src, dst, sport, dport, clientHelloBytes(host)))
	return evalOne(dp, mkPayloadPkt(src, dst, sport, dport, []byte("data")))
}

// "Allow this application, but only when the destination really is that
// network." Application and ASN in one term, and neither alone is enough.
func TestComposeApplicationAndASN(t *testing.T) {
	var reg *AppRegistry
	dp, _ := composeRig(t, nil, false, &reg)
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "work-on-its-own-as", Proto: uint16(protoTCP), DPLo: 443, DPHi: 443, MatchDP: true,
				Apps: appIDs(t, reg, "WorkApp"), DstASNs: []uint32{64500}, Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: false}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})

	// Right application, right AS: permitted.
	if v := classify(t, dp, 0x0a000001, 0xcb007101, 50000, 443, "a.work.test"); v != aclContinue {
		t.Fatalf("WorkApp to AS64500: %v, want permit", v)
	}
	// Right application, WRONG AS: the ASN half of the term is load-bearing.
	if v := classify(t, dp, 0x0a000001, 0xc6336401, 50001, 443, "a.work.test"); v != aclDrop {
		t.Fatalf("WorkApp to AS64501: %v, want deny (the ASN must matter)", v)
	}
	// Right AS, WRONG application: so is the application half.
	if v := classify(t, dp, 0x0a000001, 0xcb007101, 50002, 443, "a.torrent.test"); v != aclDrop {
		t.Fatalf("TorrentApp to AS64500: %v, want deny (the application must matter)", v)
	}
	// Right application and AS, wrong PORT: the L4 fields still apply.
	if v := classify(t, dp, 0x0a000001, 0xcb007101, 50003, 8443, "a.work.test"); v != aclDrop {
		t.Fatalf("WorkApp to AS64500 on 8443: %v, want deny (the port must matter)", v)
	}
}

// "Allow this application, but only to these countries." Same shape, with a
// country list rather than an AS number, and a source prefix scoping it.
func TestComposeApplicationCountryAndPrefix(t *testing.T) {
	var reg *AppRegistry
	dp, _ := composeRig(t, nil, false, &reg)
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "work-from-lan-to-ca", Proto: uint16(protoTCP),
				SrcNet: 0x0a000000, SrcMask: m32(24),
				Apps:         appIDs(t, reg, "WorkApp"),
				DstCountries: []geoip.CountryCode{cc(t, "ca")}, Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: false}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})

	// In-prefix source, right application, destination in CA: permitted.
	if v := classify(t, dp, 0x0a000001, 0xc6336401, 50000, 443, "a.work.test"); v != aclContinue {
		t.Fatalf("lan -> CA WorkApp: %v, want permit", v)
	}
	// Same everything, destination in RU: the country is load-bearing.
	if v := classify(t, dp, 0x0a000001, 0xcb007101, 50001, 443, "a.work.test"); v != aclDrop {
		t.Fatalf("lan -> RU WorkApp: %v, want deny (the country must matter)", v)
	}
	// Same everything, source outside the prefix: so is the prefix.
	if v := classify(t, dp, 0x0b000001, 0xc6336401, 50002, 443, "a.work.test"); v != aclDrop {
		t.Fatalf("off-prefix -> CA WorkApp: %v, want deny (the prefix must matter)", v)
	}
}

// Country and state in one term, which is the combination that says "keep
// return traffic working while blocking new sessions to a country". state is
// the field that arrived before geo; both resolve in the same walk.
func TestComposeCountryAndState(t *testing.T) {
	var reg *AppRegistry
	dp, _ := composeRig(t, nil, true, &reg)
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "no-new-to-ru", Proto: aclAnyProto,
				DstCountries: []geoip.CountryCode{cc(t, "ru")},
				StateMask:    aclStateNew, Disp: ACLDeny},
		}, HasDefault: true, DefaultPermit: true}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})

	// A new session to RU is denied.
	if v := evalOne(dp, mkTCPFlagsPkt(0x0a000001, 0xcb007101, 52000, 443, tcpFlagSYN)); v != aclDrop {
		t.Fatalf("new session to RU: %v, want deny", v)
	}
	// A new session to CA is not: the country is load-bearing.
	if v := evalOne(dp, mkTCPFlagsPkt(0x0a000001, 0xc6336401, 52001, 443, tcpFlagSYN)); v != aclContinue {
		t.Fatalf("new session to CA: %v, want permit (the country must matter)", v)
	}
}

// A geo term and an application term in the SAME filter, deciding different
// packets. This is the property that makes it one language: the walk does not
// care which feature contributed which term.
//
// ORDER MATTERS, and not symmetrically. An application term above a geo term
// weakens the geo term for the length of the classification window: the DPI
// provisional-permit rule permits what a LOWER term would deny, so that
// identification can finish. A country term needs no identification, so it
// gives that up for nothing. Geo terms belong above application terms, and
// TestComposeAppTermAboveGeoIsProvisional below pins the cost of getting it
// the other way round.
func TestComposeMixedTermsOneFilter(t *testing.T) {
	var reg *AppRegistry
	dp, _ := composeRig(t, nil, true, &reg)
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "block-ru", Proto: aclAnyProto,
				DstCountries: []geoip.CountryCode{cc(t, "ru")}, Disp: ACLDeny},
			{Name: "block-as64501", Proto: aclAnyProto, DstASNs: []uint32{64501}, Disp: ACLDeny},
			{Name: "block-torrent", Proto: aclAnyProto, Apps: appIDs(t, reg, "TorrentApp"), Disp: ACLDeny},
		}, HasDefault: true, DefaultPermit: true}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})
	ca := dp.acl.byName["f"]

	// The country term decides a packet on sight.
	if v := evalOne(dp, mkL4(0x0a000001, 0xcb007101, protoUDP, 1234, 53)); v != aclDrop {
		t.Fatalf("UDP to RU: %v, want deny", v)
	}
	if ca.hits[0] == 0 {
		t.Error("the country term did not count the packet it decided")
	}
	// The ASN term decides another.
	if v := evalOne(dp, mkL4(0x0a000001, 0xc6336401, protoUDP, 1234, 53)); v != aclDrop {
		t.Fatalf("UDP to AS64501: %v, want deny", v)
	}
	if ca.hits[1] == 0 {
		t.Error("the ASN term did not count the packet it decided")
	}
	// And the application term decides a classified flow to an address in no
	// geo network, so only the app term can be responsible for it.
	if v := classify(t, dp, 0x0a000001, 0x0a000002, 53000, 6881, "x.torrent.test"); v != aclDrop {
		t.Fatalf("TorrentApp to an unknown address: %v, want deny", v)
	}
	if ca.hits[2] == 0 {
		t.Error("the application term did not count the packet it decided")
	}
	// Everything else still passes.
	if v := evalOne(dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 1234, 53)); v != aclContinue {
		t.Fatalf("unrelated traffic: %v, want permit", v)
	}
}

// The cost of putting an application term above a geo term, measured.
//
// Both filters carry the same two terms and differ only in order. With the
// country term first the packet is denied on sight. With the application term
// first the same packet is PERMITTED, because the pending classification arms
// the provisional permit that protects lower terms from denying the packets
// identification needs.
//
// This is the DPI eligibility rule working as designed, not a geo bug — but it
// is invisible until the two features are written into one filter, which is
// why it is pinned here rather than left for an operator to discover.
func TestComposeAppTermAboveGeoIsProvisional(t *testing.T) {
	build := func(t *testing.T, geoFirst bool) (*Dataplane, *dpiWorker) {
		var reg *AppRegistry
		dp, w := composeRig(t, nil, true, &reg)
		app := ACLRuleSpec{Name: "block-torrent", Proto: aclAnyProto,
			Apps: appIDs(t, reg, "TorrentApp"), Disp: ACLDeny}
		geo := ACLRuleSpec{Name: "block-ru", Proto: aclAnyProto,
			DstCountries: []geoip.CountryCode{cc(t, "ru")}, Disp: ACLDeny}
		rules := []ACLRuleSpec{app, geo}
		if geoFirst {
			rules = []ACLRuleSpec{geo, app}
		}
		dp.SetACL(ACLConfig{
			Filters: []ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: true}},
			Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
			MaxIf:   1, HasIn: true,
		})
		return dp, w
	}
	pkt := mkL4(0x0a000001, 0xcb007101, protoUDP, 1234, 53) // to RU, not torrent

	dp, w := build(t, true)
	if v := evalOne(dp, pkt); v != aclDrop {
		t.Errorf("country term first: %v, want deny on the first packet", v)
	}
	if w.ProvisionalPkts != 0 {
		t.Errorf("country term first: %d provisional packets, want 0", w.ProvisionalPkts)
	}

	dp, w = build(t, false)
	if v := evalOne(dp, pkt); v != aclContinue {
		t.Errorf("application term first: %v, want permit (the provisional window)", v)
	}
	if w.ProvisionalPkts != 1 {
		t.Errorf("application term first: %d provisional packets, want 1 — "+
			"the country deny was overridden to protect classification", w.ProvisionalPkts)
	}
}

// Every action composes with a geo term, not just deny. rate-limit and count
// are the two that would be easy to wire only into the older fields.
func TestComposeGeoWithRateLimitAndCount(t *testing.T) {
	var reg *AppRegistry
	dp, _ := composeRig(t, nil, true, &reg)
	dp.SetACL(ACLConfig{
		Policers: []ACLPolicerSpec{{Name: "slow", Rate: 1, Burst: 64}},
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "throttle-ca", Proto: aclAnyProto,
				DstCountries: []geoip.CountryCode{cc(t, "ca")},
				Policers:     []string{"slow"}, Counters: []string{"ca-seen"}, Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: true}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})

	pkt := mkL4(0x0a000001, 0xc6336401, protoUDP, 1234, 53)
	var permitted, dropped int
	for i := 0; i < 50; i++ {
		if evalOne(dp, pkt) == aclContinue {
			permitted++
		} else {
			dropped++
		}
	}
	if dropped == 0 {
		t.Error("a rate-limit action on a country term policed nothing")
	}
	if permitted == 0 {
		t.Error("a rate-limit action on a country term dropped everything")
	}
	// The named counter must see every matched packet, policed or not: count
	// is non-terminal and independent of the disposition.
	var seen uint64
	for i := range dp.acl.counters {
		if dp.acl.counters[i].name == "ca-seen" {
			seen = dp.acl.counters[i].hits
		}
	}
	if seen != 50 {
		t.Errorf("the named counter on a country term saw %d of 50 packets", seen)
	}
}
