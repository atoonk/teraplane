package dataplane

import "testing"

// TrafficBy resolves each live flow's address through the geo table and buckets
// it — the query-time join. Drive a few classified flows to known-country
// destinations and check the aggregation groups them right.
func TestTrafficByCountryAndASN(t *testing.T) {
	dp, h, w := dpiRig(t, map[string]string{".torrent.test": "TorrentApp", ".work.test": "WorkApp"}, DPIConfig{})
	// 203.0.113.0/24 = RU / AS64500, 198.51.100.0/24 = CA / AS64501.
	dp.SetGeoTable(mkGeoTable(t, map[string]string{
		"203.0.113.0/24":  "ru",
		"198.51.100.0/24": "ca",
	}, map[string]uint32{
		"203.0.113.0/24":  64500,
		"198.51.100.0/24": 64501,
	}))
	g := dp.GeoTable()

	// Two flows to RU (one torrent, one work), one to CA (work), one to an
	// address in no geo network.
	sendPkt(t, dp, mkTLSPkt(0x0a000001, 0xcb00710a, 40000, "a.torrent.test")) // RU
	sendPkt(t, dp, mkTLSPkt(0x0a000001, 0xcb00710b, 40001, "b.work.test"))    // RU
	sendPkt(t, dp, mkTLSPkt(0x0a000001, 0xc633640a, 40002, "c.work.test"))    // CA
	sendPkt(t, dp, mkTLSPkt(0x0a000001, 0x08080808, 40003, "d.work.test"))    // unknown

	byCountry := func(dim TrafficDim, app AppID, filter bool) map[string]TrafficBucket {
		out := map[string]TrafficBucket{}
		for _, b := range h.TrafficBy(g, dim, app, filter) {
			out[b.Country.String()] = b
		}
		return out
	}

	// Destination country: RU has 2 flows, CA has 1, unknown (--) has 1.
	cc := byCountry(TrafficDstCountry, 0, false)
	if cc["RU"].Flows != 2 {
		t.Errorf("RU flows = %d, want 2", cc["RU"].Flows)
	}
	if cc["CA"].Flows != 1 {
		t.Errorf("CA flows = %d, want 1", cc["CA"].Flows)
	}
	if cc["--"].Flows != 1 {
		t.Errorf("unknown-country flows = %d, want 1 (8.8.8.8 is in no fixture network)", cc["--"].Flows)
	}

	// Filter to one application: TorrentApp is only the one RU flow.
	tor, _ := w.reg.Lookup("TorrentApp")
	ccTor := byCountry(TrafficDstCountry, tor, true)
	if ccTor["RU"].Flows != 1 {
		t.Errorf("TorrentApp to RU = %d, want 1 flow", ccTor["RU"].Flows)
	}
	if _, ok := ccTor["CA"]; ok {
		t.Errorf("TorrentApp to CA present, want none")
	}

	// By ASN, destination: AS64500 (RU block) carries 2 flows.
	var as64500 *TrafficBucket
	for _, b := range h.TrafficBy(g, TrafficDstASN, 0, false) {
		if b.ASN == 64500 {
			b := b
			as64500 = &b
		}
	}
	if as64500 == nil || as64500.Flows != 2 {
		t.Errorf("AS64500 flows = %v, want 2", as64500)
	}
}
