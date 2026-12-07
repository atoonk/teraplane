package dataplane

import "github.com/atoonk/teraplane/internal/geoip"

// Traffic aggregation by geo dimension (docs "observability"). This is the
// query-time join the geo feature makes cheap: a flow already carries its
// addresses and its application, and country/ASN is a pure function of an
// address, so "top applications by country" or "bytes by AS" is a walk of the
// live flow table resolved through the loaded geo table — no per-flow geo
// storage on the hot path, no growth of the size-constrained flow record. It is
// a control-plane operation, walked only when an operator asks.

// TrafficDim selects which end of a flow to resolve and whether to group by
// country or by autonomous system.
type TrafficDim uint8

const (
	TrafficDstCountry TrafficDim = iota // group by the destination's country
	TrafficSrcCountry                   // group by the source's country
	TrafficDstASN                       // group by the destination's AS number
	TrafficSrcASN                       // group by the source's AS number
)

func (d TrafficDim) isASN() bool { return d == TrafficDstASN || d == TrafficSrcASN }
func (d TrafficDim) isSrc() bool { return d == TrafficSrcCountry || d == TrafficSrcASN }

// TrafficBucket is one dimension value's traffic. Exactly one of Country/ASN is
// meaningful, per the dimension the aggregation was asked for; a zero value is
// the "not in the database" bucket, reported rather than dropped so an operator
// can see how much traffic is un-geolocated.
type TrafficBucket struct {
	Country geoip.CountryCode
	ASN     uint32
	Flows   int
	Packets uint64
	Bytes   uint64
}

// TrafficBy aggregates every live flow by the geo dimension, optionally
// filtered to one application. When filterApp is true, only flows whose
// resolved application id equals app are counted — AppUnknown is a valid filter
// (the "unknown applications by AS" question), which is why the bool is
// separate from the id. Returns unsorted buckets; the caller sorts and caps.
func (h *FlowHandle) TrafficBy(g *GeoTable, dim TrafficDim, app AppID, filterApp bool) []TrafficBucket {
	m := map[uint32]*TrafficBucket{}
	trafficOf4(h.ft, g, dim, app, filterApp, m)
	trafficOf6(h.ft6, g, dim, app, filterApp, m)
	out := make([]TrafficBucket, 0, len(m))
	for _, b := range m {
		out = append(out, *b)
	}
	return out
}

// flowAppID is the application id a flow is bucketed under when filtering:
// the specific app, or its carrying protocol when the app itself is unknown,
// or AppUnknown otherwise.
//
// This is close to Applications() (flow_api.go) but NOT identical, and the
// difference is deliberately on the `-app unknown` filter. Applications() keeps
// three separate buckets — classifying, finished-unknown, and skip-cstNone —
// because it is answering "what is the classifier's state". This answers "what
// application is this traffic", so anything without a name resolves to
// AppUnknown: a flow that finished unnamed (cstUnknown), one still in flight
// (cstClassifying with no name yet), and one that was never eligible to be
// classified (cstNone, e.g. DPI off). So `-app unknown` here is "traffic with
// no application name", which is broader than the show applications "(unknown)"
// bucket. The unfiltered aggregation counts every flow regardless; this folding
// only affects which flows an explicit `-app <name>` matches.
func flowAppID(aw uint64) AppID {
	if cstateOf(aw) == cstUnknown || cstateOf(aw) == cstNone {
		return AppUnknown
	}
	if id := appOf(aw); id != AppUnknown {
		return id
	}
	return masterOf(aw)
}

func trafficOf4(ft *flowTableG[addr4], g *GeoTable, dim TrafficDim, app AppID, filterApp bool, m map[uint32]*TrafficBucket) {
	hw := ft.slab.highWater()
	for idx := uint32(0); idx < hw; idx++ {
		rec := ft.slab.at(idx)
		st := rec.state.Load()
		if st&flowStPublished == 0 || st&flowStDying != 0 {
			continue
		}
		aw := rec.app.Load()
		if filterApp && flowAppID(aw) != app {
			continue
		}
		a := rec.addrs.src
		if !dim.isSrc() {
			a = rec.addrs.dst
		}
		var key uint32
		if dim.isASN() {
			key = g.ASNOf4(a)
		} else {
			key = uint32(g.CountryOf4(a))
		}
		accTraffic(m, dim, key, uint64(rec.pkts.Load()), rec.bytes.Load())
	}
}

func trafficOf6(ft *flowTableG[addr16], g *GeoTable, dim TrafficDim, app AppID, filterApp bool, m map[uint32]*TrafficBucket) {
	hw := ft.slab.highWater()
	for idx := uint32(0); idx < hw; idx++ {
		rec := ft.slab.at(idx)
		st := rec.state.Load()
		if st&flowStPublished == 0 || st&flowStDying != 0 {
			continue
		}
		aw := rec.app.Load()
		if filterApp && flowAppID(aw) != app {
			continue
		}
		raw := rec.addrs.src
		if !dim.isSrc() {
			raw = rec.addrs.dst
		}
		ip := IP6(raw)
		var key uint32
		if dim.isASN() {
			key = g.ASNOf6(&ip)
		} else {
			key = uint32(g.CountryOf6(&ip))
		}
		accTraffic(m, dim, key, uint64(rec.pkts.Load()), rec.bytes.Load())
	}
}

// accTraffic accumulates one flow into its bucket. The map key is a packed
// CountryCode for a country dimension OR an AS number for an ASN dimension —
// which one is decided by dim. That is safe only because a single aggregation
// is entirely one dimension or the other (TrafficBy fixes dim for the whole
// walk), so the two keyspaces never share a map; do not reuse this map across
// dimensions.
func accTraffic(m map[uint32]*TrafficBucket, dim TrafficDim, key uint32, pkts, bytes uint64) {
	b := m[key]
	if b == nil {
		b = &TrafficBucket{}
		if dim.isASN() {
			b.ASN = key
		} else {
			b.Country = geoip.CountryCode(key)
		}
		m[key] = b
	}
	b.Flows++
	b.Packets += pkts
	b.Bytes += bytes
}
