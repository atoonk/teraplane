package bgp

import (
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"testing"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/apiutil"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	"github.com/osrg/gobgp/v3/pkg/server"
)

// The push reads paths off the speaker's own table (pathFromView). It must
// read each one exactly as the API reading (pathFromAPI) does, which is the
// one the collect tests and every lab so far have exercised.
func TestPathFromViewMatchesAPI(t *testing.T) {
	type tc struct {
		name     string
		neighbor net.IP // as the speaker holds it
		attrs    []bgp.PathAttributeInterface
	}
	seq := func(as ...uint32) bgp.AsPathParamInterface {
		return bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, as)
	}
	v6nlri := bgp.NewIPv6AddrPrefix(48, "2a00:1::")
	cases := []tc{
		{"plain v4", net.ParseIP("192.0.2.1").To4(), []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{seq(65010, 3356)}),
			bgp.NewPathAttributeNextHop("192.0.2.1")}},
		{"v4 peer held in 16 bytes", net.ParseIP("192.0.2.1"), []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(2), bgp.NewPathAttributeNextHop("192.0.2.9"),
			bgp.NewPathAttributeMultiExitDisc(0)}},
		{"med, local-pref, as-set", net.ParseIP("192.0.2.2").To4(), []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(1),
			bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{seq(65010, 174, 174),
				bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SET, []uint32{1, 2, 3})}),
			bgp.NewPathAttributeNextHop("192.0.2.2"), bgp.NewPathAttributeMultiExitDisc(77),
			bgp.NewPathAttributeLocalPref(250)}},
		{"confederation segment", net.ParseIP("192.0.2.3").To4(), []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
				bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_CONFED_SEQ, []uint32{64512, 64513}), seq(65012)}),
			bgp.NewPathAttributeNextHop("192.0.2.3")}},
		{"v6 over a v6 peer", net.ParseIP("2001:db8::1"), []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{seq(65010)}),
			bgp.NewPathAttributeMpReachNLRI("2001:db8::1", []bgp.AddrPrefixInterface{v6nlri})}},
		{"v6 over a v4 peer", net.ParseIP("192.0.2.4").To4(), []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeMpReachNLRI("2001:db8::4", []bgp.AddrPrefixInterface{v6nlri}),
			bgp.NewPathAttributeLocalPref(90)}},
		{"originated here: no peer, unspecified next hop", nil, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeNextHop("0.0.0.0")}},
		{"no next hop at all", net.ParseIP("192.0.2.5").To4(), []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{seq(65010)})}},
		{"no attributes", net.ParseIP("192.0.2.6").To4(), nil},
	}
	for _, c := range cases {
		marshalled, err := apiutil.MarshalPathAttributes(c.attrs)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		// The API message as the speaker builds it (toPathAPI): the peer
		// address rendered by net.IP.String.
		p := &api.Path{Pattrs: marshalled, NeighborIp: c.neighbor.String()}
		// The view as the speaker builds it (pathView).
		v := server.PathView{Neighbor: c.neighbor, LocalPref: 100}
		for _, a := range c.attrs {
			switch a := a.(type) {
			case *bgp.PathAttributeNextHop:
				v.NextHop = a.Value
			case *bgp.PathAttributeMpReachNLRI:
				if v.NextHop == nil {
					v.NextHop = a.Nexthop
				}
			case *bgp.PathAttributeLocalPref:
				v.LocalPref = a.Value
			case *bgp.PathAttributeOrigin:
				v.Origin = a.Value
			case *bgp.PathAttributeMultiExitDisc:
				v.MED, v.HasMED = a.Value, true
			case *bgp.PathAttributeAsPath:
				v.ASPath = a
			}
		}
		for _, multipath := range []bool{false, true} {
			want, got := pathFromAPI(p, multipath), pathFromView(&v, multipath)
			if (want.fromErr != nil) != (got.fromErr != nil) {
				t.Errorf("%s: peer: api err=%v, view err=%v", c.name, want.fromErr, got.fromErr)
			}
			want.fromErr, got.fromErr = nil, nil
			if want != got {
				t.Errorf("%s (multipath=%v):\n  api  %+v\n  view %+v", c.name, multipath, want, got)
			}
		}
	}
}

// nlriPrefix skips rendering the prefix as text and parsing it back; it must
// give what that round trip gives.
func TestNlriPrefixMatchesString(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	check := func(nlri bgp.AddrPrefixInterface) {
		t.Helper()
		want, err := netip.ParsePrefix(nlri.String())
		got, ok := nlriPrefix(nlri)
		if (err == nil) != ok || want != got {
			t.Errorf("%s: parsed %v (err %v), nlriPrefix %v (ok %v)", nlri, want, err, got, ok)
		}
	}
	for i := 0; i < 2000; i++ {
		a := fmt.Sprintf("%d.%d.%d.%d", r.Intn(256), r.Intn(256), r.Intn(256), r.Intn(256))
		check(bgp.NewIPAddrPrefix(uint8(r.Intn(33)), a))
		var b [16]byte
		r.Read(b[:])
		if i%10 == 0 {
			b = [16]byte{10: 0xff, 11: 0xff, 12: 1, 13: 2, 14: 3, 15: 4} // an IPv4-mapped IPv6 prefix
		}
		check(bgp.NewIPv6AddrPrefix(uint8(r.Intn(129)), netip.AddrFrom16(b).String()))
	}
}
