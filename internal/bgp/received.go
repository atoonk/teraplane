package bgp

import (
	"net/netip"

	api "github.com/osrg/gobgp/v3/api"
)

// WatchReceived calls fn with every unicast path this speaker receives from
// its peers, as it arrives (the adj-RIB-in, before import policy): the prefix,
// and whether it is a withdrawal. Unlike the best-path push, which is
// level-triggered and coalesced, it sees an announcement that is withdrawn
// again at once, which is what a test of what a peer is told has to see.
// fn runs on the speaker's watch goroutine and must not block. The watch ends
// with the speaker.
func (m *Manager) WatchReceived(fn func(prefix netip.Prefix, withdraw bool)) error {
	return m.s.WatchEvent(m.ctx, &api.WatchEventRequest{
		Table: &api.WatchEventRequest_Table{
			Filters: []*api.WatchEventRequest_Table_Filter{{Type: api.WatchEventRequest_Table_Filter_ADJIN}},
		},
	}, func(ev *api.WatchEventResponse) {
		for _, p := range ev.GetTable().GetPaths() {
			var n api.IPAddressPrefix
			if p.Nlri == nil || p.Nlri.UnmarshalTo(&n) != nil {
				continue
			}
			a, err := netip.ParseAddr(n.Prefix)
			if err != nil {
				continue
			}
			fn(netip.PrefixFrom(a, int(n.PrefixLen)), p.IsWithdraw)
		}
	})
}
