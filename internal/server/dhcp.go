package server

import (
	"net/http"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/runner"
)

// stateDHCP reports the DHCP clients.
func (s *Server) stateDHCP(w http.ResponseWriter, r *http.Request) {
	out := api.DHCPState{Leases: []api.DHCPInfo{}}
	if run := s.engine.Runner(); run != nil {
		out = dhcpInfo(run.DHCPStatus(), time.Now())
	}
	respond(w, 200, out)
}

const dhcpInfinite = 0xffffffff // seconds: a lease that never expires

// dhcpInfo renders the runner's DHCP clients for the API.
func dhcpInfo(sts []runner.DHCPStatus, now time.Time) api.DHCPState {
	out := api.DHCPState{Leases: []api.DHCPInfo{}}
	for _, st := range sts {
		di := api.DHCPInfo{Interface: lifName(st.If), State: string(st.State)}
		if st.Bound {
			l := st.Lease
			di.Address = l.Addr.String()
			if l.Router.IsValid() {
				di.Router = l.Router.String()
			}
			if l.Server.IsValid() {
				di.Server = l.Server.String()
			}
			secs := int64(l.Duration / time.Second)
			di.LeaseSeconds = uint32(secs)
			if secs == dhcpInfinite {
				di.ExpiresIn = -1
			} else {
				di.ExpiresIn = max(0, int64(l.Since.Add(l.Duration).Sub(now)/time.Second))
			}
			di.Unused = st.Unused
		}
		out.Leases = append(out.Leases, di)
	}
	return out
}
