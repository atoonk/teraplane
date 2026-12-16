package server

import (
	"fmt"
	"net"
	"net/http"
	"slices"
	"sort"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/vrrp"
)

// stateVRRP reports the virtual routers.
func (s *Server) stateVRRP(w http.ResponseWriter, r *http.Request) {
	out := api.VRRPState{Routers: []api.VRRPInfo{}}
	if run := s.engine.Runner(); run != nil {
		out = vrrpInfo(run.VRRPStatus())
	}
	respond(w, 200, out)
}

func lifName(lif config.LogicalIf) string {
	if lif.VLAN != 0 || lif.Device == config.IRBDevice { // irb.0 is a unit
		return fmt.Sprintf("%s.%d", lif.Device, lif.VLAN)
	}
	return lif.Device
}

func vrrpFamily(v6 bool) string {
	if v6 {
		return "ipv6"
	}
	return "ipv4"
}

// vrrpInfo renders the runner's VRRP state for the API.
func vrrpInfo(st runner.VRRPStatus) api.VRRPState {
	out := api.VRRPState{Routers: []api.VRRPInfo{}, RxDropped: st.RxDropped, RxOtherDropped: st.RxOtherDropped}
	for _, rt := range st.Routers {
		vmac := vrrp.VMAC(rt.V6, rt.VRID)
		vi := api.VRRPInfo{
			Interface: lifName(rt.If), VRID: rt.VRID, Family: "ipv4", Version: rt.Version,
			State: rt.State.String(), StateSeconds: rt.Age.Seconds(),
			VirtualMAC: net.HardwareAddr(vmac[:]).String(),
			Source:     rt.Source.String(), Priority: rt.Priority, ConfiguredPriority: rt.Configured,
			Owner: rt.Owner, Preempt: rt.Preempt, Accept: rt.Accept, LinkUp: rt.LinkUp, HeldBy: rt.HeldBy,
			AdvertiseInterval:  rt.Interval.Seconds(),
			ActiveDownInterval: rt.DownInterval.Seconds(),
			Counters: api.VRRPCounters{
				AdvertsRx: rt.AdvertsRx, AdvertsTx: rt.AdvertsTx, BecameActive: rt.BecameActive,
				PriorityZeroRx: rt.PriorityZeroRx, PriorityZeroTx: rt.PriorityZeroTx,
				VersionMismatch: rt.VersionMismatch, IntervalMismatch: rt.IntervalMismatch,
				AddressMismatch: rt.AddressMismatch, OwnerDiscards: rt.OwnerDiscards, OwnSource: rt.OwnSource,
			},
		}
		if rt.V6 {
			vi.Family = "ipv6"
		} else if rt.Version == 3 {
			vi.Checksum = config.VRRPChecksumRFC
			if rt.Pseudo {
				vi.Checksum = config.VRRPChecksumPseudo
			}
			vi.ChecksumConfigured = rt.FixedForm
		}
		for _, a := range rt.Addrs {
			vi.Addresses = append(vi.Addresses, a.String())
		}
		if vi.Follows = rt.Follows; rt.Follows != "" {
			vi.Source = "" // it sends nothing
			for _, p := range rt.Prefixes {
				if sn := p.Masked().String(); p.Bits() < p.Addr().BitLen() && !slices.Contains(vi.Subnets, sn) {
					vi.Subnets = append(vi.Subnets, sn)
				}
			}
		}
		for _, t := range rt.Tracks {
			vi.Tracks = append(vi.Tracks, api.VRRPTrackInfo{Interface: t.Interface, Decrement: t.Decrement, LinkUp: t.Up})
		}
		switch {
		case rt.Follows != "":
			// It has no Active Router of its own to name: the one it follows has.
		case rt.State == vrrp.Active:
			vi.Active = &api.VRRPActive{Address: rt.Source.String(), Local: true, Priority: rt.Priority, AdvertiseInterval: rt.Interval.Seconds()}
		case rt.State == vrrp.Backup && rt.ActiveAddr.IsValid():
			vi.Active = &api.VRRPActive{Address: rt.ActiveAddr.String(), Priority: rt.ActivePriority, AdvertiseInterval: rt.ActiveInterval.Seconds()}
		}
		out.Routers = append(out.Routers, vi)
	}
	for _, n := range st.NotRunning {
		out.NotRunning = append(out.NotRunning, api.VRRPNotRunning{
			Interface: lifName(n.If), VRID: n.VRID, Family: vrrpFamily(n.V6), Reason: n.Why})
	}
	for lif, why := range st.Discards {
		for reason, n := range why {
			out.Discards = append(out.Discards, api.VRRPDiscard{Interface: lifName(lif), Reason: reason, Packets: n})
		}
	}
	sort.Slice(out.Discards, func(i, j int) bool {
		a, b := out.Discards[i], out.Discards[j]
		if a.Interface != b.Interface {
			return a.Interface < b.Interface
		}
		return a.Reason < b.Reason
	})
	return out
}
