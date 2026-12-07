package dataplane

// Per-VIP / per-backend load-balancer counters for `show loadbalancer`
// (docs/DESIGN-LB.md, P7). Each worker owns its own compiled tables and
// increments its own counters lock-free in Lb4Fn / Lb6Fn; the runner fans this
// snapshot out across workers and sums by (vip, backend). Addresses are
// formatted here (v4 and v6 in one list) so the upper layers stay family-blind.

import (
	"encoding/binary"
	"net/netip"
)

// LBBackendStat is one backend's forward-direction counters (per worker).
type LBBackendStat struct {
	Addr   string
	Weight uint16
	Pkts   uint64
	Bytes  uint64
}

// LBVIPStat is one VIP service and its backends' counters (per worker).
type LBVIPStat struct {
	Addr     string
	Proto    uint8
	Port     uint16
	Mode     uint8
	Family   uint8 // 4 or 6
	Backends []LBBackendStat
}

// LBStats snapshots this worker's per-VIP/per-backend counters (v4 and v6).
func (dp *Dataplane) LBStats() []LBVIPStat {
	var out []LBVIPStat
	if dp.lb4 != nil {
		for k, v := range dp.lb4.byKey {
			s := LBVIPStat{Addr: v4str(k.addr), Proto: k.proto, Port: k.port, Mode: v.mode, Family: 4}
			for i := range v.backends {
				b := &v.backends[i]
				s.Backends = append(s.Backends, LBBackendStat{
					Addr: v4str(b.addr), Weight: b.weight, Pkts: b.pkts, Bytes: b.bytes})
			}
			out = append(out, s)
		}
	}
	if dp.lb6 != nil {
		for k, v := range dp.lb6.byKey {
			s := LBVIPStat{Addr: netip.AddrFrom16(k.addr).String(), Proto: k.proto, Port: k.port, Mode: v.mode, Family: 6}
			for i := range v.backends {
				b := &v.backends[i]
				s.Backends = append(s.Backends, LBBackendStat{
					Addr: netip.AddrFrom16(b.addr).String(), Weight: b.weight, Pkts: b.pkts, Bytes: b.bytes})
			}
			out = append(out, s)
		}
	}
	return out
}

// v4str formats a network-order uint32 IPv4 address.
func v4str(a uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], a)
	return netip.AddrFrom4(b).String()
}
