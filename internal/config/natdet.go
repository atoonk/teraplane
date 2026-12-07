package config

// Sizing a deterministic CGNAT rule.
//
// `mode deterministic` assigns every subscriber a fixed block of ports on a
// fixed public address, so "who was behind 198.51.100.70:41000" is arithmetic
// rather than a log query. Whether that is possible is a question about the
// configuration — how many subscribers, how many addresses, how many ports —
// and it is answered here, once, so validation and the dataplane cannot
// disagree about the numbers.

import "net/netip"

// DetPlan is what a deterministic rule resolves to: the numbers the operator is
// actually choosing when they write `mode deterministic`.
type DetPlan struct {
	Subscribers   uint64 // addresses covered by the rule's `from` prefixes
	Addresses     int    // usable pool addresses
	BlocksPerAddr uint32 // subscribers sharing one public address (the sharing ratio)
	PortsPerSub   uint32 // block size
	Capacity      uint64 // subscribers the pool can seat
}

// Seats reports whether the plan actually fits the subscriber space.
func (p DetPlan) Seats() bool {
	return p.Subscribers > 0 && p.Addresses > 0 && p.PortsPerSub > 0 && p.Capacity >= p.Subscribers
}

// DetPlanFor sizes a deterministic rule. wantPPS is `ports-per-subscriber`, or
// zero to derive it.
//
// Deriving rounds the block COUNT up and the block SIZE down. The other
// direction leaves the last subscribers with no block at all, which is a
// configuration that validates and then silently refuses a slice of the
// customer base.
func DetPlanFor(from []netip.Prefix, nAddrs int, portLo, portHi uint16, wantPPS int) DetPlan {
	p := DetPlan{Addresses: nAddrs}
	for _, pfx := range from {
		if !pfx.Addr().Is4() {
			continue
		}
		p.Subscribers += uint64(1) << uint(32-pfx.Bits())
	}
	if p.Subscribers == 0 || nAddrs == 0 || portHi < portLo {
		return p
	}
	portsPerAddr := uint32(portHi) - uint32(portLo) + 1

	if wantPPS > 0 {
		p.PortsPerSub = uint32(wantPPS)
		p.BlocksPerAddr = portsPerAddr / p.PortsPerSub
	} else {
		blocks := (p.Subscribers + uint64(nAddrs) - 1) / uint64(nAddrs)
		if blocks > uint64(portsPerAddr) {
			// Not even one port each. Report it as such rather than dividing
			// by zero into a nonsense plan.
			p.BlocksPerAddr = portsPerAddr
			p.PortsPerSub = 0
			p.Capacity = uint64(portsPerAddr) * uint64(nAddrs)
			return p
		}
		p.BlocksPerAddr = uint32(blocks)
		p.PortsPerSub = portsPerAddr / p.BlocksPerAddr
	}
	p.Capacity = uint64(p.BlocksPerAddr) * uint64(nAddrs)
	return p
}

// DetPlanOfRule sizes one cgnat rule against the pool it names. ok is false
// when the rule is not deterministic or names a pool that does not resolve.
func (c *Config) DetPlanOfRule(name string) (DetPlan, bool) {
	r := c.NAT.CGNAT[name]
	if r == nil || r.Mode != "deterministic" {
		return DetPlan{}, false
	}
	pool := c.NAT.Pools[r.Pool]
	if pool == nil {
		return DetPlan{}, false
	}
	addrs, err := pool.Expand()
	if err != nil {
		return DetPlan{}, false
	}
	lo, hi := pool.PortRange()
	return DetPlanFor(r.From, len(addrs), lo, hi, r.PortsPerSubscriber), true
}
