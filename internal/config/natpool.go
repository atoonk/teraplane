package config

// Expanding a NAT pool into the concrete addresses the dataplane allocates
// ports on (M3, docs/DESIGN-CGNAT.md §5.1).
//
// An operator's public allocation almost never arrives as one clean CIDR they
// can hand over whole: it is a prefix minus the few addresses already doing
// something else, or a couple of ranges from different allocations. So a pool
// accumulates from prefixes, ranges, and single addresses, and subtracts
// exclusions.
//
// A prefix contributes EVERY address in it, ends included — see Expand for why
// a NAT pool has no network or broadcast address to reserve.

import (
	"fmt"
	"net/netip"
	"sort"
)

// natPoolMaxAddrs bounds expansion. A /16 of public space is 65k addresses and
// 4.2 billion ports, which is not a configuration anyone makes by accident;
// refusing it with a clear message beats allocating for it.
const natPoolMaxAddrs = 65536

// Expand resolves a pool to its sorted, de-duplicated address list.
func (p *NATPool) Expand() ([]netip.Addr, error) {
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) error {
		if !a.Is4() {
			return fmt.Errorf("%s is not IPv4", a)
		}
		if len(seen) >= natPoolMaxAddrs {
			return fmt.Errorf("pool exceeds %d addresses", natPoolMaxAddrs)
		}
		seen[a] = true
		return nil
	}

	for _, pfx := range p.Prefixes {
		// EVERY address in the prefix, including the all-zeros and all-ones
		// hosts.
		//
		// Reserving those two is a LAN habit and it does not apply here. A NAT
		// pool prefix is ROUTED to this box by the upstream: the dataplane does
		// not answer ARP for addresses no interface owns, which is exactly how a
		// public allocation reaches a CGN. There is no broadcast domain on it,
		// nothing for a directed broadcast to reach, and no neighbour to be
		// confused by an all-zeros host. They are ordinary usable addresses, and
		// skipping them threw away 2 of every 256 for nothing.
		//
		// Two cases where an operator may still not want them, both served by
		// `exclude`: a pool placed on a prefix this box has a connected
		// interface in (unusual for CGNAT), and the legacy middleboxes that
		// still drop traffic to or from x.x.x.0 and x.x.x.255.
		n := 1 << uint(32-pfx.Bits())
		a := pfx.Masked().Addr()
		for i := 0; i < n; i++ {
			if err := add(a); err != nil {
				return nil, err
			}
			a = a.Next()
		}
	}
	for _, r := range p.Ranges {
		for a := r.First; ; a = a.Next() {
			if err := add(a); err != nil {
				return nil, err
			}
			if a == r.Last {
				break
			}
			if !a.Less(r.Last) {
				return nil, fmt.Errorf("range %s-%s does not terminate", r.First, r.Last)
			}
		}
	}
	for _, a := range p.Addresses {
		if err := add(a); err != nil {
			return nil, err
		}
	}
	for _, ex := range p.Excludes {
		for a := range seen {
			if ex.Contains(a) {
				delete(seen, a)
			}
		}
	}

	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	if len(out) == 0 {
		return nil, fmt.Errorf("pool is empty after exclusions")
	}
	return out, nil
}

// PortRange returns the pool's dynamic port range, defaulted.
func (p *NATPool) PortRange() (lo, hi uint16) {
	lo, hi = p.PortLow, p.PortHigh
	if lo == 0 {
		lo = 1024
	}
	if hi == 0 {
		hi = 65535
	}
	return lo, hi
}

// Capacity is how many external ports the pool can hand out — the number an
// operator sizes a subscriber population against.
func (p *NATPool) Capacity() (addrs int, ports int, err error) {
	list, err := p.Expand()
	if err != nil {
		return 0, 0, err
	}
	lo, hi := p.PortRange()
	return len(list), len(list) * (int(hi) - int(lo) + 1), nil
}
