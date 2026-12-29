package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// BFD (RFC 5880) in the configuration: `bfd;` on a static route watches each
// of its next-hops, and on a BGP neighbor it watches the peer. The sessions
// are created by those clients; nothing else names one.
//
//	route 0.0.0.0/0 { next-hop 192.0.2.2; bfd; }
//	route 198.51.100.0/24 { next-hop 192.0.2.2; next-hop 192.0.2.6; bfd { interval 300; multiplier 3; } }
//	neighbor 2001:db8::2 { peer-as 65000; bfd { interval 300; multiplier 3; } }

// Defaults and bounds of the timers, in milliseconds and multiples.
const (
	BFDDefaultIntervalMS = 300
	BFDDefaultMultiplier = 3
	BFDMinIntervalMS     = 50
	BFDMaxIntervalMS     = 10000
)

// BFDConfig is the settings of a client's sessions; the bare `bfd;` is the
// zero value, which means the defaults.
type BFDConfig struct {
	IntervalMS uint32 `json:"intervalMs,omitempty"` // 0 = 300
	Multiplier uint8  `json:"multiplier,omitempty"` // 0 = 3
}

// Interval is the transmit and receive interval, the default applied.
func (b *BFDConfig) Interval() time.Duration {
	if b.IntervalMS == 0 {
		return BFDDefaultIntervalMS * time.Millisecond
	}
	return time.Duration(b.IntervalMS) * time.Millisecond
}

// Mult is the detection multiplier, the default applied.
func (b *BFDConfig) Mult() uint8 {
	if b.Multiplier == 0 {
		return BFDDefaultMultiplier
	}
	return b.Multiplier
}

func cloneBFD(b *BFDConfig) *BFDConfig {
	if b == nil {
		return nil
	}
	n := *b
	return &n
}

// setBFDLeaf applies one statement of a bfd block: the words of a line in the
// file, or the tail of a set path. Zero is refused, not read as the default:
// it would be a way to write "default" that prints as nothing.
func setBFDLeaf(b *BFDConfig, w []string) error {
	if len(w) != 2 {
		return fmt.Errorf("bfd: %q takes exactly one value", w[0])
	}
	switch w[0] {
	case "interval":
		n, err := strconv.ParseUint(w[1], 10, 32)
		if err != nil || n < BFDMinIntervalMS || n > BFDMaxIntervalMS {
			return fmt.Errorf("bfd: bad interval %q (want %d..%d ms)", w[1], BFDMinIntervalMS, BFDMaxIntervalMS)
		}
		b.IntervalMS = uint32(n)
	case "multiplier":
		n, err := strconv.ParseUint(w[1], 10, 8)
		if err != nil || n < 1 {
			return fmt.Errorf("bfd: bad multiplier %q (want 1..255)", w[1])
		}
		b.Multiplier = uint8(n)
	default:
		return fmt.Errorf("unknown bfd statement %q", w[0])
	}
	return nil
}

// bfd reads `bfd;` or `bfd { ... }`. Shared by the route and neighbor grammar.
func (b *binder) bfd(s *stmt, dst **BFDConfig) error {
	if len(s.words) != 1 {
		return b.errf(s, "expected: bfd; or bfd { ... }")
	}
	if *dst != nil {
		return b.errf(s, "duplicate bfd")
	}
	n := &BFDConfig{}
	for _, c := range s.children {
		if c.block {
			return b.errf(c, "unknown bfd block %q", c.words[0])
		}
		if err := setBFDLeaf(n, c.words); err != nil {
			return b.errf(c, "%v", err)
		}
	}
	*dst = n
	return nil
}

// pathBFD is the set-line form: `... bfd`, `... bfd interval <ms>`; delete
// takes the whole statement or one leaf back to its default. rest starts at
// the word "bfd".
func pathBFD(dst **BFDConfig, rest []string, o op) error {
	if o != opSet && o != opDelete {
		return fmt.Errorf("bfd: activate/deactivate applies to routes, not to bfd")
	}
	leaf := rest[1:]
	if o == opDelete {
		if len(leaf) == 0 {
			*dst = nil
			return nil
		}
		if *dst == nil {
			return fmt.Errorf("no bfd")
		}
		switch leaf[0] {
		case "interval":
			(*dst).IntervalMS = 0
		case "multiplier":
			(*dst).Multiplier = 0
		default:
			return fmt.Errorf("unknown bfd statement %q", leaf[0])
		}
		return nil
	}
	nb := BFDConfig{}
	if *dst != nil {
		nb = **dst
	}
	if len(leaf) > 0 {
		if err := setBFDLeaf(&nb, leaf); err != nil {
			return err
		}
	}
	*dst = &nb
	return nil
}

// printBFD writes the statement at indent; a client with bfd is always printed
// in block form by its caller, so this is one statement among others.
func printBFD(b *strings.Builder, indent string, d *BFDConfig) {
	if d == nil {
		return
	}
	if *d == (BFDConfig{}) {
		fmt.Fprintf(b, "%sbfd;\n", indent)
		return
	}
	fmt.Fprintf(b, "%sbfd {\n", indent)
	if d.IntervalMS != 0 {
		fmt.Fprintf(b, "%s    interval %d;\n", indent, d.IntervalMS)
	}
	if d.Multiplier != 0 {
		fmt.Fprintf(b, "%s    multiplier %d;\n", indent, d.Multiplier)
	}
	fmt.Fprintf(b, "%s}\n", indent)
}

// bfdClients walks every client in a fixed order: static routes, then BGP
// neighbors. Inactive routes are not clients.
func bfdClients(c *Config, f func(where string, d *BFDConfig)) {
	for _, tn := range sortedKeys(c.Routing.Tables) {
		t := c.Routing.Tables[tn]
		for _, p := range sortedPrefixes(t.Routes) {
			if rt := t.Routes[p]; rt.BFD != nil && !rt.Inactive {
				f(fmt.Sprintf("route %s %s", tn, p), rt.BFD)
			}
		}
	}
	if bg := c.Routing.BGP; bg != nil {
		for _, ip := range sortedBGPNeighbors(bg.Neighbors) {
			if d := bg.Neighbors[ip].BFD; d != nil {
				f("neighbor "+ip.String(), d)
			}
		}
	}
}

// bfdSummary is a canonical string of every client's settings, with the
// defaults applied so `bfd;` and `bfd { interval 300; }` read the same. The
// differ emits one reconcile when it changes; the clients' own changes (a
// next-hop, a peer AS) are the route and BGP diffs' business.
func bfdSummary(c *Config) string {
	var b strings.Builder
	bfdClients(c, func(where string, d *BFDConfig) {
		fmt.Fprintf(&b, "%s %d/%d;", where, d.Interval()/time.Millisecond, d.Mult())
	})
	return b.String()
}

// bfdShown is what a plan shows of the clients.
func bfdShown(c *Config) string {
	var parts []string
	bfdClients(c, func(where string, d *BFDConfig) {
		parts = append(parts, fmt.Sprintf("%s %dms x%d", where, d.Interval()/time.Millisecond, d.Mult()))
	})
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// withoutBFD is a neighbor as the BGP diff sees it: bfd is reconciled as
// KindBFD and never touches the session.
func withoutBFD(n *BGPNeighbor) *BGPNeighbor {
	if n == nil || n.BFD == nil {
		return n
	}
	c := *n
	c.BFD = nil
	return &c
}

// bgpWithoutBFD is the bgp block as KindBGP sees it, without any neighbor's bfd.
func bgpWithoutBFD(b *BGPConfig) *BGPConfig {
	if b == nil {
		return nil
	}
	c := *b
	c.Neighbors = make(map[netip.Addr]*BGPNeighbor, len(b.Neighbors))
	for ip, n := range b.Neighbors {
		c.Neighbors[ip] = withoutBFD(n)
	}
	return &c
}

// validateBFD holds the rules for bfd clients: the timers are in range, only
// a route with next-hops can have bfd, and a next-hop or peer on an irb unit,
// a linux-cp interface, or anything but Ethernet (a port, a VLAN or a bond) is
// refused (the session's packets would not be ours to send there, or would
// not leave as single-hop Ethernet frames). An address in no configured
// prefix is fine: it may come from a DHCP lease. Only the client's own table
// counts: the same network in another VRF is another interface's business.
func validateBFD(c *Config, addf func(string, ...any)) {
	type zone struct {
		table string
		pfx   netip.Prefix
		why   string
	}
	var zones []zone
	add := func(table string, addrs []netip.Prefix, why string) {
		for _, a := range addrs {
			zones = append(zones, zone{tableOrMain(table), a.Masked(), why})
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc.Inactive {
			continue
		}
		nonEth := bfdNonEthernet(ifc)
		if name == IRBDevice {
			add(ifc.Table, ifc.Addrs, "irb")
		} else if nonEth != "" {
			add(ifc.Table, ifc.Addrs, nonEth+" interface "+name)
		} else if ifc.LinuxCP != nil {
			add(ifc.Table, ifc.Addrs, "interface "+name+" with linux-cp")
		}
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			switch {
			case ifc.UnitInactive(vid):
			case name == IRBDevice:
				add(sub.Table, sub.Addrs, fmt.Sprintf("irb unit %s", vid))
			case nonEth != "":
				add(sub.Table, sub.Addrs, fmt.Sprintf("%s interface %s vlan %s", nonEth, name, vid))
			case sub.LinuxCP != nil:
				add(sub.Table, sub.Addrs, fmt.Sprintf("interface %s vlan %s with linux-cp", name, vid))
			}
		}
	}
	onZone := func(table string, a netip.Addr) string {
		for _, z := range zones {
			if z.table == tableOrMain(table) && z.pfx.Contains(a) {
				return z.why
			}
		}
		return ""
	}
	timers := func(where string, d *BFDConfig) {
		if d.IntervalMS != 0 && (d.IntervalMS < BFDMinIntervalMS || d.IntervalMS > BFDMaxIntervalMS) {
			addf("%s: bfd interval %d is outside %d..%d ms", where, d.IntervalMS, BFDMinIntervalMS, BFDMaxIntervalMS)
		}
	}
	for _, tn := range sortedKeys(c.Routing.Tables) {
		t := c.Routing.Tables[tn]
		for _, p := range sortedPrefixes(t.Routes) {
			rt := t.Routes[p]
			if rt.BFD == nil || rt.Inactive {
				continue
			}
			where := fmt.Sprintf("route %s %s", tn, p)
			timers(where, rt.BFD)
			if rt.Discard || rt.NextTable != "" || rt.Tunnel != "" {
				addf("%s: bfd needs next-hops, not discard, next-table, or tunnel", where)
				continue
			}
			for _, h := range rt.Hops() {
				if why := onZone(tn, h); why != "" {
					addf("%s: bfd is not supported on next-hop %s, which is on %s", where, h, why)
				}
			}
		}
	}
	if bg := c.Routing.BGP; bg != nil {
		for _, ip := range sortedBGPNeighbors(bg.Neighbors) {
			n := bg.Neighbors[ip]
			if n.BFD == nil {
				continue
			}
			where := "bgp neighbor " + ip.String()
			timers(where, n.BFD)
			if why := onZone(n.Table, ip); why != "" {
				addf("%s: bfd is not supported on a peer that is on %s", where, why)
			}
		}
	}
}

// bfdNonEthernet names the kind of an interface whose frames are not plain
// Ethernet on a wire (the same list validateDHCP refuses), "" for a port,
// a VLAN or a bond.
func bfdNonEthernet(ifc *Interface) string {
	switch {
	case ifc.Tunnel != nil:
		return "GRE"
	case ifc.Wireguard != nil || ifc.Driver == "wireguard":
		return "WireGuard"
	case ifc.Tailscale != nil || ifc.Driver == "tailscale":
		return "Tailscale"
	case ifc.Loopback != nil:
		return "loopback"
	}
	return ""
}
