package config

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// VRRP (RFC 9568; version 2 is RFC 3768) in the configuration: one virtual
// router per `vrrp <vrid> { }` block, on an interface or on a VLAN of one.
//
//	vrrp 7 {
//	    address 192.0.2.1;
//	    address 2001:db8::1;
//	    priority 110;
//	    advertise-interval 0.5;
//	    preempt off;
//	    accept off;
//	    version 2;
//	    track eth1;
//	    track eth2 decrement 30;
//	}
//
// A group that lists addresses of both families is two virtual routers with
// one VRID, as the protocol has it: an IPv4 one and an IPv6 one.

const (
	// VRRPDefaultPriority is a backup's priority when none is configured.
	VRRPDefaultPriority = 100
	// VRRPOwnerPriority belongs to the router that has the group's addresses
	// configured on the interface, and to no other.
	VRRPOwnerPriority = 255
	// VRRPDefaultInterval is the advertisement interval in centiseconds.
	VRRPDefaultInterval = 100
	// VRRPMaxInterval is the widest interval version 3 can carry (12 bits of
	// centiseconds), and VRRPMaxIntervalV2 what version 2 can (8 bits of
	// seconds).
	VRRPMaxInterval   = 4095
	VRRPMaxIntervalV2 = 255 * 100
	// VRRPMaxAddrs bounds a group's addresses per family: an advertisement
	// carries all of them and must fit one unfragmented packet.
	VRRPMaxAddrs = 16
	// VRRPMaxTracks bounds the interfaces one group tracks.
	VRRPMaxTracks = 16
)

// VRRPTrack is another interface whose link a virtual router follows
// (`track <interface>`). The interface the router is on needs none: its link
// is followed always.
type VRRPTrack struct {
	Interface string `json:"interface"`
	// Decrement is what the router's priority drops by while the interface
	// is down. Zero is the other kind of tracking: the router leaves the
	// virtual router for as long, as if its own link were down.
	Decrement int `json:"decrement,omitempty"`
}

// VRRPGroup is one virtual router. The zero value of every knob is the
// protocol's default, and the printer writes only what differs from it.
type VRRPGroup struct {
	// Addrs are the virtual addresses, both families, in configured order.
	Addrs []netip.Addr `json:"addresses"`
	// Priority is 1-254 for a backup and 255 for the address owner. Zero is
	// unset: 100, or 255 when the addresses are the interface's own.
	Priority int `json:"priority,omitempty"`
	// Interval is the advertisement interval in centiseconds; zero is 100.
	Interval int `json:"advertiseInterval,omitempty"`
	// NoPreempt keeps a higher-priority backup from taking over from a
	// working lower-priority router.
	NoPreempt bool `json:"noPreempt,omitempty"`
	// NoAccept is the RFC's Accept_Mode false: the router forwards for the
	// virtual addresses and answers nothing addressed to them.
	NoAccept bool `json:"noAccept,omitempty"`
	// Version is 2 or 3; zero is 3.
	Version int `json:"version,omitempty"`
	// Checksum is the form of the checksum in IPv4 version 3 advertisements:
	// VRRPChecksumRFC (the message alone) or VRRPChecksumPseudo (with an
	// IPv4 pseudo-header). Empty is neither: the router starts with the
	// RFC's and sends what its peers show they need.
	Checksum string `json:"checksum,omitempty"`
	// Tracks are the other interfaces whose link the router follows, in
	// configured order.
	Tracks []VRRPTrack `json:"track,omitempty"`
}

// The values of VRRPGroup.Checksum.
const (
	VRRPChecksumRFC    = "rfc"
	VRRPChecksumPseudo = "pseudo-header"
)

// Owner reports whether the group's addresses are all addresses of the
// interface itself: the router is then the address owner, priority 255.
// Validation refuses a group that owns only some of them.
func (g *VRRPGroup) Owner(ifAddrs []netip.Prefix) bool {
	if len(g.Addrs) == 0 {
		return false
	}
	for _, a := range g.Addrs {
		if !hasIfAddr(ifAddrs, a) {
			return false
		}
	}
	return true
}

// EffectivePriority is the priority the router advertises.
func (g *VRRPGroup) EffectivePriority(ifAddrs []netip.Prefix) uint8 {
	switch {
	case g.Owner(ifAddrs):
		return VRRPOwnerPriority
	case g.Priority == 0:
		return VRRPDefaultPriority
	}
	return uint8(g.Priority)
}

// EffectiveInterval is the advertisement interval.
func (g *VRRPGroup) EffectiveInterval() time.Duration {
	cs := g.Interval
	if cs == 0 {
		cs = VRRPDefaultInterval
	}
	return time.Duration(cs) * 10 * time.Millisecond
}

// EffectiveVersion is 2 or 3.
func (g *VRRPGroup) EffectiveVersion() uint8 {
	if g.Version == 2 {
		return 2
	}
	return 3
}

// Family returns the group's addresses of one family, in configured order.
func (g *VRRPGroup) Family(v6 bool) []netip.Addr {
	var out []netip.Addr
	for _, a := range g.Addrs {
		if a.Is6() == v6 {
			out = append(out, a)
		}
	}
	return out
}

func hasIfAddr(ifAddrs []netip.Prefix, a netip.Addr) bool {
	for _, p := range ifAddrs {
		if p.Addr() == a {
			return true
		}
	}
	return false
}

func cloneVRRP(m map[uint8]*VRRPGroup) map[uint8]*VRRPGroup {
	if m == nil {
		return nil
	}
	out := make(map[uint8]*VRRPGroup, len(m))
	for vrid, g := range m {
		ng := *g
		ng.Addrs = append([]netip.Addr(nil), g.Addrs...)
		ng.Tracks = append([]VRRPTrack(nil), g.Tracks...)
		out[vrid] = &ng
	}
	return out
}

func sortedVRIDs(m map[uint8]*VRRPGroup) []uint8 {
	ids := make([]uint8, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

// parseVRID reads a virtual router id, 1-255.
func parseVRID(s string) (uint8, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 255 {
		return 0, fmt.Errorf("bad vrrp id %q (1-255)", s)
	}
	return uint8(n), nil
}

// parseVRRPInterval reads seconds with up to two decimals ("1", "0.5",
// "0.25") into centiseconds, exactly: the wire carries centiseconds, and a
// float would turn 0.07 into 6.
func parseVRRPInterval(s string) (int, error) {
	bad := fmt.Errorf("bad advertise-interval %q: seconds, such as 1 or 0.25 (0.01-40.95)", s)
	whole, frac, dot := strings.Cut(s, ".")
	if whole == "" || len(whole) > 4 || (dot && (frac == "" || len(frac) > 2)) {
		return 0, bad
	}
	for _, r := range whole + frac {
		if r < '0' || r > '9' {
			return 0, bad
		}
	}
	w, _ := strconv.Atoi(whole)
	f := 0
	if frac != "" {
		f, _ = strconv.Atoi(frac)
		if len(frac) == 1 {
			f *= 10
		}
	}
	cs := w*100 + f
	if cs < 1 {
		return 0, bad
	}
	return cs, nil
}

// fmtVRRPInterval is parseVRRPInterval's inverse: 100 is "1", 50 is "0.5".
func fmtVRRPInterval(cs int) string {
	switch {
	case cs%100 == 0:
		return strconv.Itoa(cs / 100)
	case cs%10 == 0:
		return fmt.Sprintf("%d.%d", cs/100, cs%100/10)
	}
	return fmt.Sprintf("%d.%02d", cs/100, cs%100)
}

func parseOnOff(kw, v string) (bool, error) {
	switch v {
	case "on", "true", "yes":
		return true, nil
	case "off", "false", "no":
		return false, nil
	}
	return false, fmt.Errorf("%s: expected on or off, got %q", kw, v)
}

// setVRRPLeaf applies one statement of a vrrp block: the words of a line in
// the file, or the tail of a set path. One function for both, so the two
// grammars cannot drift apart. An address already in the group is left where
// it is.
func setVRRPLeaf(g *VRRPGroup, w []string) error {
	if w[0] == "track" {
		return setVRRPTrack(g, w[1:])
	}
	if len(w) != 2 {
		return fmt.Errorf("vrrp: %q takes exactly one value", w[0])
	}
	switch w[0] {
	case "address":
		a, err := parseVRRPAddr(w[1])
		if err != nil {
			return err
		}
		for _, have := range g.Addrs {
			if have == a {
				return nil
			}
		}
		g.Addrs = append(g.Addrs, a)
	case "priority":
		n, err := strconv.Atoi(w[1])
		if err != nil || n < 1 || n > VRRPOwnerPriority {
			return fmt.Errorf("bad vrrp priority %q (1-255)", w[1])
		}
		g.Priority = n
	case "advertise-interval":
		cs, err := parseVRRPInterval(w[1])
		if err != nil {
			return err
		}
		g.Interval = cs
	case "preempt":
		on, err := parseOnOff("preempt", w[1])
		if err != nil {
			return err
		}
		g.NoPreempt = !on
	case "accept":
		on, err := parseOnOff("accept", w[1])
		if err != nil {
			return err
		}
		g.NoAccept = !on
	case "version":
		switch w[1] {
		case "2":
			g.Version = 2
		case "3":
			g.Version = 3
		default:
			return fmt.Errorf("bad vrrp version %q (2 or 3)", w[1])
		}
	case "checksum":
		switch w[1] {
		case VRRPChecksumRFC, VRRPChecksumPseudo:
			g.Checksum = w[1]
		default:
			return fmt.Errorf("bad vrrp checksum %q (%s or %s)", w[1], VRRPChecksumRFC, VRRPChecksumPseudo)
		}
	default:
		return fmt.Errorf("unknown vrrp statement %q", w[0])
	}
	return nil
}

// setVRRPTrack applies `track <interface>` or `track <interface> decrement
// <n>`. An interface already tracked is replaced where it is.
func setVRRPTrack(g *VRRPGroup, w []string) error {
	t := VRRPTrack{}
	switch {
	case len(w) == 1:
	case len(w) == 3 && w[1] == "decrement":
		n, err := strconv.Atoi(w[2])
		if err != nil || n < 1 || n >= VRRPOwnerPriority {
			return fmt.Errorf("bad vrrp track decrement %q (1-254)", w[2])
		}
		t.Decrement = n
	default:
		return fmt.Errorf("vrrp: expected track <interface>, or track <interface> decrement <1-254>")
	}
	t.Interface = w[0]
	if i := g.track(t.Interface); i >= 0 {
		g.Tracks[i] = t
		return nil
	}
	g.Tracks = append(g.Tracks, t)
	return nil
}

// track is the index of a tracked interface in the group, -1 for none.
func (g *VRRPGroup) track(name string) int {
	for i := range g.Tracks {
		if g.Tracks[i].Interface == name {
			return i
		}
	}
	return -1
}

func parseVRRPAddr(s string) (netip.Addr, error) {
	if strings.Contains(s, "/") {
		return netip.Addr{}, fmt.Errorf("vrrp address %q: a virtual address takes no prefix length", s)
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("bad vrrp address %q", s)
	}
	return a.Unmap(), nil
}

// vrrp reads one `vrrp <vrid> { ... }` block into groups. Shared by the
// interface and the VLAN grammar.
func (b *binder) vrrp(s *stmt, groups *map[uint8]*VRRPGroup) error {
	if !s.block || len(s.words) != 2 {
		return b.errf(s, "expected: vrrp <id> { address <address>; ... }")
	}
	vrid, err := parseVRID(s.words[1])
	if err != nil {
		return b.errf(s, "%v", err)
	}
	if _, dup := (*groups)[vrid]; dup {
		return b.errf(s, "duplicate vrrp %d", vrid)
	}
	g := &VRRPGroup{}
	for _, c := range s.children {
		if c.block {
			return b.errf(c, "unknown vrrp block %q", c.words[0])
		}
		n := len(g.Addrs)
		if c.words[0] == "track" && len(c.words) > 1 && g.track(c.words[1]) >= 0 {
			return b.errf(c, "duplicate vrrp track %s", c.words[1])
		}
		if err := setVRRPLeaf(g, c.words); err != nil {
			return b.errf(c, "%v", err)
		}
		if c.words[0] == "address" && len(g.Addrs) == n {
			return b.errf(c, "duplicate vrrp address %s", c.words[1])
		}
	}
	if *groups == nil {
		*groups = map[uint8]*VRRPGroup{}
	}
	(*groups)[vrid] = g
	return nil
}

// pathVRRP is the set-line form: `... vrrp 7 address 192.0.2.1`,
// `... vrrp 7 priority 110`, and for delete the group (`vrrp 7`), one address
// of it, one tracked interface or all of them (`vrrp 7 track`), one knob back
// to its default, or every group (`vrrp`).
func pathVRRP(groups *map[uint8]*VRRPGroup, rest []string, o op) error {
	if o != opSet && o != opDelete {
		return fmt.Errorf("vrrp: activate/deactivate applies to interface, vlan, and route paths")
	}
	if len(rest) == 1 {
		if o == opDelete {
			*groups = nil
			return nil
		}
		return fmt.Errorf("usage: ... vrrp <id> address <address>")
	}
	vrid, err := parseVRID(rest[1])
	if err != nil {
		return err
	}
	g := (*groups)[vrid]
	leaf := rest[2:]
	if o == opDelete {
		if g == nil {
			return fmt.Errorf("no vrrp %d", vrid)
		}
		if len(leaf) == 0 {
			delete(*groups, vrid)
			if len(*groups) == 0 {
				*groups = nil
			}
			return nil
		}
		switch leaf[0] {
		case "address":
			if len(leaf) != 2 {
				return fmt.Errorf("usage: ... vrrp %d address <address>", vrid)
			}
			a, err := parseVRRPAddr(leaf[1])
			if err != nil {
				return err
			}
			for i, have := range g.Addrs {
				if have == a {
					g.Addrs = append(g.Addrs[:i], g.Addrs[i+1:]...)
					return nil
				}
			}
			return fmt.Errorf("no vrrp %d address %s", vrid, a)
		case "track":
			switch len(leaf) {
			case 1:
				g.Tracks = nil
			case 2:
				i := g.track(leaf[1])
				if i < 0 {
					return fmt.Errorf("no vrrp %d track %s", vrid, leaf[1])
				}
				g.Tracks = append(g.Tracks[:i:i], g.Tracks[i+1:]...)
			default:
				return fmt.Errorf("usage: ... vrrp %d track [<interface>]", vrid)
			}
		case "priority":
			g.Priority = 0
		case "advertise-interval":
			g.Interval = 0
		case "preempt":
			g.NoPreempt = false
		case "accept":
			g.NoAccept = false
		case "version":
			g.Version = 0
		case "checksum":
			g.Checksum = ""
		default:
			return fmt.Errorf("unknown vrrp statement %q", leaf[0])
		}
		return nil
	}
	if len(leaf) == 0 {
		return fmt.Errorf("usage: ... vrrp %d address <address>", vrid)
	}
	ng := VRRPGroup{}
	if g != nil {
		ng = *g
		ng.Addrs = append([]netip.Addr(nil), g.Addrs...)
		ng.Tracks = append([]VRRPTrack(nil), g.Tracks...)
	}
	if err := setVRRPLeaf(&ng, leaf); err != nil {
		return err
	}
	if *groups == nil {
		*groups = map[uint8]*VRRPGroup{}
	}
	if g == nil {
		g = &VRRPGroup{}
		(*groups)[vrid] = g
	}
	*g = ng
	return nil
}

func printVRRP(b *strings.Builder, indent string, groups map[uint8]*VRRPGroup) {
	for _, vrid := range sortedVRIDs(groups) {
		g := groups[vrid]
		fmt.Fprintf(b, "%svrrp %d {\n", indent, vrid)
		for _, a := range g.Addrs {
			fmt.Fprintf(b, "%s    address %s;\n", indent, a)
		}
		if g.Priority != 0 {
			fmt.Fprintf(b, "%s    priority %d;\n", indent, g.Priority)
		}
		if g.Interval != 0 {
			fmt.Fprintf(b, "%s    advertise-interval %s;\n", indent, fmtVRRPInterval(g.Interval))
		}
		if g.NoPreempt {
			fmt.Fprintf(b, "%s    preempt off;\n", indent)
		}
		if g.NoAccept {
			fmt.Fprintf(b, "%s    accept off;\n", indent)
		}
		if g.Version != 0 {
			fmt.Fprintf(b, "%s    version %d;\n", indent, g.Version)
		}
		if g.Checksum != "" {
			fmt.Fprintf(b, "%s    checksum %s;\n", indent, g.Checksum)
		}
		for _, t := range g.Tracks {
			if t.Decrement != 0 {
				fmt.Fprintf(b, "%s    track %s decrement %d;\n", indent, t.Interface, t.Decrement)
			} else {
				fmt.Fprintf(b, "%s    track %s;\n", indent, t.Interface)
			}
		}
		fmt.Fprintf(b, "%s}\n", indent)
	}
}

// vrrpSummary is a canonical string of every virtual router in the config, so
// the differ emits one reconcile when any of them changes.
func vrrpSummary(c *Config) string {
	var b strings.Builder
	one := func(where string, groups map[uint8]*VRRPGroup, ifAddrs []netip.Prefix) {
		if len(groups) == 0 {
			return
		}
		// The interface's own addresses are part of every router on it:
		// they decide the source of the advertisements and whether the
		// router owns its addresses.
		fmt.Fprintf(&b, "%s addrs %v;", where, ifAddrs)
		for _, vrid := range sortedVRIDs(groups) {
			g := groups[vrid]
			fmt.Fprintf(&b, "%s vrid %d %v prio=%d int=%d nopreempt=%t noaccept=%t v=%d sum=%s",
				where, vrid, g.Addrs, g.Priority, g.Interval, g.NoPreempt, g.NoAccept, g.Version, g.Checksum)
			// A tracked interface is part of the router with whatever decides
			// where its link is read: the virtual routers are reconciled when
			// that changes, too.
			for _, t := range g.Tracks {
				bond, netdev := LinkOf(c, t.Interface)
				fmt.Fprintf(&b, " track %s -%d (%s|%s)", t.Interface, t.Decrement, bond, netdev)
			}
			b.WriteByte(';')
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		one(name, ifc.VRRP, ifc.Addrs)
		for _, vid := range sortedVIDs(ifc.VLANs) {
			one(fmt.Sprintf("%s.%d", name, vid), ifc.VLANs[vid].VRRP, ifc.VLANs[vid].Addrs)
		}
	}
	return b.String()
}

// vrrpShown is what a plan shows of the virtual routers: each as it is
// written in the configuration, on one line, under the interface it is on.
// vrrpSummary decides whether there is a change; it also covers what is not
// written in a vrrp block (the interface's addresses, where a tracked link is
// read), so two that differ may show the same.
func vrrpShown(c *Config) string {
	var parts []string
	one := func(where string, groups map[uint8]*VRRPGroup) {
		for _, vrid := range sortedVRIDs(groups) {
			var b strings.Builder
			printVRRP(&b, "", map[uint8]*VRRPGroup{vrid: groups[vrid]})
			parts = append(parts, where+" "+strings.Join(strings.Fields(b.String()), " "))
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		one(name, ifc.VRRP)
		for _, vid := range sortedVIDs(ifc.VLANs) {
			one(fmt.Sprintf("%s.%d", name, vid), ifc.VLANs[vid].VRRP)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// HasVRRP reports whether any interface carries a virtual router.
func (c *Config) HasVRRP() bool {
	for _, ifc := range c.Interfaces {
		if len(ifc.VRRP) > 0 {
			return true
		}
		for _, sub := range ifc.VLANs {
			if len(sub.VRRP) > 0 {
				return true
			}
		}
	}
	return false
}

// LinkOf says where the link state of a configured interface is read: a bond
// (the state of its bundle), a kernel netdev (its operstate), or neither. The
// rule is the Linux Control Plane's (engine/lcp_carrier): a bond is its
// bundle, a port on a kernel netdev is that netdev, and an interface with
// nothing to read (memif, vhost-user, a DPDK port on vfio, a tunnel) has no
// link state: VRRP on it counts the link as up, and it cannot be tracked.
func LinkOf(c *Config, name string) (bond, netdev string) {
	ifc := c.Interfaces[name]
	if ifc == nil {
		return "", ""
	}
	if ifc.Bond != nil {
		return name, ""
	}
	switch ifc.Driver {
	case "afpacket", "afpacketmmap", "afxdp", "mlx5":
		return "", name
	case "dpdk":
		if !ifc.DPDK.IsPCI() && !ifc.DPDK.IsVdev() {
			return "", name
		}
	}
	return "", ""
}

// validateVRRP holds the rules for virtual routers.
//
// A virtual address must be an address a host on the segment can reach
// through this interface: inside one of its subnets, or link-local. That is
// stricter than the RFC, which says nothing, and it is what makes the
// router's own traffic work: an advertisement, an ARP answer and a reply to a
// ping all leave from this interface.
func validateVRRP(c *Config, addf func(string, ...any)) {
	memberOf := map[string]string{}
	for _, name := range sortedKeys(c.Interfaces) {
		if bd := c.Interfaces[name].Bond; bd != nil {
			for _, m := range bd.Members {
				memberOf[m] = name
			}
		}
	}
	check := func(where, name string, ifc *Interface, addrs []netip.Prefix, bridge string, groups map[uint8]*VRRPGroup) {
		if len(groups) == 0 {
			return
		}
		switch {
		case name == IRBDevice:
			addf("%s: vrrp is not supported on an irb unit", where)
			return
		case isVirtualIf(name, ifc) && ifc.Bond == nil:
			addf("%s: vrrp needs an Ethernet interface: a port, a bond, or a VLAN on one", where)
			return
		case memberOf[name] != "":
			addf("%s: vrrp belongs on bond %s, which this interface is a member of", where, memberOf[name])
			return
		case bridge != "":
			addf("%s: vrrp is not supported on a bridged interface", where)
			return
		}
		seen := map[netip.Addr]uint8{}
		for _, vrid := range sortedVRIDs(groups) {
			g := groups[vrid]
			gw := fmt.Sprintf("%s vrrp %d", where, vrid)
			if vrid == 0 {
				addf("%s: the id must be 1-255", gw)
			}
			if len(g.Addrs) == 0 {
				addf("%s: needs at least one address", gw)
				continue
			}
			n4, n6 := len(g.Family(false)), len(g.Family(true))
			if n4 > VRRPMaxAddrs || n6 > VRRPMaxAddrs {
				addf("%s: more than %d addresses of one family", gw, VRRPMaxAddrs)
			}
			switch g.Version {
			case 0, 3:
				if g.Interval < 0 || g.Interval > VRRPMaxInterval {
					addf("%s: advertise-interval %s out of range (0.01-40.95 seconds)", gw, fmtVRRPInterval(g.Interval))
				}
			case 2:
				if n6 > 0 {
					addf("%s: version 2 carries IPv4 only", gw)
				}
				if g.Interval < 0 || g.Interval%100 != 0 || g.Interval > VRRPMaxIntervalV2 {
					addf("%s: version 2 takes an advertise-interval in whole seconds (1-255), not %s", gw, fmtVRRPInterval(g.Interval))
				}
			default:
				addf("%s: version %d: expected 2 or 3", gw, g.Version)
			}
			switch g.Checksum {
			case "":
			case VRRPChecksumRFC, VRRPChecksumPseudo:
				if g.Version == 2 {
					addf("%s: checksum is for version 3; version 2 has one form", gw)
				} else if n4 == 0 {
					addf("%s: checksum is for IPv4 addresses; IPv6 has one form", gw)
				}
			default:
				addf("%s: checksum %q: expected %s or %s", gw, g.Checksum, VRRPChecksumRFC, VRRPChecksumPseudo)
			}
			if g.Priority < 0 || g.Priority > VRRPOwnerPriority {
				addf("%s: priority %d out of range (1-255)", gw, g.Priority)
			}
			if len(g.Tracks) > VRRPMaxTracks {
				addf("%s: tracks more than %d interfaces", gw, VRRPMaxTracks)
			}
			tracked := map[string]bool{}
			for _, t := range g.Tracks {
				tw := fmt.Sprintf("%s track %s", gw, t.Interface)
				if t.Decrement < 0 || t.Decrement >= VRRPOwnerPriority {
					addf("%s: decrement %d out of range (1-254)", tw, t.Decrement)
				}
				bond, netdev := LinkOf(c, t.Interface)
				switch {
				case tracked[t.Interface]:
					addf("%s: tracked twice", tw)
				case t.Interface == name:
					addf("%s: that is the interface the virtual router is on, and it follows that link already", tw)
				case c.Interfaces[t.Interface] == nil || c.Interfaces[t.Interface].Inactive:
					addf("%s: no such interface, or it is deactivated (a port or a bond is tracked; a VLAN has the link of its interface)", tw)
				case memberOf[t.Interface] != "":
					addf("%s: it is a member of bond %s; track the bond", tw, memberOf[t.Interface])
				case bond == "" && netdev == "":
					addf("%s: that interface has no link state to follow (a port on a kernel network device or a bond has)", tw)
				}
				tracked[t.Interface] = true
			}
			own, ownLL := 0, false
			dup := map[netip.Addr]bool{}
			for _, a := range g.Addrs {
				if dup[a] {
					addf("%s: duplicate address %s", gw, a)
					continue
				}
				dup[a] = true
				if other, taken := seen[a]; taken {
					addf("%s: address %s is already in vrrp %d", gw, a, other)
				}
				seen[a] = vrid
				switch {
				case !a.IsValid() || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback():
					addf("%s: %s cannot be a virtual address", gw, a)
					continue
				case hasIfAddr(addrs, a):
					own++
					ownLL = ownLL || a.IsLinkLocalUnicast()
				case a.Is6() && a.IsLinkLocalUnicast():
					// on-link by definition
				case !vrrpOnLink(addrs, a):
					addf("%s: address %s is not inside a subnet configured on the interface", gw, a)
				}
			}
			switch {
			case own == 0:
				if g.Priority == VRRPOwnerPriority {
					addf("%s: priority 255 is the address owner's, and none of the group's addresses is configured on the interface", gw)
				}
			case own < len(dup):
				addf("%s: some of its addresses are the interface's own and some are not; the address owner owns all of them", gw)
			default: // the address owner
				if g.Priority != 0 && g.Priority != VRRPOwnerPriority {
					addf("%s: its addresses are the interface's own, which makes this router the address owner: priority 255, not %d", gw, g.Priority)
				}
				if g.NoPreempt || g.NoAccept {
					addf("%s: the address owner always preempts and always accepts; remove `preempt off` and `accept off`", gw)
				}
				if len(g.Tracks) > 0 {
					addf("%s: the address owner keeps its addresses and its priority of 255 whatever another interface does; remove `track`", gw)
				}
				if n6 > 0 && !ownLL {
					addf("%s: an IPv6 address owner needs its link-local address in the group and on the interface", gw)
				}
			}
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		check("interface "+name, name, ifc, ifc.Addrs, ifc.Bridge, ifc.VRRP)
		for _, vid := range sortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			kw := "vlan"
			if name == IRBDevice {
				kw = "unit"
			}
			check(fmt.Sprintf("interface %s %s %d", name, kw, vid), name, ifc, sub.Addrs, sub.Bridge, sub.VRRP)
		}
	}
}

// vrrpOnLink reports whether a is a host address inside one of the
// interface's subnets: not the network address, and not the IPv4 broadcast.
func vrrpOnLink(addrs []netip.Prefix, a netip.Addr) bool {
	for _, p := range addrs {
		if !p.Contains(a) { // never true across families
			continue
		}
		if p.Bits() >= a.BitLen()-1 { // a /31, /32, /127 or /128 has no reserved addresses
			return true
		}
		if a == p.Masked().Addr() {
			return false
		}
		if a.Is4() {
			b := a.As4()
			host := uint32(1)<<(32-p.Bits()) - 1
			if x := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]); x&host == host {
				return false
			}
		}
		return true
	}
	return false
}
