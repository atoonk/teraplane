package config

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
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
	// PreemptOn records a written `preempt on`. It is the default and changes
	// nothing in a router that runs an election; it is kept so that one that
	// follows another can refuse the statement whichever way it is written.
	PreemptOn bool `json:"preemptOn,omitempty"`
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
	// Follow names the virtual router this one takes its state from. A
	// router that follows another runs no election of its own: it sends and
	// reads no advertisements, and is the Active Router exactly while the
	// one it follows is.
	Follow *VRRPFollow `json:"follow,omitempty"`
	// Bits is the prefix length of the addresses written with one
	// (`address 192.0.2.1/24`), which only a router that follows another
	// takes: such an address brings its subnet to the interface while the
	// router is Active, so the interface needs no address of its own in it.
	Bits map[netip.Addr]int `json:"prefixLengths,omitempty"`
}

// VRRPFollow is `follow <interface> vrrp <id>`: the virtual router another
// one takes its state from. The interface is written as everywhere else: a
// port or a bond, a VLAN as eth0.100, an irb unit as irb.1.
type VRRPFollow struct {
	Interface string `json:"interface"`
	VRID      uint8  `json:"vrid"`
}

// Prefix returns the subnet an address of the group brings with it, if it
// was written with a prefix length.
func (g *VRRPGroup) Prefix(a netip.Addr) (netip.Prefix, bool) {
	bits, ok := g.Bits[a]
	if !ok {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, bits), true
}

// addrText is an address as the configuration writes it.
func (g *VRRPGroup) addrText(a netip.Addr) string {
	if p, ok := g.Prefix(a); ok {
		return p.String()
	}
	return a.String()
}

// clone is a deep copy.
func (g *VRRPGroup) clone() *VRRPGroup {
	ng := *g
	ng.Addrs = append([]netip.Addr(nil), g.Addrs...)
	ng.Tracks = append([]VRRPTrack(nil), g.Tracks...)
	if g.Follow != nil {
		f := *g.Follow
		ng.Follow = &f
	}
	if g.Bits != nil {
		ng.Bits = make(map[netip.Addr]int, len(g.Bits))
		for a, b := range g.Bits {
			ng.Bits[a] = b
		}
	}
	return &ng
}

// ResolveIfRef resolves an interface reference to a logical interface: "eth0"
// is the port, "eth0.100" its VLAN 100 (or irb unit), "eth0.100.20" the unit
// behind the tags 100 then 20. sub reports whether the name selected a unit.
// A port whose own name holds a dot (a kernel VLAN device such as "vlan.2154"
// used as an afpacket port) is a port, not a unit of "vlan": an exact interface
// name wins, then the part after the LAST dot as a unit of a port that exists
// ("vlan.2154.7" is unit 7 of vlan.2154), then the last two parts as a pair
// ("vlan.2154.7.8"). A reference to no port at all splits at the last dot, as
// it always did, and the caller reports the missing port.
func ResolveIfRef(c *Config, ref string) (lif LogicalIf, sub bool) {
	if c != nil && c.Interfaces[ref] != nil {
		return LogicalIf{Device: ref}, false
	}
	dev, n, ok := splitUnit(ref)
	if !ok {
		return LogicalIf{Device: ref}, false
	}
	if c != nil && c.Interfaces[dev] != nil {
		return LogicalIf{Device: dev, VLAN: wire.VLAN(n)}, true
	}
	if dev2, s, ok := splitUnit(dev); ok && c != nil && c.Interfaces[dev2] != nil &&
		s >= 1 && s <= 4094 && n >= 1 && n <= 4094 &&
		ref[len(dev2)+1:] == fmt.Sprintf("%d.%d", s, n) { // the canonical form, as ParseVLAN reads it
		return LogicalIf{Device: dev2, VLAN: wire.Stacked(uint16(s), uint16(n))}, true
	}
	return LogicalIf{Device: dev, VLAN: wire.VLAN(n)}, true
}

// splitUnit cuts ref at its last dot when what follows is a unit number.
func splitUnit(ref string) (dev string, n int, ok bool) {
	i := strings.LastIndexByte(ref, '.')
	if i <= 0 {
		return ref, 0, false
	}
	u, err := strconv.ParseUint(ref[i+1:], 10, 16) // digits only: not "+5"
	if err != nil {
		return ref, 0, false
	}
	return ref[:i], int(u), true
}

// VRRPAt finds a virtual router by the interface it is on and its id, and
// the addresses of that interface. Nil if there is none, or its interface
// is deactivated.
func VRRPAt(c *Config, ref string, vrid uint8) (g *VRRPGroup, lif LogicalIf, ifAddrs []netip.Prefix) {
	if ifc := c.Interfaces[ref]; ifc != nil { // a device whose name has a dot in it
		if ifc.Inactive {
			return nil, LogicalIf{}, nil
		}
		return ifc.VRRP[vrid], LogicalIf{Device: ref}, ifc.Addrs
	}
	lif, isSub := ResolveIfRef(c, ref)
	ifc := c.Interfaces[lif.Device]
	if !isSub || ifc == nil || ifc.Inactive {
		return nil, LogicalIf{}, nil
	}
	sub := ifc.VLANs[lif.VLAN]
	if sub == nil || ifc.UnitInactive(lif.VLAN) {
		return nil, LogicalIf{}, nil
	}
	return sub.VRRP[vrid], lif, sub.Addrs
}

// Leader resolves the virtual router a following one takes its state from,
// for one address family: the leader's router of the same family, or its
// only one when it has but one. ok is false when there is no such router.
func (g *VRRPGroup) Leader(c *Config, v6 bool) (lif LogicalIf, vrid uint8, lv6 bool, ok bool) {
	if g.Follow == nil {
		return LogicalIf{}, 0, false, false
	}
	lg, lif, _ := VRRPAt(c, g.Follow.Interface, g.Follow.VRID)
	if lg == nil || lg.Follow != nil {
		return LogicalIf{}, 0, false, false
	}
	switch {
	case len(lg.Family(v6)) > 0:
		return lif, g.Follow.VRID, v6, true
	case len(lg.Family(!v6)) > 0:
		return lif, g.Follow.VRID, !v6, true
	}
	return LogicalIf{}, 0, false, false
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
		out[vrid] = g.clone()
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
	switch w[0] {
	case "track":
		return setVRRPTrack(g, w[1:])
	case "follow":
		if len(w) != 4 || w[2] != "vrrp" {
			return fmt.Errorf("vrrp: expected follow <interface> vrrp <id>")
		}
		vrid, err := parseVRID(w[3])
		if err != nil {
			return err
		}
		g.Follow = &VRRPFollow{Interface: w[1], VRID: vrid}
		return nil
	}
	if len(w) != 2 {
		return fmt.Errorf("vrrp: %q takes exactly one value", w[0])
	}
	switch w[0] {
	case "address":
		a, bits, err := parseVRRPAddr(w[1])
		if err != nil {
			return err
		}
		for _, have := range g.Addrs {
			if have == a {
				// Written again with another prefix length, or without
				// one: the length is replaced, the address stays where
				// it is.
				g.setBits(a, bits)
				return nil
			}
		}
		g.Addrs = append(g.Addrs, a)
		g.setBits(a, bits)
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
		g.NoPreempt, g.PreemptOn = !on, on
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

// setBits records (bits >= 0) or forgets the prefix length of an address.
func (g *VRRPGroup) setBits(a netip.Addr, bits int) {
	if bits < 0 {
		delete(g.Bits, a)
		if len(g.Bits) == 0 {
			g.Bits = nil
		}
		return
	}
	if g.Bits == nil {
		g.Bits = map[netip.Addr]int{}
	}
	g.Bits[a] = bits
}

// parseVRRPAddr reads a virtual address, and the prefix length it was
// written with (-1 for none). Whether the group may have one is for
// validation, which knows whether it follows another.
func parseVRRPAddr(s string) (netip.Addr, int, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return netip.Addr{}, 0, fmt.Errorf("bad vrrp address %q", s)
		}
		return p.Addr(), p.Bits(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, 0, fmt.Errorf("bad vrrp address %q", s)
	}
	return a.Unmap(), -1, nil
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
		if c.words[0] == "follow" && g.Follow != nil {
			return b.errf(c, "duplicate vrrp follow: a virtual router follows one other")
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
			a, _, err := parseVRRPAddr(leaf[1])
			if err != nil {
				return err
			}
			for i, have := range g.Addrs {
				if have == a {
					g.Addrs = append(g.Addrs[:i:i], g.Addrs[i+1:]...)
					g.setBits(a, -1)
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
		case "follow":
			g.Follow = nil
		case "priority":
			g.Priority = 0
		case "advertise-interval":
			g.Interval = 0
		case "preempt":
			g.NoPreempt, g.PreemptOn = false, false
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
		ng = *g.clone()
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
			fmt.Fprintf(b, "%s    address %s;\n", indent, g.addrText(a))
		}
		if f := g.Follow; f != nil {
			fmt.Fprintf(b, "%s    follow %s vrrp %d;\n", indent, f.Interface, f.VRID)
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
		// An irb unit has the link of the ports of its bridge domain, so
		// those are part of its routers as well: a VLAN added to the domain
		// or taken out of it reconciles them.
		if unit, ok := IRBUnit(where); ok {
			fmt.Fprintf(&b, "%s ports %v;", where, IRBLinks(c, unit))
		}
		for _, vrid := range sortedVRIDs(groups) {
			g := groups[vrid]
			fmt.Fprintf(&b, "%s vrid %d %v prio=%d int=%d nopreempt=%t noaccept=%t v=%d sum=%s",
				where, vrid, g.Addrs, g.Priority, g.Interval, g.NoPreempt, g.NoAccept, g.Version, g.Checksum)
			if f := g.Follow; f != nil {
				fmt.Fprintf(&b, " follow %s %d", f.Interface, f.VRID)
			}
			for _, a := range g.Addrs {
				if p, ok := g.Prefix(a); ok {
					fmt.Fprintf(&b, " %s", p)
				}
			}
			// A tracked interface is part of the router with whatever decides
			// where its link is read: the virtual routers are reconciled when
			// that changes, too.
			for _, t := range g.Tracks {
				l := LinkAt(c, t.Interface)
				fmt.Fprintf(&b, " track %s -%d (%s|%s|%s)", t.Interface, t.Decrement, l.Bond, l.Netdev, l.Port)
				if unit, ok := IRBUnit(t.Interface); ok {
					fmt.Fprintf(&b, " %v", IRBLinks(c, unit))
				}
			}
			b.WriteByte(';')
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		one(name, ifc.VRRP, ifc.Addrs)
		for _, vid := range SortedVIDs(ifc.VLANs) {
			one(fmt.Sprintf("%s.%s", name, vid), ifc.VLANs[vid].VRRP, ifc.VLANs[vid].Addrs)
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
		for _, vid := range SortedVIDs(ifc.VLANs) {
			one(fmt.Sprintf("%s.%s", name, vid), ifc.VLANs[vid].VRRP)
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

// LinkOf says where the link state of a configured interface is read by the
// kernel's own word: a bond (the state of its bundle), a kernel netdev by the
// interface's name (its operstate), or neither. A port whose link the
// dataplane reads itself (a dpdk device the kernel has no netdev for by that
// name, memif, vhost-user) is neither here: LinkAt has it.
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

// LinkAt is where the link state of a configured interface is read: LinkOf,
// and where that has nothing, the port itself (Link.Port) when the dataplane
// reads its link: a memif port (its peer connected), a vhost-user port (its
// guest ready), a dpdk port on a PCI device (its PMD) or on a virtual device
// over a kernel interface (an `iface=` argument: the netdev under it). A
// tunnel, a loopback and a dpdk virtual device with no interface under it
// (net_null, net_ring) have nothing to read.
func LinkAt(c *Config, name string) Link {
	bond, netdev := LinkOf(c, name)
	l := Link{Bond: bond, Netdev: netdev}
	ifc := c.Interfaces[name]
	if ifc == nil || bond != "" || netdev != "" || ifc.Tunnel != nil || ifc.Loopback != nil {
		return l
	}
	switch ifc.Driver {
	case "memif", "vhostuser":
		l.Port = name
	case "dpdk":
		if ifc.DPDK.IsPCI() || ifc.DPDK.IsVdev() && dpdkVdevOverNetdev(ifc.DPDK) {
			l.Port = name
		}
	}
	return l
}

// dpdkVdevOverNetdev reports a dpdk virtual device that names a kernel
// interface it runs over (net_af_packet, net_af_xdp, net_tap: `iface=`).
func dpdkVdevOverNetdev(d *DPDKConfig) bool {
	for _, a := range strings.Split(d.Device+","+d.DevArgs, ",") {
		if strings.HasPrefix(strings.TrimSpace(a), "iface=") {
			return true
		}
	}
	return false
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
	// The subnets the following routers bring with them, to hold against
	// every other subnet of their table once all are known.
	type broughtNet struct {
		where string // the router, for the message
		lif   LogicalIf
		table string
		pfx   netip.Prefix
	}
	var brought []broughtNet
	check := func(where, name string, unit bool, vid wire.VLAN, ifc *Interface, addrs []netip.Prefix, table, bridge string, groups map[uint8]*VRRPGroup) {
		if len(groups) == 0 {
			return
		}
		self := LogicalIf{Device: name}
		if unit {
			self.VLAN = vid
		}
		switch {
		case name == IRBDevice && !unit:
			addf("%s: vrrp belongs on an irb unit, which has the addresses", where)
			return
		case name == IRBDevice:
			// A unit of the irb: the gateway of a bridge domain, and of no
			// use to a host until a domain names it.
			bdName, bd := IRBBridge(c, vid)
			switch {
			case bd == nil:
				addf("%s: vrrp needs a bridge domain whose l3-interface is %s.%s", where, name, vid)
				return
			case bd.VXLAN != nil:
				addf("%s: vrrp is not supported on the gateway of a VXLAN bridge domain (%s)", where, bdName)
				return
			}
			if bd.MAC != nil && isVRRPMAC([6]byte(*bd.MAC)) {
				// The gateway's own MAC is how the bridge reaches the IRB
				// whatever the virtual routers' state, and a frame for an
				// address in the VRRP range is taken only by the router that
				// is Active for exactly that group: with such a MAC the
				// gateway would drop what hosts send to its own address.
				addf("%s: bridge domain %s has mac %s, which is in the range of the virtual router MACs (00:00:5e:00:01:xx and 00:00:5e:00:02:xx); give the domain another mac",
					where, bdName, bd.MAC)
			}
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
			if f := g.Follow; f != nil {
				fw := fmt.Sprintf("%s: follow %s vrrp %d", gw, f.Interface, f.VRID)
				lg, llif, _ := VRRPAt(c, f.Interface, f.VRID)
				switch {
				case f.VRID == 0:
					addf("%s: the id must be 1-255", fw)
				case lg != nil && llif == self && f.VRID == vrid:
					addf("%s: a virtual router cannot follow itself", fw)
				case lg == nil:
					addf("%s: there is no such virtual router, or its interface is deactivated", fw)
				case lg.Follow != nil:
					addf("%s: that virtual router follows another itself (%s vrrp %d); follow that one",
						fw, lg.Follow.Interface, lg.Follow.VRID)
				}
				// Everything that decides an election is the leader's: a
				// knob accepted here would be one that does nothing.
				var has []string
				for _, k := range []struct {
					set  bool
					name string
				}{
					{g.Priority != 0, "priority"}, {g.Interval != 0, "advertise-interval"},
					{g.NoPreempt || g.PreemptOn, "preempt"}, {g.Version != 0, "version"},
					{g.Checksum != "", "checksum"}, {len(g.Tracks) > 0, "track"},
				} {
					if k.set {
						has = append(has, k.name)
					}
				}
				if len(has) > 0 {
					addf("%s: a virtual router that follows another has its state from that one, which is where these belong; remove %s",
						gw, strings.Join(has, ", "))
				}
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
				// One interface is one entry however it is spelled: irb.02
				// is irb.2, and two decrements for it would both be taken.
				tkey := t.Interface
				if u, ok := IRBUnit(t.Interface); ok {
					tkey = fmt.Sprintf("%s.%d", IRBDevice, u)
				}
				tw := fmt.Sprintf("%s track %s", gw, t.Interface)
				if t.Decrement < 0 || t.Decrement >= VRRPOwnerPriority {
					addf("%s: decrement %d out of range (1-254)", tw, t.Decrement)
				}
				tlink := LinkAt(c, t.Interface)
				tunit, tirb := IRBUnit(t.Interface)
				switch {
				case tracked[tkey]:
					addf("%s: tracked twice", tw)
				case tirb && name == IRBDevice && tunit == vid:
					addf("%s: that is the interface the virtual router is on, and it follows that link already", tw)
				case tirb:
					// An irb unit is tracked through the ports of its bridge
					// domain: it is down when none of them is up.
					if _, bd := IRBBridge(c, tunit); bd == nil {
						addf("%s: no bridge domain has %s as its l3-interface, so it has no link state to follow", tw, t.Interface)
					} else if !hasLinkState(IRBLinks(c, tunit)) {
						addf("%s: no port of its bridge domain has a link state to follow (a port on a kernel network device, a bond, a dpdk, memif or vhost-user port has)", tw)
					}
				case t.Interface == name:
					addf("%s: that is the interface the virtual router is on, and it follows that link already", tw)
				case c.Interfaces[t.Interface] == nil || c.Interfaces[t.Interface].Inactive:
					addf("%s: no such interface, or it is deactivated (a port, a bond or an irb unit is tracked; a VLAN has the link of its interface)", tw)
				case memberOf[t.Interface] != "":
					addf("%s: it is a member of bond %s; track the bond", tw, memberOf[t.Interface])
				case !tlink.Readable():
					addf("%s: that interface has no link state to follow (a port on a kernel network device, a bond, a dpdk, memif or vhost-user port has; a tunnel, a loopback and a dpdk virtual device with no interface under it have not)", tw)
				}
				tracked[tkey] = true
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
				pfx, hasBits := g.Prefix(a)
				if hasBits && g.Follow == nil {
					addf("%s: address %s: a prefix length is for a virtual router that follows another (follow <interface> vrrp <id>); write the address alone, inside a subnet of the interface",
						gw, pfx)
					continue
				}
				switch {
				case !a.IsValid() || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback():
					addf("%s: %s cannot be a virtual address", gw, a)
					continue
				case hasIfAddr(addrs, a):
					own++
					ownLL = ownLL || a.IsLinkLocalUnicast()
				case hasBits && a.Is6() && a.IsLinkLocalUnicast():
					addf("%s: address %s: a link-local address takes no prefix length", gw, pfx)
				case hasBits:
					// The subnet comes and goes with the router's state. One
					// the interface is in already by an address of its own
					// stays whatever the state, and two owners of one
					// connected route is one too many.
					clash := false
					for _, q := range addrs {
						if q.Contains(a) {
							addf("%s: address %s is inside %s, a subnet the interface has by an address of its own; write it without the prefix length",
								gw, pfx, q.Masked())
							clash = true
						} else if q.Masked().Overlaps(pfx.Masked()) {
							addf("%s: address %s: its subnet overlaps %s, a subnet of the interface", gw, pfx, q.Masked())
							clash = true
						}
					}
					switch {
					case clash:
					case pfx.Bits() == 0:
						addf("%s: address %s: a subnet needs a prefix length of at least 1", gw, pfx)
					case !vrrpOnLink([]netip.Prefix{pfx}, a):
						addf("%s: address %s is the network or the broadcast address of its subnet", gw, pfx)
					default:
						brought = append(brought, broughtNet{gw, self, table, pfx.Masked()})
					}
				case a.Is6() && a.IsLinkLocalUnicast():
					// on-link by definition
				case !vrrpOnLink(addrs, a):
					if g.Follow != nil {
						addf("%s: address %s is not inside a subnet configured on the interface; give it a prefix length (%s/<length>) and it brings its subnet while the router is Active",
							gw, a, a)
					} else {
						addf("%s: address %s is not inside a subnet configured on the interface", gw, a)
					}
				}
			}
			switch {
			case g.Follow != nil:
				if own > 0 {
					addf("%s: its addresses are the interface's own, which makes this router the address owner, and the owner follows nobody; remove `follow`, or the addresses from the interface", gw)
				}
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
		check("interface "+name, name, false, 0, ifc, ifc.Addrs, tableOrMain(ifc.Table), ifc.Bridge, ifc.VRRP)
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			kw := "vlan"
			if name == IRBDevice {
				kw = "unit"
			}
			check(fmt.Sprintf("interface %s %s %s", name, kw, vid), name, true, vid, ifc, sub.Addrs, tableOrMain(sub.Table), sub.Bridge, sub.VRRP)
		}
	}
	// A subnet a following router brings is on its interface only while the
	// router is Active. The same subnet, or one that overlaps it, on another
	// interface of the table would have the route change hands with the
	// state.
	if len(brought) > 0 {
		type ifNet struct {
			lif   LogicalIf
			table string
			pfx   netip.Prefix
		}
		var nets []ifNet
		for _, name := range sortedKeys(c.Interfaces) {
			ifc := c.Interfaces[name]
			for _, p := range ifc.Addrs {
				nets = append(nets, ifNet{LogicalIf{Device: name}, tableOrMain(ifc.Table), p.Masked()})
			}
			for _, vid := range SortedVIDs(ifc.VLANs) {
				for _, p := range ifc.VLANs[vid].Addrs {
					nets = append(nets, ifNet{LogicalIf{Device: name, VLAN: vid}, tableOrMain(ifc.VLANs[vid].Table), p.Masked()})
				}
			}
		}
		for i, b := range brought {
			for _, n := range nets {
				if n.lif != b.lif && n.table == b.table && n.pfx.Overlaps(b.pfx) {
					addf("%s: the subnet %s it brings overlaps %s on %s", b.where, b.pfx, n.pfx, lifName(n.lif.Device, n.lif.VLAN))
				}
			}
			for _, o := range brought[:i] {
				if o.lif != b.lif && o.table == b.table && o.pfx.Overlaps(b.pfx) {
					addf("%s: the subnet %s it brings overlaps %s, which %s brings", b.where, b.pfx, o.pfx, o.where)
				}
			}
		}
	}
	if n := gatewayMACs(c); n > MaxGatewayMACs {
		addf("the bridge domains have %d gateway MACs (one for each l3-interface, and one for each virtual router on an irb unit and address family); the MAC table keeps room for %d",
			n, MaxGatewayMACs)
	}
}

// MaxGatewayMACs is how many MACs of its own the router can have across all
// bridge domains: the room the MAC table keeps for them, which no learned or
// EVPN entry can take (the dataplane's own-entry reserve; a test in the
// runner holds the two equal). A configuration within it cannot find the
// table full when a virtual router takes over.
const MaxGatewayMACs = 4096

// gatewayMACs counts the MACs the bridge domains hold for the router itself:
// each gateway's own, and each virtual router's on a gateway, which is in the
// table while this router is its Active Router.
func gatewayMACs(c *Config) int {
	n := 0
	irb := c.Interfaces[IRBDevice]
	for _, name := range sortedKeys(c.Bridges) {
		bd := c.Bridges[name]
		if bd == nil || bd.L3Interface == "" {
			continue
		}
		n++
		unit, ok := IRBUnit(bd.L3Interface)
		if !ok || irb == nil || irb.VLANs[unit] == nil {
			continue
		}
		for _, g := range irb.VLANs[unit].VRRP {
			if len(g.Family(false)) > 0 {
				n++
			}
			if len(g.Family(true)) > 0 {
				n++
			}
		}
	}
	return n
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

// IRBBridge finds the bridge domain an irb unit is the gateway of: the one
// place that answers which domain is behind irb.N.
func IRBBridge(c *Config, unit wire.VLAN) (string, *BridgeDomain) {
	for _, n := range sortedKeys(c.Bridges) {
		bd := c.Bridges[n]
		if bd == nil {
			continue
		}
		// By number, as the runner binds it: "irb.01" is unit 1.
		if u, ok := IRBUnit(bd.L3Interface); ok && u == unit {
			return n, bd
		}
	}
	return "", nil
}

// Link is where one link state is read (LinkAt): a bond or a kernel netdev
// (LinkOf), or a port whose link the dataplane reads itself (Port: dpdk,
// memif, vhost-user). None of them: the port has no link state that can be
// read.
type Link struct{ Bond, Netdev, Port string }

// Readable reports a link whose state can be read.
func (l Link) Readable() bool { return l != Link{} }

// IRBLinks is where the link state of an irb unit is read. An IRB has no link
// of its own: it is up while a port of its bridge domain is, and this lists
// those ports, one entry for each that has an interface or a VLAN in the
// domain, by name.
func IRBLinks(c *Config, unit wire.VLAN) []Link {
	bridge, _ := IRBBridge(c, unit)
	if bridge == "" {
		return nil
	}
	var out []Link
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc.Inactive {
			continue
		}
		in := ifc.Bridge == bridge
		for vid, sub := range ifc.VLANs {
			in = in || (!ifc.UnitInactive(vid) && sub.Bridge == bridge)
		}
		if in {
			out = append(out, LinkAt(c, name))
		}
	}
	return out
}

func hasLinkState(links []Link) bool {
	for _, l := range links {
		if l.Readable() {
			return true
		}
	}
	return false
}

// isVRRPMAC reports an address in the range of the virtual router MACs.
func isVRRPMAC(m [6]byte) bool {
	return m[0] == 0x00 && m[1] == 0x00 && m[2] == 0x5e && m[3] == 0x00 && (m[4] == 1 || m[4] == 2)
}

// VRRPMAC is the MAC of a virtual router (RFC 9568 7.3): 00-00-5E-00-01-VRID
// for IPv4 and 00-00-5E-00-02-VRID for IPv6.
func VRRPMAC(v6 bool, vrid uint8) [6]byte {
	fam := byte(1)
	if v6 {
		fam = 2
	}
	return [6]byte{0x00, 0x00, 0x5e, 0x00, fam, vrid}
}
