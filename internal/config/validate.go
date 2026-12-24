package config

// Validation — the zero-side-effect "commit check" stage. Two layers:
// schema (types/ranges, mostly enforced by the parser already) and
// references (routes resolve to connected subnets, tables exist, driver
// capabilities). Everything the reconciler will need to resolve later is
// proven resolvable here, so apply-stage surprises are rare by design.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/atoonk/teraplane/internal/geoip"
)

// afpacketmmap is accepted as a DEPRECATED alias: the mmap ring is now what
// driver afpacket uses (and measured faster than the old separate backend, whose
// TPACKET_V2 TX ring lost to sendmmsg), so there is one AF_PACKET choice.
// mlx5 is accepted here whether or not the binary carries the backend: the
// config layer must not depend on build tags, or the same file would validate
// on one machine and not on another. A binary without it refuses the driver at
// Start, where the error can say which build produces one (mlx5_absent.go).
// MaxStackedUnits is how many double-tagged units one configuration may hold:
// as many as the VLANs of one port, and the interface ids that name them are
// 16 bits that are never reused.
const MaxStackedUnits = 4096

// readsSecondTag reports whether the driver's frames reach the dataplane with
// both tags in place: afpacket does (the kernel's stripped tag is put back
// with its own ethertype), and afxdp does once the NIC's tag offloads are off,
// which it does itself when it opens a port that carries a pair. The empty
// driver is afpacket.
func readsSecondTag(driver string) bool {
	return driver == "" || driver == "afpacket" || driver == "afpacketmmap" || driver == "afxdp"
}

var validDrivers = map[string]bool{"afpacket": true, "afpacketmmap": true, "afxdp": true, "memif": true, "vhostuser": true, "mlx5": true, "dpdk": true}

// mlx5MaxQueues mirrors internal/runner's constant of the same name, which is
// itself arithmetic on packetio's unexported limits: at most 64 send queues,
// four rings per forwarder queue. The config layer must not import the driver,
// so the number is duplicated here and pinned by a test, the same arrangement
// vhostMaxQueuePairs has.
const mlx5MaxQueues = 16

// dpdkMaxQueues caps a dpdk interface. The runner refuses at Open anything
// above the device's own ceiling (Capabilities().MaxQueues); this is the cap
// on what a config may ask for before any device is open. packetio
// allows 64 per device, but every queue costs frame memory that the backend
// pins in hugepages (dpdk/shares.go there): at least twice its depth in frames,
// and a receive queue gets more when it feeds several transmit queues. At depth
// 1024 with 4 KB frames a port with 32 receive and 32 transmit queues takes
// 528 MB, and one with 1 and 32 takes 639 MB. The rigs carry 2 GB of hugepages;
// 64 would about double that for no forwarder that exists.
const dpdkMaxQueues = 32

// ifnameRe is the shape of a Linux interface name: up to 15 bytes, no
// slash, space or comma. What a `dpdk { device ...; }` may name when it is
// neither a PCI address nor a virtual device.
var ifnameRe = regexp.MustCompile(`^[^\s/,]{1,15}$`)

// vhostMaxQueuePairs mirrors vhostuser.maxQueuePairs; the config layer must not
// import the driver, so the cap is duplicated here (kept in sync by test).
const vhostMaxQueuePairs = 16

// maxQueues bounds the worker count, and mirrors the 64-shard cap in
// tundev.clampShards and runner.clampShards (the config layer must not import
// either, so it is duplicated here and kept in sync by test).
//
// This is a SAFETY bound, not a tuning preference. One worker runs per queue,
// but the tunnel structures that workers index are capped at 64 shards, so
// beyond that the two disagree and workers 64+ alias structures belonging to
// other workers: the inline-decrypt scratch buffers collide (two workers
// decrypt into one buffer, so the bytes authorized are not the bytes
// forwarded), and a worker with no shard of its own runs another worker's
// direct-drain hook. Both are silent memory corruption, so the config is
// refused rather than clamped.
const maxQueues = 64

// mqBridgePairOK reports whether the config is the multiqueue TWO-PORT BRIDGE
// shape (docs/DESIGN-VHOST-USER.md §12): exactly two physical interfaces, both
// vhost-user, both with the SAME queues > 1, both members of the same bridge
// domain. Worker k then owns queue pair k of both interfaces — the only
// multi-interface multiqueue topology that keeps every vring single-reader/
// single-writer without cross-worker handoff.
func mqBridgePairOK(c *Config) bool {
	var ifs []*Interface
	for _, name := range sortedKeys(c.Interfaces) {
		if name == IRBDevice {
			continue
		}
		ifs = append(ifs, c.Interfaces[name])
	}
	if len(ifs) != 2 {
		return false
	}
	a, b := ifs[0], ifs[1]
	return a.Driver == "vhostuser" && b.Driver == "vhostuser" &&
		a.Queues > 1 && a.Queues == b.Queues &&
		a.Bridge != "" && a.Bridge == b.Bridge
}

// MaxMTU is the largest configurable interface MTU: 9216, which covers the
// 9000 most switches mean by "jumbo", EC2's 9001 and the 9216 the switch
// vendors accept. A packet has to fit one dataplane buffer -- the graph
// chains only GSO super-frames -- so the buffer stride is chosen from the
// largest MTU in the config when teraplane starts (PoolBufSize: 2048, 4096 or
// 9344 bytes = Headroom(64) + 802.1Q(18) + 9216 rounded to a cache line).
// A live commit cannot grow past the running tier; the engine refuses it and
// says a restart is what it takes. Each port's backend records its own
// ceiling at open (an AF_XDP chunk, a DPDK mbuf, a memif buffer) and refuses
// an MTU it cannot carry. A cross-check test in internal/runner keeps this
// constant honest against the real pool geometry.
const MaxMTU = 9216

// MaxTunnelMTU is the largest configurable MTU for a WireGuard or tailscale
// interface.
//
// The WireGuard transport (wgconn, tundev) carries datagrams in fixed
// 2048-byte arrays, and a tunnel has to fit its own encapsulation into one on
// the way out: Ethernet(14) + IPv6(40, the worse of the two underlays) +
// UDP(8) + the WireGuard transport header(16) + the plaintext padded up to a
// 16-byte boundary + the Poly1305 tag(16). Against the 1984 usable bytes
// that leaves 1890, rounded down to a multiple of 16 so the padding cannot
// push it back over. The tunnel ceiling therefore does not follow MaxMTU:
// a jumbo underlay carries jumbo frames, but the tunnel itself stays here
// until the transport's arrays are sized from the pool tier.
//
// Configuring above it was accepted and then did not work: at mtu 1966 the
// datagram is 2040 bytes over IPv4 and 2060 over IPv6, past the transmit
// ceiling, so every full-size packet is punted or dropped instead of sent. The
// default (1420) is far below this and is what interoperates with a kernel peer.
const MaxTunnelMTU = 1888

// MinMTU6 is the IPv6 minimum link MTU (RFC 8200 §5): an interface carrying
// IPv6 addresses may not be configured below it.
const MinMTU6 = 1280

// hasV6Addr reports whether any of the prefixes is IPv6.
func hasV6Addr(addrs []netip.Prefix) bool {
	for _, a := range addrs {
		if !a.Addr().Is4() {
			return true
		}
	}
	return false
}

// IRBDevice is the reserved interface name for BVI/IRB gateways: a virtual
// interface with no driver whose units (irb.<n>) are L3 interfaces bound to
// bridge domains (docs/DESIGN-IRB.md).
const IRBDevice = "irb"

// vlanParentMTU is the MTU a VLAN's own may not exceed: its parent's, which is
// the 1500 default when the parent has none written. Comparing only against a
// written value let `vlan 10 { mtu 9000; }` load on a parent left at the
// default, and refused the same VLAN once the parent said `mtu 1500;`.
//
// The irb device is the exception. It is a container for gateway units and
// carries no frames of its own, so a unit's MTU is checked against it only
// when it has one written (0: no bound).
func vlanParentMTU(name string, ifc *Interface) int {
	if ifc.MTU != 0 {
		return ifc.MTU
	}
	if name == IRBDevice {
		return 0
	}
	return 1500
}

func sortedServiceVLANs(m map[uint16]*ServiceVLAN) []uint16 {
	ks := make([]uint16, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	return ks
}

// IRBUnit parses an "irb.<n>" l3-interface reference into its unit number.
func IRBUnit(ref string) (wire.VLAN, bool) {
	if !strings.HasPrefix(ref, IRBDevice+".") {
		return 0, false
	}
	n, err := strconv.Atoi(ref[len(IRBDevice)+1:])
	if err != nil || n < 0 || n > 0xffff {
		return 0, false
	}
	return wire.VLAN(n), true
}

// ValidationError carries all problems found, not just the first — an
// operator fixing a config wants the full list.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	if len(e.Problems) == 1 {
		return e.Problems[0]
	}
	return fmt.Sprintf("%d problems, first: %s", len(e.Problems), e.Problems[0])
}

// Validate checks the whole config. nil = valid.
// Validate refuses a configuration that cannot be applied. Use it for every
// change an operator or the API asks for.
//
// Boot is different: see ValidateBoot.
func Validate(c *Config) error {
	probs, bootTolerable := validate(c)
	probs = append(probs, bootTolerable...)
	if len(probs) > 0 {
		sort.Strings(probs)
		return &ValidationError{Problems: probs}
	}
	return nil
}

// ValidateBoot is Validate for the STARTUP path, where refusing the whole
// configuration is worse than the problem it refuses.
//
// A daemon that exits on a bad config is restarted by its unit two seconds
// later and exits again, so every interface, route and session on the box goes
// down for the life of the crash loop. That is the right trade for a config
// that cannot be applied at all, and the wrong one for a config where a single
// peer is unusable: dropping one already-dead WireGuard peer does not justify
// taking the router with it, and an operator upgrading into a new rule did
// nothing at boot to deserve it.
//
// So problems whose blast radius is one object come back as warnings here and
// the daemon starts. The object stays exactly as broken as it was before the
// rule existed -- it is NOT silently repaired, because the daemon persists the
// active config back to the operator's file on the next commit, and deleting
// their peer for them would be worse than leaving it dead. The next commit
// goes through Validate and refuses it, with the operator watching.
func ValidateBoot(c *Config) (warnings []string, err error) {
	probs, bootTolerable := validate(c)
	if len(probs) > 0 {
		sort.Strings(probs)
		return nil, &ValidationError{Problems: probs}
	}
	sort.Strings(bootTolerable)
	return bootTolerable, nil
}

// validate collects problems in two buckets: those that must refuse the whole
// configuration (addf), and those that only disable the object they name
// (addBoot), which boot tolerates.
func validate(c *Config) (probs, bootTolerable []string) {
	addf := func(format string, args ...any) { probs = append(probs, fmt.Sprintf(format, args...)) }
	addBoot := func(format string, args ...any) {
		bootTolerable = append(bootTolerable, fmt.Sprintf(format, args...))
	}

	if len(c.Interfaces) == 0 {
		addf("no interfaces configured")
	}

	if m := c.System.Metrics; m != nil {
		if m.Port < 1 || m.Port > 65535 {
			addf("system metrics: a port (1-65535) is required")
		}
		if m.Listen != "" {
			if _, err := netip.ParseAddr(m.Listen); err != nil {
				addf("system metrics: listen %q is not a valid IP address", m.Listen)
			}
		}
	}
	validateWeb(c, addf)
	validateVRRP(c, addf)
	validateDHCP(c, addf)
	validateBFD(c, addf)
	validateTCPMSS(c, addf)

	// interfaces
	driver := ""
	multiQueue := 0
	mixedDrivers := false
	var dpdkPCI []string                // dpdk interfaces addressed by PCI: DMA, so hugepages
	bondMemberOf := map[string]string{} // member name -> the bond that already claims it
	// checkAddrsAndVLANs holds the rules for an interface's addresses and its
	// 802.1Q subinterfaces. They are the same for a port and for a bond, and
	// they live here so that both reach them: a bond leaves the loop below
	// before the physical-port checks, and used to leave before these too, so
	// `bond0 { vlan 5 { table nope; } }` loaded.
	stacked := 0 // double-tagged units, over the whole config
	// readsTwoTags holds a service-vlan, or a pair that has none, to the drivers
	// that read the second tag.
	readsTwoTags := func(where, name string, ifc *Interface) {
		if name == IRBDevice {
			addf("%s: an irb unit has no tags, so it has no second one", where)
		} else if ifc.Bond != nil {
			for _, m := range ifc.Bond.Members {
				if mi := c.Interfaces[m]; mi != nil && !readsSecondTag(mi.Driver) {
					addf("%s: a service-vlan needs driver afpacket or afxdp (or a bond of such members), but member %s is %s", where, m, mi.Driver)
				}
			}
		} else if !readsSecondTag(ifc.Driver) {
			addf("%s: a service-vlan needs driver afpacket or afxdp (or a bond of such members), not %s", where, ifc.Driver)
		}
	}
	// checkStacked holds what only a unit behind two tags is refused: it is
	// routed on a port that reads the second tag, and no other path does yet.
	// The driver is the container's to be held to (checkAddrsAndVLANs), unless
	// a pair has no container, as one built outside the parser can.
	checkStacked := func(name string, ifc *Interface, vid wire.VLAN, sub *Subinterface) {
		where := unitWhere(name, vid)
		if ifc.ServiceVLANs[vid.Outer()] == nil {
			readsTwoTags(where, name, ifc)
		}
		if sub.Bridge != "" {
			addf("%s: bridge-domain is not supported on a double-tagged unit yet", where)
		}
		if sub.LinuxCP != nil {
			addf("%s: linux-cp is not supported on a double-tagged unit yet", where)
		}
		// an interface named wan0.100 makes wan0.100.20 read as its vlan 20 too,
		// whether or not it has one
		if c.Interfaces[fmt.Sprintf("%s.%d", name, vid.Outer())] != nil {
			addf("%s: the name %s.%s would also name vlan %d of interface %s.%d", where, name, vid, vid.Inner(), name, vid.Outer())
		}
		if c.Interfaces[name+"."+vid.String()] != nil {
			addf("%s: the name %s.%s is also an interface", where, name, vid)
		}
	}
	checkAddrsAndVLANs := func(name string, ifc *Interface) {
		for _, sid := range sortedServiceVLANs(ifc.ServiceVLANs) {
			readsTwoTags(fmt.Sprintf("interface %s service-vlan %d", name, sid), name, ifc)
		}
		// One address once per port -- except a link-local, which is per
		// link: fe80::1/64 as the gateway on every VLAN of a trunk is the
		// convention, the same way every unit already shares the derived one.
		seen := map[netip.Prefix]bool{}
		dupAddrs := func(where string, addrs []netip.Prefix) {
			onLink := map[netip.Prefix]bool{}
			for _, a := range addrs {
				m := seen
				if a.Addr().Is6() && a.Addr().IsLinkLocalUnicast() {
					m = onLink
				}
				if m[a] {
					addf("%s: duplicate address %s", where, a)
				}
				m[a] = true
			}
		}
		dupAddrs("interface "+name, ifc.Addrs)
		// A service-vlan whose outer tag is 802.1Q takes the frames of the vlan of
		// the same number: one of them would never see a frame. 802.1ad has no
		// such overlap (0x88a8 against 0x8100).
		for _, sid := range sortedServiceVLANs(ifc.ServiceVLANs) {
			if sv := ifc.ServiceVLANs[sid]; sv.Protocol == ProtocolDot1Q && !sv.Inactive && !ifc.Inactive {
				if v := ifc.VLANs[wire.VLAN(sid)]; v != nil && !v.Inactive {
					addf("interface %s: vlan %d and service-vlan %d (protocol 802.1q) both take frames tagged 802.1Q %d", name, sid, sid, sid)
				}
			}
		}
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			if vid.IsStacked() {
				stacked++
				checkStacked(name, ifc, vid, sub)
			}
			pm := vlanParentMTU(name, ifc)
			if m := sub.MTU; m != 0 && (m < 68 || m > MaxMTU) {
				addf("%s: mtu %d out of range (68-%d)", unitWhere(name, vid), m, MaxMTU)
			} else if m != 0 && pm != 0 && m > pm {
				addf("%s: mtu %d exceeds the parent's mtu %d", unitWhere(name, vid), m, pm)
			}
			// effective MTU: a subinterface inherits the parent's when unset
			if eff := ifc.UnitMTU(vid); eff != 0 {
				if eff < MinMTU6 && hasV6Addr(sub.Addrs) {
					addf("%s: effective mtu %d below the IPv6 minimum %d but the subinterface has IPv6 addresses", unitWhere(name, vid), eff, MinMTU6)
				}
			}
			if t := sub.Table; t != "" && c.Routing.Tables[t] == nil {
				addf("%s: table %q does not exist", unitWhere(name, vid), t)
			}
			if bd := sub.Bridge; bd != "" {
				if c.Bridges[bd] == nil {
					addf("%s: bridge-domain %q does not exist", unitWhere(name, vid), bd)
				}
				if len(sub.Addrs) > 0 {
					addf("%s: bridge-domain and addresses are mutually exclusive", unitWhere(name, vid))
				}
			}
			dupAddrs(unitWhere(name, vid), sub.Addrs)
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		// Virtual interfaces (loopback, bond, tunnel) share the physical MTU
		// range: they hand their frames to the same buffer pool, and the pool
		// tier (PoolBufSize) is sized from the largest MTU anywhere in the
		// config, so an unbounded value here would size the pool from it.
		if ifc.Loopback != nil || ifc.Bond != nil || ifc.Tunnel != nil {
			if m := ifc.MTU; m != 0 && (m < 68 || m > MaxMTU) {
				addf("interface %s: mtu %d out of range (68-%d)", name, m, MaxMTU)
			}
			if m := ifc.MTU; m != 0 && m < MinMTU6 && hasV6Addr(ifc.Addrs) {
				addf("interface %s: mtu %d below the IPv6 minimum %d but the interface has IPv6 addresses", name, m, MinMTU6)
			}
		}
		// Loopback interfaces are virtual (no driver/port): paired with a peer
		// that must be another loopback pointing back (docs/DESIGN-LOOPBACK.md).
		if ifc.Loopback != nil {
			peer := c.Interfaces[ifc.Loopback.Peer]
			switch {
			case ifc.Loopback.Peer == name:
				addf("interface %s: loopback cannot peer with itself", name)
			case peer == nil || peer.Loopback == nil:
				addf("interface %s: loopback peer %q is not a loopback interface", name, ifc.Loopback.Peer)
			case peer.Loopback.Peer != name:
				addf("interface %s: loopback peer %q must peer back with %s", name, ifc.Loopback.Peer, name)
			}
			if ifc.Driver != "" || ifc.Bridge != "" || len(ifc.VLANs) > 0 || len(ifc.ServiceVLANs) > 0 {
				addf("interface %s: a loopback interface takes no driver, bridge, or subinterfaces", name)
			}
			continue
		}
		// Bond (link-bundle) interfaces are virtual (no driver/port): a set of
		// physical Members load-balanced by 5-tuple hash (docs/DESIGN-BOND.md).
		if ifc.Bond != nil {
			if ifc.Driver != "" {
				addf("interface %s: a bond interface takes no driver", name)
			}
			if ifc.Bridge != "" { // L2 bond: a bridge member, pure switching (no L3 of its own)
				if c.Bridges[ifc.Bridge] == nil {
					addf("interface %s: bridge-domain %q does not exist", name, ifc.Bridge)
				}
				if len(ifc.Addrs) > 0 {
					addf("interface %s: a bridged bond takes no address (it is an L2 member)", name)
				}
				if len(ifc.VLANs) > 0 || len(ifc.ServiceVLANs) > 0 {
					addf("interface %s: a bridged bond takes no subinterfaces", name)
				}
			}
			// Routed 802.1Q subinterfaces (bond0.<vid>) are supported; a bridged
			// bond subinterface is not yet (its egress would not member-select).
			for vid, sub := range ifc.VLANs {
				if sub.Bridge != "" {
					addf("interface %s: bond subinterface .%s cannot join a bridge domain yet (routed subinterfaces only)", name, vid)
				}
			}
			if len(ifc.Bond.Members) == 0 {
				addf("interface %s: a bond requires at least one member", name)
			}
			if ifc.Bond.MinLinks > len(ifc.Bond.Members) {
				addf("interface %s: min-links %d exceeds the %d members", name, ifc.Bond.MinLinks, len(ifc.Bond.Members))
			}
			switch ifc.Bond.LACP {
			case "", LACPActive, LACPPassive:
			default:
				addf("interface %s: lacp %q: expected active or passive", name, ifc.Bond.LACP)
			}
			switch ifc.Bond.LACPRate {
			case "", LACPFast, LACPSlow:
			default:
				addf("interface %s: lacp-rate %q: expected fast or slow", name, ifc.Bond.LACPRate)
			}
			// 0 is "not set" (the parser accepts 1-65535 only).
			if p := ifc.Bond.LACPSystemPriority; p < 0 || p > 65535 {
				addf("interface %s: lacp-system-priority %d: expected 1-65535, or unset for 32768", name, p)
			}
			if ifc.Bond.LACP == "" && (ifc.Bond.LACPRate != "" || ifc.Bond.LACPSystemPriority != 0) {
				addf("interface %s: lacp-rate and lacp-system-priority need `lacp active` or `lacp passive`", name)
			}
			seen := map[string]bool{}
			for _, m := range ifc.Bond.Members {
				switch {
				case m == name:
					addf("interface %s: a bond cannot include itself", name)
					continue
				case seen[m]:
					addf("interface %s: duplicate bond member %q", name, m)
					continue
				}
				seen[m] = true
				if other, dup := bondMemberOf[m]; dup {
					addf("interface %s: member %q already belongs to bond %s", name, m, other)
				} else {
					bondMemberOf[m] = name
				}
				mi := c.Interfaces[m]
				// A member is pure transport: a kernel-netdev port plus driver
				// tuning (queues/cores/zerocopy/generic). The bond owns every L3
				// and identity attribute, so a member must carry none of its own.
				switch {
				case mi == nil:
					addf("interface %s: bond member %q does not exist", name, m)
				case mi.Bond != nil || mi.Loopback != nil || mi.Tunnel != nil || m == IRBDevice:
					addf("interface %s: bond member %q must be a physical interface", name, m)
				case mi.Driver == "memif" || mi.Driver == "vhostuser":
					addf("interface %s: bond member %q must be a kernel-netdev port (afpacket/afxdp), not %s", name, m, mi.Driver)
				case mi.Driver == "dpdk" && mi.DPDK.IsPCI():
					// A bond's members are ports on a kernel netdev: the
					// bond's member I/O (its LACPDUs, the steering of
					// frames to and from a member) is built on that. A
					// vfio-bound port has none, and is refused as a member
					// until bonding over such a port is built.
					addf("interface %s: bond member %q is a dpdk port with no kernel netdev (dpdk device %s): bond member I/O on a port without a kernel netdev is not supported; bond members need a netdev",
						name, m, mi.DPDK.Device)
				case mi.Inactive:
					addf("interface %s: bond member %q must not be deactivated (remove it from the bond instead)", name, m)
				default:
					if len(mi.Addrs) > 0 || mi.Mac != "" || mi.MTU != 0 || mi.TCPMSS != 0 || mi.Bridge != "" || mi.NAT != "" ||
						len(mi.IngressACL) > 0 || len(mi.EgressACL) > 0 || mi.Table != "" || len(mi.VLANs) > 0 || len(mi.ServiceVLANs) > 0 {
						addf("interface %s: bond member %q must not carry its own address, mac, mtu, tcp-mss, table, bridge, nat, acl, or subinterfaces (the bond owns all L3 config)", name, m)
					}
					if mi.LinkFollowDisable {
						addf("interface %s: bond member %q: link-follow disable goes on the bond, whose routes are the ones that follow a link", name, m)
					}
				}
			}
			checkAddrsAndVLANs(name, ifc)
			continue // skip the physical-interface checks below
		}
		// GRE tunnel interfaces are virtual (no driver/port): a source (which must
		// be a local address) and a destination (docs/DESIGN-GRE.md).
		if ifc.Tunnel != nil {
			tn := ifc.Tunnel
			// GRE underlay may be IPv4 or IPv6, but both endpoints must be the same
			// family (the outer header is one or the other).
			if !tn.Source.IsValid() || !tn.Destination.IsValid() || tn.Source.Is4() != tn.Destination.Is4() {
				addf("interface %s: tunnel source and destination must both be IPv4 or both be IPv6", name)
			} else {
				if tn.Source == tn.Destination {
					addf("interface %s: tunnel source and destination are the same", name)
				}
				if !hasLocalAddr(c, tn.Source) {
					addf("interface %s: tunnel source %s is not a configured interface address", name, tn.Source)
				}
			}
			if ifc.Driver != "" || ifc.Bridge != "" || len(ifc.VLANs) > 0 || len(ifc.ServiceVLANs) > 0 {
				addf("interface %s: a tunnel interface takes no driver, bridge, or subinterfaces", name)
			}
			// A GRE tunnel is unnumbered: nothing answers on an address given
			// to it and no connected route is made, so a route whose next hop
			// is in that subnet resolves nowhere and drops every packet. An
			// accepted, inert statement is worse than a refused one.
			if len(ifc.Addrs) > 0 {
				addf("interface %s: a GRE tunnel interface is unnumbered and takes no address (remove `address %s`; route prefixes into it with `route <prefix> { tunnel %s; }`)", name, ifc.Addrs[0], name)
			}
			continue // skip the physical-interface checks below
		}
		// A tailscale interface is virtual: WireGuard is terminated in the
		// dataplane and there is no kernel netdev, so it takes no port, queues,
		// or MAC (docs/DESIGN-TAILSCALE.md). It is deliberately EXEMPT from the
		// one-driver rule below: a subnet router needs a physical LAN interface
		// AND this device in the same daemon.
		if ifc.Driver == "tailscale" || ifc.Tailscale != nil {
			if ifc.Driver != "tailscale" {
				addf("interface %s: tailscale { } block requires driver tailscale", name)
			}
			ts := ifc.Tailscale
			if ts == nil {
				addf("interface %s: driver tailscale requires a tailscale { } block", name)
				continue
			}
			// The tailnet address is assigned by the control plane, so it must
			// not be configured here (see `show tailscale` for the learned one).
			if len(ifc.Addrs) > 0 {
				addf("interface %s: a tailscale interface takes no address (the tailnet assigns it; see show tailscale)", name)
			}
			if ifc.Bridge != "" || len(ifc.VLANs) > 0 || len(ifc.ServiceVLANs) > 0 || ifc.Mac != "" || ifc.Queues > 1 {
				addf("interface %s: a tailscale interface takes no bridge, subinterfaces, mac, or queues", name)
			}
			if ts.Ephemeral && ts.StateDir != "" {
				addf("interface %s: tailscale ephemeral keeps state in memory, so state-dir must not be set", name)
			}
			if ts.Ephemeral && ts.AuthKeyFile == "" {
				// No persisted identity means the node must re-register on every
				// start, which needs a key; without one it can never come up.
				addf("interface %s: tailscale ephemeral requires auth-key-file (no persisted identity to resume)", name)
			}
			if ts.Transport == "dataplane" {
				// The dataplane transport binds a fixed port on a router
				// address: peers cache the endpoint, and the claim is per port.
				if ts.Port == 0 {
					addf("interface %s: tailscale transport dataplane requires a fixed port", name)
				}
				if !ts.TransportAddress.IsValid() {
					addf("interface %s: tailscale transport dataplane requires transport-address (the address peers reach this node on)", name)
				}
			} else {
				if ts.TransportAddress6.IsValid() {
					addf("interface %s: transport-address6 only applies to transport dataplane", name)
				}
				if ts.NoTransportChecksum {
					addf("interface %s: no-transport-checksum only applies to transport dataplane (the kernel transport always checksums)", name)
				}
			}
			if ts.LoginServer != "" && !strings.HasPrefix(ts.LoginServer, "http://") &&
				!strings.HasPrefix(ts.LoginServer, "https://") {
				addf("interface %s: tailscale login-server %q must be an http(s) URL", name, ts.LoginServer)
			}
			for _, p := range ts.AdvertiseRoutes {
				if !p.IsValid() {
					addf("interface %s: invalid advertise-routes prefix %s", name, p)
				}
			}
			if m := ifc.MTU; m != 0 && (m < 68 || m > MaxMTU) {
				addf("interface %s: mtu %d out of range (68-%d)", name, m, MaxMTU)
			} else if m > MaxTunnelMTU {
				// Tailscale rides the same WireGuard transport, with the
				// same fixed datagram arrays behind it.
				addf("interface %s: mtu %d is too large for a tailscale interface (max %d)", name, m, MaxTunnelMTU)
			}
			continue // skip the physical-interface checks below
		}
		// A wireguard interface is virtual: WireGuard is terminated in the
		// dataplane and there is no kernel netdev, so it takes no port, queues,
		// or MAC. Like tailscale it is EXEMPT from the one-driver rule below: a
		// router needs a physical LAN interface AND this device in one daemon.
		// Unlike tailscale its address IS configured (a normal routed
		// interface), and there is no control plane: keys and peers live here.
		if ifc.Driver == "wireguard" || ifc.Wireguard != nil {
			if ifc.Driver != "wireguard" {
				addf("interface %s: wireguard { } block requires driver wireguard", name)
			}
			wg := ifc.Wireguard
			if wg == nil {
				addf("interface %s: driver wireguard requires a wireguard { } block", name)
				continue
			}
			switch {
			case wg.PrivateKey == "" && wg.PrivateKeyFile == "":
				addf("interface %s: wireguard requires private-key or private-key-file", name)
			case wg.PrivateKey != "" && wg.PrivateKeyFile != "":
				addf("interface %s: private-key and private-key-file are mutually exclusive", name)
			case wg.PrivateKey != "" && !validWGKey(wg.PrivateKey):
				addf("interface %s: wireguard private-key is not a valid key (base64 of 32 bytes)", name)
			}
			if wg.ListenPort == 0 {
				addf("interface %s: wireguard requires a listen-port (peers cache the endpoint, so it must be stable)", name)
			}
			if !wg.ListenAddress.IsValid() && !wg.ListenAddress6.IsValid() {
				addf("interface %s: wireguard requires listen-address and/or listen-address6 (the router address peers reach this node on)", name)
			}
			if wg.ListenAddress.IsValid() && !hasLocalAddr(c, wg.ListenAddress) {
				addf("interface %s: wireguard listen-address %s is not a configured interface address", name, wg.ListenAddress)
			}
			if wg.ListenAddress6.IsValid() && !hasLocalAddr(c, wg.ListenAddress6) {
				addf("interface %s: wireguard listen-address6 %s is not a configured interface address", name, wg.ListenAddress6)
			}
			if ifc.Bridge != "" || len(ifc.VLANs) > 0 || len(ifc.ServiceVLANs) > 0 || ifc.Mac != "" || ifc.Queues > 1 {
				addf("interface %s: a wireguard interface takes no bridge, subinterfaces, mac, or queues", name)
			}
			seenPub := map[string]string{}       // public key -> peer that owns it
			seenIPs := map[netip.Prefix]string{} // allowed-ips prefix -> peer
			for _, pname := range sortedKeys(wg.Peers) {
				p := wg.Peers[pname]
				switch {
				case p.PublicKey == "":
					addf("interface %s peer %s: public-key is required", name, pname)
				case !validWGKey(p.PublicKey):
					addf("interface %s peer %s: public-key is not a valid key (base64 of 32 bytes)", name, pname)
				default:
					if other, dup := seenPub[p.PublicKey]; dup {
						addf("interface %s peer %s: public-key already used by peer %s", name, pname, other)
					} else {
						seenPub[p.PublicKey] = pname
					}
				}
				for _, ap := range p.AllowedIPs {
					// wireguard-go would keep only the LAST peer to claim a
					// prefix, silently re-routing the earlier one's traffic.
					if other, dup := seenIPs[ap]; dup {
						addf("interface %s peer %s: allowed-ips %s already assigned to peer %s (cryptokey routing maps a destination to exactly one peer)", name, pname, ap, other)
					} else {
						seenIPs[ap] = pname
					}
				}
				// The endpoint is REQUIRED. The wireguard-go this product is built
				// on (the Tailscale fork) has no classic endpoint roaming: a peer's
				// address comes from configuration and nothing else. A peer with no
				// endpoint could therefore never be replied to -- not even its
				// handshake response -- and a peer that moves behind a new NAT
				// mapping is never re-learned. Refusing the config is the honest
				// shape of that; accepting it produced a peer that silently never
				// came up (docs/DESIGN-WIREGUARD.md, "Endpoints").
				if !p.Endpoint.IsValid() {
					// addBoot, not addf: this disables exactly one peer, and a
					// peer without an endpoint was already dead before the rule
					// existed (nothing could ever reply to it). Refusing the
					// whole config at BOOT would turn that dead peer into a
					// dead router. See ValidateBoot.
					addBoot("interface %s peer %s: endpoint is required (this WireGuard has no automatic endpoint learning; passive peers are unsupported)", name, pname)
				} else if p.Endpoint.Port() == 0 {
					// netip parses "1.2.3.4:0" happily, and a zero port is not
					// a destination: the handshake would be sent to a port
					// nothing can listen on, and the peer would simply never
					// come up with no error anywhere to explain it.
					addf("interface %s peer %s: endpoint %s has no port (port 0 is not a destination)", name, pname, p.Endpoint)
				} else {
					if p.Endpoint.Addr().Is4() && !wg.ListenAddress.IsValid() {
						addf("interface %s peer %s: an IPv4 endpoint requires listen-address", name, pname)
					}
					if p.Endpoint.Addr().Is6() && !p.Endpoint.Addr().Is4In6() && !wg.ListenAddress6.IsValid() {
						addf("interface %s peer %s: an IPv6 endpoint requires listen-address6", name, pname)
					}
				}
			}
			if m := ifc.MTU; m != 0 && (m < 68 || m > MaxMTU) {
				addf("interface %s: mtu %d out of range (68-%d)", name, m, MaxMTU)
			} else if m > MaxTunnelMTU && ifc.Wireguard != nil {
				// MaxMTU says what a buffer can deliver; a tunnel also has to
				// fit its own encapsulation into one on the way out.
				addf("interface %s: mtu %d is too large for a wireguard interface "+
					"(max %d): the encrypted frame would not fit a dataplane buffer, "+
					"so every full-size packet would be dropped rather than sent",
					name, m, MaxTunnelMTU)
			}
			if m := ifc.MTU; m != 0 && m < MinMTU6 && hasV6Addr(ifc.Addrs) {
				addf("interface %s: mtu %d below the IPv6 minimum %d but the interface has IPv6 addresses", name, m, MinMTU6)
			}
			continue // skip the physical-interface checks below
		}
		// the irb interface is virtual: no driver, port, or queues (its
		// per-unit rules are checked in the bridge-domain section below)
		if name == IRBDevice {
			// Its units inherit this mtu, and no per-interface check sees
			// the bare irb. addBoot: a file that has a bad one still boots.
			if m := ifc.MTU; m != 0 && (m < 68 || m > MaxMTU) {
				addBoot("interface irb: mtu %d out of range (68-%d)", m, MaxMTU)
			}
		}
		if name != IRBDevice {
			if !validDrivers[ifc.Driver] {
				addf("interface %s: unknown driver %q (afpacket | afxdp | dpdk | memif | mlx5 | vhostuser)", name, ifc.Driver)
			}
			if driver == "" {
				driver = ifc.Driver
			} else if ifc.Driver != driver {
				mixedDrivers = true // the queue planner decides which mixes can be built
			}
			if ifc.Queues > 1 {
				multiQueue++
				if ifc.Driver == "mlx5" && ifc.Queues > mlx5MaxQueues {
					// Refused here so it fails at commit rather than at Start:
					// the backend opens at most 64 send queues and gives a
					// forwarder four rings each, so 17 is refused when the
					// device opens -- by which point a live commit has already
					// stopped the dataplane to restart it.
					addf("interface %s: mlx5 supports at most %d queues (the backend opens "+
						"64 send queues, four per forwarder queue), not %d",
						name, mlx5MaxQueues, ifc.Queues)
				}
				if ifc.Driver == "dpdk" && ifc.Queues > dpdkMaxQueues {
					addf("interface %s: dpdk supports at most %d queues (frame memory is pinned "+
						"per queue; see dpdkMaxQueues), not %d", name, dpdkMaxQueues, ifc.Queues)
				}
				if ifc.Driver != "afxdp" && ifc.Driver != "vhostuser" && ifc.Driver != "mlx5" && ifc.Driver != "dpdk" && ifc.Driver != "memif" {
					addf("interface %s: queues > 1 requires driver afxdp, mlx5, dpdk, vhostuser or memif", name)
				}
				if ifc.Driver == "vhostuser" && ifc.Queues > vhostMaxQueuePairs {
					addf("interface %s: vhost-user supports at most %d queues", name, vhostMaxQueuePairs)
				}
				if ifc.Queues > maxQueues {
					addf("interface %s: at most %d queues (one worker per queue; the tunnel shard structures they index are capped at %d)", name, maxQueues, maxQueues)
				}
			}
			if len(ifc.Cores) > 0 && ifc.Queues > 1 && len(ifc.Cores) < ifc.Queues {
				addf("interface %s: %d cores for %d queues", name, len(ifc.Cores), ifc.Queues)
			}
			if ifc.ZeroCopy && ifc.Generic {
				addf("interface %s: zerocopy and generic are mutually exclusive", name)
			}
			if ifc.Driver == "memif" {
				m := ifc.Memif
				if m == nil || m.Socket == "" {
					addf("interface %s: driver memif requires a memif { socket ...; } block", name)
				}
				if m != nil {
					if m.Role != "" && m.Role != "master" {
						addf("interface %s: memif role %q not supported (master only in this phase)", name, m.Role)
					}
					if m.Mode != "" && m.Mode != "ethernet" {
						addf("interface %s: memif mode %q not supported (ethernet only in this phase)", name, m.Mode)
					}
					if r := m.RingSize; r != 0 && (r < 2 || r > 1<<14 || r&(r-1) != 0) {
						addf("interface %s: memif ring-size must be a power of two in [2, 16384]", name)
					}
					// A packet larger than one buffer cannot be sent: memif v1
					// does not chain on TX. The dataplane drops and counts it,
					// but a buffer too small for the interface's MTU means
					// dropping every full-size packet, which is worth refusing
					// at the commit rather than discovering as a counter. The
					// global MTU ceiling keeps the DEFAULT buffer safe, so this
					// catches a buffer-size deliberately set too small. 14
					// bytes of Ethernet header ride along with the L3 MTU.
					buf := m.BufferSize
					if buf == 0 {
						buf = 2048 // memif's MEMIF_DEFAULT_BUFFER_SIZE
					}
					mtu := ifc.MTU
					if mtu == 0 {
						mtu = 1500 // the interface default, applied the same way
					}
					l2 := 14
					if len(ifc.VLANs) > 0 {
						l2 = 18 // a tagged frame on a subinterface
					}
					if mtu+l2 > buf {
						addf("interface %s: mtu %d does not fit in a %d-byte memif buffer "+
							"(needs %d with the Ethernet header); raise memif buffer-size or lower the mtu",
							name, mtu, buf, mtu+l2)
					}
				}
				if ifc.Mac == "" {
					addf("interface %s: driver memif requires a mac (no kernel netdev to derive one)", name)
				}
			} else if ifc.Memif != nil {
				addf("interface %s: memif { } block requires driver memif", name)
			}
			if ifc.Driver == "vhostuser" {
				if ifc.Vhost == nil || ifc.Vhost.Socket == "" {
					addf("interface %s: driver vhostuser requires a vhost-user { socket ...; } block", name)
				}
				if ifc.Mac == "" {
					addf("interface %s: driver vhostuser requires a mac (no kernel netdev to derive one)", name)
				}
			} else if ifc.Vhost != nil {
				addf("interface %s: vhost-user { } block requires driver vhostuser", name)
			}
			if ifc.Driver == "dpdk" {
				if d := ifc.DPDK; d != nil && d.Device != "" && !d.IsPCI() && !d.IsVdev() && !ifnameRe.MatchString(d.Device) {
					addf("interface %s: dpdk device %q is not a PCI address (0000:01:00.0), "+
						"a virtual device (net_af_packet0,iface=veth1) or a kernel interface name", name, d.Device)
				}
				if ifc.DPDK.IsPCI() {
					dpdkPCI = append(dpdkPCI, name)
				}
			} else if ifc.DPDK != nil {
				addf("interface %s: dpdk { } block requires driver dpdk", name)
			}
			if ifc.Mac != "" {
				if _, err := net.ParseMAC(ifc.Mac); err != nil {
					addf("interface %s: bad mac %q", name, ifc.Mac)
				}
			}
			if m := ifc.MTU; m != 0 && (m < 68 || m > MaxMTU) {
				addf("interface %s: mtu %d out of range (68-%d)", name, m, MaxMTU)
			}
			if m := ifc.MTU; m != 0 && m < MinMTU6 && hasV6Addr(ifc.Addrs) {
				addf("interface %s: mtu %d below the IPv6 minimum %d but the interface has IPv6 addresses", name, m, MinMTU6)
			}
		}
		if t := ifc.Table; t != "" && c.Routing.Tables[t] == nil {
			addf("interface %s: table %q does not exist", name, t)
		}
		if bd := ifc.Bridge; bd != "" {
			if c.Bridges[bd] == nil {
				addf("interface %s: bridge-domain %q does not exist", name, bd)
			}
			if len(ifc.Addrs) > 0 {
				addf("interface %s: bridge-domain and addresses are mutually exclusive", name)
			}
		}
		checkAddrsAndVLANs(name, ifc)
	}
	if stacked > MaxStackedUnits {
		addf("%d double-tagged units configured, at most %d", stacked, MaxStackedUnits)
	}
	if d := c.System.DPDK; d != nil && d.Hugepages == "off" && len(dpdkPCI) > 0 {
		// A NIC DMAs into the frame region, which then has to be physically
		// contiguous and pinned: hugepages. packetio refuses the pair at
		// Open; refusing it here fails the commit rather than the restart.
		addf("system dpdk: hugepages off, but interface %s is a PCI device (dpdk device %s), which needs "+
			"hugepages for DMA; hugepages off is for virtual devices (net_*) only",
			dpdkPCI[0], c.Interfaces[dpdkPCI[0]].DPDK.Device)
	}
	physical := 0
	for name, ifc := range c.Interfaces {
		if !isVirtualIf(name, ifc) {
			physical++
		}
	}
	if physical < 2 {
		// A memif's queues are one per worker, and the workers come from the
		// multi-interface topology; on its own a memif runs one worker,
		// which would leave every ring but the first unread.
		for _, name := range sortedKeys(c.Interfaces) {
			if ifc := c.Interfaces[name]; ifc.Driver == "memif" && ifc.Queues > 1 {
				addf("interface %s: memif queues > 1 needs another interface beside it "+
					"(the workers that drive the rings come from the multi-interface topology)", name)
			}
		}
	}
	if (multiQueue > 0 || mixedDrivers) && physical > 1 && !mqBridgePairOK(c) {
		// Several interfaces with queues > 1, or of different drivers: the
		// queue planner decides whether the shape can be built with every
		// ring single-owner, and says what to change when it cannot
		// (queueplan.go). The same function drives the runner, so a config
		// accepted here is one it will build -- with one caveat: an unset
		// `queues` is resolved from the NIC at Start, where a defaulted width
		// can still meet the planner's refusal (validation does not probe
		// hardware, or one file would validate differently on two machines).
		if _, err := PlanQueues(c); err != nil {
			addf("%v", err)
		}
	}

	// bridge domains: a domain's l3-interface names its BVI/IRB gateway — an
	// `irb` interface unit (docs/DESIGN-IRB.md). Each irb unit backs at most
	// one domain.
	irbUse := map[wire.VLAN]string{} // unit -> bridge domain that references it
	for _, name := range sortedKeys(c.Bridges) {
		bd := c.Bridges[name]
		if bd == nil || bd.L3Interface == "" {
			continue
		}
		unit, ok := IRBUnit(bd.L3Interface)
		if !ok {
			addf("bridge-domain %s: l3-interface %q must be an irb unit (irb.<n>)", name, bd.L3Interface)
			continue
		}
		irb := c.Interfaces[IRBDevice]
		if irb == nil || irb.VLANs[unit] == nil {
			addf("bridge-domain %s: l3-interface %s does not exist", name, bd.L3Interface)
		}
		if prev, dup := irbUse[unit]; dup {
			addf("bridge-domain %s: l3-interface %s already used by bridge-domain %s", name, bd.L3Interface, prev)
		}
		irbUse[unit] = name
	}
	// VXLAN (docs/DESIGN-FORWARDING-OBJECTS.md B3): a domain's vxlan block makes
	// each remote VTEP a tunnel member. VNI is 24-bit and unique per domain;
	// local must be one of this router's IPv4 interface addresses (so decap
	// arrivals are locally delivered); remotes are IPv4, distinct, and not the
	// local. Remote REACHABILITY is runtime state (an underlay route), not a
	// config invariant — it is deliberately not validated here.
	vniUse := map[uint32]string{}
	twinUse := map[string]string{} // evpn twin device -> the domain that claims it
	for _, name := range sortedKeys(c.Bridges) {
		bd := c.Bridges[name]
		if bd == nil || bd.VXLAN == nil {
			continue
		}
		vx := bd.VXLAN
		if vx.VNI == 0 || vx.VNI > 0xffffff {
			addf("bridge-domain %s: vxlan vni %d out of range (1-16777215)", name, vx.VNI)
		}
		if prev, dup := vniUse[vx.VNI]; dup {
			addf("bridge-domain %s: vxlan vni %d already used by bridge-domain %s", name, vx.VNI, prev)
		}
		vniUse[vx.VNI] = name
		if !vx.Local.Is4() {
			addf("bridge-domain %s: vxlan local must be an IPv4 address", name)
		} else if !hasLocalAddr(c, vx.Local) {
			addf("bridge-domain %s: vxlan local %s is not a configured interface address", name, vx.Local)
		}
		if vx.EVPN {
			// Two shapes that cannot possibly work, and that every show
			// command reports as healthy while EVPN is dead. Both are pure
			// functions of the config, so they are refused here rather than
			// warned about in a daemon log at start time -- which is where
			// they were, and which the operator who caused them never reads.
			if !anyLinuxCP(c) {
				addf("bridge-domain %s: evpn needs a routing daemon to learn from, but no "+
					"interface has `linux-cp`; FRR has nowhere to run", name)
			} else if !LinuxCPHasAddr(c, vx.Local) {
				addf("bridge-domain %s: vxlan local %s is not on a `linux-cp` interface, so "+
					"Linux does not know the address and FRR cannot source the EVPN session "+
					"from it", name, vx.Local)
			}
		}
		if len(vx.Remotes) == 0 && !vx.EVPN {
			addf("bridge-domain %s: vxlan requires at least one remote, or `evpn` to learn them", name)
		}
		if vx.EVPN {
			// The Linux twin zebra owns for this VNI. Names are derived, so the
			// only way to collide is a VNI whose devices clash with a real
			// interface or another domain's twin -- both of which would have
			// Teraplane adopt or delete something that is not its own.
			br, vxd, loc := VXLANTwinNames(vx.VNI)
			for _, dev := range []string{br, vxd, loc} {
				if len(dev) > 15 {
					addf("bridge-domain %s: evpn twin device %q exceeds the 15-character Linux limit", name, dev)
				}
				if _, clash := c.Interfaces[dev]; clash {
					addf("bridge-domain %s: evpn twin device %q collides with a configured interface", name, dev)
				}
				if prev, dup := twinUse[dev]; dup {
					addf("bridge-domain %s: evpn twin device %q already used by bridge-domain %s", name, dev, prev)
				}
				twinUse[dev] = name
			}
			// linux-cp host-if names share the same Linux namespace.
			for _, ifname := range sortedKeys(c.Interfaces) {
				ifc := c.Interfaces[ifname]
				if ifc.LinuxCP == nil {
					continue
				}
				if h := LinuxCPHostIf(ifname, ifc); h == br || h == vxd || h == loc {
					addf("bridge-domain %s: evpn twin device %q collides with interface %s's linux-cp host-if",
						name, h, ifname)
				}
			}
		}
		seen := map[netip.Addr]bool{}
		for _, r := range vx.Remotes {
			if !r.Is4() {
				addf("bridge-domain %s: vxlan remote %s must be IPv4", name, r)
				continue
			}
			if r == vx.Local {
				addf("bridge-domain %s: vxlan remote %s is the local VTEP", name, r)
			}
			if seen[r] {
				addf("bridge-domain %s: duplicate vxlan remote %s", name, r)
			}
			seen[r] = true
		}
	}

	// the irb interface is virtual (no driver/port); its units are BVIs. A
	// unit is L3 only, never a bridge member.
	if irb := c.Interfaces[IRBDevice]; irb != nil {
		if irb.Driver != "" {
			addf("interface irb: the irb interface takes no driver")
		}
		if len(irb.Addrs) > 0 || irb.Bridge != "" {
			addf("interface irb: configure addresses on units (irb { unit <n> { ... } })")
		}
		for _, unit := range SortedVIDs(irb.VLANs) {
			if irb.VLANs[unit].Bridge != "" {
				addf("interface irb unit %s: an irb unit is L3, not a bridge member", unit)
			}
		}
	}

	// routes: every next-hop must be on a connected subnet of an interface
	// bound to the same table (that's also how the egress interface is
	// resolved at apply time — see Resolve).
	for _, tname := range sortedKeys(c.Routing.Tables) {
		t := c.Routing.Tables[tname]
		for _, pfx := range sortedPrefixes(t.Routes) {
			rt := t.Routes[pfx]
			// A link-local or multicast IPv6 prefix is never looked up in a
			// routing table: link-local traffic stays on its link and the
			// router answers for its own fe80:: addresses itself. A route for
			// one did nothing at best, and a /128 for the router's own
			// link-local sat over the local entry the dataplane installed.
			if a := pfx.Addr(); a.Is6() && !a.Is4In6() {
				switch {
				case pfx.Bits() >= 10 && a.IsLinkLocalUnicast():
					addf("table %s route %s: a link-local prefix cannot be a route (link-local traffic never leaves its link, so no table is consulted for it)", tname, pfx)
					continue
				case pfx.Bits() >= 8 && a.IsMulticast():
					addf("table %s route %s: a multicast prefix cannot be a route (IPv6 multicast is not routed)", tname, pfx)
					continue
				}
			}
			// A distance belongs to a next-hop: a route with none (discard,
			// tunnel, next-table) has nowhere to keep one, and printing would
			// drop it.
			if len(rt.Distances) != 0 && (rt.Discard || rt.Tunnel != "" || rt.NextTable != "") {
				addf("table %s route %s: a distance is set on a next-hop; this route has none", tname, pfx)
			}
			if rt.Discard { // discard (blackhole) route: no next-hop to resolve
				continue
			}
			if rt.Tunnel != "" { // egress a tunnel interface (GRE or wireguard) by name
				ti := c.Interfaces[rt.Tunnel]
				if ti == nil || (ti.Tunnel == nil && ti.Wireguard == nil) {
					addf("table %s route %s: tunnel %q is not a GRE or wireguard tunnel interface", tname, pfx, rt.Tunnel)
				}
				continue // no next-hop resolution for a tunnel route
			}
			if rt.NextTable != "" { // continue the lookup in another VRF (route leak)
				if c.Routing.Tables[rt.NextTable] == nil {
					addf("table %s route %s: next-table %q does not exist", tname, pfx, rt.NextTable)
				}
				if rt.NextTable == tname {
					addf("table %s route %s: next-table cannot point at its own table", tname, pfx)
				}
				// The leak is an IPv4 FIB object: no IPv6 lookup follows one. Accepted,
				// it would be a route the config shows and the dataplane never had.
				if pfx.Addr().Is6() {
					addf("table %s route %s: next-table is IPv4 only; an IPv6 route cannot continue its lookup in another table", tname, pfx)
				}
				continue // no next-hop resolution for a leak route
			}
			hops := rt.Hops()
			if len(rt.Weights) != 0 {
				if len(rt.Weights) != len(hops) {
					addf("table %s route %s: %d weights for %d next-hops (must match)", tname, pfx, len(rt.Weights), len(hops))
				}
				if len(hops) < 2 {
					addf("table %s route %s: weight requires more than one next-hop", tname, pfx)
				}
				for _, w := range rt.Weights {
					if w == 0 {
						addf("table %s route %s: next-hop weight must be >= 1", tname, pfx)
					}
				}
			}
			if len(rt.Distances) != 0 {
				if len(rt.Distances) != len(hops) {
					addf("table %s route %s: %d distances for %d next-hops (must match)", tname, pfx, len(rt.Distances), len(hops))
				}
				if slices.Min(rt.Distances) < 1 || slices.Max(rt.Distances) > 255 {
					addf("table %s route %s: next-hop distance must be 1..255", tname, pfx)
				}
			}
			if len(rt.Labels) != 0 { // MPLS imposition stacks (labelled next hops)
				if len(rt.Labels) != len(hops) {
					addf("table %s route %s: %d label stacks for %d next-hops (must match)", tname, pfx, len(rt.Labels), len(hops))
				}
				for _, stack := range rt.Labels {
					validateLabelStack(stack, addf, fmt.Sprintf("table %s route %s", tname, pfx))
				}
			}
			seen := map[netip.Addr]bool{}
			for _, nh := range hops { // validate every ECMP next hop
				if pfx.Addr().Is4() != nh.Is4() {
					addf("table %s route %s: next-hop %s family mismatch", tname, pfx, nh)
					continue
				}
				if seen[nh] {
					addf("table %s route %s: duplicate next-hop %s", tname, pfx, nh)
				}
				seen[nh] = true
				if _, err := ResolveNextHop(c, tname, nh); err != nil {
					add := addf
					if isLinkLocalScoped(err) { // one route, and older releases took it
						add = addBoot
					}
					add("table %s route %s: %v", tname, pfx, err)
				}
			}
		}
	}

	// neighbors must be on some connected subnet
	for _, ip := range sortedAddrs(c.Routing.Neighbors) {
		if _, err := resolveOnLink(c, ip, ""); err != nil {
			add := addf
			if isLinkLocalScoped(err) { // one neighbor; the runner skips it too
				add = addBoot
			}
			add("neighbor %s: %v", ip, err)
		}
	}

	// NAT
	if t := c.NAT.Timeouts; t != nil {
		// Guard rails only: a timeout below a few seconds reaps flows that are
		// merely quiet, and the RFC floors (4787 REQ-5: UDP >= 2 min) are what
		// keep long-lived sessions alive through a CGN.
		if t.TCPEstablished != 0 && t.TCPEstablished < 60 {
			addf("nat timeouts: tcp-established %d is below the 60s minimum", t.TCPEstablished)
		}
		if t.TCPTransitory != 0 && t.TCPTransitory < 10 {
			addf("nat timeouts: tcp-transitory %d is below the 10s minimum", t.TCPTransitory)
		}
		// A closed session has to outlive the packets still in flight for the
		// connection it belonged to, or the port is reissued while the old
		// conversation's stragglers are still arriving.
		if t.TCPClosed != 0 && t.TCPClosed < 2 {
			addf("nat timeouts: tcp-closed %d is below the 2s minimum", t.TCPClosed)
		}
		if t.UDP != 0 && t.UDP < 10 {
			addf("nat timeouts: udp %d is below the 10s minimum", t.UDP)
		}
		if t.ICMP != 0 && t.ICMP < 5 {
			addf("nat timeouts: icmp %d is below the 5s minimum", t.ICMP)
		}
	}
	for _, name := range sortedKeys(c.NAT.Pools) {
		pool := c.NAT.Pools[name]
		addrs, err := pool.Expand()
		if err != nil {
			addf("nat pool %s: %v", name, err)
			continue
		}
		lo, hi := pool.PortRange()
		if lo > hi {
			addf("nat pool %s: port-range %d-%d is inverted", name, lo, hi)
		}
		// A pool address that is also a static, port-forward or masquerade
		// external would have its ports handed out twice — once dynamically and
		// once by the other rule — and the inbound mapping would be shadowed at
		// random. Under `mode deterministic` it is worse than a collision: every
		// port on a pool address is assigned to a subscriber by arithmetic, so a
		// port claimed by another rule is one `show nat reverse` attributes to a
		// subscriber that never sent the packet. That is the forensic promise
		// the mode exists for, and it has to be refused here — the dataplane
		// cannot tell the difference at allocation time.
		//
		// This loop checked only static-nat for a long time while its comment
		// claimed port-forward too. The gap was real in both directions: a
		// port-forward external inside a deterministic pool published a working
		// service whose port reversed to an innocent subscriber, and a
		// masquerade external inside one had every packet dropped and counted
		// as pool exhaustion against a pool reporting 0 ports used.
		for _, a := range addrs {
			for _, sn := range sortedKeys(c.NAT.Static) {
				if c.NAT.Static[sn].External == a {
					addf("nat pool %s contains %s, which static-nat %s also claims", name, a, sn)
				}
			}
			for _, pn := range sortedKeys(c.NAT.PortForward) {
				if c.NAT.PortForward[pn].External == a {
					addf("nat pool %s contains %s, which port-forward %s also claims: "+
						"give the port-forward an external outside the pool", name, a, pn)
				}
			}
			for _, mn := range sortedKeys(c.NAT.Masquerade) {
				if c.NAT.Masquerade[mn].To == a {
					addf("nat pool %s contains %s, which masquerade %s translates behind: "+
						"the pool hands out ports on that address too, so one rule or the "+
						"other stops working. Give masquerade %s an external outside %s",
						name, a, mn, mn, name)
				}
			}
		}
	}
	for _, name := range sortedKeys(c.NAT.CGNAT) {
		r := c.NAT.CGNAT[name]
		if r.Pool == "" {
			addf("cgnat %s: pool is required", name)
		} else if _, ok := c.NAT.Pools[r.Pool]; !ok {
			addf("cgnat %s: no pool named %q", name, r.Pool)
		}
		for _, pfx := range r.From {
			if !pfx.Addr().Is4() {
				addf("cgnat %s: from %s is not IPv4", name, pfx)
			}
		}
		if r.InTable != "" {
			if _, ok := c.Routing.Tables[r.InTable]; !ok && r.InTable != "main" {
				addf("cgnat %s: no routing table %q", name, r.InTable)
			}
		}
		// Deterministic mode is a promise about arithmetic, so it is checked
		// here rather than discovered at 2am: either every subscriber in `from`
		// has a block on this pool, or the config is refused with the numbers
		// that would have to change.
		if r.Mode == "deterministic" {
			if p, ok := c.DetPlanOfRule(name); ok && !p.Seats() {
				lo, hi := c.NAT.Pools[r.Pool].PortRange()
				switch {
				case p.Subscribers == 0 || p.Addresses == 0:
					addf("cgnat %s: deterministic mode needs a subscriber prefix and a non-empty pool", name)
				case p.BlocksPerAddr == 0 || p.PortsPerSub == 0:
					addf("cgnat %s: a block of %d ports does not fit in the pool's port range %d-%d",
						name, p.PortsPerSub, lo, hi)
				default:
					addf("cgnat %s: deterministic mode seats %d subscribers (%d addresses x %d blocks of "+
						"%d ports) but `from` covers %d. Widen the pool, narrow `from`, or lower "+
						"ports-per-subscriber.", name, p.Capacity, p.Addresses, p.BlocksPerAddr,
						p.PortsPerSub, p.Subscribers)
				}
			}
		} else if r.PortsPerSubscriber != 0 {
			addf("cgnat %s: ports-per-subscriber only applies to `mode deterministic`", name)
		}

		// Dynamic port blocks and deterministic mode are two answers to the same
		// question and cannot both be in force: one computes the block, the
		// other allocates it. Cisco lets you configure both and discovers the
		// conflict at runtime; say it here.
		if r.PortBlockSize != 0 && r.Mode == "deterministic" {
			addf("cgnat %s: port-block-size is for dynamic pools and `mode deterministic` already "+
				"assigns a fixed block per subscriber. Use ports-per-subscriber to size that block, "+
				"or drop `mode deterministic` to allocate blocks dynamically", name)
		}
		if r.PortBlockSize != 0 {
			if r.PortBlockSize > MaxPortBlockSize {
				addf("cgnat %s: port-block-size %d is larger than the %d-port maximum",
					name, r.PortBlockSize, MaxPortBlockSize)
			}
			// The subscriber's port cap has to be reachable in at most
			// MaxBlocksPerSubscriber blocks. Refusing here means an operator
			// never meets a subscriber that is stuck below its configured limit
			// for a reason nothing reports.
			ports := r.MaxPorts
			if ports == 0 {
				ports = DefaultMaxPortsPerSubscriber
			}
			blkSize := roundUpBlock(r.PortBlockSize)
			if need := (ports + blkSize - 1) / blkSize; need > MaxBlocksPerSubscriber {
				addf("cgnat %s: max-ports-per-subscriber %d needs %d blocks of %d ports, but a "+
					"subscriber may hold at most %d. Raise port-block-size to %d or lower "+
					"max-ports-per-subscriber", name, ports, need, blkSize,
					MaxBlocksPerSubscriber, roundUpBlock((ports+MaxBlocksPerSubscriber-1)/MaxBlocksPerSubscriber))
			}
		}
		if r.BlockIdleTimeout > MaxBlockIdleTimeout {
			addf("cgnat %s: block-idle-timeout %d is above the %d-second (one day) maximum; "+
				"a longer hold-down keeps blocks out of the pool for no benefit",
				name, r.BlockIdleTimeout, MaxBlockIdleTimeout)
		}
		if r.BlockIdleTimeout != 0 && r.PortBlockSize == 0 {
			addf("cgnat %s: block-idle-timeout only applies when port-block-size is set", name)
		}

		// Two rules translating the same subscriber space in the same table
		// would race for which pool a subscriber lands in.
		for _, other := range sortedKeys(c.NAT.CGNAT) {
			if other <= name {
				continue
			}
			o := c.NAT.CGNAT[other]
			if o.InTable != r.InTable {
				continue
			}
			for _, a := range r.From {
				for _, b := range o.From {
					if a.Overlaps(b) {
						addf("cgnat %s and %s both translate %s in table %q",
							name, other, a, tableOrMain(r.InTable))
					}
				}
			}
		}
	}
	validateCGNATOnePolicy(c, addf)
	validateNATLogging(c, addf)
	validateNATPCP(c, addf)

	if !c.NAT.empty() {
		inside, outside := 0, 0
		for _, name := range sortedKeys(c.Interfaces) {
			ifc := c.Interfaces[name]
			switch ifc.NAT {
			case "inside":
				inside++
			case "outside":
				outside++
			case "":
			default:
				addf("interface %s: nat must be inside or outside", name)
			}
			for _, vid := range SortedVIDs(ifc.VLANs) {
				switch ifc.VLANs[vid].NAT {
				case "inside":
					inside++
				case "outside":
					outside++
				case "":
				default:
					addf("%s: nat must be inside or outside", unitWhere(name, vid))
				}
			}
		}
		if inside == 0 {
			addf("nat: rules configured but no interface is nat inside")
		}
		if outside == 0 {
			addf("nat: rules configured but no interface is nat outside")
		}

		// conflict detection: an address may be an external of at most one
		// rule; an internal of at most one 1:1 rule; a (external,port,proto)
		// tuple unique per port-forward.
		extAddr := map[netip.Addr]string{} // full external claim (1:1)
		intAddr := map[netip.Addr]string{}
		for _, name := range sortedKeys(c.NAT.Static) {
			r := c.NAT.Static[name]
			if !r.Internal.Is4() || !r.External.Is4() {
				addf("static-nat %s: internal and external must be IPv4", name)
				continue
			}
			if prev, dup := extAddr[r.External]; dup {
				addf("static-nat %s: external %s already used by %s", name, r.External, prev)
			}
			extAddr[r.External] = name
			if prev, dup := intAddr[r.Internal]; dup {
				addf("static-nat %s: internal %s already used by %s", name, r.Internal, prev)
			}
			intAddr[r.Internal] = name
		}
		type extKey struct {
			ip    netip.Addr
			port  uint16
			proto string
		}
		pfExt := map[extKey]string{}
		type intKey struct {
			ip    netip.Addr
			port  uint16
			proto string
		}
		pfInt := map[intKey]string{}
		for _, name := range sortedKeys(c.NAT.PortForward) {
			r := c.NAT.PortForward[name]
			if !r.External.Is4() || !r.Internal.Is4() {
				addf("port-forward %s: addresses must be IPv4", name)
				continue
			}
			// a 1:1 external claim shadows all ports on that address
			if prev, dup := extAddr[r.External]; dup {
				addf("port-forward %s: external %s is a 1:1 static-nat external (%s)", name, r.External, prev)
			}
			k := extKey{r.External, r.ExtPort, r.Protocol}
			if prev, dup := pfExt[k]; dup {
				addf("port-forward %s: external %s port %d/%s already used by %s",
					name, r.External, r.ExtPort, r.Protocol, prev)
			}
			pfExt[k] = name
			ik := intKey{r.Internal, r.IntPort, r.Protocol}
			if prev, dup := pfInt[ik]; dup {
				addf("port-forward %s: internal %s port %d/%s already used by %s (ambiguous reverse)",
					name, r.Internal, r.IntPort, r.Protocol, prev)
			}
			pfInt[ik] = name
		}

		// masquerade (stateful PAT): multi-queue-safe as of NAT-4 — the
		// session table is shared across workers (docs/DESIGN-NAT-4.md), so a
		// flow's forward and return packets can land on different queues. Its
		// external address must not be a 1:1 static external, which would claim
		// all ports and shadow the dynamic mappings.
		masqExt := map[string]string{}
		for _, name := range sortedKeys(c.NAT.Masquerade) {
			r := c.NAT.Masquerade[name]
			if len(r.From) == 0 {
				addf("masquerade %s: from is required (delete nat masquerade %s removes the rule)", name, name)
				continue
			}
			if !r.To.IsValid() {
				addf("masquerade %s: to is required", name)
				continue
			}
			if len(r.From) > MaxMasqueradeFrom {
				// addBoot: a file written before the cap boots with every
				// range in force (nothing it says is dropped); a commit is
				// refused until the rule is brought under the cap.
				addBoot("masquerade %s: %d from, at most %d: aggregate the ranges", name, len(r.From), MaxMasqueradeFrom)
			}
			v4 := r.To.Is4()
			seen := make(map[netip.Prefix]bool, len(r.From))
			for _, p := range r.From {
				v4 = v4 && p.Addr().Is4()
				if seen[p] {
					// The text, set and the JSON path all refuse it first;
					// this is for a config built another way.
					addf("masquerade %s: from %s given twice", name, p)
				}
				seen[p] = true
			}
			if !v4 {
				addf("masquerade %s: from and to must be IPv4", name)
				continue
			}
			if r.InTable != "" && c.Routing.Tables[r.InTable] == nil {
				addf("masquerade %s: in-table %q does not exist", name, r.InTable)
			}
			if prev, dup := extAddr[r.To]; dup {
				addf("masquerade %s: external %s is a 1:1 static-nat external (%s)", name, r.To, prev)
			}
			// Two masquerade rules may share one external address only if they are
			// scoped to different tables (per-VPC rules, one shared public IP): the
			// PAT port pool is per external address, so distinct in-table rules draw
			// unique ports from the same pool and never collide. Same external in the
			// same scope is a real conflict.
			mk := r.To.String() + "\x00" + r.InTable
			if prev, dup := masqExt[mk]; dup {
				addf("masquerade %s: external %s already masqueraded by %s in the same table", name, r.To, prev)
			}
			masqExt[mk] = name
		}
	}
	// nat on a bridged interface is never valid (checked regardless of rules),
	// on the main interface AND on any bridged VLAN subinterface (both go to
	// l2-input and never reach nat44 — a silent no-op if not rejected here).
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc.NAT != "" && ifc.Bridge != "" {
			addf("interface %s: nat requires a routed (L3) interface, not a bridge member", name)
		}
		for _, vid := range SortedVIDs(ifc.VLANs) {
			if sub := ifc.VLANs[vid]; sub.NAT != "" && sub.Bridge != "" {
				addf("%s: nat requires a routed (L3) interface, not a bridge member", unitWhere(name, vid))
			}
		}
	}

	validateACL(c, addf)
	validateForwarding(c, addf, addBoot)
	validateFlows(c, addf)
	validateDPI(c, addf)
	validateSessionLimits(c, addf)
	if v := c.System.WorkerIdle; v != "" && !validWorkerIdle(v) {
		addf("system worker-idle must be %s (leave it out for auto), got %q", strings.Join(workerIdleValues, " or "), v)
	}
	validateGeoIP(c, addf)
	validateLB(c, addf)
	validateBGP(c, addf, addBoot)
	validateLinuxCP(c, addf)
	validateWireguard(c, addf)
	validateMPLS(c, addf, addBoot)

	return probs, bootTolerable
}

// LinuxCPHostIf returns the effective Linux TAP name for an interface: the
// configured host-if, or "lcp-<name>" by default.
func LinuxCPHostIf(name string, ifc *Interface) string {
	if ifc.LinuxCP == nil {
		return ""
	}
	if ifc.LinuxCP.HostIf != "" {
		return ifc.LinuxCP.HostIf
	}
	return "lcp-" + name
}

// LinuxCPVlanHostIf returns the effective Linux device name for a VLAN mirror:
// the configured host-if, or "<parent-tap>.<vid>" by default -- an ordinary
// 802.1Q device stacked on the parent interface's TAP, which is what makes the
// kernel do the tag demux and insertion for us.
func LinuxCPVlanHostIf(name string, ifc *Interface, vid wire.VLAN, sub *Subinterface) string {
	if sub == nil || sub.LinuxCP == nil {
		return ""
	}
	if sub.LinuxCP.HostIf != "" {
		return sub.LinuxCP.HostIf
	}
	return fmt.Sprintf("%s.%s", LinuxCPHostIf(name, ifc), vid)
}

// mplsMaxImposeLabels caps the labels one path may impose. This is the ONLY
// enforcement of imposition depth: the dataplane bounds nothing up front, it
// just runs out of headroom and drops with encap-no-headroom. So a stack that
// arrives by netlink (`encap mpls`) or by recursive RIB composition is not
// checked against this at all — see docs/DESIGN-MPLS.md.
const mplsMaxImposeLabels = 8

// validateLabelStack checks an imposed out-label stack: depth, range, and
// reserved values (explicit-null 0/2 and implicit-null 3 are legal out-labels;
// the other reserved labels are not).
func validateLabelStack(stack []uint32, addf func(string, ...any), where string) {
	if len(stack) > mplsMaxImposeLabels {
		addf("%s: label stack has %d labels (max %d)", where, len(stack), mplsMaxImposeLabels)
	}
	for _, l := range stack {
		if l > 0xfffff {
			addf("%s: label %d out of range (0..1048575)", where, l)
		} else if l < 16 && l != 0 && l != 2 && l != 3 {
			addf("%s: label %d is reserved (only explicit-null 0/2 and implicit-null 3 may be imposed)", where, l)
		}
	}
}

// MPLSLogicalIf resolves a name from the mpls block to a logical interface
// (ResolveIfRef): "eno1" is the port, "eno1.100" its VLAN 100.
func MPLSLogicalIf(c *Config, name string) (lif LogicalIf, hasVLAN bool) {
	return ResolveIfRef(c, name)
}

// validateMPLS checks the mpls block: interface references, label ranges,
// swap-vs-pop shape, payload/table coherence, and next-hop resolvability.
func validateMPLS(c *Config, addf, addBoot func(string, ...any)) {
	m := c.MPLS
	if m == nil {
		return
	}
	for _, name := range m.Interfaces {
		lif, hasVID := MPLSLogicalIf(c, name)
		ifc := c.Interfaces[lif.Device]
		if ifc == nil {
			addf("mpls interface %s: interface does not exist", name)
			continue
		}
		if hasVID && ifc.VLANs[lif.VLAN] == nil {
			addf("mpls interface %s: subinterface does not exist", name)
			continue
		}
		if ifc.Bridge != "" || ifc.Loopback != nil || ifc.Tailscale != nil || ifc.Wireguard != nil {
			addf("mpls interface %s: MPLS is supported on routed Ethernet interfaces only", name)
		}
	}
	for _, lv := range sortedLabels(m.Labels) {
		lr := m.Labels[lv]
		where := fmt.Sprintf("mpls label %d", lv)
		if lv < 16 {
			addf("%s: labels 0-15 are reserved (16..1048575)", where)
		}
		if lr.Payload != "" && lr.Payload != "ipv4" && lr.Payload != "ipv6" {
			addf("%s: payload must be ipv4 or ipv6", where)
		}
		switch {
		case lr.Pop && len(lr.Swap) > 0:
			addf("%s: swap and pop are mutually exclusive", where)
		case !lr.Pop && len(lr.Swap) == 0:
			addf("%s: swap or pop is required", where)
		}
		if lr.Pop {
			if len(lr.NextHops) > 0 {
				addf("%s: pop takes no next-hop (the payload is routed)", where)
			}
			if lr.Table != "" && c.Routing.Tables[lr.Table] == nil {
				addf("%s: table %q does not exist", where, lr.Table)
			}
			continue
		}
		// swap / PHP
		validateLabelStack(lr.Swap, addf, where)
		if len(lr.Swap) > 1 {
			for _, o := range lr.Swap {
				if o == 3 {
					addf("%s: implicit-null (3) cannot appear in a multi-label swap", where)
				}
			}
		}
		if lr.Table != "" {
			addf("%s: table applies to pop only", where)
		}
		if len(lr.NextHops) == 0 {
			addf("%s: swap requires at least one next-hop", where)
			continue
		}
		if len(lr.Weights) != 0 && len(lr.Weights) != len(lr.NextHops) {
			addf("%s: %d weights for %d next-hops (must match)", where, len(lr.Weights), len(lr.NextHops))
		}
		seen := map[netip.Addr]bool{}
		php := len(lr.Swap) == 1 && lr.Swap[0] == 3
		for _, nh := range lr.NextHops {
			if seen[nh] {
				addf("%s: duplicate next-hop %s", where, nh)
			}
			seen[nh] = true
			// PHP at bottom-of-stack forwards the exposed IP packet: the next
			// hop's family must match the payload (the egress frame is IP).
			if php {
				wantV6 := lr.Payload == "ipv6"
				if nh.Is6() != wantV6 {
					addf("%s: PHP (swap 3) next-hop %s must match the payload family (%s)", where, nh,
						map[bool]string{false: "ipv4", true: "ipv6"}[wantV6])
				}
			}
			if _, err := ResolveNextHop(c, "", nh); err != nil {
				add := addf
				if isLinkLocalScoped(err) {
					add = addBoot
				}
				add("%s: next-hop %v", where, err)
			}
		}
	}
}

// validateLinuxCP checks the Linux Control Plane interface mirrors: the TAP name
// must be a valid Linux ifname (<=15 chars), unique across interfaces, and must
// not collide with a configured interface name (they share the default
// namespace). LCP applies to routed interfaces only (not a bridge port or a
// loopback).
func validateLinuxCP(c *Config, addf func(string, ...any)) {
	seen := map[string]string{} // host-if -> the interface that already claims it
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc.LinuxCP == nil {
			continue
		}
		host := LinuxCPHostIf(name, ifc)
		if len(host) == 0 || len(host) > 15 || strings.ContainsAny(host, " \t/:") {
			addf("interface %s: linux-cp host-if %q is not a valid Linux interface name (<=15 chars, no space/slash/colon)", name, host)
		}
		if ifc.Bridge != "" {
			addf("interface %s: linux-cp is not supported on a bridge-domain port (routed interfaces only)", name)
		}
		if ifc.Loopback != nil {
			addf("interface %s: linux-cp is not supported on a loopback interface", name)
		}
		// A tailscale interface carries bare IP with no L2 (WireGuard peers
		// exchange IP packets, not Ethernet frames), while the Linux Control
		// Plane mirrors an interface by punting FULL FRAMES to a TAP and
		// injecting the daemon's frames straight back out the mirrored port.
		// Neither half is meaningful here, so refuse it rather than hand the
		// operator a TAP that silently carries nothing.
		if ifc.Tailscale != nil {
			addf("interface %s: linux-cp is not supported on a tailscale interface (the tunnel has no Ethernet layer); "+
				"run the routing daemon on a physical or VLAN interface instead", name)
		}
		if ifc.Wireguard != nil {
			addf("interface %s: linux-cp is not supported on a wireguard interface (the tunnel has no Ethernet layer); "+
				"run the routing daemon on a physical or VLAN interface instead", name)
		}
		if other, dup := seen[host]; dup {
			addf("interface %s: linux-cp host-if %q already used by interface %s", name, host, other)
		} else {
			seen[host] = name
		}
		if _, clash := c.Interfaces[host]; clash {
			addf("interface %s: linux-cp host-if %q collides with a configured interface name", name, host)
		}
	}

	// VLAN mirrors: a Linux 802.1Q device stacked on the parent's TAP. The name
	// rules are the parent's, applied to the derived name, and they share one
	// namespace with it -- hence the same `seen` map.
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			if sub == nil || sub.LinuxCP == nil {
				continue
			}
			where := unitWhere(name, vid)
			// The device is stacked on the parent's TAP, so there has to be
			// one. Without this the operator gets a VLAN mirror that silently
			// never appears.
			if ifc.LinuxCP == nil {
				addf("%s: linux-cp requires linux-cp on the parent interface %s "+
					"(the VLAN device is stacked on its TAP)", where, name)
			}
			host := LinuxCPVlanHostIf(name, ifc, vid, sub)
			if len(host) == 0 || len(host) > 15 || strings.ContainsAny(host, " \t/:") {
				addf("%s: linux-cp host-if %q is not a valid Linux interface name "+
					"(<=15 chars, no space/slash/colon)", where, host)
			}
			if sub.Bridge != "" {
				addf("%s: linux-cp is not supported on a bridge-domain port (routed subinterfaces only)", where)
			}
			if other, dup := seen[host]; dup {
				addf("%s: linux-cp host-if %q already used by %s", where, host, other)
			} else {
				seen[host] = where
			}
			if _, clash := c.Interfaces[host]; clash {
				addf("%s: linux-cp host-if %q collides with a configured interface name", where, host)
			}
		}
	}
}

// validWGKey reports whether s is a well-formed WireGuard key: standard
// base64 of exactly 32 bytes.
func validWGKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// DataplaneUDPPorts lists the UDP ports the dataplane itself listens on for
// this config: wireguard listen ports, tailscale dataplane transports and the
// PCP server. They are the ports validateWireguard keeps exclusive, and the
// NAT store reserves them on any external address that is also one of the
// router's own, so a mapping can never be granted in front of a listener.
func (c *Config) DataplaneUDPPorts() []uint16 {
	seen := map[uint16]bool{}
	for _, ifc := range c.Interfaces {
		switch {
		case ifc.Wireguard != nil && ifc.Wireguard.ListenPort != 0:
			seen[ifc.Wireguard.ListenPort] = true
		case ifc.Tailscale != nil && ifc.Tailscale.Transport == "dataplane" && ifc.Tailscale.Port != 0:
			seen[ifc.Tailscale.Port] = true
		}
	}
	if c.NAT.PCP != nil {
		seen[PCPPort] = true
	}
	ports := make([]uint16, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	slices.Sort(ports)
	return ports
}

// validateWireguard runs the cross-interface wireguard checks: listen ports
// are exclusive dataplane claims, and a peer endpoint must not route back
// into a wireguard tunnel.
func validateWireguard(c *Config, addf func(string, ...any)) {
	// Listen ports must be unique across every transport that claims a
	// dataplane UDP port: two wireguard interfaces, or a wireguard interface
	// next to a tailscale interface with transport dataplane. The claim is
	// last-writer-wins in the dataplane, so a collision would silently steal
	// one tunnel's ciphertext for the other.
	ports := map[uint16]string{}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		var port uint16
		switch {
		case ifc.Wireguard != nil:
			port = ifc.Wireguard.ListenPort
		case ifc.Tailscale != nil && ifc.Tailscale.Transport == "dataplane":
			port = ifc.Tailscale.Port
		}
		if port == 0 {
			continue
		}
		if other, dup := ports[port]; dup {
			addf("interface %s: listen port %d is already claimed by interface %s (dataplane UDP ports are exclusive)", name, port, other)
		} else {
			ports[port] = name
		}
	}
	if c.NAT.PCP != nil {
		if other, dup := ports[PCPPort]; dup {
			addf("nat pcp: UDP port %d is already claimed by interface %s (dataplane UDP ports are exclusive)", PCPPort, other)
		}
	}
	// A tunnel-egress route installs into the FIB the tunnel interface is
	// BOUND to (the terminator picks the peer, so the adjacency is per
	// interface). A route declared in a different table would silently land
	// in the wireguard interface's table instead; refuse the mismatch.
	for _, tname := range sortedKeys(c.Routing.Tables) {
		t := c.Routing.Tables[tname]
		for _, pfx := range sortedPrefixes(t.Routes) {
			rt := t.Routes[pfx]
			if rt.Tunnel == "" {
				continue
			}
			ti := c.Interfaces[rt.Tunnel]
			if ti == nil || ti.Wireguard == nil {
				continue
			}
			ifTable := ti.Table
			if ifTable == "" {
				ifTable = "main"
			}
			if tname != ifTable {
				addf("table %s route %s: wireguard interface %s is bound to table %s; a tunnel-egress route must live in the interface's own table", tname, pfx, rt.Tunnel, ifTable)
			}
		}
	}
	// The encrypted transport must not enter a tunnel it feeds: a peer
	// endpoint whose longest-prefix match in table main is a route egressing
	// a wireguard interface would wrap each ciphertext datagram in another
	// layer of ciphertext until headroom or TTL kills it. Config-visible
	// statics only; runtime-induced loops stay bounded by those guards.
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc.Wireguard == nil {
			continue
		}
		for _, pname := range sortedKeys(ifc.Wireguard.Peers) {
			p := ifc.Wireguard.Peers[pname]
			if !p.Endpoint.IsValid() {
				continue
			}
			if via, ok := staticEgressForAddr(c, p.Endpoint.Addr()); ok {
				if t := c.Interfaces[via]; t != nil && t.Wireguard != nil {
					addf("interface %s peer %s: endpoint %s would be routed back through wireguard interface %s (the encrypted transport must not enter a tunnel it feeds)", name, pname, p.Endpoint.Addr(), via)
				}
			}
		}
	}
}

// staticEgressForAddr finds the longest-prefix match for ip among table
// main's static tunnel-egress routes AND the connected prefixes of every
// interface, and reports the tunnel interface it egresses. A connected
// prefix at least as long as the best tunnel route wins (link-local
// delivery), reported as no-tunnel.
func staticEgressForAddr(c *Config, ip netip.Addr) (tunnel string, ok bool) {
	bestBits := -1
	t := c.Routing.Tables["main"]
	if t != nil {
		for pfx, rt := range t.Routes {
			if rt.Inactive || rt.Tunnel == "" || !pfx.Contains(ip) {
				continue
			}
			if pfx.Bits() > bestBits {
				bestBits = pfx.Bits()
				tunnel = rt.Tunnel
			}
		}
	}
	if bestBits < 0 {
		return "", false
	}
	for _, ifc := range c.Interfaces {
		for _, a := range ifc.Addrs {
			if a.Masked().Contains(ip) && a.Bits() >= bestBits {
				return "", false // delivered on-link, not into the tunnel
			}
		}
		for _, sub := range ifc.VLANs {
			for _, a := range sub.Addrs {
				if a.Masked().Contains(ip) && a.Bits() >= bestBits {
					return "", false
				}
			}
		}
	}
	return tunnel, true
}

// validateBGP checks the embedded GoBGP speaker config. The listen address must
// be a configured router address (so the host stack can bind it); each neighbor
// needs a peer-as.
func validateBGP(c *Config, addf, addBoot func(string, ...any)) {
	bg := c.Routing.BGP
	if bg == nil {
		return
	}
	if bg.LocalAS == 0 {
		addf("bgp: local-as is required")
	}
	if !bg.RouterID.IsValid() {
		addf("bgp: router-id is required")
	}
	// The session source is auto-derived from a directly-connected peer's link, or set
	// per neighbor with `local-address` (validated in the neighbor loop below).
	// redistribute kinds
	for _, k := range bg.Redistribute {
		if k != "static" && k != "connected" {
			addf("bgp: redistribute %q is not supported (use static or connected)", k)
		}
	}
	// aspathRegexpMagic is what gobgp substitutes for `_` before compiling an
	// as-path regex (internal/pkg/table/policy.go, ASPATH_REGEXP_MAGIC): the
	// separator class that makes "_174_" mean "AS 174 anywhere in the path". The
	// substitution has to be mirrored to compile what the speaker will compile;
	// `[_]`, for one, is a valid regex that stops being one afterwards.
	const aspathRegexpMagic = "(^|[,{}() ]|$)"
	// named filters: valid actions + prefixes (v4 or v6). Filters can mix families
	// and be reused across v4/v6 neighbors; a prefix only matches its own family.
	for name, f := range bg.Filters {
		for _, r := range f.Rules {
			if r.Action != "permit" && r.Action != "deny" {
				addf("bgp filter %s: action must be permit or deny, got %q", name, r.Action)
			}
			// Set actions are permit-only. BOTH parsers enforce this, which is
			// exactly the problem: the rule lived in two places and in neither
			// of the ones every path funnels through. Validation is that place.
			if (r.HasLocalPref || r.PrependN > 0) && r.Action != "permit" {
				addf("bgp filter %s: set actions (local-pref / as-prepend) are only valid on permit rules", name)
			}
			// as-prepend needs a real AS.
			if r.PrependN > 0 && r.PrependAS == 0 {
				addf("bgp filter %s: as-prepend requires a nonzero AS", name)
			}
			// The speaker treats local-pref 0 as "unset" (a no-op), so a rule that
			// sets 0 silently does nothing -- reject it rather than surprise the operator.
			if r.HasLocalPref && r.LocalPref == 0 {
				addf("bgp filter %s: local-pref 0 is not supported (the speaker treats 0 as 'unset'); use 1 or higher", name)
			}
			if r.AsPath != "" {
				// The speaker does NOT validate this for us. gobgp compiles the
				// regex when the filter is installed and, if it does not
				// compile, refuses the defined-set -- and the rule built on it
				// is dropped from the chain while the commit succeeds. A
				// `deny as-path` that silently stops denying is the worst
				// possible failure for a filter, so the regex is compiled here,
				// where an operator finds out before the config is live.
				if _, err := regexp.Compile(strings.ReplaceAll(r.AsPath, "_", aspathRegexpMagic)); err != nil {
					addf("bgp filter %s: as-path %q is not a valid regular expression: %v",
						name, r.AsPath, err)
				}
				continue
			}
			if !r.Prefix.IsValid() {
				addf("bgp filter %s: invalid prefix", name)
				continue
			}
			// Length-match bounds: within [prefix length, family max], min <= max.
			bits := uint8(r.Prefix.Bits())
			full := uint8(32)
			if r.Prefix.Addr().Is6() {
				full = 128
			}
			switch r.Match {
			case "upto":
				if r.UpTo < bits || r.UpTo > full {
					addf("bgp filter %s: %s upto %d out of range (want %d..%d)", name, r.Prefix, r.UpTo, bits, full)
				}
			case "range":
				if r.Min > r.Max {
					addf("bgp filter %s: %s length %d-%d has min > max", name, r.Prefix, r.Min, r.Max)
				}
				if r.Min < bits || r.Max > full {
					addf("bgp filter %s: %s length %d-%d out of range (want %d..%d)", name, r.Prefix, r.Min, r.Max, bits, full)
				}
			}
		}
	}
	for ip, n := range bg.Neighbors {
		if n.PeerAS == 0 {
			addf("bgp neighbor %s: peer-as is required", ip)
		}
		// The native speaker dials from a table, not an interface, and a
		// zoneless link-local can never be dialled: the session would sit
		// ACTIVE forever. Say so here rather than let the source checks below
		// suggest a local-address that makes it pass.
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			// addBoot, not addf: one peer, and this configuration booted on
			// earlier releases (see ValidateBoot).
			addBoot("bgp neighbor %s: link-local peering is not supported by the native speaker; peer over a global address, or use linux-cp with FRR", ip)
			continue
		}
		// An IPv4 peer written as an IPv6 address (::ffff:a.b.c.d) is the same
		// peer as a.b.c.d to the speaker: beside it, the two would be one
		// session reported under one address. Tolerated at boot only as far as
		// the mapping goes: the checks below still apply, as they did before.
		if ip.Is4In6() {
			addBoot("bgp neighbor %s: write the IPv4 peer as %s", ip, ip.Unmap())
		}
		if n.LocalAddress.Is6() && n.LocalAddress.IsLinkLocalUnicast() {
			addBoot("bgp neighbor %s: local-address %s is link-local and cannot source a session; use a global address", ip, n.LocalAddress)
		}
		if n.MaxPrefixThreshold > 100 {
			addf("bgp neighbor %s: max-prefix threshold %d is a percentage (1-100)",
				ip, n.MaxPrefixThreshold)
		}
		if n.MaxPrefix == 0 && (n.MaxPrefixThreshold > 0 || n.MaxPrefixWarnOnly) {
			addf("bgp neighbor %s: max-prefix options set without a limit; "+
				"write `max-prefix <count>` for them to mean anything", ip)
		}
		if n.Table != "" && n.Table != "main" && c.Routing.Tables[n.Table] == nil {
			addf("bgp neighbor %s: table %q does not exist", ip, n.Table)
			continue // the checks below would be meaningless
		}
		nbrTable := tableOrMain(n.Table)
		connected := tablesConnectedTo(c, ip)
		// The session's source address: an explicit `local-address` (a router-owned
		// address of the peer's family), or -- for a directly-connected peer -- the
		// router's address on its own link (auto). A peer that is neither directly
		// connected anywhere nor given a local-address has no source.
		if n.LocalAddress.IsValid() {
			if n.LocalAddress.Is4() != ip.Is4() {
				addf("bgp neighbor %s: local-address %s is a different family than the peer", ip, n.LocalAddress)
			} else if !addrIsRouterOwned(c, n.LocalAddress) {
				addf("bgp neighbor %s: local-address %s is not a configured interface address", ip, n.LocalAddress)
			}
		} else if len(connected) == 0 {
			addf("bgp neighbor %s: not directly connected and no local-address set; add `local-address <router IP>` to source the session", ip)
		}
		// Reachability: if the peer address falls inside a connected subnet, at
		// least one such interface must be in the neighbor's table. A peer directly
		// connected in a *different* table can't be reached from its configured
		// table's FIB, so the session would silently never establish. (A peer not
		// directly connected anywhere is assumed to be reached via a route /
		// multihop and is left to runtime.)
		if len(connected) > 0 && !connected[nbrTable] {
			addf("bgp neighbor %s: not reachable in table %q (it is directly connected in table %s); bind the neighbor to that table",
				ip, nbrTable, strings.Join(sortedKeys(connected), ", "))
		}
		// import/export must reference filters that exist
		for _, ref := range append(append([]string{}, n.Import...), n.Export...) {
			if bg.Filters[ref] == nil {
				addf("bgp neighbor %s: filter %q is not defined", ip, ref)
			}
		}
		if n.RemovePrivateAS != "" && n.RemovePrivateAS != "all" && n.RemovePrivateAS != "replace" {
			addf("bgp neighbor %s: remove-private-as %q is invalid (want `all` or `replace`)", ip, n.RemovePrivateAS)
		}
	}
}

// tablesConnectedTo returns the set of routing tables in whose connected subnets
// ip falls (an interface/VLAN address whose prefix contains ip). "" tables count
// as "main".
func tablesConnectedTo(c *Config, ip netip.Addr) map[string]bool {
	out := map[string]bool{}
	scan := func(table string, addrs []netip.Prefix) {
		for _, a := range addrs {
			if a.Contains(ip) {
				out[tableOrMain(table)] = true
			}
		}
	}
	for _, ifc := range c.Interfaces {
		scan(ifc.Table, ifc.Addrs)
		for _, sub := range ifc.VLANs {
			scan(sub.Table, sub.Addrs)
		}
	}
	return out
}

// addrIsRouterOwned reports whether ip is configured on any interface/VLAN unit.
func addrIsRouterOwned(c *Config, ip netip.Addr) bool {
	for _, ifc := range c.Interfaces {
		for _, a := range ifc.Addrs {
			if a.Addr() == ip {
				return true
			}
		}
		for _, sub := range ifc.VLANs {
			for _, a := range sub.Addrs {
				if a.Addr() == ip {
					return true
				}
			}
		}
	}
	// A tailscale interface's own address is ASSIGNED by the tailnet after the
	// node registers, so it is router-owned but never appears in the config.
	// Accept an address from the tailnet ranges when such an interface exists:
	// that is how a service (the BGP speaker, say) peers over the tunnel.
	if inTailnetRange(ip) {
		for _, ifc := range c.Interfaces {
			if ifc.Tailscale != nil {
				return true
			}
		}
	}
	return false
}

// TailnetV4 / TailnetV6 are the ranges Tailscale assigns node addresses from
// (its CGNAT block and its ULA block).
var (
	TailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
	TailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

func inTailnetRange(ip netip.Addr) bool {
	return (ip.Is4() && TailnetV4.Contains(ip)) || (ip.Is6() && TailnetV6.Contains(ip))
}

// validateLB checks load-balancer VIP definitions (docs/DESIGN-LB.md).
func validateLB(c *Config, addf func(string, ...any)) {
	seen := map[lbServiceKey]string{}
	for _, name := range sortedKeys(c.LoadBalancer.VIPs) {
		v := c.LoadBalancer.VIPs[name]
		if !v.Address.IsValid() || !(v.Address.Is4() || v.Address.Is6()) {
			addf("vip %s: a valid IPv4 or IPv6 address is required", name)
		}
		v6 := v.Address.IsValid() && v.Address.Is6() && !v.Address.Is4()
		if v6 && v.Mode != "" && v.Mode != "dsr-l2" {
			addf("vip %s: IPv6 VIPs support only mode dsr-l2 (dsr-encap and dnat are IPv4-only for now)", name)
		}
		if v.Protocol != "tcp" && v.Protocol != "udp" {
			addf("vip %s: protocol must be tcp or udp", name)
		}
		if v.Port == 0 {
			addf("vip %s: port is required", name)
		}
		switch v.Mode {
		case "", "dsr-l2", "dnat": // "" defaults to dsr-l2; dnat rewrites dst + un-DNATs the return
			if v.EncapSource.IsValid() {
				addf("vip %s: encap source is only for mode dsr-encap", name)
			}
		case "dsr-encap":
			if !v.EncapSource.IsValid() || !v.EncapSource.Is4() {
				addf("vip %s: mode dsr-encap requires an IPv4 encap { source <ip>; }", name)
			}
		default:
			addf("vip %s: unknown mode %q (dsr-l2 | dsr-encap | dnat)", name, v.Mode)
		}
		k := lbServiceKey{v.Address, v.Protocol, v.Port}
		if prev, dup := seen[k]; dup {
			addf("vip %s: service %s/%s/%d already defined by %s", name, v.Address, v.Protocol, v.Port, prev)
		}
		seen[k] = name
		bseen := map[netip.Addr]bool{}
		for _, be := range v.Backends {
			if be.Address.Is4() == v6 { // family must match the VIP
				addf("vip %s: backend %s family must match the VIP", name, be.Address)
			}
			if bseen[be.Address] {
				addf("vip %s: duplicate backend %s", name, be.Address)
			}
			bseen[be.Address] = true
		}
	}
}

type lbServiceKey struct {
	addr  netip.Addr
	proto string
	port  uint16
}

// validateACL checks filter definitions and interface attachments.
// validateFlows checks the generic flow table's sizing and timeouts
// (docs/DESIGN-DPI.md). The bounds are the ones the store can actually honor:
// the index is sized once at construction and never rehashes, so max-flows is
// a real allocation, not a hint.
func validateFlows(c *Config, addf func(string, ...any)) {
	f := c.System.Flows
	if f == nil {
		return
	}
	if f.MaxFlows < 0 || f.MaxFlows > 1<<26 {
		addf("system flows max-flows must be 0 (default) or 1..67108864, got %d", f.MaxFlows)
	}
	validateFlowExport(c, addf)
	for _, kv := range []struct {
		name string
		v    int
	}{
		{"tcp-established", f.TCPEstablished},
		{"tcp-transitory", f.TCPTransitory},
		{"tcp-closed", f.TCPClosed},
		{"udp", f.UDP},
		{"icmp", f.ICMP},
	} {
		if kv.v < 0 || kv.v > 86400 {
			addf("system flows %s must be 0 (default) or 1..86400 seconds, got %d", kv.name, kv.v)
		}
	}
}

// validateSessionLimits checks the two session table limits. The parser
// refuses the same values with the line they are on; this is for a config
// that did not come through it.
func validateSessionLimits(c *Config, addf func(string, ...any)) {
	for _, kv := range []struct {
		name string
		v    int
	}{
		{"lb-dnat", c.System.SessionLimits.LBDNAT},
		{"endpoint-policy", c.System.SessionLimits.EndpointPolicy},
	} {
		if kv.v < 0 || kv.v > SessionLimitMax {
			addf("system session-limits %s must be 1..%d (leave it out for the default of %d), got %d", kv.name, SessionLimitMax, SessionLimitDefault, kv.v)
		}
	}
}

// validateDPI checks classification sizing. The bounds are what the datapath
// can honor: MaxClassifying is a real per-worker allocation, and PacketBudget
// is stored in a byte on the flow record.
func validateDPI(c *Config, addf func(string, ...any)) {
	d := c.System.DPI
	if d == nil {
		return
	}
	if d.MaxClassifying < 0 || d.MaxClassifying > 1<<20 {
		addf("system dpi max-classifying must be 0 (default) or 1..1048576, got %d", d.MaxClassifying)
	}
	if d.PacketBudget < 0 || d.PacketBudget > 255 {
		addf("system dpi packet-budget must be 0 (default) or 1..255, got %d", d.PacketBudget)
	}
	if d.ClassifyTimeout < 0 || d.ClassifyTimeout > 3600 {
		addf("system dpi classify-timeout must be 0 (default) or 1..3600 seconds, got %d", d.ClassifyTimeout)
	}
	if d.Enable && !ClassifierAvailable() {
		addf("system dpi enable requires a binary built with a classifier " +
			"(make build NDPI=static or NDPI=shared)")
	}
}

// ClassifierAvailable reports whether this build carries an application
// classifier. Set by the runner at init; the config layer only needs the
// answer, not the implementation.
var ClassifierAvailable = func() bool { return false }

// validateGeoIP checks the geo database block's shape. The FILES are opened by
// the loader at commit time, not here — the config layer never touches disk
// (the protocols-file / auth-key-file precedent) — so this holds the line on
// "a block that references nothing", and the loader produces the "no such
// file" error against a named path.
func stringContainsFold(hay, needle string) bool {
	return strings.Contains(strings.ToLower(hay), strings.ToLower(needle))
}

func validateGeoIP(c *Config, addf func(string, ...any)) {
	g := c.System.GeoIP
	if g == nil {
		return
	}
	if g.CountryDatabase == "" && g.ASNDatabase == "" {
		addf("system geoip: needs at least country-database or asn-database")
	}
}

// geoipCountryFileCarriesASN is a best-effort hint: an IPinfo database names
// its file such that one file answers both. The config layer cannot open it,
// so this only suppresses a false "need an asn-database" warning when the
// operator clearly pointed at an IPinfo bundle; the loader is authoritative.
func geoipCountryFileCarriesASN(g *GeoIPConfig) bool {
	return g != nil && stringContainsFold(g.CountryDatabase, "ipinfo")
}

func validateACL(c *Config, addf func(string, ...any)) {
	// filter definitions
	for _, name := range sortedKeys(c.ACL) {
		f := c.ACL[name]
		setBearing := 0
		for _, t := range f.Terms {
			if len(t.SrcPorts) > 0 || len(t.DstPorts) > 0 || len(t.Application) > 0 ||
				len(t.SrcCountry) > 0 || len(t.DstCountry) > 0 || len(t.SrcASN) > 0 || len(t.DstASN) > 0 {
				setBearing++
			}
		}
		if setBearing > 255 {
			addf("acl filter %s: at most 255 terms with port lists, application or geo matches (have %d)", name, setBearing)
		}
		if len(f.Terms) == 0 && f.DefaultAction == "" {
			addf("acl filter %s: needs at least one term or a default-action", name)
		}
		if f.Family == "bridge" {
			addf("acl filter %s: family bridge (L2/ethernet ACL) is not yet implemented", name)
		}
		for _, t := range f.Terms {
			if t.Action != "permit" && t.Action != "deny" && t.Action != "reject" && t.Action != "rate-limit" {
				addf("acl filter %s term %s: action must be permit, deny, reject, or rate-limit", name, t.Name)
			}
			if t.Source != nil && t.Destination != nil &&
				t.Source.Addr().Is4() != t.Destination.Addr().Is4() {
				addf("acl filter %s term %s: source and destination must be the same IP family", name, t.Name)
			}
			// the term's effective family (its own, else the filter's default)
			// must not contradict any address match it carries.
			eff := t.Family
			if eff == "" {
				eff = f.Family
			}
			if eff == "bridge" {
				addf("acl filter %s term %s: family bridge (L2/ethernet ACL) is not yet implemented", name, t.Name)
			}
			if eff == "inet" || eff == "inet6" {
				wantV4 := eff == "inet"
				for _, label := range []struct {
					p *netip.Prefix
					n string
				}{{t.Source, "source"}, {t.Destination, "destination"}} {
					if label.p != nil && label.p.Addr().Is4() != wantV4 {
						addf("acl filter %s term %s: %s address is not in family %s", name, t.Name, label.n, eff)
					}
				}
			}
			if _, ok := ACLProtoNum(t.Protocol); t.Protocol != "" && !ok {
				addf("acl filter %s term %s: bad protocol %q (tcp|udp|icmp|0-255)", name, t.Name, t.Protocol)
			}
			// ports only make sense for TCP/UDP (singular and list forms alike)
			if t.SrcPort != nil || t.DstPort != nil || len(t.SrcPorts) > 0 || len(t.DstPorts) > 0 {
				if t.Protocol != "tcp" && t.Protocol != "udp" {
					addf("acl filter %s term %s: source/destination-port requires protocol tcp or udp", name, t.Name)
				}
			}
			if t.TCPFlags != "" {
				if _, _, err := ParseTCPFlags(t.TCPFlags); err != nil {
					addf("acl filter %s term %s: tcp-flags: %v", name, t.Name, err)
				}
				if t.Protocol != "tcp" {
					addf("acl filter %s term %s: tcp-flags requires protocol tcp", name, t.Name)
				}
			}
			if t.PacketLength != nil && t.PacketLength.Lo > t.PacketLength.Hi {
				addf("acl filter %s term %s: packet-length lo > hi", name, t.Name)
			}
			if t.Policer != "" && c.Policers[t.Policer] == nil {
				addf("acl filter %s term %s: references unknown policer %q", name, t.Name, t.Policer)
			}
			if t.Fragment != "" && t.Fragment != "yes" && t.Fragment != "no" {
				addf("acl filter %s term %s: fragment must be yes or no", name, t.Name)
			}
			// Application match (docs/DESIGN-DPI.md M4). Name RESOLUTION happens
			// against the running classifier's catalog when the config is
			// programmed; here we hold the line on shape, and on the one
			// dependency that must fail at commit: application terms without
			// classification enabled would be a rule that provisionally
			// permits forever and matches never.
			if len(t.Application) > 0 {
				if c.System.DPI == nil || !c.System.DPI.Enable {
					addf("acl filter %s term %s: application matching requires system dpi { enable; }", name, t.Name)
				}
				seenApp := map[string]bool{}
				for _, a := range t.Application {
					if a == "" {
						addf("acl filter %s term %s: empty application name", name, t.Name)
					}
					if seenApp[a] {
						addf("acl filter %s term %s: application %s listed twice", name, t.Name, a)
					}
					seenApp[a] = true
				}
				if len(t.Application) > 32 {
					addf("acl filter %s term %s: at most 32 applications per term", name, t.Name)
				}
			}
			validateGeoTerms(c, t.ACLMatch, fmt.Sprintf("acl filter %s term %s", name, t.Name), addf)
			for _, pl := range [][]PortRange{t.SrcPorts, t.DstPorts} {
				if len(pl) > 32 {
					addf("acl filter %s term %s: at most 32 entries in a port list", name, t.Name)
				}
			}
			// Connection state (docs/DESIGN-DPI.md M2). Values are enumerated
			// here as well as in the parser because the API and set-paths reach
			// the model without going through the grammar.
			seenState := map[string]bool{}
			for _, v := range t.State {
				switch v {
				case "new", "established", "invalid":
				default:
					addf("acl filter %s term %s: state must be new, established, or invalid (got %q)", name, t.Name, v)
				}
				if seenState[v] {
					addf("acl filter %s term %s: state %s listed twice", name, t.Name, v)
				}
				seenState[v] = true
			}
			if t.ICMPType != nil || t.ICMPCode != nil {
				if t.Protocol != "icmp" && t.Protocol != "icmpv6" && t.Protocol != "icmp6" {
					addf("acl filter %s term %s: icmp-type/code requires protocol icmp or icmpv6", name, t.Name)
				}
				for _, v := range []*int{t.ICMPType, t.ICMPCode} {
					if v != nil && (*v < 0 || *v > 255) {
						addf("acl filter %s term %s: icmp-type/code must be 0-255", name, t.Name)
					}
				}
			}
		}
	}
	// interface attachments must reference existing filters, on a routed if
	checkAttach := func(where string, ing, egr []string, bridged, noEgress bool) {
		for _, dir := range []struct {
			label string
			list  []string
		}{{"ingress-acl", ing}, {"egress-acl", egr}} {
			for _, fn := range dir.list {
				if _, ok := c.ACL[fn]; !ok {
					addf("%s %s: references unknown filter %q", where, dir.label, fn)
				}
			}
			if len(dir.list) > 0 && bridged {
				addf("%s: %s requires a routed (L3) interface, not a bridge member", where, dir.label)
			}
		}
		// GRE tunnel and loopback egress recirculates (encap re-lookup / peer
		// re-inject) and bypasses the output ACL arc, so an egress-acl there would
		// silently do nothing. Reject it rather than fail silent (ingress works).
		if len(egr) > 0 && noEgress {
			addf("%s: egress-acl is not supported on a GRE tunnel or loopback (its egress bypasses the output filter); use ingress-acl", where)
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		checkAttach("interface "+name, ifc.IngressACL, ifc.EgressACL, ifc.Bridge != "", ifc.Tunnel != nil || ifc.Loopback != nil)
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			checkAttach(unitWhere(name, vid), sub.IngressACL, sub.EgressACL, sub.Bridge != "", false)
		}
	}
}

// ACLProtoNum resolves a protocol token (tcp/udp/icmp/number) to its IP
// protocol number. ok=false for an unrecognised token.
// tcpFlagBits maps flag names to their TCP header bit.
var tcpFlagBits = map[string]uint8{
	"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08,
	"ack": 0x10, "urg": 0x20, "ece": 0x40, "cwr": 0x80,
}

// validateGeoTerms checks the country/asn half of a match: valid ISO codes,
// list bounds, and the database dependencies. Shared by ACL terms and
// forwarding-policy terms so the two cannot disagree about what is loadable.
func validateGeoTerms(c *Config, m ACLMatch, where string, addf func(string, ...any)) {
	// Geo match (source-country / destination-country / *-asn). Unlike
	// application, country codes resolve against a fixed standard, not
	// a loaded database, so an invalid code is caught here and now.
	// What DOES need the database is the lookup at run time; a geo
	// term without a configured geoip block would resolve every
	// address to unknown and so match nothing, which is the silent
	// no-op the commit must refuse.
	if len(m.SrcCountry) > 0 || len(m.DstCountry) > 0 || len(m.SrcASN) > 0 || len(m.DstASN) > 0 {
		if c.System.GeoIP == nil {
			// Name the database the term actually needs. A term matching only
			// on ASN was being told to configure a country database, which
			// sends an operator to the wrong knob.
			needCC := len(m.SrcCountry) > 0 || len(m.DstCountry) > 0
			needAS := len(m.SrcASN) > 0 || len(m.DstASN) > 0
			switch {
			case needCC && needAS:
				addf("%s: country and asn matching require system geoip { country-database <path>; "+
					"asn-database <path>; }", where)
			case needAS:
				addf("%s: asn matching requires system geoip { asn-database <path>; } "+
					"(or an IPinfo database that carries ASN in the country file)", where)
			default:
				addf("%s: country matching requires system geoip { country-database <path>; }", where)
			}
		}
		for _, cl := range [][]string{m.SrcCountry, m.DstCountry} {
			for _, cc := range cl {
				if !geoip.ValidCountryCode(cc) {
					addf(where+": %q is not an ISO 3166-1 country code (e.g. ru, ca, us)", cc)
				}
			}
			if len(cl) > 32 {
				addf("%s: at most 32 countries per direction", where)
			}
		}
		for _, al := range [][]uint32{m.SrcASN, m.DstASN} {
			if len(al) > 32 {
				addf("%s: at most 32 AS numbers per direction", where)
			}
		}
		if c.System.GeoIP != nil && (len(m.SrcASN) > 0 || len(m.DstASN) > 0) &&
			c.System.GeoIP.ASNDatabase == "" && !geoipCountryFileCarriesASN(c.System.GeoIP) {
			// A source/destination-asn term needs a database that
			// answers AS numbers. DB-IP ships that as a second file;
			// IPinfo carries it in the one file. We cannot
			// open the file here, so this is a shape hint, not a
			// guarantee — the loader confirms it.
			addf("%s: asn matching needs system geoip { asn-database <path>; } "+
				"(or an IPinfo database that carries ASN in the country file)", where)
		}
	}
}

// ParseTCPFlags parses a tcp-flags spec ("syn", "syn,!ack", …) into a mask (the
// flags examined) and value (their required states): a packet matches when
// (tcpflags & mask) == value. A `!`-prefixed flag must be clear; a bare flag must
// be set; unmentioned flags are don't-care.
func ParseTCPFlags(s string) (mask, val uint8, err error) {
	for _, tok := range strings.Split(s, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		neg := false
		if tok[0] == '!' {
			neg, tok = true, tok[1:]
		}
		b, ok := tcpFlagBits[strings.ToLower(tok)]
		if !ok {
			return 0, 0, fmt.Errorf("unknown TCP flag %q (fin|syn|rst|psh|ack|urg|ece|cwr)", tok)
		}
		mask |= b
		if !neg {
			val |= b
		}
	}
	if mask == 0 {
		return 0, 0, fmt.Errorf("empty tcp-flags")
	}
	return mask, val, nil
}

func ACLProtoNum(s string) (uint16, bool) {
	switch s {
	case "":
		return 0x100, true // any
	case "tcp":
		return 6, true
	case "udp":
		return 17, true
	case "icmp":
		return 1, true // ICMPv4
	case "icmpv6", "icmp6":
		return 58, true // ICMPv6 (next-header 58)
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 255 {
		return 0, false
	}
	return uint16(n), true
}

// LogicalIf identifies a logical interface by config coordinates. A BVI/IRB
// gateway is an `irb` interface unit — Device "irb", VLAN = the unit number
// (docs/DESIGN-IRB.md) — so it needs no special representation.
type LogicalIf struct {
	Device string
	VLAN   wire.VLAN // 0 = untagged main interface
}

// Compare orders logical interfaces by device, then unit (outer tag first, as
// wire.VLAN.Compare does); the raw uint32 would put every pair after the plain
// units and sort the pairs by their inner tag.
func (l LogicalIf) Compare(o LogicalIf) int {
	if c := strings.Compare(l.Device, o.Device); c != 0 {
		return c
	}
	return l.VLAN.Compare(o.VLAN)
}

// Name is the interface as every output spells it: "eth0", "eth0.100",
// "eth0.100.20", and "irb.0" for unit 0 of the irb, which is not the irb itself.
func (l LogicalIf) Name() string {
	if l.VLAN == 0 && l.Device != IRBDevice {
		return l.Device
	}
	return l.Device + "." + l.VLAN.String()
}

// ResolveNextHop finds the logical interface whose connected subnet (bound
// to the given table) contains the next hop.
func ResolveNextHop(c *Config, table string, nh netip.Addr) (LogicalIf, error) {
	return resolveOnLink(c, nh, table)
}

// LinkLocalScopedError says an address names a link rather than a host, so
// nothing here can say WHICH link. Callers test for it with errors.As, so a
// boot can tolerate what a commit refuses: each occurrence disables a single
// route, neighbor or peer, these configurations were accepted by earlier
// releases, and an operator upgrading into a new rule did nothing at boot to
// deserve a crash loop (see ValidateBoot). The runner has to make the same
// judgement -- a boot the validator tolerated must not fail in programming --
// which is why this is exported.
type LinkLocalScopedError struct{ Addr netip.Addr }

func (e LinkLocalScopedError) Error() string {
	return fmt.Sprintf("%s is link-local, which names a link rather than a host and cannot be scoped to an interface here; use a global address (linux-cp carries link-local next hops)", e.Addr)
}

// isLinkLocalScoped reports whether err is (or wraps) a LinkLocalScopedError.
func isLinkLocalScoped(err error) bool {
	var e LinkLocalScopedError
	return errors.As(err, &e)
}

func resolveOnLink(c *Config, ip netip.Addr, table string) (LogicalIf, error) {
	// A link-local address names a link, not a host: fe80::5 exists on every
	// link, and nothing here says which one. An explicit fe80::/64 on some
	// interface used to make it look on-link there (or, with none of those
	// matching, resolve through whatever route covers ::/0), which is wrong
	// silently. Link-local next hops arrive scoped to an interface only
	// through linux-cp.
	if ip.Is6() && ip.IsLinkLocalUnicast() {
		return LogicalIf{}, LinkLocalScopedError{Addr: ip}
	}
	tblOf := func(t string) string {
		if t == "" {
			return "main"
		}
		return t
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if table == "" || tblOf(ifc.Table) == tblOf(table) {
			for _, a := range ifc.Addrs {
				if a.Contains(ip) {
					return LogicalIf{Device: name}, nil
				}
			}
		}
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			if table != "" && tblOf(sub.Table) != tblOf(table) {
				continue
			}
			for _, a := range sub.Addrs {
				if a.Contains(ip) {
					return LogicalIf{Device: name, VLAN: vid}, nil
				}
			}
		}
	}
	// A subnet a following virtual router brings is connected while this
	// router is the Active Router there. A next hop in it is taken: the route
	// is in use for exactly that long.
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc.Inactive {
			continue
		}
		if table == "" || tblOf(ifc.Table) == tblOf(table) {
			if vrrpBrings(ifc.VRRP, ip) {
				return LogicalIf{Device: name}, nil
			}
		}
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			if ifc.UnitInactive(vid) || table != "" && tblOf(sub.Table) != tblOf(table) {
				continue
			}
			if vrrpBrings(sub.VRRP, ip) {
				return LogicalIf{Device: name, VLAN: vid}, nil
			}
		}
	}
	return LogicalIf{}, fmt.Errorf("%s is not on any connected subnet", ip)
}

// vrrpBrings reports whether ip is in a subnet one of groups brings (a
// following virtual router's `address a/len`).
func vrrpBrings(groups map[uint8]*VRRPGroup, ip netip.Addr) bool {
	for _, g := range groups {
		if g.Follow == nil {
			continue
		}
		for _, a := range g.Addrs {
			if p, ok := g.Prefix(a); ok && p.Bits() < a.BitLen() && p.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// hasLocalAddr reports whether ip is one of the router's configured interface
// addresses (main interfaces, VLAN subinterfaces, or irb units).
func hasLocalAddr(c *Config, ip netip.Addr) bool {
	for _, ifc := range c.Interfaces {
		for _, a := range ifc.Addrs {
			if a.Addr() == ip {
				return true
			}
		}
		for _, sub := range ifc.VLANs {
			for _, a := range sub.Addrs {
				if a.Addr() == ip {
					return true
				}
			}
		}
	}
	return false
}

// validateNATPCP checks the `nat { pcp { } }` block (docs/DESIGN-PCP.md).
//
// The filter check is the one with teeth: a term the control plane cannot
// evaluate (it needs a packet or a flow) is refused here rather than silently
// never matching, because a never-matching deny term is an open door with a
// lock drawn on it.
func validateNATPCP(c *Config, addf func(string, ...any)) {
	p := c.NAT.PCP
	if p == nil {
		return
	}
	if len(c.NAT.CGNAT) == 0 {
		addf("nat pcp: no cgnat rule is configured; PCP needs the per-subscriber quotas a cgnat rule carries")
	}
	for _, name := range sortedKeys(c.NAT.CGNAT) {
		if c.NAT.CGNAT[name].Filtering == "address-dependent" {
			// A PCP mapping is an inbound mapping: the whole point is that a
			// peer the subscriber never spoke to can reach it. An address-
			// dependent rule refuses exactly that packet, so the server would
			// grant external ports nothing can use.
			addf("nat pcp: cgnat rule %s uses filtering address-dependent, which drops the unsolicited "+
				"inbound traffic a PCP mapping exists to admit; use endpoint-independent filtering "+
				"(the default) on rules that serve PCP", name)
		}
	}
	min, max := p.EffectiveMinLifetime(), p.EffectiveMaxLifetime()
	if min < PCPDefaultMinLifetime {
		addf("nat pcp: lifetime minimum %d is below the %d-second floor RFC 6887 recommends; "+
			"shorter grants make clients refresh in a loop", min, PCPDefaultMinLifetime)
	}
	if max < min {
		addf("nat pcp: lifetime maximum %d is below the minimum %d", max, min)
	}
	if max > PCPDefaultMaxLifetime {
		addf("nat pcp: lifetime maximum %d is above the %d-second (one day) ceiling", max, PCPDefaultMaxLifetime)
	}
	if p.MaxMappings > PCPMaxMappingsCeiling {
		addf("nat pcp: max-mappings-per-subscriber %d is above the %d ceiling", p.MaxMappings, PCPMaxMappingsCeiling)
	}
	if p.Filter == "" {
		return
	}
	f, ok := c.ACL[p.Filter]
	if !ok {
		addf("nat pcp: filter %q is not defined", p.Filter)
		return
	}
	if f.Family != "" && f.Family != "inet" {
		addf("nat pcp: filter %q is family %s; PCP mappings are IPv4, so the filter must be inet",
			p.Filter, f.Family)
	}
	for _, t := range f.Terms {
		where := fmt.Sprintf("nat pcp: filter %s term %s", p.Filter, t.Name)
		if t.Family != "" && t.Family != "inet" {
			addf("%s: family %s cannot match an IPv4 mapping request", where, t.Family)
		}
		for _, pfx := range []*netip.Prefix{t.Source, t.Destination} {
			if pfx != nil && !pfx.Addr().Is4() {
				addf("%s: %s is not an IPv4 prefix", where, pfx)
			}
		}
		var bad []string
		if t.TCPFlags != "" {
			bad = append(bad, "tcp-flags")
		}
		if t.PacketLength != nil {
			bad = append(bad, "packet-length")
		}
		if t.Fragment != "" {
			bad = append(bad, "fragment")
		}
		if t.ICMPType != nil || t.ICMPCode != nil {
			bad = append(bad, "icmp-type")
		}
		if len(t.State) != 0 {
			bad = append(bad, "state")
		}
		if len(t.Application) != 0 {
			bad = append(bad, "application")
		}
		for _, b := range bad {
			addf("%s: matches on %s, which needs a packet; a PCP request is evaluated "+
				"before any packet exists, so the term could never match", where, b)
		}
		if t.Action == "rate-limit" || t.Action == "reject" {
			addf("%s: action %s has no meaning for a mapping request; use permit or deny",
				where, t.Action)
		}
	}
}

// validateNATLogging checks the `nat { logging { } }` block.
//
// The bar here is that every refusal names the fix. An operator who turns on
// logging and gets records they cannot afford, or no records at all, will not
// come back to it — so the combinations that would produce either are commit
// errors carrying the exact line to change.
func validateNATLogging(c *Config, addf func(string, ...any)) {
	l := c.NAT.Logging
	if l == nil {
		return
	}
	if len(l.Collectors) == 0 {
		addf("nat logging: at least one collector is required")
		return
	}
	if c.NAT.empty() {
		addf("nat logging: no NAT rules are configured, so there is nothing to log")
	}
	if l.QueueDepth != 0 && l.QueueDepth < 64 {
		addf("nat logging: queue-depth %d is too small to absorb a burst; 64 is the floor "+
			"and %d is the default", l.QueueDepth, DefaultLogQueueDepth)
	}
	if l.QueueDepth > MaxLogQueueDepth {
		addf("nat logging: queue-depth %d is above the %d maximum; the buffer is "+
			"allocated at commit, so this would reserve about %d MB",
			l.QueueDepth, MaxLogQueueDepth, l.QueueDepth*32/(1<<20))
	}
	if l.InterimInterval > MaxInterimInterval {
		addf("nat logging: interim-interval %d is above the %d-second (one day) maximum; "+
			"a re-log period longer than an archive rotation is not insurance",
			l.InterimInterval, MaxInterimInterval)
	}
	if l.ObservationDomain > MaxObservationDom {
		addf("nat logging: observation-domain %d does not fit in the 32-bit IPFIX field",
			l.ObservationDomain)
	}

	seen := map[string]bool{}
	wantsBlocks, wantsSessions := false, false
	for _, col := range l.Collectors {
		key := col.Address + ":" + strconv.Itoa(col.EffectivePort())
		if seen[key] {
			addf("nat logging: two collectors both send to %s. Give one a different port, "+
				"or merge their event lists", key)
		}
		seen[key] = true

		if col.TemplateInterval > MaxTemplateInterval {
			addf("nat logging: collector %s:%d template-interval %d is above the %d-second "+
				"maximum", col.Address, col.EffectivePort(), col.TemplateInterval,
				MaxTemplateInterval)
		}
		if col.TemplateInterval != 0 && col.EffectiveFormat() != "ipfix" {
			addf("nat logging: collector %s:%d sets template-interval, which is an IPFIX "+
				"concept; syslog has no templates", col.Address, col.EffectivePort())
		}
		for _, e := range col.EffectiveEvents() {
			switch e {
			case LogEventPortBlocks:
				wantsBlocks = true
			case LogEventSessions, LogEventMappings:
				wantsSessions = true
			}
		}
	}

	// Port-block events with no rule allocating blocks would produce a stream
	// that is silently empty — the single worst outcome for an attribution
	// feature, because it looks like it is working.
	if wantsBlocks {
		blocks := false
		for name := range c.NAT.CGNAT {
			if _, ok := c.BlockPlanOfRule(name); ok {
				blocks = true
				break
			}
		}
		if !blocks {
			// The advice has to be advice you can take. This offered `events
			// sessions` as the alternative, which the parser refuses a moment
			// later as not implemented (natlog.go: no encoder emits it), so an
			// operator following the message walked into a second error and a
			// dead end. The implemented classes that need no block are
			// exhaustion and quota.
			addf("nat logging: `events port-blocks` needs a cgnat rule that allocates port "+
				"blocks, but %s. Add `port-block-size %d;` to it, or narrow the collector "+
				"to `events exhaustion, quota;`, which need no block",
				describeNoBlockRules(c), DefaultPortBlockSize)
		}
	}

	_ = wantsSessions // the parser refuses unimplemented classes outright
}

// describeNoBlockRules explains WHICH rules are the problem, since "no cgnat
// rule allocates blocks" is not actionable when there are three of them.
func describeNoBlockRules(c *Config) string {
	if len(c.NAT.CGNAT) == 0 {
		return "no cgnat rule is configured"
	}
	names := sortedKeys(c.NAT.CGNAT)
	det := 0
	for _, n := range names {
		if c.NAT.CGNAT[n].Mode == "deterministic" {
			det++
		}
	}
	if det == len(names) {
		return "every cgnat rule uses `mode deterministic`, which needs no logging at all: " +
			"`show nat forward`/`show nat reverse` answer attribution from the configuration"
	}
	if len(names) == 1 {
		return "cgnat " + names[0] + " allocates one port at a time"
	}
	return "none of " + strings.Join(names, ", ") + " allocates port blocks"
}

// validateCGNATOnePolicy refuses two cgnat rules that disagree on a setting the
// dataplane can only apply store-wide.
//
// The session store is one table with one port space, one set of subscriber
// limits and one allocation policy. The runner installs those from the
// alphabetically FIRST cgnat rule (applyCGNATPolicy, applyCGNATBlocks), so with
// two rules the other one's limits, filtering and port-block size are silently
// ignored — and renaming a rule changes the behaviour of the whole box.
//
// Refusing is right rather than merely warning: there is no reading of a config
// with two different port-block sizes under which the operator gets what the
// text says, and the failure is invisible in every `show` command.
func validateCGNATOnePolicy(c *Config, addf func(string, ...any)) {
	names := sortedKeys(c.NAT.CGNAT)
	if len(names) < 2 {
		return
	}
	first := c.NAT.CGNAT[names[0]]
	type setting struct {
		clause string
		of     func(*CGNATRule) any
	}
	// Exactly the fields applyCGNATPolicy and applyCGNATBlocks read from
	// rule[0]. A field added there without one here is a silent regression.
	settings := []setting{
		{"max-sessions-per-subscriber", func(r *CGNATRule) any { return r.MaxSessions }},
		{"max-ports-per-subscriber", func(r *CGNATRule) any { return r.MaxPorts }},
		{"filtering", func(r *CGNATRule) any { return r.Filtering }},
		{"mode", func(r *CGNATRule) any { return r.Mode }},
		{"port-block-size", func(r *CGNATRule) any { return r.PortBlockSize }},
		{"block-idle-timeout", func(r *CGNATRule) any { return r.BlockIdleTimeout }},
	}
	for _, other := range names[1:] {
		o := c.NAT.CGNAT[other]
		for _, st := range settings {
			a, b := st.of(first), st.of(o)
			if a == b {
				continue
			}
			addf("cgnat %s and %s disagree on %s (%v vs %v), but it applies to the "+
				"whole session table: %s wins because it sorts first, and renaming "+
				"either rule would change the box. Make them equal, or use one cgnat "+
				"rule for both subscriber ranges",
				names[0], other, st.clause, a, b, names[0])
		}
	}

	// Agreeing on `mode deterministic` is not enough, because the deterministic
	// MAP is store-wide too and only one can be installed. applyCGNATDeterministic
	// installs the alphabetically first rule's map and returns; the other rule's
	// subscribers are outside it, so they fall through to ordinary dynamic
	// allocation and are translated on their own pool with no assignment behind
	// it. Everything keeps working, which is the problem: `show nat reverse`
	// cannot name those subscribers, `show nat` reports one plan without saying
	// it covers one of two rules, and `nat logging` is refused on the grounds
	// that every cgnat rule is deterministic. The population has no attribution
	// at all and nothing says so.
	//
	// Two subscriber ranges under one deterministic rule work fine — `from` may
	// be repeated — so the fix is a rule merge, not a feature.
	var det []string
	for _, name := range names {
		if c.NAT.CGNAT[name].Mode == "deterministic" {
			det = append(det, name)
		}
	}
	if len(det) > 1 {
		addf("cgnat %s: only one rule may use mode deterministic (%s also does), because "+
			"the assignment is computed store-wide and only %s's is installed, so %s's "+
			"subscribers would be translated with no attribution behind them. Merge them "+
			"into one rule with several `from` prefixes over one pool",
			det[1], det[0], det[0], det[1])
	}
}

// Warnings reports configurations that are legal and viable but whose
// consequences an operator should see stated in numbers before they meet them
// on a live box. It never refuses anything; Validate does that.
//
// The separation matters. A capacity ceiling is a legitimate configuration:
// blocks are handed out on demand, so a `from` space larger than the pool can
// seat is exactly how oversubscription works and refusing it would be wrong.
// But the ceiling is invisible in every `show` command until the day it binds,
// and an operator who has just enabled port blocks to make logging affordable
// has usually not noticed they also cut the pool's subscriber capacity by two
// orders of magnitude.
func Warnings(c *Config) []string {
	if c == nil {
		return nil
	}
	var out []string
	addf := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }

	// A port on a kernel netdev sends with the netdev's own address; only the
	// drivers with no netdev of their own (and dpdk) take `mac` from config.
	// Accepting it silently left an operator believing a port spoke with an
	// address it never used.
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc.Bond != nil {
			continue // a bond has no netdev: `mac` is the address it uses
		}
		switch ifc.Driver {
		case "memif", "vhostuser", "dpdk":
		default:
			if ifc.Mac != "" {
				drv := ifc.Driver
				if drv == "" {
					drv = "afpacket"
				}
				addf("interface %s: mac %s is ignored by driver %s, which sends with the netdev's own "+
					"address; set that with `ip link set %s address %s` before starting",
					name, ifc.Mac, drv, name, ifc.Mac)
			}
		}
	}

	for _, name := range sortedKeys(c.NAT.CGNAT) {
		r := c.NAT.CGNAT[name]
		p, ok := c.BlockPlanOfRule(name)
		if !ok {
			continue
		}
		pool := c.NAT.Pools[r.Pool]
		if pool == nil {
			continue // Validate already refused this
		}
		addrs, err := pool.Expand()
		if err != nil || len(addrs) == 0 {
			continue
		}
		seats := p.Seats(len(addrs))
		var covered uint64
		for _, pfx := range r.From {
			if pfx.Addr().Is4() {
				covered += uint64(1) << uint(32-pfx.Bits())
			}
		}
		if seats == 0 || covered <= seats {
			continue
		}
		// Name the alternative that actually helps. A bigger block seats FEWER
		// subscribers, so the honest suggestion for capacity is a smaller one
		// (down to the grain) or more addresses; a bigger block is the answer to
		// log volume, not to seating, and saying otherwise sends the operator
		// the wrong way at 3am.
		alt := ""
		if p.Size > PortBlockGrain {
			half := p.Size / 2
			smaller := BlockPlan{Size: half}
			alt = fmt.Sprintf(", lower port-block-size (%d would seat %s)",
				half, commaSep(smaller.Seats(len(addrs))))
		}
		addf("cgnat %s: port-block-size %d seats at most %s subscribers (%d addresses "+
			"x %d blocks of %d ports, counting one block each) but `from` covers %s. "+
			"A busy subscriber takes a second and third block, so plan on nearer %s. "+
			"Blocks are allocated on demand, so this is legal oversubscription and the "+
			"pool simply refuses new subscribers past that point, counted as "+
			"block-grid-full. Widen the pool%s, or accept the oversubscription and "+
			"watch teraplane_nat_block_utilization.",
			name, p.Size, commaSep(seats), len(addrs), BlockGridSlots/max(1, p.Size/PortBlockGrain),
			p.Size, commaSep(covered), commaSep(seats*2/3), alt)
	}
	warnForwardingNAT(c, addf)
	warnBGPFilters(c, addf)
	warnDuplicateConnected(c, addf)
	return out
}

// warnDuplicateConnected flags the same connected network on two routed
// interfaces in one table. It is legal (the FIB keeps one connected route and
// the other interface's hosts are unreachable through it) and it is what an
// operator gets by writing both ports of a box on one subnet into the default
// table -- the first thing a two-ENI cloud instance invites -- so say which
// interface lost, and that a table per interface is the fix.
func warnDuplicateConnected(c *Config, addf func(string, ...any)) {
	type key struct {
		table string
		net   netip.Prefix
	}
	first := map[key]string{}
	note := func(name, table string, addrs []netip.Prefix) {
		for _, a := range addrs {
			k := key{tableOrMain(table), a.Masked()}
			if k.net.IsSingleIP() || (a.Addr().Is6() && a.Addr().IsLinkLocalUnicast()) {
				continue // /32 and /128 are host routes, not a shared segment; fe80:: is per link, never a route
			}
			if prev, dup := first[k]; dup && prev != name {
				addf("interfaces %s and %s both carry %s in table %q: one connected route wins "+
					"and hosts behind the other interface are unreachable; put each interface in "+
					"its own table (or bridge them)", prev, name, k.net, k.table)
				continue
			}
			first[k] = name
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc == nil || ifc.Inactive {
			continue
		}
		if ifc.Bridge == "" { // a bridged port cannot carry addresses; Validate says so
			note(name, ifc.Table, ifc.Addrs)
		}
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			if sub != nil && sub.Bridge == "" {
				note(fmt.Sprintf("%s vlan %s", name, vid), sub.Table, sub.Addrs)
			}
		}
	}
}

// chainRules flattens a neighbor's filter list the way the speaker does, so the
// shadow analysis sees the rule order that will actually be evaluated.
func chainRules(bg *BGPConfig, names []string) []BGPFilterRule {
	var out []BGPFilterRule
	for _, name := range names {
		if f := bg.Filters[name]; f != nil {
			out = append(out, f.Rules...)
		}
	}
	return out
}

// warnShadowedRules reports a rule that can never fire because an earlier rule
// in the same chain already matches everything it matches.
//
// First-match-wins makes rule ORDER load-bearing, and the failure is silent:
// `permit 0.0.0.0/0 orlonger` followed by `deny 10.0.0.0/8` is a filter whose
// deny never denies, which reads exactly like a filter that works. The very
// defect class this review exists for.
//
// Deliberately conservative -- it reports only when the earlier rule provably
// subsumes the later one, so a warning is never wrong:
//   - both must be prefix rules (an as-path condition is a second, independent
//     condition; a prefix rule cannot subsume it and vice versa)
//   - the earlier prefix must contain the later one, in the same family
//   - the earlier length window must cover the later one entirely
//
// Set actions are ignored on purpose: a permit that only sets local-pref is
// still a terminal match, so a rule behind it is still dead.
func warnShadowedRules(name string, rules []BGPFilterRule, addf func(string, ...any)) {
	// The scan is O(n^2) and runs under the engine's commit lock -- the same lock
	// the BGP push path blocks on -- so it is bounded. A prefix list this long is
	// a generated martian or customer-cone list, where a hand-written ordering
	// mistake is not the failure mode this warning exists to catch, and 20k rules
	// measured at ~1.8s of lock time on every commit AND every config check.
	const maxScan = 2000
	if len(rules) > maxScan {
		addf("bgp filter %s has %d rules: skipping the shadowed-rule check above "+
			"%d, because it costs more commit time than it saves at this size",
			name, len(rules), maxScan)
		return
	}
	for i, later := range rules {
		if later.AsPath != "" || !later.Prefix.IsValid() {
			continue
		}
		lmin, lmax := later.LenBounds()
		for j, earlier := range rules[:i] {
			if earlier.AsPath != "" || !earlier.Prefix.IsValid() {
				continue
			}
			if earlier.Prefix.Addr().Is4() != later.Prefix.Addr().Is4() {
				continue
			}
			if !earlier.Prefix.Overlaps(later.Prefix) || earlier.Prefix.Bits() > later.Prefix.Bits() {
				continue // the earlier rule does not contain the later one
			}
			emin, emax := earlier.LenBounds()
			if emin > lmin || emax < lmax {
				continue // its length window does not cover the later one
			}
			verb := "permitted"
			if earlier.Action == "deny" {
				verb = "denied"
			}
			addf("bgp filter %s: rule %d (%s %s) can never match: rule %d (%s %s) "+
				"already matches everything it does, and the first match wins -- "+
				"every route this rule was written for is %s by the earlier rule",
				name, i+1, later.Action, later.Prefix.String()+bgpLenMatchStr(later),
				j+1, earlier.Action,
				earlier.Prefix.String()+bgpLenMatchStr(earlier), verb)
			break
		}
	}
}

// warnBGPFilters reports filter configurations that are legal, committable, and
// almost certainly not what the operator meant.
//
// Filtering is default-deny and the denial is invisible: it lives in a trailing
// reject the speaker adds per neighbor, not in anything the operator wrote. So
// the mistakes here are silent by construction — a peer that accepts nothing, a
// filter that permits nothing, a knob that does nothing. None of them are
// errors (each is a legitimate thing to configure deliberately), so each is a
// warning that names the consequence rather than a refusal.
func warnBGPFilters(c *Config, addf func(string, ...any)) {
	bg := c.Routing.BGP
	if bg == nil {
		return
	}
	// A filter with no rules permits nothing: attaching it is a blackhole.
	for _, name := range sortedKeys(bg.Filters) {
		f := bg.Filters[name]
		if f == nil {
			continue
		}
		if len(f.Rules) == 0 {
			addf("bgp filter %s has no rules: filtering is default-deny, so any "+
				"neighbor using it accepts (or advertises) nothing at all", name)
			continue
		}
		for i, r := range f.Rules {
			// `permit 0.0.0.0/0` is the default ROUTE, not every route: the
			// match keyword defaults to `exact`. It is legal and occasionally
			// meant, but it is the mistake this filter language invites -- the
			// filter is usually even named accept-all -- and it does not look
			// like a mistake afterwards, because one route does arrive and every
			// "is the session working" check passes.
			if r.AsPath == "" && r.Prefix.IsValid() && r.Prefix.Bits() == 0 && r.Match == "" {
				addf("bgp filter %s: rule %d (%s %s) matches the DEFAULT ROUTE ONLY, "+
					"not every prefix, because the match keyword defaults to `exact`. "+
					"Write `%s %s orlonger` to mean every prefix, or keep this if the "+
					"default route is what you meant",
					name, i+1, r.Action, r.Prefix, r.Action, r.Prefix)
			}
		}
		warnShadowedRules(name, f.Rules, addf)
	}
	neighbors := make([]netip.Addr, 0, len(bg.Neighbors))
	for ip := range bg.Neighbors {
		neighbors = append(neighbors, ip)
	}
	sort.Slice(neighbors, func(i, j int) bool { return neighbors[i].Less(neighbors[j]) })
	for _, ip := range neighbors {
		n := bg.Neighbors[ip]
		if n == nil {
			continue
		}
		// A neighbor with no filter in a direction is dead in that direction.
		// Only the both-directions case is worth a warning: a receive-only or
		// announce-only session is ordinary operator practice, and warning on
		// every commit for a correct configuration is how warnings get ignored.
		// Dead in BOTH directions is a session that does nothing at all.
		if len(n.Import) == 0 && len(n.Export) == 0 {
			addf("bgp neighbor %s has no import and no export filter: it will accept "+
				"nothing and advertise nothing (filtering is default-deny)", ip)
		}
		// A CHAIN is one flat rule list -- `import [ a b ]` concatenates them and
		// the first match across the whole thing wins -- so a catch-all permit in
		// filter `a` makes every rule in `b` dead. Checking each filter on its own
		// misses exactly that, which is the shape the chain form invites: a
		// "martians" filter in front of a "customer-in" filter is right, and an
		// "accept-all" in front of anything is not.
		for _, d := range []struct {
			dir   string
			names []string
		}{{"import", n.Import}, {"export", n.Export}} {
			if len(d.names) < 2 {
				continue // a single filter was already checked on its own
			}
			warnShadowedRules(fmt.Sprintf("chain %s %v on neighbor %s", d.dir, d.names, ip),
				chainRules(bg, d.names), addf)
		}
		// LOCAL_PREF is not an inter-AS attribute: gobgp strips it from every
		// eBGP advertisement AFTER export policy runs, so the set action is
		// computed and thrown away. Only worth saying for an eBGP session.
		if n.PeerAS != 0 && n.PeerAS != bg.LocalAS {
			for _, fname := range n.Export {
				f := bg.Filters[fname]
				if f == nil {
					continue // Validate already refused this
				}
				for _, r := range f.Rules {
					if r.HasLocalPref {
						addf("bgp filter %s sets local-pref and is exported to eBGP neighbor %s: "+
							"local-pref is not sent between autonomous systems and is stripped "+
							"from the advertisement, so this has no effect on the peer", fname, ip)
						break
					}
				}
			}
		}
	}
}

// warnForwardingNAT reports a forwarding member that egresses a NAT-outside
// interface — the warning docs/DESIGN-IBF.md has promised since v1 and nothing
// ever emitted.
//
// It is a warning and not a refusal because an ordinary member moves only when
// it DIES: rare, already a failure, and arguably better than a black hole. An
// APPLICATION term is the case that is refused outright (validateForwardingApps),
// because there a mid-life move is not a failure mode, it is the feature
// working.
//
// What breaks either way: the translation was created on the old egress with an
// external address from that interface's pool, and the return traffic comes back
// to an address the new egress does not own.
func warnForwardingNAT(c *Config, addf func(string, ...any)) {
	appSteered := map[string]bool{} // groups an application term names: already refused
	for _, pl := range c.Forwarding.Policies {
		for _, t := range pl.Terms {
			if len(t.Application) > 0 && t.Forward != ForwardFIB {
				appSteered[t.Forward] = true
			}
		}
	}
	for _, gname := range sortedKeys(c.Forwarding.Groups) {
		if appSteered[gname] {
			continue
		}
		g := c.Forwarding.Groups[gname]
		tbl := GroupTable(g)
		for _, mname := range sortedKeys(g.Members) {
			lif, ok := memberEgress(c, tbl, g.Members[mname])
			if !ok || natRoleOf(c, lif) != "outside" {
				continue
			}
			addf("forwarding group %s: member %s egresses %s (nat outside). A flow that "+
				"moves to another member (because this one went down, or lost its BGP "+
				"path) keeps the translation it was given here, and its return traffic "+
				"comes back to an address the new egress does not own. Egress-dependent "+
				"NAT and return-path affinity are not implemented; "+
				"this router targets routed multi-homing",
				gname, mname, lifName(lif.Device, lif.VLAN))
		}
	}
}

// commaSep groups a count in threes, because these numbers are large enough
// that an operator reading 128016 next to 4194304 cannot compare them at a
// glance, and comparing them is the entire point of the message.
func commaSep(n uint64) string {
	s := fmt.Sprint(n)
	if len(s) <= 3 {
		return s
	}
	var b []byte
	for i, c := range []byte(s) {
		if i > 0 && (len(s)-i)%3 == 0 {
			b = append(b, ',')
		}
		b = append(b, c)
	}
	return string(b)
}

// isVirtualIf reports whether an interface has no packet source of its own: the
// irb pseudo-device, loopback pairs, GRE tunnels, bonds (their MEMBERS carry
// the sockets), and the tunnel-terminating drivers.
//
// One predicate, because it was two: the queue planner and this file each had
// their own copy of the list, and the planner's whole premise is that
// validation and the runner cannot disagree about which interfaces exist. The
// next virtual driver would have been added to one and not the other.
func isVirtualIf(name string, ifc *Interface) bool {
	if ifc == nil {
		return true
	}
	return name == IRBDevice || ifc.Loopback != nil || ifc.Tunnel != nil ||
		ifc.Bond != nil || ifc.Tailscale != nil || ifc.Wireguard != nil
}

// anyLinuxCP reports whether any interface (or VLAN subinterface) is mirrored
// into Linux. Without one there is no TAP, so no routing daemon can run and
// nothing can learn EVPN routes.
func anyLinuxCP(c *Config) bool {
	for _, ifc := range c.Interfaces {
		if ifc.LinuxCP != nil {
			return true
		}
		for _, sub := range ifc.VLANs {
			if sub != nil && sub.LinuxCP != nil {
				return true
			}
		}
	}
	return false
}

// LinuxCPHasAddr reports whether want is an address of some linux-cp interface,
// and therefore whether Linux (and so FRR) knows about it at all.
//
// Exported because the engine asks the same question when it builds an EVPN
// twin. It had its own byte-for-byte copy, which is how two answers to one
// question start disagreeing.
func LinuxCPHasAddr(c *Config, want netip.Addr) bool {
	for _, ifc := range c.Interfaces {
		if ifc.LinuxCP != nil {
			for _, a := range ifc.Addrs {
				if a.Addr() == want {
					return true
				}
			}
		}
		for _, sub := range ifc.VLANs {
			if sub == nil || sub.LinuxCP == nil {
				continue
			}
			for _, a := range sub.Addrs {
				if a.Addr() == want {
					return true
				}
			}
		}
	}
	return false
}

// validateTCPMSS checks every `tcp-mss`: a value in range (the parser's rule,
// repeated for configs that arrive as JSON), on a routed interface. A bridged
// one switches frames and never reaches the routing nodes that clamp.
func validateTCPMSS(c *Config, addf func(string, ...any)) {
	check := func(where string, v int, bridge string) {
		if v == 0 {
			return
		}
		if v != TCPMSSFromMTU && (v < 536 || v > MaxMTU-40) {
			addf("%s: tcp-mss %d out of range (536-%d, or mtu)", where, v, MaxMTU-40)
		}
		if bridge != "" {
			addf("%s: tcp-mss needs a routed interface (it is in bridge-domain %q)", where, bridge)
		}
	}
	for name, ifc := range c.Interfaces {
		if name == IRBDevice && ifc.TCPMSS != 0 {
			// The bare irb holds the units' defaults, and is not an interface;
			// (irb, 0) at runtime is unit 0, which has its own tcp-mss.
			addf("interface irb: tcp-mss goes on a unit (irb { unit N { tcp-mss ...; } })")
			continue
		}
		check("interface "+name, ifc.TCPMSS, ifc.Bridge)
		for vid, sub := range ifc.VLANs {
			check(unitWhere(name, vid), sub.TCPMSS, sub.Bridge)
		}
	}
}

// MaxMasqueradeFrom is the most `from` one masquerade rule takes. Each is a
// rule of its own in the dataplane, matched one by one, first match wins,
// for every packet from an inside interface.
const MaxMasqueradeFrom = 64

// unitWhere names a unit in a refusal: a single-tag one as it always was, a
// pair as it is named everywhere else (wan0.100.20).
func unitWhere(name string, vid wire.VLAN) string {
	if vid.IsStacked() {
		return "interface " + LogicalIf{Device: name, VLAN: vid}.Name()
	}
	return fmt.Sprintf("interface %s vlan %s", name, vid)
}
