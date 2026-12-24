package dataplane

import (
	"encoding/binary"
	"math/bits"
)

const (
	EthHeaderLen  = 14
	VlanTagLen    = 4
	IPv4HeaderLen = 20
	EtherTypeIPv4 = 0x0800
	EtherTypeVlan = 0x8100
)

// ErrorCode is a drop reason. One namespace covers every node,
// since there is a single drop node.
type ErrorCode = uint8

const (
	ErrNone ErrorCode = iota
	ErrNotIPv4
	ErrBadLength
	ErrBadVersion
	ErrBadChecksum
	ErrTTLExpired
	ErrNoRoute
	ErrFiltered         // dropped by a feature node (firewall/NAT policy)
	ErrACLDeny          // dropped by an ingress/egress ACL (explicit or implicit deny)
	ErrNoInterface      // tagged frame for a VLAN with no configured subinterface
	ErrArpPending       // next hop unresolved; dropped while ARP resolves
	ErrArpConsumed      // ARP packet processed (learned/ignored); not a fault
	ErrLocal            // addressed to one of our IPs; no host stack (punt later)
	ErrMTUExceeded      // too big for the egress interface MTU (ICMP Frag Needed / Packet Too Big)
	ErrFragNotImpl      // IPv4 too big with DF clear: would need fragmentation, which v1 doesn't implement
	ErrEncapNoRoom      // tunnel encap header won't fit remaining headroom (also bounds encap loops)
	ErrGREUnsupported   // GRE packet uses an unsupported flag (checksum/routing/version)
	ErrGREKeyMismatch   // GRE key absent/present/value mismatch vs the tunnel
	ErrIPv6HdrChain     // IPv6 header chain unwalkable (truncated / too many ext headers); ACL fails closed
	ErrTinyFragment     // TCP first fragment too short to hold the flags, or a TCP fragment at offset 1 that would overwrite them (RFC 1858); ACL fails closed
	ErrNetPolDeny       // dropped by endpoint network policy (the endpoint-policy node); distinct from acl-deny
	ErrLocalConsumed    // handed to a local consumer (claimed UDP port, host stack, control-plane tap): NOT loss
	ErrNoBuffer         // buffer pool exhausted at an injection point (local TX burst)
	ErrGSOSegmented     // GSO super-frame software-segmented for a chain-incapable egress: NOT loss (the segments forwarded)
	ErrGSOBadFrame      // GSO super-frame with an invalid/hostile descriptor (or over the segment cap): dropped, never mis-segmented
	ErrDiscardRoute     // matched a discard (blackhole) route: intentional silent FIB drop
	ErrMPLSDisabled     // MPLS frame on an interface without `mpls` enabled (arrived, deliberately refused)
	ErrMPLSNoLabel      // no LFIB entry for the label (the MPLS no-route)
	ErrMPLSReserved     // reserved label (router-alert 1, 3-15) — recognized, not supported
	ErrMPLSTTLExpired   // MPLS TTL expired (0 on arrival, or this hop's decrement would zero it)
	ErrMPLSBadHeader    // truncated label stack, no BoS within bounds, or payload not IPv4/IPv6
	ErrMPLSUnsupported  // MPLS multicast (0x8848), a labelled GSO chain, or an unsupported egress class
	ErrMPLSStackTooDeep // label stack deeper than mplsMaxLabels: kept separate from bad-header so
	// the anti-amplification bound is visible in `show errors` rather than
	// hidden among ordinary malformed stacks.
	ErrNoForwardingMember // a forwarding policy matched a group with no eligible
	// member and `fallback drop` (docs/DESIGN-IBF.md). Distinct from no-route:
	// the destination is routable, the operator chose to drop rather than let
	// it leave by a path the policy did not intend.
	ErrLinkLocal // IPv6 link-local source or destination that would have left the link (RFC 4291 §2.5.6)
	ErrMulticast // multicast destination (IPv6 ff00::/8, IPv4 224.0.0.0/4): no multicast routing, never forwarded by the unicast FIB
	// ErrTunnelDown: routed to a userspace tunnel interface (WireGuard,
	// Tailscale) that has no device attached: its node is stopped, failed to
	// start, or has not started yet. Dropped where the tunnel would have
	// taken it, so it can never leave a wire unencrypted.
	ErrTunnelDown
	// ErrMartianSrc / ErrMartianDst: an IPv4 or IPv6 address that no routed
	// packet may carry in that position (martianIPv4, martianIPv6): a
	// loopback, "this network", multicast or broadcast source, a loopback or
	// "this network" destination. Dropped at input, before any feature runs,
	// so a NAT rule cannot give such a packet a clean source.
	ErrMartianSrc
	ErrMartianDst
	// ErrIPv4Options: an IPv4 header whose options the router will not carry: a
	// source route (the sender picks the path, and can bounce packets off the
	// router), or an option list that cannot be walked. Every other option is
	// forwarded untouched.
	ErrIPv4Options
	// ErrDirectedBroadcast: addressed to the broadcast (or network) address of
	// one of the router's connected subnets, from another interface. Forwarding
	// it would have one remote sender reach every host on the subnet.
	ErrDirectedBroadcast
	// ErrLACPNotCollecting: a frame on a member of an LACP bond that LACP has
	// not placed in the bundle (no partner, the partner is another system
	// than the rest of the bundle, or the negotiation is not finished).
	// Only LACP itself is accepted on such a link.
	ErrLACPNotCollecting
	// ErrLACPNotDistributing: a packet for an LACP bond that LACP gives no
	// member to send on, or a frame of the router's own (an ARP or neighbor
	// request, a reply, a control-plane frame) for a member that LACP has
	// not placed in the bundle. Only LACP itself is sent on such a link.
	ErrLACPNotDistributing
	// ErrVRRPNotActive: a frame addressed to a virtual router MAC on an
	// interface where this router is not the Active Router of that virtual
	// router (it is a Backup, or the VRID is not configured there). The
	// Active Router forwards it; a second copy must not be.
	ErrVRRPNotActive
	// ErrVRRPAddress: a packet addressed to a VRRP virtual address the router
	// does not own, other than a ping it answers. Nothing listens on a
	// virtual address.
	ErrVRRPAddress
	// ErrL2ToSelf: a frame the gateway of a bridge domain sends into it for
	// a MAC that is the gateway's own. A neighbor entry gave a host the
	// gateway's MAC; there is no member to send such a frame out of.
	ErrL2ToSelf
	// ErrNotOurMAC: a unicast frame on a routed interface for a MAC that is
	// not the interface's own, nor a virtual router's there. A switch floods
	// a frame whose destination it has not learned to every port; routing
	// such a copy delivers the packet a second time.
	ErrNotOurMAC
	// ErrBFDRejected: UDP to the BFD port on an interface that runs BFD,
	// that is no single-hop control packet: its TTL / hop limit is not 255
	// (it came from off the link, RFC 5881 section 5), or it is longer than
	// any control packet. Dropped here, before it is copied for the daemon:
	// a flood of such packets would push the peers' own out of its queue.
	ErrBFDRejected
	// ErrPolFull: a packet the endpoint policy permits, the first of a
	// connection, that the policy session table has no room to record. The
	// reply could not be recognised without the session, so the packet is not
	// forwarded. It is counted apart from netpol-deny: no policy refused it.
	// An ICMP error the policy permits needs no session and is never dropped
	// for this reason.
	ErrPolFull
	// ErrLBDNATFull: the first packet of a connection to a DNAT VIP that the
	// load balancer's session table has no room to record. Without the
	// session the backend's reply could not be given the VIP's address
	// back, so the packet is not translated at all.
	ErrLBDNATFull
	// ErrLBDNATConflict: the first packet of a connection to a DNAT VIP
	// whose reply would be indistinguishable from the reply of a mapping
	// through another VIP or VIP port that the store still holds: the same
	// client address and port, to the same backend address and port. The
	// mapping that is there stays.
	ErrLBDNATConflict
	NumErrors
)

var ErrorNames = [NumErrors]string{
	ErrNone:             "none",
	ErrNotIPv4:          "not-ipv4",
	ErrBadLength:        "bad-length",
	ErrBadVersion:       "bad-version",
	ErrBadChecksum:      "bad-checksum",
	ErrTTLExpired:       "ttl-expired",
	ErrNoRoute:          "no-route",
	ErrFiltered:         "filtered",
	ErrACLDeny:          "acl-deny",
	ErrNoInterface:      "no-interface",
	ErrArpPending:       "arp-pending",
	ErrArpConsumed:      "arp-consumed",
	ErrLocal:            "local-delivery",
	ErrMTUExceeded:      "mtu-exceeded",
	ErrFragNotImpl:      "frag-not-implemented",
	ErrEncapNoRoom:      "encap-no-headroom",
	ErrGREUnsupported:   "gre-unsupported",
	ErrGREKeyMismatch:   "gre-key-mismatch",
	ErrIPv6HdrChain:     "ipv6-hdr-chain",
	ErrTinyFragment:     "tiny-fragment",
	ErrNetPolDeny:       "netpol-deny",
	ErrLocalConsumed:    "local-consumed",
	ErrNoBuffer:         "no-buffer",
	ErrGSOSegmented:     "gso-segmented",
	ErrGSOBadFrame:      "gso-bad-frame",
	ErrDiscardRoute:     "discard-route",
	ErrMPLSDisabled:     "mpls-disabled",
	ErrMPLSNoLabel:      "mpls-no-label",
	ErrMPLSReserved:     "mpls-reserved-label",
	ErrMPLSTTLExpired:   "mpls-ttl-expired",
	ErrMPLSBadHeader:    "mpls-bad-header",
	ErrMPLSUnsupported:  "mpls-unsupported",
	ErrMPLSStackTooDeep: "mpls-stack-too-deep",

	ErrNoForwardingMember:  "no-forwarding-member",
	ErrLinkLocal:           "link-local-scope",
	ErrMulticast:           "multicast-not-routed",
	ErrTunnelDown:          "tunnel-down",
	ErrMartianSrc:          "martian-source",
	ErrMartianDst:          "martian-destination",
	ErrIPv4Options:         "ipv4-options",
	ErrDirectedBroadcast:   "directed-broadcast",
	ErrLACPNotCollecting:   "lacp-not-collecting",
	ErrLACPNotDistributing: "lacp-not-distributing",
	ErrVRRPNotActive:       "vrrp-not-active",
	ErrVRRPAddress:         "vrrp-address",
	ErrL2ToSelf:            "l2-to-self",
	ErrNotOurMAC:           "not-our-mac",
	ErrBFDRejected:         "bfd-rejected",
	ErrPolFull:             "endpoint-policy-full",
	ErrLBDNATFull:          "lb-dnat-full",
	ErrLBDNATConflict:      "lb-dnat-conflict",
}

// isSuperFrame reports whether this packet is a GSO super-frame carried as a
// buffer chain with a virtio descriptor.
//
// The tunnel decap classifiers (VXLAN, GRE, GRE-over-IPv6) all refuse one: a
// super-frame never legitimately arrives as tunnel traffic, because its
// descriptor describes the OUTER packet, and decapsulating would leave the
// graph carrying a chain whose GSO metadata points at the wrong bytes. Refusing
// lets it fall through to ordinary local delivery, which is chain-safe.
func (m *PacketBuffer) isSuperFrame() bool { return m.GSOType != 0 }

// The per-packet stage helpers below are shared verbatim by the vector nodes
// and the scalar pipeline, so both modes execute identical forwarding logic.
// Each returns false after recording a drop reason in m.Error.

// Ethernet classification resolves the logical input interface (untagged -> the
// port's main interface; 802.1Q -> the matching subinterface, tag left in place
// with L3Off pointing past it) and checks the payload is IPv4, rewriting
// m.InputIf from physical port to logical interface: the subinterface demux. It
// is split in two so the dominant case stays inline in the node loops:
//
//	if dp.classifyEthFast(m, d) || dp.classifyEthSlow(m, d) { forward }
//
// classifyEthFast is the inlinable untagged-IPv4-on-known-port path (a Go
// inline budget is 80; a function that *calls* a fallback costs 57 for the
// call alone, so the composition must live at the call site).
// classifyEthSlow handles everything else — tagged frames, other
// EtherTypes, unknown interfaces — and assigns the drop reason.

// classifyEthFast returns true for untagged IPv4 on a configured port.
// It sets no error; callers fall through to classifyEthSlow.
func (dp *Dataplane) classifyEthFast(m *PacketBuffer, data []byte) bool {
	if len(data) < EthHeaderLen || data[12] != 0x08 || data[13] != 0x00 {
		return false
	}
	u := dp.ifs.untaggedIf
	p := m.InputIf
	if int(p) >= len(u) || u[p] == 0 {
		return false
	}
	m.InputIf = u[p] - 1
	m.L3Off = EthHeaderLen
	return true
}

// classifyEthSlow is the complete classifier: 802.1Q demux, ARP steering,
// and every error disposition. Reached only for frames classifyEthFast
// declined; returns the ethernet-input arc to take.
func (dp *Dataplane) classifyEthSlow(m *PacketBuffer, data []byte) uint8 {
	if len(data) < EthHeaderLen {
		m.Error = ErrBadLength
		return EthNextDrop
	}
	et := binary.BigEndian.Uint16(data[12:14])
	l3 := uint16(EthHeaderLen)
	if et == etherTypeSlow && dp.consumeSlow(m.InputIf, data) {
		// LACP on a bond member: m.InputIf is still the physical port, and
		// the protocol is per link. Before the bridge branch below, since
		// a bridged bond must not switch its own LACPDUs.
		m.Error = ErrLocalConsumed
		return EthNextDrop
	}
	if et == EtherTypeVlan {
		if len(data) < EthHeaderLen+VlanTagLen {
			m.Error = ErrBadLength
			return EthNextDrop
		}
		port := m.InputIf
		vid := binary.BigEndian.Uint16(data[14:16]) & 0xfff
		var e uint16
		if int(port) < len(dp.ifs.vlans) && dp.ifs.vlans[port] != nil {
			e = dp.ifs.vlans[port][vid]
		}
		if e == 0 {
			// No unit of this tag. Only a service-vlan with protocol 802.1q can
			// still take the frame (its second tag names the unit), and a port
			// with none drops it, as it always did.
			arc, inner, st := dp.classifyServiceQ(m, data, vid)
			if st != stackedInner {
				return arc
			}
			et, l3 = inner, EthHeaderLen+2*VlanTagLen
			goto classified
		}
		m.InputIf = e - 1
		if dp.ifL2Bd[m.InputIf] != 0 { // subinterface in L2 mode: bridge
			m.L3Off = EthHeaderLen + VlanTagLen
			return EthNextL2
		}
		et = binary.BigEndian.Uint16(data[16:18])
		l3 = EthHeaderLen + VlanTagLen
	} else {
		if et == etherTypeQinQ {
			// an 802.1ad tag with units of the port under its service tag
			switch st, arc, inner := dp.classifyServiceAD(m, data); st {
			case stackedAnswered:
				return arc
			case stackedInner:
				et, l3 = inner, EthHeaderLen+2*VlanTagLen
				goto classified
			}
		}
		if l2 := dp.ifs.l2Untagged; int(m.InputIf) < len(l2) && l2[m.InputIf] != 0 {
			// port's untagged interface is in L2 mode: bridge every EtherType
			m.InputIf = l2[m.InputIf] - 1
			m.L3Off = EthHeaderLen
			return EthNextL2
		} else if et == EtherTypeIPv4 {
			// untagged IPv4, but no interface (the fast path already said no)
			m.Error = ErrNoInterface
			return EthNextDrop
		} else if et == etherTypeARP || et == EtherTypeIPv6 || et == EtherTypeMPLS || et == etherTypeMPLSMcast {
			// untagged ARP/IPv6/MPLS still need interface classification
			u := dp.ifs.untaggedIf
			if int(m.InputIf) >= len(u) || u[m.InputIf] == 0 {
				m.Error = ErrNoInterface
				return EthNextDrop
			}
			m.InputIf = u[m.InputIf] - 1
		} else if u := dp.ifs.untaggedIf; et <= maxLLCLength && int(m.InputIf) < len(u) && u[m.InputIf] != 0 {
			// untagged 802.3 frame (a length, not an EtherType): classified so
			// the switch below can hand an OSI frame to the interface's twin
			m.InputIf = u[m.InputIf] - 1
		} else {
			m.Error = ErrNotIPv4
			return EthNextDrop
		}
	}
classified:
	m.L3Off = l3
	switch et {
	case EtherTypeIPv4:
		return EthNextIP4
	case EtherTypeIPv6:
		return EthNextIP6
	case etherTypeARP:
		return EthNextArp
	case EtherTypeMPLS:
		if int(m.InputIf) < len(dp.ifMpls) && dp.ifMpls[m.InputIf] {
			return EthNextMpls
		}
		m.Error = ErrMPLSDisabled // arrived on an interface without `mpls` enabled
		return EthNextDrop
	case etherTypeMPLSMcast:
		m.Error = ErrMPLSUnsupported
		return EthNextDrop
	default:
		if et <= maxLLCLength && dp.puntOSI(m, data, l3) {
			m.Error = ErrLocalConsumed // the routing daemon on the twin has it
			return EthNextDrop
		}
		m.Error = ErrNotIPv4
		return EthNextDrop
	}
}

// What the demultiplexing of a unit behind two tags decided.
const (
	stackedNotOurs  uint8 = iota // the frame is not one of the port's units: treat it as before
	stackedAnswered              // arc is the whole answer (a drop, with its error set)
	stackedInner                 // m.InputIf is the unit; go on with the inner EtherType, the L3 header at 22
)

// classifyServiceAD demultiplexes a frame whose outer tag is 802.1ad on a port
// that has units under some service tag with protocol 802.1ad. A service tag
// with no unit is not ours (a frame bridged, say, stays bridged); under one
// that has, only a customer tag that is an 802.1Q one names a unit.
func (dp *Dataplane) classifyServiceAD(m *PacketBuffer, data []byte) (st, arc uint8, inner uint16) {
	port := m.InputIf
	if int(port) >= len(dp.ifs.svcAD) || dp.ifs.svcAD[port] == nil {
		return stackedNotOurs, 0, 0
	}
	if len(data) < EthHeaderLen+2 { // the service tag's TCI is not there
		m.Error = ErrBadLength
		return stackedAnswered, EthNextDrop, 0
	}
	t := dp.ifs.svcAD[port].at(binary.BigEndian.Uint16(data[14:16]))
	if t == nil {
		return stackedNotOurs, 0, 0
	}
	arc, inner, st = dp.classifyPair(m, data, t)
	return st, arc, inner
}

// classifyServiceQ is the same for a frame whose single 802.1Q tag, vid, found
// no unit of the port: the tag may be the service tag of a service-vlan with
// protocol 802.1q. It answers the frame in every case, being reached only from
// where it was dropped.
func (dp *Dataplane) classifyServiceQ(m *PacketBuffer, data []byte, vid uint16) (arc uint8, inner uint16, st uint8) {
	port := m.InputIf
	if int(port) < len(dp.ifs.svcQ) && dp.ifs.svcQ[port] != nil {
		if t := dp.ifs.svcQ[port].at(vid); t != nil {
			return dp.classifyPair(m, data, t)
		}
	}
	m.Error = ErrNoInterface
	return EthNextDrop, 0, stackedAnswered
}

// classifyPair reads the customer tag of a frame under a service tag that has
// units, t being their table: stackedInner for a unit of the port (an 802.1Q
// customer tag that names one), else a drop with its reason.
func (dp *Dataplane) classifyPair(m *PacketBuffer, data []byte, t *vlanTable) (arc uint8, inner uint16, st uint8) {
	if len(data) >= EthHeaderLen+2*VlanTagLen && binary.BigEndian.Uint16(data[16:18]) == EtherTypeVlan {
		if e := t[binary.BigEndian.Uint16(data[18:20])&0xfff]; e != 0 && dp.ifL2Bd[e-1] == 0 {
			m.InputIf = e - 1
			return 0, binary.BigEndian.Uint16(data[20:22]), stackedInner
		}
	}
	if len(data) < EthHeaderLen+2*VlanTagLen {
		m.Error = ErrBadLength
		return EthNextDrop, 0, stackedAnswered
	}
	// no unit for this customer tag, or a unit behind two tags that is in a
	// bridge domain (never bridged), or a customer tag that is not 802.1Q
	m.Error = ErrNoInterface
	return EthNextDrop, 0, stackedAnswered
}

// maxLLCLength is the largest value of the two bytes after the source MAC
// (or after an 802.1Q tag) that is a frame length rather than an EtherType
// (IEEE 802.3: 1500 and below is a length, 0x0600 and above a type).
const maxLLCLength = 1500

// puntOSI hands an OSI frame to the Linux twin of a linux-cp interface and
// reports whether it did. IS-IS does not run over IP: its PDUs ride directly
// on Ethernet as 802.3 frames with an LLC header (DSAP and SSAP 0xFE, control
// 0x03) and no EtherType, so nothing in the IP, ARP or ND nodes ever sees
// them. Without this hand-off `isisd` on the twin sent hellos the neighbour
// heard and never heard one back: every adjacency sat in Initializing.
//
// Only the OSI service access point is taken. Other LLC traffic (spanning
// tree, LLDP's cousins, NetBIOS) has no consumer on a routed interface and
// keeps its not-ipv4 drop, so a switch port's chatter does not reach the
// control-plane queue that ARP and OSPF share. l3 is where the LLC header
// starts: 14, or 18 behind a VLAN tag (the tag stays on, the trunk's twin
// demultiplexes it).
func (dp *Dataplane) puntOSI(m *PacketBuffer, data []byte, l3 uint16) bool {
	if !dp.ifLCP(m.InputIf) || len(data) < int(l3)+3 {
		return false
	}
	if data[l3] != 0xfe || data[l3+1] != 0xfe || data[l3+2] != 0x03 {
		return false
	}
	return dp.puntToTap(m.InputIf, data)
}

// validateIPv4 performs the ip4-input checks. Nearly every header is plain, and
// plain means valid, so there are two places for a check, in this order:
//
//   - ipv4Plain must be false for every packet that the check refuses. This is
//     what makes the check work at all: here, and in ip4-input, which asks
//     ipv4Plain itself, in a loop of its own (ip4SkipPlain).
//   - judgeIPv4 then refuses the packet and names the reason.
//
// TestPlainIsValid finds a packet that is plain and that judgeIPv4 refuses.
func validateIPv4(m *PacketBuffer, data []byte) bool {
	if l3 := int(m.L3Off); len(data) >= l3+IPv4HeaderLen {
		h := (*[IPv4HeaderLen]byte)(data[l3 : l3+IPv4HeaderLen : l3+IPv4HeaderLen])
		if ipv4Plain(h, len(data)-l3) && checksumValid20(h) {
			return true
		}
	}
	return judgeIPv4(m, data)
}

// ipv4Plain is true for a header of the ordinary kind: 20 bytes, a TTL, unicast
// addresses, and all of the packet in one buffer. room is how many bytes the
// packet has from the header on. With a good checksum (checksumValid20) such a
// header is valid, and nothing else looks at it.
//
// It has to stay small enough to inline (TestShortLoopsMakeNoCalls). A check
// that does not fit may be coarser here: false only means that judgeIPv4 is
// asked.
func ipv4Plain(h *[IPv4HeaderLen]byte, room int) bool {
	n := int(binary.BigEndian.Uint16(h[2:4]))
	return h[0] == 0x45 && n >= IPv4HeaderLen && n <= room && h[8] != 0 &&
		h[12]-1 < 223 && h[16]-1 < 223 && h[12] != 127 && h[16] != 127
}

// judgeIPv4 is validateIPv4 for a header that is not plain: header presence,
// version/IHL, total length sanity, TTL, checksum, addresses. It names the
// reason of a drop in m.Error. For a plain header it would say yes.
func judgeIPv4(m *PacketBuffer, data []byte) bool {
	l3 := int(m.L3Off)
	if len(data) < l3+IPv4HeaderLen {
		m.Error = ErrBadLength
		return false
	}
	h := data[l3 : l3+IPv4HeaderLen : l3+IPv4HeaderLen]
	if h[0] != 0x45 { // options, or not IPv4 at all
		return validateIPv4Options(m, data)
	}
	totalLen := int(binary.BigEndian.Uint16(h[2:4]))
	// A GSO super-frame's payload spans the chain tails, so its IP total length
	// legitimately exceeds this head buffer; the kernel already validated it and
	// the graph only ever touches headers, which live in the head. Keep the lower
	// bound (a header shorter than IPv4HeaderLen is always malformed).
	if totalLen < IPv4HeaderLen || (m.GSOType == 0 && totalLen > len(data)-l3) {
		m.Error = ErrBadLength
		return false
	}
	if h[8] == 0 { // TTL already expired
		m.Error = ErrTTLExpired
		return false
	}
	if !ChecksumValid(h) {
		m.Error = ErrBadChecksum
		return false
	}
	// Addresses that are never forwarded. One compare per address covers the
	// first octets 0 and 224-255 (o-1 wraps 0 to 255); 127 is the other.
	if s, d := h[12], h[16]; s-1 >= 223 || d-1 >= 223 || s == 127 || d == 127 {
		if e := martianIPv4(h); e != ErrNone {
			m.Error = e
			return false
		}
	}
	return true
}

// checksumValid20 is ChecksumValid for a 20-byte header that is not all zero.
// A one's complement sum may be taken over words of any size and in either
// byte order (RFC 1071). It is all ones exactly when the plain sum is a
// multiple of 0xffff, and a carry out of 64 bits counts 1 in that respect.
// (Adding it cannot carry again: the last word added has only 32 bits.)
func checksumValid20(h *[IPv4HeaderLen]byte) bool {
	sum, c := bits.Add64(binary.LittleEndian.Uint64(h[0:8]), binary.LittleEndian.Uint64(h[8:16]), 0)
	sum, c = bits.Add64(sum, uint64(binary.LittleEndian.Uint32(h[16:20])), c)
	return (sum+c)%0xffff == 0
}

// validateIPv4Options is judgeIPv4 for a header that is not the plain 20
// bytes: the same checks over the length the IHL names, and the option list.
//
// Options are forwarded as they came. The router does not act on them in
// transit: a record-route or timestamp option leaves with the slots it arrived
// with, and a router-alert packet is forwarded like any other (the protocols
// that use it address the routing daemon, and a linux-cp interface punts
// those before this check). Two things are refused, both counted ipv4-options:
// loose and strict source routes (RFC 7126 4.3, 4.4), wherever they sit in the
// list, and a list that cannot be walked to its end.
//
// Everything past ip4-input finds the transport header by the IHL; the two
// tunnel decapsulators that do not (isGREArrival, isVXLANArrival) decline a
// header with options.
func validateIPv4Options(m *PacketBuffer, data []byte) bool {
	l3 := int(m.L3Off)
	ihl := int(data[l3]&0x0f) * 4
	if data[l3]>>4 != 4 || ihl < IPv4HeaderLen {
		m.Error = ErrBadVersion
		return false
	}
	if len(data) < l3+ihl {
		m.Error = ErrBadLength
		return false
	}
	h := data[l3 : l3+ihl : l3+ihl]
	totalLen := int(binary.BigEndian.Uint16(h[2:4]))
	if totalLen < ihl || (m.GSOType == 0 && totalLen > len(data)-l3) {
		m.Error = ErrBadLength
		return false
	}
	if h[8] == 0 {
		m.Error = ErrTTLExpired
		return false
	}
	if !ChecksumValid(h) {
		m.Error = ErrBadChecksum
		return false
	}
	if !ipv4OptionsForwardable(h[IPv4HeaderLen:]) {
		m.Error = ErrIPv4Options
		return false
	}
	if e := martianIPv4(h); e != ErrNone {
		m.Error = e
		return false
	}
	return true
}

// ipv4OptionsForwardable walks an option list (RFC 791 3.1): type 0 ends it
// and what follows is padding, type 1 is a single byte, every other type is
// followed by a length that counts the type and length bytes and must stay
// inside the header.
func ipv4OptionsForwardable(opts []byte) bool {
	for i := 0; i < len(opts); {
		switch t := opts[i]; t {
		case 0:
			return true
		case 1:
			i++
		case 131, 137: // loose, strict source route
			return false
		default:
			if i+1 >= len(opts) {
				return false
			}
			n := int(opts[i+1])
			if n < 2 || i+n > len(opts) {
				return false
			}
			i += n
		}
	}
	return true
}

// martianIPv4 names the reason a packet with these addresses is not forwarded,
// or ErrNone. h is the 20-byte base header.
//
//   - Destination 255.255.255.255 is for every host on the link, the router
//     included, and nothing here listens for it: local-delivery. (It is
//     checked first: a DHCP client sends it from 0.0.0.0, which is not an
//     attack.)
//   - Destination 224.0.0.0/4: there is no multicast routing, and without
//     this a default route carried it out as unicast. The link-local control
//     groups an lcp interface punts never get here (ip4-input punts first).
//   - Source 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4 or 255.255.255.255 (RFC 1812
//     5.3.7, RFC 1122 3.2.1.3): nobody can answer it, and it is the usual
//     shape of a spoofed packet.
//   - Destination 0.0.0.0/8 or 127.0.0.0/8.
//
// 240.0.0.0/4 other than the broadcast address is forwarded like any unicast
// address, which is what Linux does.
func martianIPv4(h []byte) ErrorCode {
	src := binary.BigEndian.Uint32(h[12:16])
	dst := binary.BigEndian.Uint32(h[16:20])
	switch {
	case dst == 0xffffffff:
		return ErrLocal
	case dst>>28 == 0xe:
		return ErrMulticast
	case src>>24 == 0, src>>24 == 127, src>>28 == 0xe, src == 0xffffffff:
		return ErrMartianSrc
	case dst>>24 == 0, dst>>24 == 127:
		return ErrMartianDst
	}
	return ErrNone
}

// ipv4FirstFragment reports whether this IPv4 packet carries the L4 header,
// i.e. its fragment offset is 0 (an unfragmented packet, or the first fragment).
// A NON-first fragment (offset != 0) has payload where the L4 header would be,
// so its "ports" must never be read for ACL/NAT and its "L4 checksum" must never
// be rewritten. The caller must have validated len(data) >= l3+IPv4HeaderLen.
func ipv4FirstFragment(data []byte, l3 int) bool {
	return binary.BigEndian.Uint16(data[l3+6:l3+8])&0x1fff == 0
}

// lookupIPv4 resolves the destination through the input interface's
// IPv4 FIB (dense binding array -> 16-8-8 trie, 2-4 loads total) and
// records the adjacency index in the buffer metadata.
func (dp *Dataplane) lookupIPv4(m *PacketBuffer, data []byte) bool {
	l3 := int(m.L3Off)
	dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
	fib := dp.v4Fibs[dp.ifV4Fib[m.InputIf]]
	adj := fib.Lookup(dst)
	if m.NextHop >= fwdMemberSelMin {
		adj = dp.fwdOverride(m, adj, false) // Intent-Based Forwarding (forwarding.go)
	}
	if fwdKind(adj) == fwdDrop { // discard (blackhole) route: intentional drop
		m.Error = ErrDiscardRoute
		return false
	}
	if fwdIsObj(adj) { // rare: ECMP/other object — flat single-path skips this
		adj = dp.resolveFwd(adj, flowHash4(data, l3))
	}
	if adj == 0 {
		m.Error = ErrNoRoute
		return false
	}
	m.NextHop = adj
	return true
}

// rewriteIPv4 decrements TTL with an RFC 1624 incremental checksum update (no
// full recompute), then replaces the ingress L2 header with the adjacency's
// pre-formed one, written backwards from the IP header. buf is the FULL buffer
// (not the trimmed packet view): when the egress header is longer than the
// ingress one — untagged in, tagged out — the write extends into the buffer's
// headroom.
func (dp *Dataplane) rewriteIPv4(id BufferID, m *PacketBuffer, buf []byte) bool {
	l3 := int(m.DataOff) + int(m.L3Off)
	ttl := buf[l3+8]
	if ttl <= 1 {
		m.Error = ErrTTLExpired
		return false
	}
	if !dp.Pool.IsLocal(id) { // router-originated: keeps the TTL it was given
		buf[l3+8] = ttl - 1
		// TTL is the high byte of the word at offset 8, so the word decreased by
		// 0x0100 and the one's-complement checksum increases by 0x0100.
		c := uint32(binary.BigEndian.Uint16(buf[l3+10:l3+12])) + 0x0100
		if c >= 0xffff {
			c++ // end-around carry; uint16 truncation below completes the fold
		}
		binary.BigEndian.PutUint16(buf[l3+10:l3+12], uint16(c))
	}

	adj := &dp.Adj[m.NextHop]
	if dp.hasTCPMSS && dp.tcpMSSAsks(dp.Pool.rxIf(id, m), adj.IfID) {
		dp.clampTCPMSS4(id, m, buf, l3, adj.IfID)
	}
	rw := adj.rw()
	l2len := len(rw)
	newOff := l3 - l2len
	if newOff < 0 { // a 22-byte header (two tags) can outgrow what a tunnel encap left
		m.Error = ErrEncapNoRoom
		return false
	}
	copy(buf[newOff:l3], rw)
	dp.shiftGSOForL2(id, m, int(m.L3Off), l2len)
	m.Length = m.Length - m.L3Off + uint16(l2len)
	m.DataOff = uint16(newOff)
	m.L3Off = uint16(l2len)
	m.OutputIf = adj.Port
	return true
}

// ChecksumIPv4 computes the value for the header checksum field (the field
// itself must be zero, or its current value is folded in — pass a header
// with the checksum bytes zeroed to get the store value).
func ChecksumIPv4(h []byte) uint16 {
	return ^onesComplementSum(h)
}

// ChecksumUpdate32 incrementally adjusts an IPv4 header checksum after a
// 32-bit field (e.g. an address) changes from old to new — RFC 1624
// (HC' = ~(~HC + ~m + m')) so NAT-style rewrites never recompute the full
// header sum. Feed it the current checksum field value; store the result.
func ChecksumUpdate32(csum uint16, old, new uint32) uint16 {
	sum := uint32(^csum)
	sum += ^(old >> 16) & 0xffff
	sum += (new >> 16) & 0xffff
	sum += ^old & 0xffff
	sum += new & 0xffff
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// checksumPartialUpdate32 is ChecksumUpdate32 for a checksum field that holds
// a pseudo-header PARTIAL (CHECKSUM_PARTIAL, virtio NEEDS_CSUM): the running
// one's-complement sum itself, which whoever segments the super-frame folds
// the payload into and only then complements. Feeding that field to
// ChecksumUpdate32 as if it were a finished checksum applies the delta with
// the wrong sign: every segment then leaves with a checksum off by twice the
// address change, and a receiver that verifies it drops them all.
func checksumPartialUpdate32(sum uint16, old, new uint32) uint16 {
	return ^ChecksumUpdate32(^sum, old, new)
}

// ChecksumUpdate16 incrementally adjusts a checksum after a 16-bit field
// (e.g. a TCP/UDP port) changes — the RFC 1624 identity for one word.
func ChecksumUpdate16(csum, old, new uint16) uint16 {
	sum := uint32(^csum) + uint32(^old&0xffff) + uint32(new)
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ChecksumValid reports whether an IPv4 header (including its checksum
// field) verifies: the one's-complement sum over the header must be all-ones.
func ChecksumValid(h []byte) bool {
	return onesComplementSum(h) == 0xffff
}
