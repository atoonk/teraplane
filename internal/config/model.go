// Package config holds the typed desired-state model — the single source
// of truth the design doc (docs/DESIGN-MGMT.md) mandates. The config file,
// the REST API, JSON import/export, and tests all translate into this
// model; the parser, canonical printer, validator, and differ all operate
// on it. Nothing else in the system defines configuration shape.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Config is the root of the desired state.
type Config struct {
	System       System                   `json:"system,omitempty"`
	Interfaces   map[string]*Interface    `json:"interfaces"`
	Routing      Routing                  `json:"routing"`
	Bridges      map[string]*BridgeDomain `json:"bridgeDomains,omitempty"`
	NAT          NAT                      `json:"nat,omitempty"`
	ACL          map[string]*ACLFilter    `json:"acl,omitempty"`          // named stateless IPv4 filters
	Policers     map[string]*Policer      `json:"policers,omitempty"`     // named token buckets for `action rate-limit <name>`
	LoadBalancer LoadBalancer             `json:"loadBalancer,omitempty"` // L4 Maglev-style load balancer (docs/DESIGN-LB.md)
	// MPLS is the label-switching configuration: which interfaces accept
	// labelled frames, and the static label routes (swap/PHP/pop). Labelled
	// IP routes (imposition) live on the routes themselves (Route.Labels).
	// nil = MPLS off.
	MPLS *MPLSConfig `json:"mpls,omitempty"`
	// Forwarding is Intent-Based Forwarding (docs/DESIGN-IBF.md): named
	// forwarding groups (a set of egress members with weights and runtime
	// state) and forwarding policies (classify traffic, then forward it via a
	// group instead of letting the FIB decide). Empty = off, and the feature
	// costs nothing.
	Forwarding Forwarding `json:"forwarding,omitempty"`
	// Workloads is the runtime-managed workload networking capability: it
	// forces the lb4 and endpoint-policy feature nodes into the graph (and
	// config-driven nat44 out) so a workload control plane can program
	// service VIPs, endpoint ports, and policy programs live. It names the
	// CAPABILITY, not a controller: any orchestrator's controller sets it
	// (today teraplane -kubeconfig, the Kubernetes one; docs/DESIGN-K8S-CNI.md).
	// Boot-flag-derived, not config grammar; not persisted.
	Workloads bool `json:"-"`
}

// LoadBalancer is the L4 load-balancer config: named VIPs, each a Maglev-style
// consistent-hash service over a backend pool (docs/DESIGN-LB.md). Backends may
// be seeded statically here, but are normally driven live by an external
// health-check agent over the API (a later phase).
type LoadBalancer struct {
	VIPs map[string]*VIP `json:"vips,omitempty"`
}

func (l LoadBalancer) empty() bool { return len(l.VIPs) == 0 }

// VIP is one virtual service: an (address, protocol, port) load-balanced across a
// backend pool by a forwarding mode.
type VIP struct {
	Address  netip.Addr `json:"address"`
	Protocol string     `json:"protocol"` // tcp | udp
	Port     uint16     `json:"port"`     // L4 service port
	Mode     string     `json:"mode"`     // dsr-l2 | dsr-encap (dnat later)
	// EncapSource is the outer IPv4 source address for dsr-encap mode (the
	// balancer's address the backend accepts IP-in-IP from). Required for
	// dsr-encap, unused otherwise.
	EncapSource netip.Addr  `json:"encapSource,omitempty"`
	Backends    []LBBackend `json:"backends,omitempty"` // optional static seeds (usually API-driven)
}

// LBBackend is one static backend seed: an address and a weight (0 = drained).
type LBBackend struct {
	Address netip.Addr `json:"address"`
	Weight  uint16     `json:"weight"`
}

// Policer is a named rate limiter referenced by an ACL term's `action rate-limit
// <name>` (docs/DESIGN-ACL-ACTIONS.md). It holds one or more `rate-limit` caps — a
// bit-rate and/or a packet-rate — and matching traffic must conform to ALL of them
// (the tightest binds, so ordering is irrelevant); exceeding any cap drops the packet.
// All terms and interfaces referencing the same name share its buckets.
//
// Buckets are per-worker. teraplane defaults to ONE worker over all interfaces, so a
// named policer is a true shared aggregate and enforces its rate exactly — the common
// case. Only with explicit multi-queue (`queues N`, N workers) does state split, and
// the aggregate becomes rate × N (a documented caveat; a cross-worker bucket via
// shared atomics is possible but unbuilt — niche).
type Policer struct {
	Limits []PolicerLimit `json:"limits"`          // one or more caps, all enforced
	Burst  uint64         `json:"burst,omitempty"` // bytes, for the bit-rate cap; 0 = default
}

// PolicerLimit is one `rate-limit <rate> [pps]` cap.
type PolicerLimit struct {
	Rate uint64 `json:"rate"`          // bits/s (byte cap) or packets/s (pps cap)
	PPS  bool   `json:"pps,omitempty"` // true = packet-rate cap
}

// ACLFilter is a named stateless IPv4 access list: an ordered list of terms
// (docs/DESIGN-ACL.md). Interfaces attach filters per direction.
type ACLFilter struct {
	// Family is the default address family every term inherits unless it sets
	// its own: "inet" (IPv4) | "inet6" (IPv6) | "bridge" (L2) | "any". Empty is
	// the same as "any" — a term then applies to whichever family its address
	// match implies, or to all families if it has no address (nftables `inet`).
	Family string `json:"family,omitempty"`
	// DefaultAction is applied when no term matches: "permit" | "deny". Empty
	// means "fall through" to the next attached filter (and the interface's
	// implicit final deny if this is the last).
	DefaultAction string     `json:"defaultAction,omitempty"`
	Terms         []*ACLTerm `json:"terms,omitempty"`
}

// NormalizeACLFamily canonicalizes an ACL family token to inet|inet6|bridge|any
// (accepting common Junos/Cisco aliases). ok is false for an unknown token.
func NormalizeACLFamily(s string) (canonical string, ok bool) {
	switch s {
	case "inet", "ipv4":
		return "inet", true
	case "inet6", "ipv6":
		return "inet6", true
	case "bridge", "ethernet-switching", "ethernet":
		return "bridge", true
	case "any":
		return "any", true
	}
	return "", false
}

// ACLMatch is the match half of a rule: which packets (and, for the flow-aware
// fields, which conversations) it selects. Every field is optional; an omitted
// field is a wildcard, and the fields that are set are ANDed.
//
// It is shared by two consumers with different action vocabularies: ACLTerm
// (permit/deny/reject/rate-limit, docs/DESIGN-ACL-ACTIONS.md) and
// ForwardingTerm (forward via a group, docs/DESIGN-IBF.md). Sharing the match
// half means one grammar, one validator, and one compiled matcher rather than
// two that drift. It does NOT mean every field is legal everywhere: a
// forwarding decision is made once for a flow and then held, so only the
// first-packet, flow-stable fields are accepted there (see MatchScope).
//
// A new match field must also be handled in termOpens (acl_warning.go), which
// otherwise takes a term that has it for one that matches every packet.
type ACLMatch struct {
	Family      string        `json:"family,omitempty"` // "" inherits the filter's; inet|inet6|bridge|any
	Source      *netip.Prefix `json:"source,omitempty"`
	Destination *netip.Prefix `json:"destination,omitempty"`
	Protocol    string        `json:"protocol,omitempty"` // tcp | udp | icmp | <number>
	SrcPort     *PortRange    `json:"sourcePort,omitempty"`
	DstPort     *PortRange    `json:"destinationPort,omitempty"`
	// SrcPorts/DstPorts are the LIST forms — `destination-port [ 80 443 ]`.
	// A single value binds to the singular field (the original wire format);
	// two or more bind here. The two are mutually exclusive per direction by
	// construction in the parser.
	SrcPorts []PortRange `json:"sourcePorts,omitempty"`
	DstPorts []PortRange `json:"destinationPorts,omitempty"`
	// DDoS-oriented match fields (docs/DESIGN-DDOS-FILTER.md), all re-checked on a
	// classifier hit (never part of the tuple-space key):
	TCPFlags     string     `json:"tcpFlags,omitempty"`     // e.g. "syn" or "syn,!ack" — (flags & mask)==value; TCP only
	PacketLength *PortRange `json:"packetLength,omitempty"` // IP total-length range (N or N-M)
	Fragment     string     `json:"fragment,omitempty"`     // "" any | "yes" (is a fragment) | "no"
	ICMPType     *int       `json:"icmpType,omitempty"`     // ICMP/ICMPv6 type 0-255; needs protocol icmp|icmpv6
	ICMPCode     *int       `json:"icmpCode,omitempty"`     // ICMP/ICMPv6 code 0-255
	// State is the connection-state match (docs/DESIGN-DPI.md M2): any of
	// new | established | invalid, matching if the packet's flow is in one of
	// them. A term carrying it makes its filter track flows, and the flow
	// table turns itself on for the box — a stateful rule that silently did
	// nothing because a separate switch was off would be a trap, not a knob.
	State []string `json:"state,omitempty"`
	// Application is the term's application match (docs/DESIGN-DPI.md M4):
	// stable classifier-independent names, resolved against the active
	// classifier's catalog when the config is programmed — an unknown name is
	// a commit error, never a silently-unmatchable term. Requires
	// `system dpi { enable; }`.
	Application []string `json:"application,omitempty"`
	// Geo matches (source-country / destination-country / source-asn /
	// destination-asn): where an address is registered, from the database
	// `system geoip { }` names. Country codes are ISO 3166-1 alpha-2 and are
	// validated against the fixed ISO list at commit — there is nothing to
	// resolve against a loaded database, so geo policy is valid before one has
	// been downloaded. Requires a configured `system geoip { }` block.
	SrcCountry []string `json:"sourceCountry,omitempty"`
	DstCountry []string `json:"destinationCountry,omitempty"`
	SrcASN     []uint32 `json:"sourceAsn,omitempty"`
	DstASN     []uint32 `json:"destinationAsn,omitempty"`
}

// clone deep-copies every slice and pointer so an edit to one copy of a match
// can never reach another (a candidate config is cloned from the active one).
func (m ACLMatch) clone() ACLMatch {
	out := m
	if m.Source != nil {
		v := *m.Source
		out.Source = &v
	}
	if m.Destination != nil {
		v := *m.Destination
		out.Destination = &v
	}
	if m.SrcPort != nil {
		v := *m.SrcPort
		out.SrcPort = &v
	}
	if m.DstPort != nil {
		v := *m.DstPort
		out.DstPort = &v
	}
	if m.PacketLength != nil {
		v := *m.PacketLength
		out.PacketLength = &v
	}
	if m.ICMPType != nil {
		v := *m.ICMPType
		out.ICMPType = &v
	}
	if m.ICMPCode != nil {
		v := *m.ICMPCode
		out.ICMPCode = &v
	}
	out.SrcPorts = append([]PortRange(nil), m.SrcPorts...)
	out.DstPorts = append([]PortRange(nil), m.DstPorts...)
	out.State = append([]string(nil), m.State...)
	out.Application = append([]string(nil), m.Application...)
	out.SrcCountry = append([]string(nil), m.SrcCountry...)
	out.DstCountry = append([]string(nil), m.DstCountry...)
	out.SrcASN = append([]uint32(nil), m.SrcASN...)
	out.DstASN = append([]uint32(nil), m.DstASN...)
	return out
}

// empty reports whether the match selects everything (no field set).
func (m ACLMatch) empty() bool {
	return m.Family == "" && m.Source == nil && m.Destination == nil && m.Protocol == "" &&
		m.SrcPort == nil && m.DstPort == nil && len(m.SrcPorts) == 0 && len(m.DstPorts) == 0 &&
		m.TCPFlags == "" && m.PacketLength == nil && m.Fragment == "" &&
		m.ICMPType == nil && m.ICMPCode == nil && len(m.State) == 0 && len(m.Application) == 0 &&
		len(m.SrcCountry) == 0 && len(m.DstCountry) == 0 && len(m.SrcASN) == 0 && len(m.DstASN) == 0
}

// ACLTerm is one match + actions + disposition rule (docs/DESIGN-ACL-ACTIONS.md).
// Order within a filter is significant (first match wins).
type ACLTerm struct {
	Name string `json:"name"`
	ACLMatch
	Count   []string `json:"count,omitempty"`   // non-terminal: named counters to bump
	Policer string   `json:"policer,omitempty"` // `action rate-limit <name>`: named policer reference
	Action  string   `json:"action"`            // permit | deny | reject | rate-limit (disposition)
	// Rate is the inline `action rate-limit <r>` sugar: an anonymous per-term token
	// bucket at this rate (conforming permits, exceeding drops), so a one-off limit
	// needs no policers{} block. Set only when Action == "rate-limit" and no named
	// policer is referenced.
	Rate    uint64 `json:"rate,omitempty"`
	RatePPS bool   `json:"ratePps,omitempty"` // inline rate is packets/s (else bits/s)
}

// ActionString renders a term's action for config output and observability,
// expanding the rate-limit forms: `rate-limit <rate>[ pps]` (inline) or
// `rate-limit <name>` (named policer).
func (t *ACLTerm) ActionString() string {
	if t.Action != "rate-limit" {
		return t.Action
	}
	if t.Rate > 0 {
		if t.RatePPS {
			return fmt.Sprintf("rate-limit %s pps", fmtScaled(t.Rate))
		}
		return fmt.Sprintf("rate-limit %s", fmtScaled(t.Rate))
	}
	return "rate-limit " + t.Policer
}

// PortRange is an inclusive L4 port range (Lo==Hi for a single port).
type PortRange struct {
	Lo uint16 `json:"lo"`
	Hi uint16 `json:"hi"`
}

func (r PortRange) String() string {
	if r.Lo == r.Hi {
		return fmt.Sprintf("%d", r.Lo)
	}
	return fmt.Sprintf("%d-%d", r.Lo, r.Hi)
}

// NAT holds NAT rules (docs/DESIGN-NAT.md). Static rules are stateless
// (multi-worker-safe); masquerade is stateful PAT (single-worker). Interface
// roles (inside/outside) live on the interfaces themselves.
type NAT struct {
	Static      map[string]*StaticNAT   `json:"static,omitempty"`      // 1:1 address
	PortForward map[string]*PortForward `json:"portForward,omitempty"` // DNAT
	Masquerade  map[string]*Masquerade  `json:"masquerade,omitempty"`  // stateful PAT
	Timeouts    *NATTimeouts            `json:"timeouts,omitempty"`    // session idle timeouts
	Pools       map[string]*NATPool     `json:"pools,omitempty"`       // public address pools
	CGNAT       map[string]*CGNATRule   `json:"cgnat,omitempty"`       // carrier-grade NAT rules
	// Logging exports attribution records (port blocks, exhaustion, quota) to
	// syslog and/or IPFIX collectors. See natlog.go.
	//
	// Deliberately NOT part of empty(): logging is not a NAT rule, and turning
	// it on must not restart a port. Because diffNAT compares the whole NAT
	// struct, a logging-only edit is then a live modify for free.
	Logging *NATLogging `json:"logging,omitempty"`
	// PCP is the Port Control Protocol server (RFC 6887) subscribers use to
	// ask the CGNAT for a mapping. Like Logging it is not part of empty(): it
	// serves the rules, it is not one, and a pcp-only edit is a live modify.
	PCP *NATPCP `json:"pcp,omitempty"`
	// MaxSessions caps the stateful session table. It is a real allocation —
	// the slab and its index are sized for it at build — so it is the number an
	// operator uses to trade memory for capacity: roughly 160 bytes per
	// session, so 5 million costs about 0.8 GB. Zero means the default (1M).
	MaxSessions int `json:"maxSessions,omitempty"`
}

// NATPool is a set of public addresses subscribers are translated behind.
// Addresses accumulate from prefixes, ranges, and single addresses, minus
// anything excluded — an operator's allocation rarely arrives as one clean
// CIDR with no reserved addresses in it.
type NATPool struct {
	Prefixes  []netip.Prefix `json:"prefixes,omitempty"`
	Ranges    []NATAddrRange `json:"ranges,omitempty"`
	Addresses []netip.Addr   `json:"addresses,omitempty"`
	Excludes  []netip.Prefix `json:"excludes,omitempty"` // prefixes or /32s to skip
	// PortLow/PortHigh restrict the dynamic port range (default 1024-65535).
	PortLow  uint16 `json:"portLow,omitempty"`
	PortHigh uint16 `json:"portHigh,omitempty"`
}

// NATAddrRange is an inclusive first..last address range.
type NATAddrRange struct {
	First netip.Addr `json:"first"`
	Last  netip.Addr `json:"last"`
}

// CGNATRule translates a subscriber range behind a pool. It is masquerade with
// a pool instead of a single address, plus the per-subscriber limits that keep
// one subscriber from consuming the shared resource.
type CGNATRule struct {
	From    []netip.Prefix `json:"from"`               // subscriber space (repeatable)
	Pool    string         `json:"pool"`               // pool name
	InTable string         `json:"in-table,omitempty"` // scope to one VRF
	// MaxSessions caps one subscriber's concurrent sessions; MaxPorts caps the
	// external ports it may hold. Zero means the built-in default.
	MaxSessions int `json:"maxSessionsPerSubscriber,omitempty"`
	MaxPorts    int `json:"maxPortsPerSubscriber,omitempty"`
	// Filtering is "" (endpoint-independent, the default) or
	// "address-dependent" for operators who want the stricter inbound rule.
	Filtering string `json:"filtering,omitempty"`
	// Mode is "" (dynamic, the default) or "deterministic": each subscriber
	// gets a fixed block of ports on a fixed public address, computed from this
	// configuration. That makes "who was behind this address:port" arithmetic
	// rather than a log query — no collector, no retention, nothing to lose —
	// at the cost of assigning ports whether a subscriber is using them or not.
	//
	// PortsPerSubscriber sizes the block. Zero derives the largest block that
	// still seats every subscriber in the `from` space.
	Mode               string `json:"mode,omitempty"`
	PortsPerSubscriber int    `json:"portsPerSubscriber,omitempty"`

	// PortBlockSize turns on dynamic port-block allocation: a subscriber is
	// handed a contiguous block of this many ports and allocates inside it,
	// taking another block when that one fills. Zero (the default) allocates
	// one port at a time.
	//
	// It exists to make attribution loggable. One record per block instead of
	// one per port is the difference between a stream a collector can hold and
	// one it cannot — RFC 6888 REQ-14 — so `nat { logging { } }` with block
	// events requires it. It costs pool efficiency: a subscriber holds its
	// whole block whether it is using it or not.
	//
	// Rounded up to a multiple of 64 (the allocator's grid).
	PortBlockSize int `json:"portBlockSize,omitempty"`
	// BlockIdleTimeout is how long a subscriber's blocks are held after its
	// last port is returned, so a household that drains and comes back keeps
	// its assignment instead of churning it (and its log records). Zero means
	// the built-in default.
	BlockIdleTimeout int `json:"blockIdleTimeout,omitempty"`
}

// NATTimeouts are the stateful-session idle timeouts, in seconds. Zero means
// "use the built-in default" for that protocol, so a config that sets only one
// value leaves the others alone. Timeouts are global rather than per-rule: one
// timer configuration is one mental model, and per-rule overrides are a knob
// nobody has needed yet.
type NATTimeouts struct {
	TCPEstablished int `json:"tcpEstablished,omitempty"`
	// TCPTransitory covers a connection that is not established: its handshake is
	// not complete, or it is half closed (RFC 5382 REQ-5). TCPClosed is how long a
	// session lingers after a RST or both FINs — the knob that decides how fast
	// a port comes back, and the first thing to reach for on a box that is
	// exhausting a pool with short-lived connections.
	TCPTransitory int `json:"tcpTransitory,omitempty"`
	TCPClosed     int `json:"tcpClosed,omitempty"`
	UDP           int `json:"udp,omitempty"`
	ICMP          int `json:"icmp,omitempty"`
}

// StaticNAT is a 1:1 address mapping: internal ↔ external, all ports, both
// directions (like iptables NETMAP / 1:1 NAT).
type StaticNAT struct {
	Internal netip.Addr `json:"internal"`
	External netip.Addr `json:"external"`
}

// PortForward is a DNAT rule: external addr:port → internal addr:port for
// one protocol (and the reverse for return traffic).
type PortForward struct {
	Protocol string     `json:"protocol"` // tcp | udp
	External netip.Addr `json:"external"`
	ExtPort  uint16     `json:"externalPort"`
	Internal netip.Addr `json:"internal"`
	IntPort  uint16     `json:"internalPort"`
}

// Masquerade is a stateful PAT rule: many inside hosts (source in one of From)
// share one external address To, distinguished on return by a
// dynamically-allocated source port (like iptables MASQUERADE / SNAT-to-one).
type Masquerade struct {
	From []netip.Prefix `json:"from"` // inside source prefixes (repeatable)
	To   netip.Addr     `json:"to"`   // external address
	// InTable scopes the rule (and its PAT sessions) to one routing table.
	// Empty means any ingress table. Scoping is required when several VRFs use
	// the same private range (overlapping "VPCs"): without it, two inside hosts
	// with the same address in different tables would share one PAT session and
	// cross-wire. See docs/DESIGN-NAT.md.
	InTable string `json:"in-table,omitempty"`
}

// MarshalJSON writes `from` as one prefix when there is one, the shape it had
// before it became a list, so a client that reads it as a string goes on
// working; as an array when there are several, or none (never null).
func (m Masquerade) MarshalJSON() ([]byte, error) {
	type plain Masquerade
	aux := struct {
		From any `json:"from"` // first, where it was
		plain
	}{plain: plain(m)}
	switch len(m.From) {
	case 0:
		aux.From = []netip.Prefix{}
	case 1:
		aux.From = m.From[0]
	default:
		aux.From = m.From
	}
	return json.Marshal(aux)
}

// UnmarshalJSON reads `from` as either one prefix (the form before it became a
// list) or an array of prefixes (MarshalJSON).
func (m *Masquerade) UnmarshalJSON(b []byte) error {
	type plain Masquerade
	aux := struct {
		*plain
		From json.RawMessage `json:"from"`
	}{plain: (*plain)(m)}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // the API decodes configs strictly
	if err := dec.Decode(&aux); err != nil {
		return err
	}
	m.From = nil
	if t := bytes.TrimSpace(aux.From); len(t) > 0 && t[0] == '"' {
		var p netip.Prefix
		if err := json.Unmarshal(t, &p); err != nil {
			return fmt.Errorf("masquerade from: %w", err)
		}
		m.From = []netip.Prefix{p}
	} else if len(t) > 0 {
		if err := json.Unmarshal(t, &m.From); err != nil {
			return fmt.Errorf("masquerade from: want a prefix or an array of prefixes: %w", err)
		}
	}
	for i, p := range m.From {
		m.From[i] = p.Masked() // as the text and set paths take it: 10.0.0.1/24 is 10.0.0.0/24
	}
	return nil
}

// empty reports whether NAT programs any rules. Timeouts alone do not count:
// they tune sessions that only exist when a rule creates them, so a config
// with only `timeouts` must not bring the nat44 node into the graph (which
// would cost a port restart) nor demand interface roles.
func (n NAT) empty() bool {
	return len(n.Static) == 0 && len(n.PortForward) == 0 && len(n.Masquerade) == 0 && len(n.CGNAT) == 0
}

// configured reports whether the nat section holds anything worth printing.
func (n NAT) configured() bool {
	return !n.empty() || n.Timeouts != nil || len(n.Pools) != 0 || n.MaxSessions != 0 ||
		n.Logging != nil || n.PCP != nil
}

// NATPCP configures the PCP server (docs/DESIGN-PCP.md). Zero values take
// the defaults below; the printer omits them so a config round-trips.
type NATPCP struct {
	// MinLifetime/MaxLifetime clamp the lifetime a client asks for, seconds.
	// RFC 6887 recommends granting at least 120 s so clients do not refresh
	// in a tight loop; the maximum bounds how long an idle pin can hold a port.
	MinLifetime int `json:"minLifetime,omitempty"`
	MaxLifetime int `json:"maxLifetime,omitempty"`
	// MaxMappings is the per-subscriber ceiling on PCP mappings, on top of the
	// cgnat rule's port and session quotas. 32 is what Junos and A10 default to.
	MaxMappings int `json:"maxMappings,omitempty"`
	// ThirdParty allows the THIRD_PARTY option: one host requesting a mapping
	// for another in the same cgnat rule. Off unless present; RFC 6887 section
	// 13.1 says it must be.
	ThirdParty bool `json:"thirdParty,omitempty"`
	// Filter names a firewall filter that decides what may be requested. It is
	// evaluated on the packet a mapping would admit: protocol as requested,
	// destination the internal host and port, source the remote peer for PEER
	// and the unspecified address 0.0.0.0 for MAP.
	Filter string `json:"filter,omitempty"`
	// RateLimit is requests per second per client; the burst is four times
	// that. 0 takes the default.
	RateLimit int `json:"rateLimit,omitempty"`
}

// PCP defaults, shared by the parser, validator, and runner.
const (
	PCPDefaultMinLifetime = 120
	PCPDefaultMaxLifetime = 86400
	PCPDefaultMaxMappings = 32
	PCPDefaultRateLimit   = 4
	PCPMaxMappingsCeiling = 1024
	PCPPort               = 5351
)

// EffectiveMinLifetime and friends resolve the zero-means-default fields.
func (p *NATPCP) EffectiveMinLifetime() int {
	if p.MinLifetime == 0 {
		return PCPDefaultMinLifetime
	}
	return p.MinLifetime
}

func (p *NATPCP) EffectiveMaxLifetime() int {
	if p.MaxLifetime == 0 {
		return PCPDefaultMaxLifetime
	}
	return p.MaxLifetime
}

func (p *NATPCP) EffectiveMaxMappings() int {
	if p.MaxMappings == 0 {
		return PCPDefaultMaxMappings
	}
	return p.MaxMappings
}

func (p *NATPCP) EffectiveRateLimit() int {
	if p.RateLimit == 0 {
		return PCPDefaultRateLimit
	}
	return p.RateLimit
}

// System holds box-level settings. Nothing here reaches the dataplane —
// it persists via commit and surfaces in status/observability.
type System struct {
	Hostname string         `json:"hostname,omitempty"`
	Metrics  *MetricsConfig `json:"metrics,omitempty"`
	Flows    *FlowsConfig   `json:"flows,omitempty"`
	DPI      *DPIConfig     `json:"dpi,omitempty"`
	GeoIP    *GeoIPConfig   `json:"geoip,omitempty"`
	// SessionLimits bounds the two shared session tables. A value, not a
	// pointer: every router has both limits, written or not.
	SessionLimits SessionLimitsConfig `json:"sessionLimits,omitzero"`
	// WorkerIdle is what a worker with a DPDK or mlx5 receive queue does when
	// no packets arrive: WorkerIdleAuto or WorkerIdlePoll. "" is not written
	// and means auto. A change is live.
	WorkerIdle string `json:"workerIdle,omitempty"`
	// DPDK holds the process-wide settings of DPDK's Environment Abstraction
	// Layer, which `driver dpdk` interfaces share. The EAL is initialised
	// once per process, by the first port that opens, and cannot be
	// re-initialised: a change here after that takes a daemon restart, which
	// the commit refuses rather than pretending to apply.
	DPDK *DPDKSystemConfig `json:"dpdk,omitempty"`
	// Web is the read-only status page and its JSON (web.go). nil = off.
	Web *WebConfig `json:"web,omitempty"`
}

const (
	// WorkerIdleAuto leaves the choice to the router: a worker sleeps when that
	// loses no packets, and polls otherwise. A worker with a DPDK or mlx5
	// receive queue polls all the time, which takes a whole CPU. Its receive
	// ring would fill while it slept: at 8 Mpps 1024 packets are there in
	// 128 us. It may later let the card wake the worker instead.
	WorkerIdleAuto = "auto"
	// WorkerIdlePoll keeps workers with a DPDK or mlx5 receive queue polling,
	// also once auto can do otherwise. Other workers do as under auto.
	WorkerIdlePoll = "poll"
)

// workerIdleValues are what `system worker-idle` takes.
var workerIdleValues = []string{WorkerIdleAuto, WorkerIdlePoll}

func validWorkerIdle(v string) bool { return slices.Contains(workerIdleValues, v) }

// DPDKSystemConfig is `system { dpdk { ... } }`: the EAL knobs that cannot
// be derived from the interfaces. Everything per device (queues, frame
// size, MTU, the device itself) lives on the interface.
type DPDKSystemConfig struct {
	// Hugepages is "" (auto), "on" or "off". Auto is off when every dpdk
	// interface is a virtual device (net_af_packet, net_tap, net_null: no
	// DMA, so ordinary memory does) and on when any is a PCI device (a NIC
	// DMAs into the frame region, which must be physically pinned). "off"
	// with a PCI device is refused by validation, as packetio refuses it.
	Hugepages string `json:"hugepages,omitempty"`
	// MemoryMB sizes the EAL heap when hugepages are off (--no-huge -m N);
	// 0 = 512. Ignored with hugepages on: the heap is the hugepage pool.
	MemoryMB int `json:"memoryMb,omitempty"`
	// LogLevel is DPDK's --log-level value, e.g. "lib.eal:debug" or "8".
	LogLevel string `json:"logLevel,omitempty"`
	// EALArgs are extra EAL arguments appended verbatim ("--socket-mem"
	// "1024"). They can load code (-d plugin.so), so writing them is a
	// root-equivalent operation (internal/server/authz.go).
	EALArgs []string `json:"ealArgs,omitempty"`
}

// SessionLimitsConfig is `system { session-limits { } }`: how many sessions
// each of the two shared session tables may hold, for all workers together.
//
//	lb-dnat          the load balancer's table of connections through DNAT
//	                 VIPs (and Kubernetes Services): about 74 bytes each in
//	                 a table of a million, between 70 and 80 in a large
//	                 table as it fills, up to about 100 in a small one
//	endpoint-policy  the endpoint policy's table of permitted connections,
//	                 about 320 bytes each
//
// 0 is "not written" and means SessionLimitDefault. A change is live: no
// port restarts and no session ends. Raising a limit takes effect at once.
// Lowering one below what the table holds keeps every session and admits no
// new one until enough have expired. ICMP errors that the endpoint policy
// permits are forwarded without a session, whatever the table holds: a
// fragmentation-needed reaches its connection through a full table.
//
// A full table makes room for a new connection from, in this order: a
// connection that ended at least a second ago, a session nothing has come
// back on that is a second old, a TCP handshake that was answered five
// seconds ago and not completed, and an answered UDP or ICMP flow silent for
// thirty seconds. An established or half-closed TCP connection never makes
// way, an answered UDP or ICMP flow that is not idle does not either, and an
// answered session of any other protocol (SCTP, for one) leaves only when it
// expires; a flow that gets no reply (one-way UDP) stays unanswered and can
// make way after a second. (In endpoint-policy the later fragments of TCP
// segments between two addresses have a record of their own: unanswered
// when it is made, with the datagram flows once fragments from one side
// have kept coming, established once they have gone both ways.) So what a table has to hold is about: the
// established and half-closed TCP connections at one time, plus a second of
// new sessions that are not answered, plus five seconds of handshakes that
// are answered and not completed, plus a second of connections that close,
// plus at least one and a half times the answered UDP and ICMP flows
// expected in thirty seconds, plus headroom for bursts, and more of it in a
// small table: a full table looks for a session to remove in a bounded
// search, and can refuse a new one while an idle flow it did not come to
// exists. A router that is meant never to remove a session before its idle
// limit is sized by those limits instead: connections per second times the
// time a closed or unanswered one is kept (two minutes for lb-dnat; ten
// minutes for endpoint-policy, two after a close).
type SessionLimitsConfig struct {
	LBDNAT         int `json:"lbDnat,omitempty"`
	EndpointPolicy int `json:"endpointPolicy,omitempty"`
}

const (
	// SessionLimitDefault is the limit of a table that has none written.
	SessionLimitDefault = 1 << 20
	// SessionLimitMax is the largest limit that can be written: 67,108,864
	// sessions, about 5 GB of DNAT sessions or 20 GB of policy sessions.
	SessionLimitMax = 1 << 26
)

func sessionLimitOr(n int) int {
	if n == 0 {
		return SessionLimitDefault
	}
	return n
}

// LBDNATLimit is the DNAT session table's limit in effect.
func (s SessionLimitsConfig) LBDNATLimit() int { return sessionLimitOr(s.LBDNAT) }

// EndpointPolicyLimit is the policy session table's limit in effect.
func (s SessionLimitsConfig) EndpointPolicyLimit() int { return sessionLimitOr(s.EndpointPolicy) }

// DPIConfig turns on application classification (docs/DESIGN-DPI.md). It
// requires a binary built with a classifier (`make build NDPI=static|shared`);
// a config that asks for it on a build without one fails validation rather
// than starting a router that quietly identifies nothing.
//
// Enabling it classifies every tracked flow and reports what it finds
// (`teractl show applications`). It decides nothing: application-based policy
// is a separate feature.
type DPIConfig struct {
	Enable bool `json:"enable,omitempty"`
	// MaxClassifying bounds the flows under classification at once, which is
	// what bounds the classifier's memory (nDPI holds ~1.2 KB per flow being
	// classified, and nothing per flow once it is done). 0 = default.
	MaxClassifying int `json:"maxClassifying,omitempty"`
	// PacketBudget is how many packets a flow may be fed before the answer is
	// forced. 0 = default (32; measured p95 is 4).
	PacketBudget int `json:"packetBudget,omitempty"`
	// ClassifyTimeout is the seconds a flow may spend being classified. 0 =
	// default (3).
	ClassifyTimeout int `json:"classifyTimeout,omitempty"`
	// ProtocolsFile is an optional classifier rules overlay, for naming
	// applications the bundled database does not (and for deterministic tests).
	ProtocolsFile string `json:"protocolsFile,omitempty"`
}

// GeoIPConfig names the geo databases on disk (MMDB format, as published by
// DB-IP, MaxMind and IPinfo). The files are downloaded by the operator —
// `teractl request geoip download` — never shipped: the data changes monthly
// and carries its own licence. A change here is applied live by recompiling
// and atomically swapping the lookup table; no port restart.
type GeoIPConfig struct {
	// CountryDatabase is the country MMDB. With a provider whose single file
	// carries both country and ASN (IPinfo Lite), name it here and leave
	// ASNDatabase empty.
	CountryDatabase string `json:"countryDatabase,omitempty"`
	// ASNDatabase is the ASN MMDB, for providers that ship it separately
	// (DB-IP, MaxMind).
	ASNDatabase string `json:"asnDatabase,omitempty"`
}

// FlowsConfig turns on the generic flow table (docs/DESIGN-DPI.md): a shared,
// bidirectional session table the stateful firewall, application
// classification and flow observability all read. Absent = off, and the ACL
// datapath is byte-for-byte what it was without it.
//
// Enabling it alone gives observability (`teractl show flows`); the firewall
// consumes it through `state` terms and, later, `application` terms. Those
// terms turn tracking on for their own filter regardless of this block, so
// this is the "track everything, tell me what is flowing" switch.
type FlowsConfig struct {
	Enable   bool `json:"enable,omitempty"`
	MaxFlows int  `json:"maxFlows,omitempty"` // table capacity; 0 = default (1M)

	// Export, when set, sends IPFIX / NetFlow v9 records for every tracked
	// flow to one or more collectors (flowexport.go) — including the
	// application name when classification is enabled. Setting it turns
	// tracking on (Tracking()).
	Export *FlowExportConfig `json:"export,omitempty"`

	// Idle timeouts in seconds; 0 = the built-in default for that class.
	TCPEstablished int `json:"tcpEstablished,omitempty"`
	TCPTransitory  int `json:"tcpTransitory,omitempty"`
	TCPClosed      int `json:"tcpClosed,omitempty"`
	UDP            int `json:"udp,omitempty"`
	ICMP           int `json:"icmp,omitempty"`
}

// MetricsConfig configures the Prometheus /metrics exporter: a kernel TCP
// listener, separate from the dataplane and the management socket. Listen is the
// bind address (a host/management address, or 127.0.0.1 to keep it local; empty
// binds all addresses); Port is the TCP port. Applied at daemon start — changing
// it takes effect on restart. The -metrics flag/TERAPLANE_METRICS env override it.
type MetricsConfig struct {
	Listen string `json:"listen,omitempty"`
	Port   int    `json:"port,omitempty"`
}

// BridgeDomain is one L2 broadcast domain. Membership lives on the
// interfaces (Interface.Bridge / Subinterface.Bridge). When the domain has
// an address it also gains a BVI/IRB interface (docs/DESIGN-IRB.md): a
// virtual L3 interface that is the domain's gateway, so traffic can be
// routed in and out of the bridged LAN.
type BridgeDomain struct {
	// L3Interface names the domain's BVI/IRB gateway, an `irb` interface unit
	// ("irb.<n>"). Empty = a pure-L2 domain. The gateway's address, NAT role,
	// and ACLs live on that interface unit, not here — the BVI is a
	// first-class interface (docs/DESIGN-IRB.md).
	L3Interface string `json:"l3Interface,omitempty"`
	MAC         *MAC   `json:"mac,omitempty"` // BVI MAC; nil = derived per-domain
	// VXLAN extends the domain across an IP underlay: each remote VTEP becomes a
	// tunnel member of the domain (head-end replication for BUM). One VNI per
	// domain. nil = no VXLAN. See docs/DESIGN-FORWARDING-OBJECTS.md §7 (B3).
	VXLAN *VXLANConfig `json:"vxlan,omitempty"`
}

// VXLANConfig is a bridge domain's VXLAN extension: the 24-bit VNI, the local
// VTEP address (must be one of this router's interface addresses), and the
// remote VTEPs (one tunnel member each).
type VXLANConfig struct {
	VNI     uint32       `json:"vni"`
	Local   netip.Addr   `json:"local"`
	Remotes []netip.Addr `json:"remotes"`
	// EVPN learns the remote VTEP set from BGP EVPN instead of listing it here.
	//
	// It opts the domain into the Linux Control Plane: Teraplane builds a
	// control-plane-only Linux twin for the VNI (a bridge, a vxlan device and a
	// port for local MACs), FRR's bgpd holds the EVPN session over linux-cp and
	// zebra programs what it learns into that twin's forwarding database, and
	// Teraplane mirrors it into this domain. Teraplane never parses EVPN NLRI;
	// zebra is the translator. `remote` lines may still be given and are simply
	// additional members -- a static remote is not withdrawn by EVPN.
	//
	// It lives inside the vxlan block because it is meaningless without one:
	// there is no VNI to advertise and no tunnel to build.
	EVPN bool `json:"evpn,omitempty"`
}

// VXLANTwinNames returns the Linux devices Teraplane creates for an EVPN VNI:
// the bridge zebra reads as the domain, the vxlan device it programs remote
// entries onto, and the port local MACs are hung on so it advertises them.
//
// Derived from the VNI rather than configurable: one name could not describe
// three devices, and a VNI is unique per domain already. The longest is
// "bdl16777215" at 11 characters, inside Linux's 15-character limit.
func VXLANTwinNames(vni uint32) (bridge, vxlan, local string) {
	return fmt.Sprintf("br%d", vni), fmt.Sprintf("vx%d", vni), fmt.Sprintf("bdl%d", vni)
}

// TunnelConfig makes an interface a point-to-point GRE tunnel (docs/DESIGN-GRE.md):
// a virtual routed interface (no driver) whose packets are GRE-encapsulated from
// Source to Destination (both underlay addresses; Source must be a local address).
// The underlay may be IPv4 or IPv6 (both endpoints the same family); the inner
// packet may be either family. Routes egress it by name (Route.Tunnel).
type TunnelConfig struct {
	Source      netip.Addr `json:"source"`
	Destination netip.Addr `json:"destination"`
	// Key is the optional RFC 2890 GRE key (nil = no key); Sequence enables RFC
	// 2890 sequence numbers (a per-tunnel monotonic counter, shared across
	// workers). Both are off by default.
	Key      *uint32 `json:"key,omitempty"`
	Sequence bool    `json:"sequence,omitempty"`
}

// LoopbackConfig makes an interface a loopback (docs/DESIGN-LOOPBACK.md): a
// first-class virtual interface paired with Peer (another loopback). A packet
// transmitted here re-enters on the peer's ingress path — a real forwarding hop.
// Bind each end to a VRF (table) and address it like any interface.
type LoopbackConfig struct {
	Peer string `json:"peer"`
}

// BondConfig makes an interface a link bundle (docs/DESIGN-BOND.md): a virtual
// interface (no driver) with one L2/L3 identity backed by several physical
// Members. Egress traffic is load-balanced across the members by 5-tuple hash
// (like ECMP); ingress on any member is classified as the bond. Without LACP
// the bond is static ("on" mode): every member with link carries traffic, which
// suits a switch configured the same way. With LACP (IEEE 802.1AX) a member
// carries traffic only once the other end has agreed to bundle it. Members are
// physical interfaces that carry no address/bridge/nat/acl of their own.
type BondConfig struct {
	Members []string `json:"members"`
	// MinLinks: the bond is considered DOWN (drops traffic) when fewer than this
	// many members are up. 0 = no minimum (up while any one member is up).
	// With LACP a member is up when it is in the bundle, not when it has link.
	MinLinks int `json:"minLinks,omitempty"`
	// LACP: "" (static bond), "active" (sends LACPDUs unasked) or "passive"
	// (answers a partner that does; two passive ends never form a bundle).
	LACP string `json:"lacp,omitempty"`
	// LACPRate: how often the partner is asked to send. "" or "fast" is every
	// second (a silent member is dropped after 3 s), "slow" every 30 s (90 s).
	LACPRate string `json:"lacpRate,omitempty"`
	// LACPSystemPriority: 0 = 32768. The system with the lower value decides
	// which links are in the bundle when the two ends disagree.
	LACPSystemPriority int `json:"lacpSystemPriority,omitempty"`
}

// LACP mode and rate values.
const (
	LACPActive  = "active"
	LACPPassive = "passive"
	LACPFast    = "fast"
	LACPSlow    = "slow"
)

// Interface is one physical port and its logical main interface.
type Interface struct {
	Driver     string           `json:"driver"`              // afpacket | afxdp | mlx5 | dpdk | memif | vhostuser
	Queues     int              `json:"queues,omitempty"`    // afxdp / vhostuser; 0 = 1
	ZeroCopy   bool             `json:"zerocopy,omitempty"`  // afxdp: require native zero-copy
	Generic    bool             `json:"generic,omitempty"`   // afxdp: force SKB mode (veth)
	Cores      []int            `json:"cores,omitempty"`     // worker pinning, one per queue
	Memif      *MemifConfig     `json:"memif,omitempty"`     // driver memif: shared-memory interface options
	Vhost      *VhostConfig     `json:"vhostUser,omitempty"` // driver vhostuser: KVM/QEMU virtio-net backend
	DPDK       *DPDKConfig      `json:"dpdk,omitempty"`      // driver dpdk: which DPDK device, when the name is not a kernel netdev
	Tailscale  *TailscaleConfig `json:"tailscale,omitempty"` // driver tailscale: a tailnet node terminated in the dataplane
	Wireguard  *WireguardConfig `json:"wireguard,omitempty"` // driver wireguard: a static WireGuard interface terminated in the dataplane
	Mac        string           `json:"mac,omitempty"`       // interface MAC (required for memif/vhostuser, which have no kernel netdev; optional for dpdk, whose PMD reports the port's own)
	MTU        int              `json:"mtu,omitempty"`       // egress L3 MTU; 0 = default (1500, or a tunnel's own). Live-updatable.
	TCPMSS     int              `json:"tcpMss,omitempty"`    // TCP MSS clamp for SYNs routed in or out: 0 = off, TCPMSSFromMTU, else the value. Live-updatable.
	Tunnel     *TunnelConfig    `json:"tunnel,omitempty"`    // GRE tunnel: a virtual routed interface (docs/DESIGN-GRE.md)
	Loopback   *LoopbackConfig  `json:"loopback,omitempty"`  // loopback: a virtual interface paired with a peer (docs/DESIGN-LOOPBACK.md)
	Bond       *BondConfig      `json:"bond,omitempty"`      // link bundle: a virtual interface load-balancing over physical members (docs/DESIGN-BOND.md)
	Addrs      []netip.Prefix   `json:"addresses,omitempty"`
	LinuxCP    *LinuxCPConfig   `json:"linuxCp,omitempty"`    // mirror to a Linux TAP for FRR/BIRD (Linux Control Plane)
	Table      string           `json:"table,omitempty"`      // FIB binding; "" = main
	Bridge     string           `json:"bridge,omitempty"`     // L2 mode; "" = routed
	NAT        string           `json:"nat,omitempty"`        // "" | inside | outside
	IngressACL []string         `json:"ingressAcl,omitempty"` // filter names, in order
	EgressACL  []string         `json:"egressAcl,omitempty"`
	// ForwardingPolicy names the Intent-Based Forwarding policy applied to
	// traffic arriving here (docs/DESIGN-IBF.md). "" = none: traffic is routed
	// normally and the feature costs nothing.
	ForwardingPolicy string `json:"forwardingPolicy,omitempty"`
	// VRRP holds the interface's virtual routers by VRID (vrrp.go). A change
	// here is applied live: it is not a port attribute.
	VRRP map[uint8]*VRRPGroup `json:"vrrp,omitempty"`
	// DHCP asks a DHCPv4 server for the interface's address (dhcp.go).
	DHCP *DHCPConfig `json:"dhcp,omitempty"`
	// LinkFollowDisable (`link-follow disable;`) makes routing use the
	// interface and its VLAN units whatever its link reads, as before routes
	// followed the link: a safety valve. The link is still read and shown,
	// and LACP and transmit still follow it. Applied live: it is not a port
	// attribute.
	LinkFollowDisable bool                     `json:"linkFollowDisable,omitempty"`
	VLANs             map[uint16]*Subinterface `json:"vlans,omitempty"`
	Inactive          bool                     `json:"inactive,omitempty"` // deactivated: kept in config, invisible to the dataplane
	Comment           string                   `json:"comment,omitempty"`  // preserved '#' comment lines
}

// BearsSecrets reports whether this configuration carries key material inline,
// and therefore whether the file it is written to must be private.
//
// Decided from the TYPED config, not by searching rendered text. The first
// version of this check string-matched the printed output for "private-key "
// and "preshared-key " and missed `memif { secret ... }` entirely, which is the
// failure mode of asking a printer what a config contains: a keyword added
// later is silently not a secret. A field added to the model shows up here as
// a compile-time place to think, and TestBearsSecretsCoversEveryInlineSecret
// pins the two that exist.
//
// Only inline material counts. A *-file setting names a path whose own
// permissions are the operator's business (and secretfile enforces the type
// and size when reading it); it is not a secret in THIS file.
func (c *Config) BearsSecrets() bool {
	if c == nil {
		return false
	}
	for _, ifc := range c.Interfaces {
		if ifc == nil {
			continue
		}
		if ifc.Wireguard != nil && ifc.Wireguard.PrivateKey != "" {
			return true
		}
		if ifc.Memif != nil && ifc.Memif.Secret != "" {
			return true
		}
	}
	if bg := c.Routing.BGP; bg != nil {
		for _, n := range bg.neighborsAndGroups() {
			if n.MD5Key != "" {
				return true
			}
		}
	}
	return false
}

// PortAttrs returns the attributes whose change forces a port replace
// (close + reopen: docs/DESIGN-MGMT.md forces-replace semantics). memif's
// socket-defining knobs and the MAC are included: changing them re-opens the
// listener. A peer connecting/disconnecting is NOT config — it never diffs here.
func (i *Interface) PortAttrs() Interface {
	a := Interface{Driver: i.Driver, Queues: i.Queues, ZeroCopy: i.ZeroCopy,
		Generic: i.Generic, Cores: i.Cores, Memif: i.Memif, Vhost: i.Vhost, DPDK: i.DPDK,
		Tailscale: i.Tailscale, Wireguard: i.Wireguard.presence(), Mac: i.Mac,
		// linux-cp is forces-replace: the TAP mirror is built from the runner's
		// port/ifID/MAC state, so adding, removing or renaming one is a
		// structural change to the interface's plumbing rather than something
		// that can be edited underneath a live runner. Omitting it here is what
		// let a linux-cp edit produce an empty plan and a no-op commit.
		LinuxCP: i.LinuxCP}
	// A VLAN's linux-cp is structural for exactly the same reason: its Linux
	// 802.1Q device is stacked on the parent's TAP, which is built from runner
	// state. ONLY that field is carried here, so an ordinary subinterface edit
	// (an address, a table) stays the live change it has always been.
	for vid, sub := range i.VLANs {
		if sub == nil || sub.LinuxCP == nil {
			continue
		}
		if a.VLANs == nil {
			a.VLANs = map[uint16]*Subinterface{}
		}
		l := *sub.LinuxCP
		a.VLANs[vid] = &Subinterface{LinuxCP: &l}
	}
	return a
}

// presence is what PortAttrs carries of a wireguard block: only that there is
// one. Turning an interface into a wireguard interface (or back) is a port
// replace; nothing inside the block is. The block's contents belong to the
// node, which the engine reconciles on its own: peers live, the hard
// attributes below by restarting that one node.
func (w *WireguardConfig) presence() *WireguardConfig {
	if w == nil {
		return nil
	}
	return &WireguardConfig{}
}

// hardAttrs is the subset of a wireguard block whose change restarts the
// interface's node: the local identity (private key), and where the transport
// listens. They are construction-time state of the device and its bind. The
// ports are not involved: the node is stopped and started on the running
// dataplane, and its peers handshake again. Peers are deliberately EXCLUDED:
// adding, removing or editing a peer is reconciled live on the running device
// (IpcSet).
func (w *WireguardConfig) hardAttrs() *WireguardConfig {
	if w == nil {
		return nil
	}
	return &WireguardConfig{PrivateKey: w.PrivateKey, PrivateKeyFile: w.PrivateKeyFile,
		ListenPort: w.ListenPort, ListenAddress: w.ListenAddress, ListenAddress6: w.ListenAddress6}
}

// LinuxCPConfig opts an interface into the Linux Control Plane: Teraplane mirrors
// it to a Linux TAP (named HostIf, default "lcp-<iface>") carrying the interface's
// MAC/MTU/addresses, so an unmodified routing daemon (FRR/BIRD) can run OSPF/BGP on
// it; the routes/neighbors that daemon installs are imported back into the RIB.
// Teraplane owns the interface config; Linux owns only routes + neighbors.
type LinuxCPConfig struct {
	HostIf string `json:"hostIf,omitempty"` // Linux-side TAP name; "" = lcp-<iface>
}

// MemifConfig holds the driver-memif options (a shared-memory interface,
// docs/DESIGN-MEMIF.md). The router is always the master (listener) in v1.
// VhostConfig holds the driver-vhostuser options. teraplane is the backend/server:
// it listens on Socket and a KVM/QEMU VM (a vhost-user client) connects, so its
// virtio-net NIC forwards through teraplane. Phase 1: single queue pair, split rings,
// copy mode, offloads off (docs/DESIGN-VHOST-USER.md).
type VhostConfig struct {
	Socket string `json:"socket,omitempty"` // UNIX socket path to listen on (required)
}

// DPDKConfig holds the driver-dpdk options (docs/RESULTS-DPDK.md). The
// interface name is enough when it is a kernel netdev the PMD can find
// (a bifurcated ConnectX port, or a port bound to vfio-pci whose old name
// sysfs still resolves); this block is for the two other forms, where the
// interface name is only a label.
type DPDKConfig struct {
	// Device names what to open when the interface name is not it: a PCI
	// address "0000:01:00.0" (a port bound to vfio-pci / uio, no kernel
	// netdev), or a virtual device "net_af_packet0,iface=veth1",
	// "net_tap0", "net_null0". "" = the interface name.
	Device string `json:"device,omitempty"`
	// DevArgs are PMD-specific device arguments ("rx_vec_en=0", "qpairs=4"),
	// comma-separated, appended to the device.
	DevArgs string `json:"devArgs,omitempty"`
}

// IsPCI reports whether the device is addressed by PCI (a port with no
// kernel netdev) rather than a virtual device.
func (d *DPDKConfig) IsPCI() bool { return d != nil && dpdkPCIRe.MatchString(d.Device) }

// IsVdev reports whether the device is a DPDK virtual device (net_*).
func (d *DPDKConfig) IsVdev() bool { return d != nil && strings.HasPrefix(d.Device, "net_") }

// dpdkPCIRe matches a PCI address, with or without the domain, optionally
// followed by ",devargs".
var dpdkPCIRe = regexp.MustCompile(`^([0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7](,.*)?$`)

// TailscaleConfig holds the driver-tailscale options: an interface that IS a
// node on a tailnet, with WireGuard terminated in the dataplane and no kernel
// TUN (docs/DESIGN-TAILSCALE.md). Unlike every other interface type its address
// is not configured but LEARNED: the Tailscale control plane assigns the 100.x
// tailnet address after the node registers, so `address` must not be set here
// (see `show tailscale` for the assigned one).
type TailscaleConfig struct {
	// Hostname is the node name presented to the tailnet; "" = the interface name.
	Hostname string `json:"hostname,omitempty"`
	// AuthKeyFile is a file holding a tailnet auth key (tskey-auth-...), used
	// ONLY on first registration. The key lives in a file, never inline in the
	// config, so committing the config never persists a secret. Once the node is
	// registered the key is ignored and identity comes from StateDir.
	AuthKeyFile string `json:"authKeyFile,omitempty"`
	// StateDir persists the node identity (node key, prefs, DERP cache) so a
	// restart resumes the same node with the same address and no re-auth.
	// "" = a default under the daemon state dir. Ignored when Ephemeral.
	StateDir string `json:"stateDir,omitempty"`
	// Ephemeral registers a throwaway node (in-memory state, deregistered by
	// control shortly after exit). For CI and short-lived tests.
	Ephemeral bool `json:"ephemeral,omitempty"`
	// AdvertiseRoutes are the prefixes this node offers to the tailnet as a
	// subnet router. Traffic for them arrives over the tunnel and is forwarded
	// by our graph (subject to the interface's ACL/NAT/table).
	AdvertiseRoutes []netip.Prefix `json:"advertiseRoutes,omitempty"`
	// AdvertiseExitNode advertises the default routes (0.0.0.0/0 and ::/0) in
	// addition to AdvertiseRoutes, offering this node to the tailnet as an exit
	// node. Named after Tailscale's own --advertise-exit-node; note that
	// Tailscale's --exit-node means the opposite (USE a peer as an exit node),
	// which this router does not do.
	AdvertiseExitNode bool `json:"advertiseExitNode,omitempty"`
	// AcceptRoutes installs subnet routes advertised by OTHER tailnet nodes,
	// pointing at this interface.
	AcceptRoutes bool `json:"acceptRoutes,omitempty"`
	// LoginServer is the coordination server; "" = Tailscale's own. Set this to
	// a self-hosted control plane (Headscale).
	LoginServer string `json:"loginServer,omitempty"`
	// Transport selects where the OUTER (encrypted) UDP to peers is carried:
	// "" or "kernel" = an ordinary kernel UDP socket; "dataplane" = this
	// dataplane carries it too, so the ciphertext never enters the kernel
	// network stack (docs/DESIGN-TAILSCALE.md). "dataplane" requires a fixed
	// Port and a TransportAddress.
	Transport string `json:"transport,omitempty"`
	// TransportAddress is the router IPv4 address peers reach this node on,
	// used as the source of the encrypted traffic. Required for Transport
	// "dataplane".
	TransportAddress netip.Addr `json:"transportAddress,omitempty"`
	// TransportAddress6, when set, additionally serves the encrypted traffic
	// over IPv6 from that router address, so v6-only peers get a direct
	// dataplane path too. Optional; without it IPv6 peers use the kernel
	// socket as before.
	TransportAddress6 netip.Addr `json:"transportAddress6,omitempty"`
	// NoTransportChecksum omits the UDP checksum on the outer (encrypted)
	// datagrams the dataplane transport builds. Legal per RFC 768 (a zero
	// checksum field means "not computed") and safe here because the payload
	// is AEAD-authenticated end to end; computing it was the single most
	// expensive step of the outer transport (measured 17% of router CPU,
	// +13% aggregate throughput without it). Only meaningful with
	// transport dataplane; keep it off unless the L2 between peers is trusted.
	NoTransportChecksum bool `json:"noTransportChecksum,omitempty"`
	// Port is the UDP port WireGuard listens on. 0 = ephemeral, which means the
	// port CHANGES on every restart: peers keep a stale endpoint and fall back to
	// a DERP relay until discovery re-converges. Pin it on anything that matters
	// (a subnet router, an exit node) so peers keep reaching it directly, and so
	// it can be allowed through a firewall.
	Port uint16 `json:"port,omitempty"`
}

// WireguardConfig holds the driver-wireguard options: a static, standard
// WireGuard interface with WireGuard terminated in the dataplane and no kernel
// netdev or TUN. Unlike driver tailscale there is no control plane of any
// kind: keys and peers are configured here, exactly like `wg` on Linux, and
// the interface's address IS configured (normal connected + local routes).
//
// The private key may be given inline (standard WireGuard practice, and the
// config file must round-trip through commit/rollback) or via
// private-key-file (kept out of the config text). Exactly one of the two.
// Keys never appear in show output, state, diffs, logs or errors; the config
// text itself is the single sanctioned place an inline key lives.
type WireguardConfig struct {
	// PrivateKey is the node's WireGuard private key, inline, base64 of 32
	// bytes. Mutually exclusive with PrivateKeyFile.
	PrivateKey string `json:"privateKey,omitempty"`
	// PrivateKeyFile is a file holding the base64 private key.
	PrivateKeyFile string `json:"privateKeyFile,omitempty"`
	// ListenPort is the UDP port WireGuard listens on. Required: peers cache
	// the endpoint, so an ephemeral port would go stale on every restart.
	ListenPort uint16 `json:"listenPort"`
	// ListenAddress is the router IPv4 address the encrypted traffic is
	// served from and sourced to (the address peers reach this node on).
	// At least one of ListenAddress/ListenAddress6 is required.
	ListenAddress netip.Addr `json:"listenAddress,omitempty"`
	// ListenAddress6, when set, additionally serves the encrypted traffic
	// over IPv6 from that router address (v6 endpoints require it).
	ListenAddress6 netip.Addr `json:"listenAddress6,omitempty"`
	// Peers is the static peer set, keyed by a local name (shown in
	// `show wireguard`; never on the wire).
	Peers map[string]*WireguardPeer `json:"peers,omitempty"`
}

// WireguardPeer is one statically configured peer on a wireguard interface.
type WireguardPeer struct {
	// PublicKey is the peer's WireGuard public key, base64 of 32 bytes.
	PublicKey string `json:"publicKey"`
	// Endpoint is the peer's ip:port ([v6]:port), a literal address. REQUIRED:
	// the wireguard-go this product embeds (the Tailscale fork) has no classic
	// endpoint roaming, so a peer's address is configuration and nothing else.
	// A peer with no endpoint could never be replied to, and a peer that moves
	// behind a new NAT mapping is not re-learned; validation refuses the
	// former, and the docs say so about the latter.
	Endpoint netip.AddrPort `json:"endpoint,omitempty"`
	// AllowedIPs is WireGuard cryptokey routing: the inner source prefixes
	// accepted FROM this peer, and the inner destinations encrypted TO it.
	// Deliberately NOT installed as routes — reachability over the tunnel is
	// normal routing (`route X { tunnel wg0; }`, or BGP), exactly as `wg` on
	// Linux leaves route installation to wg-quick.
	AllowedIPs []netip.Prefix `json:"allowedIps,omitempty"`
	// PersistentKeepalive sends a keepalive every N seconds so a NAT/firewall
	// keeps the mapping open. 0 = off (the WireGuard default).
	PersistentKeepalive int `json:"persistentKeepalive,omitempty"`
	// PresharedKeyFile is a file holding a base64 preshared key mixed into
	// this peer's handshake. A secret, so file-only.
	PresharedKeyFile string `json:"presharedKeyFile,omitempty"`
}

type MemifConfig struct {
	Socket     string `json:"socket,omitempty"`     // UNIX socket path to listen on (required)
	ID         uint32 `json:"id,omitempty"`         // interface id the peer must present
	Role       string `json:"role,omitempty"`       // "master" (v1); "slave" reserved
	Mode       string `json:"mode,omitempty"`       // "ethernet" (v1); "ip" reserved
	RingSize   int    `json:"ringSize,omitempty"`   // slots per ring (power of two); 0 => 1024
	BufferSize int    `json:"bufferSize,omitempty"` // per-buffer bytes; 0 => 2048
	Secret     string `json:"secret,omitempty"`     // optional shared secret
}

// Subinterface is an 802.1Q logical interface on a parent port.
type Subinterface struct {
	Addrs      []netip.Prefix `json:"addresses,omitempty"`
	MTU        int            `json:"mtu,omitempty"`    // egress L3 MTU; 0 = default (1500)
	TCPMSS     int            `json:"tcpMss,omitempty"` // see Interface.TCPMSS; not inherited from the parent
	Table      string         `json:"table,omitempty"`
	Bridge     string         `json:"bridge,omitempty"`
	NAT        string         `json:"nat,omitempty"` // "" | inside | outside
	IngressACL []string       `json:"ingressAcl,omitempty"`
	EgressACL  []string       `json:"egressAcl,omitempty"`
	// ForwardingPolicy is the Intent-Based Forwarding policy for traffic
	// arriving on this unit (docs/DESIGN-IBF.md); "" = none.
	ForwardingPolicy string `json:"forwardingPolicy,omitempty"`
	// LinuxCP mirrors this VLAN to a Linux 802.1Q device stacked on the parent
	// interface's TAP (lcp-<iface>.<vid> by default), so a routing daemon can
	// peer on the VLAN. The parent must be linux-cp too -- there has to be a
	// TAP to stack on. See LinuxCPConfig.
	LinuxCP *LinuxCPConfig `json:"linuxCp,omitempty"`
	// VRRP holds this VLAN's virtual routers by VRID (vrrp.go).
	VRRP map[uint8]*VRRPGroup `json:"vrrp,omitempty"`
	// DHCP asks a DHCPv4 server for this VLAN's address (dhcp.go).
	DHCP     *DHCPConfig `json:"dhcp,omitempty"`
	Inactive bool        `json:"inactive,omitempty"`
	Comment  string      `json:"comment,omitempty"`
}

// TCPMSSFromMTU is the TCPMSS value of `tcp-mss mtu`: the clamp is the
// interface's MTU less the IP and TCP headers, per address family.
const TCPMSSFromMTU = -1

// Routing holds the L3 configuration.
type Routing struct {
	Tables    map[string]*RouteTable `json:"tables"`
	Neighbors map[netip.Addr]MAC     `json:"neighbors,omitempty"` // static ARP/ND
	BGP       *BGPConfig             `json:"bgp,omitempty"`       // embedded GoBGP speaker
	// BMP is a BGP Monitoring Protocol receiver: an inbound feed of per-peer
	// route provenance from an EXTERNAL speaker, which is how a router running
	// FRR learns which peer contributed which route. The kernel route import
	// cannot carry that — the kernel does not know it.
	//
	// It lives here, under routing, and not under forwarding: it is a
	// control-plane facility that happens to have Intent-Based Forwarding as
	// its first consumer, not a property of a forwarding group.
	BMP *BMPConfig `json:"bmp,omitempty"`
}

// BMPConfig is an inbound BGP Monitoring Protocol feed (RFC 7854).
//
// Teraplane is the monitoring STATION: the routing daemon connects to it. That
// direction is deliberate — the daemon retries on its own, and restarting
// Teraplane needs nothing reconfigured on the daemon. FRR's side is
// `bmp targets X / bmp connect <teraplane> port N / bmp monitor <afi> unicast
// post-policy`.
type BMPConfig struct {
	// Listen is the address to accept the feed on, "host:port".
	Listen string `json:"listen"`
	// Table is the routing table this feed supplies provenance for. "" = main.
	Table string `json:"table,omitempty"`
	// SettleMS is how long the feed must be quiet before a rebuild counts as
	// complete. BMP has no end-of-dump marker, so silence is the only signal.
	// 0 = the default.
	SettleMS int `json:"settleMs,omitempty"`
	// ExpirySeconds is how long the last complete table stays in force after
	// its feed goes away, before it is dropped in favour of each group's
	// configured fallback. 0 = the default.
	ExpirySeconds int `json:"expirySeconds,omitempty"`
	// Allow is the set of prefixes a feed may connect FROM. Anything else is
	// closed without being read.
	//
	// This is not optional hardening. BMP carries no authentication of any
	// kind, and what a feed says decides which uplinks a router considers
	// valid paths -- one 48-byte Peer Up from anyone who can reach the port
	// otherwise publishes an empty table labelled FRESH, which fails every
	// steered flow to its group's fallback or drops it outright. Empty is
	// accepted only when Listen is a loopback address, where the operating
	// system is already the allow-list (validateBMP).
	Allow   []string `json:"allow,omitempty"`
	Comment string   `json:"comment,omitempty"`
}

// BGPConfig is an embedded GoBGP speaker. Its BGP sessions run over the host
// stack (userspace), so it peers on a dataplane IP. Learned best paths are
// injected into the RIB as the "bgp" source. nil = no BGP.
type BGPConfig struct {
	LocalAS  uint32     `json:"localAs"`
	RouterID netip.Addr `json:"routerId"`
	// Redistribute originates routes of the given kinds ("static", "connected")
	// from the main table into BGP, so peers learn them (subject to export
	// filters). Sorted, deduped.
	Redistribute []string `json:"redistribute,omitempty"`
	// Filters are named, reusable prefix filters, referenced by neighbors'
	// import/export. Like an ACL filter: define once, attach many times.
	Filters   map[string]*BGPFilter       `json:"filters,omitempty"`
	Neighbors map[netip.Addr]*BGPNeighbor `json:"neighbors,omitempty"`
	// Multipath installs every equal-best path for a prefix instead of one,
	// so a router with several upstreams announcing the same prefix forwards
	// over all of them. Off by default: it changes what the FIB holds, and a
	// router that was relying on best-path picking exactly one should not have
	// that change under it on upgrade.
	Multipath bool `json:"multipath,omitempty"`
	// MaxPaths limits how many of them; 0 = all.
	MaxPaths uint8 `json:"maxPaths,omitempty"`
	// Groups are settings neighbors share (`group` in a neighbor). What applies
	// to a neighbor is in Expanded, not in Neighbors.
	Groups map[string]*BGPNeighbor `json:"groups,omitempty"`
	// RPKICaches are the caches the origin of received routes is validated with
	// (RFC 6811, 8210), Stations the BMP stations the speaker reports to. Both
	// are reached through Linux, not through the dataplane. Sorted.
	RPKICaches []netip.AddrPort `json:"rpkiCaches,omitempty"`
	Stations   []BGPStation     `json:"stations,omitempty"`
	// ClusterID is what this router puts in CLUSTER_LIST for the routes it
	// reflects (RFC 4456); invalid = the router-id.
	ClusterID     netip.Addr        `json:"clusterId,omitempty"`
	Confederation *BGPConfederation `json:"confederation,omitempty"`
}

// BGPFilter is a named, ordered list of rules. First match wins; a route
// matching NO rule is DENIED — the speaker installs a trailing per-neighbor
// reject after every neighbor's chain (default-deny, internal/bgp
// installDirection). A prefix rule matches exactly its own length unless a
// length keyword widens it: `exact` is the default, `orlonger` takes the
// prefix and all of its more-specifics.
type BGPFilter struct {
	Rules []BGPFilterRule `json:"rules"`
}

// BGPNeighbor is one configured peer.
type BGPNeighbor struct {
	// Name is an optional operator-facing identifier for this peer, so other
	// parts of the configuration can refer to "transit-b" instead of restating
	// an address. The ADDRESS remains the canonical identity everywhere
	// internally; a name is a label on it and nothing else. Globally unique,
	// and refused if it would parse as an IP address (a reference is read as an
	// address first, so such a name could never be reached).
	Name   string `json:"name,omitempty"`
	PeerAS uint32 `json:"peerAs"`
	// Table is the routing table this peer's learned routes land in, and the
	// table whose FIB resolves the session's egress. "" = main. The peer is
	// typically directly connected on an interface bound to this same table.
	Table string `json:"table,omitempty"`
	// Import names filters applied to routes received from the peer; Export to
	// routes advertised to it. Filters are applied in listed order (a policy
	// chain); the first matching rule across them wins.
	Import []string `json:"import,omitempty"`
	Export []string `json:"export,omitempty"`
	// LocalAddress is the source address for this session (the router-owned address
	// the session is sourced from, and the eBGP next-hop-self). Optional: a
	// directly-connected peer is auto-sourced from the router's address on its own
	// link; set this only to source a multihop peer (e.g. iBGP over a loopback) or
	// to force a particular source.
	LocalAddress netip.Addr `json:"localAddress,omitempty"`
	// RemovePrivateAS strips private ASNs (64512-65534, 4200000000-4294967294)
	// from the AS-path when advertising to this eBGP peer -- the classic way an
	// ISP hides a customer's private AS from the DFZ. "" = off; "all" removes the
	// private ASNs (shortening the path); "replace" substitutes the router's own
	// AS for each (keeping the path length). Applied on export only.
	RemovePrivateAS string `json:"removePrivateAs,omitempty"`
	// MaxPrefix caps how many prefixes this peer may send before the session is
	// torn down (Cease, "maximum number of prefixes reached"). 0 = no limit.
	//
	// It counts what the peer SENT, before import filtering, because that is what
	// the limit protects: a customer leaking the full table costs this router the
	// memory to receive and hold 800k routes whether or not a filter would have
	// dropped them. It is the guard that turns "a customer misconfigured their
	// redistribution" from an outage into one session going down.
	MaxPrefix uint32 `json:"maxPrefix,omitempty"`
	// MaxPrefixThreshold logs a warning once the peer passes this percentage of
	// MaxPrefix, so the limit is not the first thing anyone hears about. 0 = no
	// early warning. Ignored without MaxPrefix.
	MaxPrefixThreshold uint8 `json:"maxPrefixThreshold,omitempty"`
	// MaxPrefixWarnOnly reports the limit being exceeded instead of tearing the
	// session down. What operators use to size a limit on a live peer before
	// enforcing it, and the reason the limit is not simply a number.
	MaxPrefixWarnOnly bool `json:"maxPrefixWarnOnly,omitempty"`
	// Description is free text for the operator.
	Description string `json:"description,omitempty"`
	// Group is the group this neighbor takes its other settings from.
	Group string `json:"group,omitempty"`
	// Family is what the session exchanges: "ipv4", "ipv6" or "both"; "" = the
	// family of the peer's address.
	Family string `json:"family,omitempty"`
	// OtherNextHop is the next hop of what is sent in the family the session is
	// not of. Not configured: the engine's plan fills it in from the interface
	// the session is sourced from.
	OtherNextHop netip.Addr `json:"-"`
	// Shutdown keeps the session down; ShutdownMessage is sent to the peer when
	// it goes down (RFC 9003).
	Shutdown        bool   `json:"shutdown,omitempty"`
	ShutdownMessage string `json:"shutdownMessage,omitempty"`
	// LocalAS is the AS this session is opened with in place of the block's
	// (0 = the block's), for a peer that still expects a former AS.
	LocalAS uint32 `json:"localAs,omitempty"`
	// AllowOwnAS accepts routes with our AS up to this many times in the path;
	// 0 = none, the loop check. ASOverride replaces the peer's AS with ours in
	// the paths sent to it, for the peer that cannot use AllowOwnAS.
	AllowOwnAS uint8 `json:"allowOwnAs,omitempty"`
	ASOverride bool  `json:"asOverride,omitempty"`
	// RouteReflectorClient makes this router a reflector for the iBGP peer.
	RouteReflectorClient bool `json:"routeReflectorClient,omitempty"`
	// Passive waits for the peer to connect. HoldTime and ConnectRetry are
	// seconds, 0 = the speaker's default.
	Passive      bool   `json:"passive,omitempty"`
	HoldTime     uint16 `json:"holdTime,omitempty"`
	ConnectRetry uint16 `json:"connectRetry,omitempty"`
	// GracefulRestart keeps the routes of a peer that restarts, as the helper
	// (RFC 4724): this router does not claim to keep forwarding over its own
	// restart. LongLivedGR keeps them, depreferenced, for the peer's long-lived
	// stale time after that (RFC 9494).
	GracefulRestart bool `json:"gracefulRestart,omitempty"`
	LongLivedGR     bool `json:"longLivedGr,omitempty"`
	// ADD-PATH (RFC 7911): take more than one path per prefix from the peer,
	// and send it up to AddPathSend (0 = the best only).
	AddPathReceive bool  `json:"addPathReceive,omitempty"`
	AddPathSend    uint8 `json:"addPathSend,omitempty"`
	// TTLSecurity is how many hops away the peer may be (RFC 5082): what comes
	// from further is dropped. 0 = off.
	TTLSecurity uint8 `json:"ttlSecurity,omitempty"`
	// MD5Key signs the session's segments (TCP-MD5, RFC 2385); "" = off.
	MD5Key string `json:"md5Key,omitempty"`
	// ListenRanges are a group's: a peer that connects from one of them becomes
	// a neighbor of the group, up to ListenLimit of them (0 = the default).
	ListenRanges []netip.Prefix `json:"listenRanges,omitempty"`
	ListenLimit  uint16         `json:"listenLimit,omitempty"`
	// Dynamic marks a neighbor made that way. Never configured.
	Dynamic bool `json:"-"`
	// BFD watches the peer with a BFD session (bfd.go); nil = no bfd. Never a
	// reason to reset the session.
	BFD *BFDConfig `json:"bfd,omitempty"`
}

// BGPFilterRule is one prefix filter rule. Match controls how the route's mask
// length is compared to Prefix's length:
//
//	"" / "exact" : length == prefix length (the default)
//	"orlonger"   : length >= prefix length (the prefix and all more-specifics)
//	"upto"       : length in [prefix length, UpTo]
//	"range"      : length in [Min, Max]
type BGPFilterRule struct {
	Action string       `json:"action"`           // "permit" | "deny"
	Prefix netip.Prefix `json:"prefix,omitempty"` // prefix match (invalid for an as-path rule)
	Match  string       `json:"match,omitempty"`  // "" (exact) | orlonger | upto | range
	UpTo   uint8        `json:"upTo,omitempty"`   // for Match=="upto"
	Min    uint8        `json:"min,omitempty"`    // for Match=="range"
	Max    uint8        `json:"max,omitempty"`    // for Match=="range"
	// AsPath, when set, makes this an AS-path match rule (a gobgp as-path regex,
	// e.g. "_174_" to match AS 174 anywhere) instead of a prefix rule.
	AsPath string `json:"asPath,omitempty"`
	// Community and LargeCommunity match a route that carries the community
	// ("65001:100" or a well-known name; "65001:1:2"). Every condition a rule
	// has must hold; a rule may have conditions and no prefix.
	Community      string `json:"community,omitempty"`
	LargeCommunity string `json:"largeCommunity,omitempty"`
	// RPKI matches the validity of the route's origin: "valid", "invalid" or
	// "not-found" (import only).
	RPKI string `json:"rpki,omitempty"`
	// Set actions (permit rules only): applied to a matched route. LocalPref sets
	// local-preference (import: higher wins, influences best-path); PrependN>0
	// prepends PrependAS to the AS-path PrependN times (export: traffic engineering).
	LocalPref    uint32 `json:"localPref,omitempty"`
	HasLocalPref bool   `json:"hasLocalPref,omitempty"`
	PrependAS    uint32 `json:"prependAs,omitempty"`
	PrependN     uint8  `json:"prependN,omitempty"`
	// MED replaces the route's multi-exit discriminator.
	MED    uint32 `json:"med,omitempty"`
	HasMED bool   `json:"hasMed,omitempty"`
	// SetCommunity and SetLargeCommunity edit the route's communities:
	// "add|set|delete <c> [<c> ...]" (ParseBGPCommunityEdit). Text, not a
	// slice, so that rules stay comparable.
	SetCommunity      string `json:"setCommunity,omitempty"`
	SetLargeCommunity string `json:"setLargeCommunity,omitempty"`
	// NextHop is an address, "self", "unchanged" or "peer-address".
	NextHop string `json:"nextHop,omitempty"`
}

// LenBounds returns the [min,max] mask-length range this rule matches, resolving
// the Match keyword against the prefix length and address family. This is exactly
// what maps onto GoBGP's prefix-set MaskLengthMin/Max.
func (r BGPFilterRule) LenBounds() (min, max uint8) {
	bits := uint8(r.Prefix.Bits())
	full := uint8(32)
	if r.Prefix.Addr().Is6() {
		full = 128
	}
	switch r.Match {
	case "orlonger":
		return bits, full
	case "upto":
		return bits, r.UpTo
	case "range":
		return r.Min, r.Max
	default: // "" / "exact"
		return bits, bits
	}
}

// RouteTable is one named routing table (VRF-ready).
type RouteTable struct {
	Routes map[netip.Prefix]Route `json:"routes"`
}

// Route is a static route. Origin is implicit: everything in Config is
// origin=static; connected/local/glean routes are derived state and never
// appear here (docs/DESIGN-MGMT.md §8).
type Route struct {
	NextHop netip.Addr `json:"nextHop"`
	// NextHops carries an equal-cost multipath (ECMP) route's next hops. When set
	// (len > 1) the route is multipath and NextHop == NextHops[0]; a single-path
	// route leaves NextHops nil and uses NextHop alone.
	NextHops []netip.Addr `json:"nextHops,omitempty"`
	// Weights is an OPTIONAL per-next-hop weight for unequal-cost (weighted) ECMP,
	// parallel to NextHops. nil, or all-equal, means equal-cost. A path's share of
	// traffic is weight / sum(weights). Values are clamped to >= 1.
	Weights []uint16 `json:"weights,omitempty"`
	// Tunnel names a GRE tunnel interface this route egresses (mutually exclusive
	// with NextHop/NextHops): matching packets are GRE-encapsulated through it.
	Tunnel string `json:"tunnel,omitempty"`
	// NextTable names another routing table (VRF) to continue the lookup in
	// (mutually exclusive with NextHop/NextHops/Tunnel). A route leak, like Junos
	// `next-table`: the destination is re-resolved in that table. One extra FIB
	// lookup, no recirculation, no extra hop (TTL is not decremented). This is
	// the cheap, recommended way to stitch VRFs together; the alternative is an
	// explicit loopback interface pair (a real routed hop). See docs/DESIGN-NEXT-TABLE.md.
	NextTable string `json:"nextTable,omitempty"`
	// Discard makes this a discard (blackhole) route, like Cisco Null0 or Junos
	// `discard` (mutually exclusive with NextHop/NextHops/Tunnel/NextTable):
	// matching packets are dropped at the FIB lookup, silently on the wire but
	// counted under the discard-route drop reason. The standard primitive for
	// blackholing unwanted destinations (DDoS targets, bogons, unused space).
	Discard bool `json:"discard,omitempty"`
	// Labels are per-next-hop MPLS label stacks to impose (outermost first),
	// parallel to Hops() — the labelled-next-hop form (`next-hop <ip> labels
	// [ ... ];`). nil = unlabelled; an individual path's nil/empty stack is
	// an unlabelled path within a mixed ECMP set.
	Labels [][]uint32 `json:"labels,omitempty"`
	// Distances are per-next-hop administrative distances, parallel to Hops()
	// (`next-hop <ip> distance <n>;`). Next-hops of more than one distance
	// make a floating route: the RIB uses the next-hops of the lowest distance
	// that can be used, at that distance (rib.StaticGroups). nil = every
	// next-hop at the static default (1). 1..255; not []uint8, which JSON
	// writes as base64.
	Distances []uint16 `json:"distances,omitempty"`
	// BFD watches each next-hop with a BFD session (bfd.go); nil = no bfd.
	BFD      *BFDConfig `json:"bfd,omitempty"`
	Inactive bool       `json:"inactive,omitempty"`
	Comment  string     `json:"comment,omitempty"`
}

// HopLabels returns the per-hop label-stack slice parallel to Hops(), or nil
// when the route imposes no labels at all.
func (r Route) HopLabels() [][]uint32 {
	if len(r.Labels) == 0 {
		return nil
	}
	return r.Labels
}

// Hops returns the route's next-hop set (one element for a single-path route).
func (r Route) Hops() []netip.Addr {
	if len(r.NextHops) > 0 {
		return r.NextHops
	}
	if r.NextHop.IsValid() {
		return []netip.Addr{r.NextHop}
	}
	return nil
}

// HopDistances returns the per-hop distance slice parallel to Hops(), or nil
// when every next-hop is at the default (none given, all 1, or not matching
// the hop count).
func (r Route) HopDistances() []uint16 {
	if len(r.Distances) != len(r.Hops()) {
		return nil
	}
	for _, d := range r.Distances {
		if d != 1 {
			return r.Distances
		}
	}
	return nil
}

// HopWeights returns the per-hop weight slice parallel to Hops(), or nil when the
// route is equal-cost (no weights, or weights all equal / not matching the hop
// count). Used to program weighted ECMP.
func (r Route) HopWeights() []uint16 {
	hops := r.Hops()
	if len(r.Weights) != len(hops) || len(hops) < 2 {
		return nil
	}
	allEq := true
	for i := 1; i < len(r.Weights); i++ {
		if r.Weights[i] != r.Weights[0] {
			allEq = false
			break
		}
	}
	if allEq {
		return nil
	}
	return r.Weights
}

// MPLSConfig is the `mpls { ... }` block: per-interface ingress enablement
// plus the static LFIB (label routes). Reserved labels 0-15 are structural
// (explicit-null termination is pre-installed) and cannot be configured.
type MPLSConfig struct {
	// Interfaces accept MPLS (EtherType 0x8847) on ingress. Logical names:
	// a main interface ("eno1") or a VLAN subinterface ("eno1.100"). Sorted.
	Interfaces []string `json:"interfaces,omitempty"`
	// Labels are the static label routes, keyed by the local (incoming) label.
	Labels map[uint32]*LabelRoute `json:"labels,omitempty"`
}

func (m *MPLSConfig) empty() bool {
	return m == nil || (len(m.Interfaces) == 0 && len(m.Labels) == 0)
}

// LabelRoute is one static LFIB entry: a swap (out-labels toward next hops;
// out-label 3 = implicit-null = penultimate-hop pop) or a pop (terminate the
// LSP and route the payload). Exactly one of Swap/Pop.
type LabelRoute struct {
	// Swap is the out-label stack, outermost first. A stack of just the
	// implicit-null label (3) — `swap 3;` — is PHP: pop and forward.
	Swap []uint32 `json:"swap,omitempty"`
	// Pop terminates the LSP: the payload is routed as IP.
	Pop bool `json:"pop,omitempty"`
	// Payload types the packet under the bottom label ("ipv4" | "ipv6");
	// required knowledge for pop and PHP, where the wire carries no protocol
	// field. "" = ipv4.
	Payload string `json:"payload,omitempty"`
	// Table names the routing table the popped payload is looked up in.
	// "" = the ingress interface's table (main unless the core link is in a
	// VRF). Pop only.
	Table string `json:"table,omitempty"`
	// NextHops are the swap/PHP next hops (repeated = ECMP); Weights are the
	// optional parallel unequal-cost weights. Unused for pop.
	NextHops []netip.Addr `json:"nextHops,omitempty"`
	Weights  []uint16     `json:"weights,omitempty"`
	Inactive bool         `json:"inactive,omitempty"`
	Comment  string       `json:"comment,omitempty"`
}

// MAC is a hardware address, comparable and map-key safe.
// Forwarding is the Intent-Based Forwarding configuration (docs/DESIGN-IBF.md).
// Routing protocols say which paths exist; forwarding policies and groups say
// how the operator wants them used.
type Forwarding struct {
	Groups   map[string]*ForwardingGroup  `json:"groups,omitempty"`
	Policies map[string]*ForwardingPolicy `json:"policies,omitempty"`
}

func (f Forwarding) empty() bool { return len(f.Groups) == 0 && len(f.Policies) == 0 }

// ForwardingGroup is a named set of egress members plus how to spread new flows
// over them. A flow is assigned to one member when it is first seen and stays
// there: weights and member additions change where NEW flows go, never where
// established ones are already going.
type ForwardingGroup struct {
	// Table is the routing table the members resolve in. A member's next-hop
	// must be on-link in THIS table, whichever interface's policy names the
	// group — resolution that silently depended on the ingress interface would
	// make the same group mean different things in different VRFs. "" = main.
	Table string `json:"table,omitempty"`
	// DegradedWeight is the percentage of its configured weight a member keeps
	// while its health is degraded (1-100). 0 = the default, 25. Nothing sets
	// degraded automatically yet: it is an operator-driven state until path
	// probing lands.
	DegradedWeight int `json:"degradedWeight,omitempty"`
	// Fallback is what happens to traffic a policy sent here when no member is
	// eligible: "fib" (the default — fall back to normal routing, the packet is
	// simply not steered) or "drop".
	Fallback string `json:"fallback,omitempty"`
	// BGPEligibility gates member selection on whether the routing control
	// plane actually holds a path to the destination being forwarded
	// (docs/DESIGN-IBF.md, "per-destination eligibility"). Opt-in, because
	// turning it on changes which member traffic takes: without it a group
	// behaves exactly as it did before the feature existed.
	//
	// It is a property of the GROUP rather than of a member because it is the
	// selection that is gated, and because a group mixing a BGP upstream with a
	// static backup should not have to say so twice.
	BGPEligibility bool                         `json:"bgpEligibility,omitempty"`
	Members        map[string]*ForwardingMember `json:"members,omitempty"`
	Comment        string                       `json:"comment,omitempty"`
}

// FallbackOrDefault returns the group's configured fallback, defaulting to fib.
func (g *ForwardingGroup) FallbackOrDefault() string {
	if g.Fallback == "" {
		return "fib"
	}
	return g.Fallback
}

// DegradedWeightOrDefault returns the degraded-weight percentage, defaulting to 25.
func (g *ForwardingGroup) DegradedWeightOrDefault() int {
	if g.DegradedWeight == 0 {
		return DefaultDegradedWeight
	}
	return g.DegradedWeight
}

// DefaultDegradedWeight is the share a degraded member keeps by default.
const DefaultDegradedWeight = 25

// ForwardingMember is one egress path in a group: either a next-hop address
// (resolved on-link in the group's table, exactly like a static route) or a
// tunnel interface. Exactly one of the two.
type ForwardingMember struct {
	NextHop netip.Addr `json:"nextHop,omitempty"`
	// Interface names a tunnel interface (GRE or WireGuard) to send matched
	// traffic into. Mutually exclusive with NextHop.
	Interface string `json:"interface,omitempty"`
	// Weight is this member's share of new flows relative to its siblings.
	// 0 means 1 (all-equal weights are equal-cost).
	Weight uint16 `json:"weight,omitempty"`
	// Drain is a persistent maintenance drain: the member takes no new flows,
	// but flows already assigned to it keep using it until they end. It is a
	// floor, not a toggle — the runtime API cannot un-drain a member the
	// config drained.
	Drain bool `json:"drain,omitempty"`
	// BGPNeighbor binds this member to a BGP peer explicitly, for the cases
	// where the member's forwarding next-hop is NOT the address that identifies
	// the paths making it eligible: multihop eBGP, loopback peering, and
	// next-hop-self reached through a recursive next-hop.
	//
	// It is not needed for the common case. A directly-connected eBGP peer
	// advertises paths whose NEXT_HOP is the member's own next-hop, and so does
	// a route server (whose paths carry the third-party participant's address —
	// which is precisely what the operator configured the member's next-hop to
	// be). Both are inferred, and the operator repeats nothing.
	//
	// Only meaningful in a group with `bgp-eligibility`.
	//
	// Exactly one of these is set. The grammar takes either form —
	// `bgp-neighbor 198.51.100.3` or `bgp-neighbor transit-b` — and the parser
	// reads it as an address first, falling back to a name. Neither changes
	// next-hop inference or forwarding resolution in any way: `next-hop` says
	// where packets go, `bgp-neighbor` says whose routes make the member
	// eligible to send them there.
	BGPNeighbor     netip.Addr `json:"bgpNeighbor,omitempty"`
	BGPNeighborName string     `json:"bgpNeighborName,omitempty"`
	Inactive        bool       `json:"inactive,omitempty"` // deactivated: kept in config, invisible to the dataplane
	Comment         string     `json:"comment,omitempty"`
}

// WeightOrDefault returns the member's weight, defaulting to 1.
func (m *ForwardingMember) WeightOrDefault() uint16 {
	if m.Weight == 0 {
		return 1
	}
	return m.Weight
}

// ForwardingPolicy is an ordered list of terms, attached to an interface. The
// first term whose match fits a flow's first packet decides that flow's egress
// for its whole life; a flow that matches nothing is routed normally.
type ForwardingPolicy struct {
	Terms   []*ForwardingTerm `json:"terms,omitempty"`
	Comment string            `json:"comment,omitempty"`
}

// ForwardingTerm is one match + forwarding decision. The match half is the same
// grammar and compiler as an ACL term, restricted to the fields that are known
// on a flow's first packet and constant for its life (MatchScopeForwarding).
type ForwardingTerm struct {
	Name string `json:"name"`
	ACLMatch
	// Forward names the group matched traffic uses, or "fib" for "stop here,
	// route this normally" (an explicit exemption above a broader term).
	Forward string `json:"forward"`
}

// ForwardFIB is the Forward value meaning "use normal routing".
const ForwardFIB = "fib"

// MatchScope says which ACLMatch fields a consumer accepts. A forwarding
// decision is taken once per flow and then held, so fields that describe one
// packet (length, flags, fragmentation, ICMP type) or that keep changing for a
// flow's whole life (state) are rejected there rather than silently matching
// something the operator did not mean. `application` is the exception, and is
// accepted: it is unknown at first and then FINAL, which is a decision that can
// be taken late rather than one that cannot be taken at all.
type MatchScope int

const (
	MatchScopeACL MatchScope = iota
	MatchScopeForwarding
)

// fwdAllowedMatchFields is the EXPLICIT set of ACLMatch struct fields a
// forwarding-policy term may set. Everything else is refused.
//
// An ALLOW-list, deliberately, and pinned to the struct by reflection
// (TestForwardingMatchFieldsAreClassified). The rule it enforces is not a style
// preference: a forwarding decision is taken once, on a flow's first packet,
// and then held for the flow's life, so a term may only match on facts that are
// known then and constant afterwards. Under a deny-list, any match field added
// to ACLMatch later would be silently legal here — and a per-packet field
// (another length, another flag) would quietly make a flow's path depend on
// which packet happened to open it.
var fwdAllowedMatchFields = map[string]bool{
	"Family": true, "Source": true, "Destination": true, "Protocol": true,
	"SrcPort": true, "DstPort": true, "SrcPorts": true, "DstPorts": true,
	"SrcCountry": true, "DstCountry": true, "SrcASN": true, "DstASN": true,
	// Application is the one field here that is NOT known on a flow's first
	// packet, and it is legal anyway, because forwarding binds it LATE: the
	// flow follows the ordinary non-application decision until the classifier
	// settles, then re-decides exactly once and is pinned normally
	// (docs/DESIGN-IBF.md). What the allow-list refuses is a field that can
	// change AGAIN afterwards, and an application cannot: the flow's verdict
	// is written once and is final.
	//
	// `State` stays refused for precisely that reason — it changes for a
	// flow's whole life.
	"Application": true,
}

// fwdMatchFieldKeyword maps the struct fields a forwarding policy refuses to
// the keyword an operator actually typed, so the error names their config
// rather than our Go. Every field outside fwdAllowedMatchFields must appear
// here; the same test enforces that.
var fwdMatchFieldKeyword = map[string]string{
	"TCPFlags":     "tcp-flags",
	"PacketLength": "packet-length",
	"Fragment":     "fragment",
	"ICMPType":     "icmp-type",
	"ICMPCode":     "icmp-code",
	"State":        "state",
}

// UnsupportedFields returns the names of the match fields set on m that scope
// does not accept, in grammar order. Empty means the match is legal.
func (m ACLMatch) UnsupportedFields(scope MatchScope) []string {
	if scope != MatchScopeForwarding {
		return nil
	}
	var bad []string
	v := reflect.ValueOf(m)
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		name := t.Field(i).Name
		if fwdAllowedMatchFields[name] || v.Field(i).IsZero() {
			continue
		}
		kw := fwdMatchFieldKeyword[name]
		if kw == "" {
			// A field nobody classified. Refusing it is the safe half of the
			// allow-list; the test above turns this into a build-time failure
			// rather than a surprise at commit.
			kw = strings.ToLower(name)
		}
		bad = append(bad, kw)
	}
	return bad
}

type MAC [6]byte

func (m MAC) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

func (m MAC) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

func (m *MAC) UnmarshalText(b []byte) error {
	var v [6]int
	if _, err := fmt.Sscanf(string(b), "%02x:%02x:%02x:%02x:%02x:%02x",
		&v[0], &v[1], &v[2], &v[3], &v[4], &v[5]); err != nil {
		return fmt.Errorf("bad MAC %q", b)
	}
	for i, x := range v {
		m[i] = byte(x)
	}
	return nil
}

// New returns an empty but non-nil config (the implicit "main" table
// always exists).
func New() *Config {
	return &Config{
		Interfaces: map[string]*Interface{},
		Bridges:    map[string]*BridgeDomain{},
		Routing: Routing{
			Tables:    map[string]*RouteTable{"main": {Routes: map[netip.Prefix]Route{}}},
			Neighbors: map[netip.Addr]MAC{},
		},
	}
}

// Clone deep-copies the config (candidate edits must never alias active).
func (c *Config) Clone() *Config {
	out := New()
	// System is copied by VALUE, which duplicates its pointer fields as
	// pointers -- so every one of them needs an explicit deep copy or the
	// clone aliases the original. Metrics was covered; Flows, DPI and GeoIP
	// were not, so a caller editing any of them through a "private copy"
	// (Engine.CommitIsolated, Engine.EditCandidate) mutated the ACTIVE config
	// in place. Latent only because today's callers touch routes.
	//
	// If a pointer is added to System, it must be added here too. TestCloneIsolatesEverySystemPointer
	// walks the struct with reflection and fails when one is missed.
	out.System = c.System
	if c.System.Metrics != nil {
		m := *c.System.Metrics
		out.System.Metrics = &m
	}
	if c.System.Flows != nil {
		f := *c.System.Flows
		f.Export = c.System.Flows.Export.clone()
		out.System.Flows = &f
	}
	if c.System.DPI != nil {
		d := *c.System.DPI
		out.System.DPI = &d
	}
	if c.System.GeoIP != nil {
		g := *c.System.GeoIP
		out.System.GeoIP = &g
	}
	if c.System.DPDK != nil {
		d := *c.System.DPDK
		d.EALArgs = append([]string(nil), c.System.DPDK.EALArgs...)
		out.System.DPDK = &d
	}
	if c.System.Web != nil {
		out.System.Web = c.System.Web.clone()
	}
	for name, ifc := range c.Interfaces {
		ni := *ifc
		ni.Cores = append([]int(nil), ifc.Cores...)
		if ifc.Memif != nil {
			m := *ifc.Memif
			ni.Memif = &m
		}
		if ifc.Vhost != nil {
			v := *ifc.Vhost
			ni.Vhost = &v
		}
		if ifc.DPDK != nil {
			d := *ifc.DPDK
			ni.DPDK = &d
		}
		if ifc.Tailscale != nil {
			ts := *ifc.Tailscale
			ts.AdvertiseRoutes = append([]netip.Prefix(nil), ifc.Tailscale.AdvertiseRoutes...)
			ni.Tailscale = &ts
		}
		if ifc.Wireguard != nil {
			wg := *ifc.Wireguard
			wg.Peers = map[string]*WireguardPeer{}
			for pname, p := range ifc.Wireguard.Peers {
				np := *p
				np.AllowedIPs = append([]netip.Prefix(nil), p.AllowedIPs...)
				wg.Peers[pname] = &np
			}
			ni.Wireguard = &wg
		}
		if ifc.LinuxCP != nil {
			l := *ifc.LinuxCP
			ni.LinuxCP = &l
		}
		if ifc.Loopback != nil {
			lb := *ifc.Loopback
			ni.Loopback = &lb
		}
		if ifc.Bond != nil {
			bd := *ifc.Bond
			bd.Members = append([]string(nil), ifc.Bond.Members...)
			ni.Bond = &bd
		}
		if ifc.Tunnel != nil {
			tn := *ifc.Tunnel
			if ifc.Tunnel.Key != nil {
				k := *ifc.Tunnel.Key
				tn.Key = &k
			}
			ni.Tunnel = &tn
		}
		ni.Addrs = append([]netip.Prefix(nil), ifc.Addrs...)
		ni.IngressACL = append([]string(nil), ifc.IngressACL...)
		ni.EgressACL = append([]string(nil), ifc.EgressACL...)
		ni.VRRP = cloneVRRP(ifc.VRRP)
		ni.DHCP = cloneDHCP(ifc.DHCP)
		ni.VLANs = map[uint16]*Subinterface{}
		for vid, sub := range ifc.VLANs {
			ns := *sub
			ns.Addrs = append([]netip.Prefix(nil), sub.Addrs...)
			ns.IngressACL = append([]string(nil), sub.IngressACL...)
			ns.EgressACL = append([]string(nil), sub.EgressACL...)
			if sub.LinuxCP != nil { // struct copy: the pointer must not be shared
				l := *sub.LinuxCP
				ns.LinuxCP = &l
			}
			ns.VRRP = cloneVRRP(sub.VRRP)
			ns.DHCP = cloneDHCP(sub.DHCP)
			ni.VLANs[vid] = &ns
		}
		out.Interfaces[name] = &ni
	}
	out.Routing.Tables = map[string]*RouteTable{}
	for name, t := range c.Routing.Tables {
		nt := &RouteTable{Routes: map[netip.Prefix]Route{}}
		for p, r := range t.Routes {
			if r.NextHops != nil { // deep-copy the multipath slice (Clone must not alias)
				r.NextHops = append([]netip.Addr(nil), r.NextHops...)
			}
			if r.Weights != nil {
				r.Weights = append([]uint16(nil), r.Weights...)
			}
			if r.Labels != nil {
				ls := make([][]uint32, len(r.Labels))
				for i, s := range r.Labels {
					ls[i] = append([]uint32(nil), s...)
				}
				r.Labels = ls
			}
			r.Distances = slices.Clone(r.Distances)
			r.BFD = cloneBFD(r.BFD)
			nt.Routes[p] = r
		}
		out.Routing.Tables[name] = nt
	}
	for ip, mac := range c.Routing.Neighbors {
		out.Routing.Neighbors[ip] = mac
	}
	if c.Routing.BGP != nil {
		nb := *c.Routing.BGP
		nb.Redistribute = append([]string(nil), c.Routing.BGP.Redistribute...)
		if cf := nb.Confederation; cf != nil {
			nb.Confederation = &BGPConfederation{Identifier: cf.Identifier, Members: slices.Clone(cf.Members)}
		}
		nb.RPKICaches, nb.Stations = slices.Clone(nb.RPKICaches), slices.Clone(nb.Stations)
		cloneNeighbor := func(n *BGPNeighbor) *BGPNeighbor {
			nn := *n
			nn.Import = append([]string(nil), n.Import...)
			nn.Export = append([]string(nil), n.Export...)
			nn.ListenRanges = slices.Clone(n.ListenRanges)
			nn.BFD = cloneBFD(n.BFD)
			return &nn
		}
		nb.Neighbors = map[netip.Addr]*BGPNeighbor{}
		for ip, n := range c.Routing.BGP.Neighbors {
			nb.Neighbors[ip] = cloneNeighbor(n)
		}
		if nb.Groups != nil {
			nb.Groups = map[string]*BGPNeighbor{}
			for name, g := range c.Routing.BGP.Groups {
				nb.Groups[name] = cloneNeighbor(g)
			}
		}
		if c.Routing.BGP.Filters != nil {
			nb.Filters = map[string]*BGPFilter{}
			for name, f := range c.Routing.BGP.Filters {
				nf := BGPFilter{Rules: append([]BGPFilterRule(nil), f.Rules...)}
				nb.Filters[name] = &nf
			}
		}
		out.Routing.BGP = &nb
	}
	if c.Routing.BMP != nil {
		nb := *c.Routing.BMP
		nb.Allow = append([]string(nil), c.Routing.BMP.Allow...) // deep: a candidate edit must not alias active
		out.Routing.BMP = &nb
	}
	for name, bd := range c.Bridges {
		nb := &BridgeDomain{L3Interface: bd.L3Interface}
		if bd.VXLAN != nil {
			vx := *bd.VXLAN
			vx.Remotes = append([]netip.Addr(nil), bd.VXLAN.Remotes...)
			nb.VXLAN = &vx
		}
		if bd.MAC != nil {
			m := *bd.MAC
			nb.MAC = &m
		}
		out.Bridges[name] = nb
	}
	if c.NAT.Static != nil {
		out.NAT.Static = map[string]*StaticNAT{}
		for n, r := range c.NAT.Static {
			nr := *r
			out.NAT.Static[n] = &nr
		}
	}
	if c.NAT.PortForward != nil {
		out.NAT.PortForward = map[string]*PortForward{}
		for n, r := range c.NAT.PortForward {
			nr := *r
			out.NAT.PortForward[n] = &nr
		}
	}
	if c.NAT.Masquerade != nil {
		out.NAT.Masquerade = map[string]*Masquerade{}
		for n, r := range c.NAT.Masquerade {
			nr := *r
			nr.From = append([]netip.Prefix(nil), r.From...)
			out.NAT.Masquerade[n] = &nr
		}
	}
	out.NAT.MaxSessions = c.NAT.MaxSessions
	if c.NAT.Timeouts != nil {
		nt := *c.NAT.Timeouts
		out.NAT.Timeouts = &nt
	}
	if c.NAT.Pools != nil {
		out.NAT.Pools = map[string]*NATPool{}
		for n, p := range c.NAT.Pools {
			np := *p
			np.Prefixes = append([]netip.Prefix(nil), p.Prefixes...)
			np.Ranges = append([]NATAddrRange(nil), p.Ranges...)
			np.Addresses = append([]netip.Addr(nil), p.Addresses...)
			np.Excludes = append([]netip.Prefix(nil), p.Excludes...)
			out.NAT.Pools[n] = &np
		}
	}
	if c.NAT.CGNAT != nil {
		out.NAT.CGNAT = map[string]*CGNATRule{}
		for n, r := range c.NAT.CGNAT {
			nr := *r
			nr.From = append([]netip.Prefix(nil), r.From...)
			out.NAT.CGNAT[n] = &nr
		}
	}
	if c.NAT.Logging != nil {
		nl := *c.NAT.Logging
		nl.Collectors = make([]NATCollector, len(c.NAT.Logging.Collectors))
		for i, col := range c.NAT.Logging.Collectors {
			nc := col
			nc.Events = append([]string(nil), col.Events...)
			nl.Collectors[i] = nc
		}
		out.NAT.Logging = &nl
	}
	if c.NAT.PCP != nil {
		np := *c.NAT.PCP
		out.NAT.PCP = &np
	}
	if c.ACL != nil {
		out.ACL = map[string]*ACLFilter{}
		for n, f := range c.ACL {
			nf := &ACLFilter{Family: f.Family, DefaultAction: f.DefaultAction}
			for _, t := range f.Terms {
				nt := *t // Name/Action/Rate; the match half deep-copies below
				nt.ACLMatch = t.ACLMatch.clone()
				nt.Count = append([]string(nil), t.Count...)
				nf.Terms = append(nf.Terms, &nt)
			}
			out.ACL[n] = nf
		}
	}
	if c.Policers != nil {
		out.Policers = map[string]*Policer{}
		for n, p := range c.Policers {
			np := *p
			np.Limits = append([]PolicerLimit(nil), p.Limits...)
			out.Policers[n] = &np
		}
	}
	if c.LoadBalancer.VIPs != nil {
		out.LoadBalancer.VIPs = map[string]*VIP{}
		for n, v := range c.LoadBalancer.VIPs {
			nv := *v
			nv.Backends = append([]LBBackend(nil), v.Backends...)
			out.LoadBalancer.VIPs[n] = &nv
		}
	}
	out.Workloads = c.Workloads
	if c.MPLS != nil {
		nm := &MPLSConfig{
			Interfaces: append([]string(nil), c.MPLS.Interfaces...),
		}
		if c.MPLS.Labels != nil {
			nm.Labels = map[uint32]*LabelRoute{}
			for l, lr := range c.MPLS.Labels {
				nl := *lr
				nl.Swap = append([]uint32(nil), lr.Swap...)
				nl.NextHops = append([]netip.Addr(nil), lr.NextHops...)
				nl.Weights = append([]uint16(nil), lr.Weights...)
				nm.Labels[l] = &nl
			}
		}
		out.MPLS = nm
	}
	if len(c.Forwarding.Groups) > 0 {
		out.Forwarding.Groups = map[string]*ForwardingGroup{}
		for n, g := range c.Forwarding.Groups {
			ng := *g
			ng.Members = map[string]*ForwardingMember{}
			for mn, m := range g.Members {
				nm := *m
				ng.Members[mn] = &nm
			}
			out.Forwarding.Groups[n] = &ng
		}
	}
	if len(c.Forwarding.Policies) > 0 {
		out.Forwarding.Policies = map[string]*ForwardingPolicy{}
		for n, pl := range c.Forwarding.Policies {
			np := *pl
			np.Terms = nil
			for _, t := range pl.Terms {
				nt := *t
				nt.ACLMatch = t.ACLMatch.clone()
				np.Terms = append(np.Terms, &nt)
			}
			out.Forwarding.Policies[n] = &np
		}
	}
	return out
}

// aclEmpty reports whether any ACL is configured (definitions or attachments).
func (c *Config) aclUsed() bool {
	if len(c.ACL) > 0 {
		return true
	}
	for _, ifc := range c.Interfaces {
		if len(ifc.IngressACL) > 0 || len(ifc.EgressACL) > 0 {
			return true
		}
		for _, sub := range ifc.VLANs {
			if len(sub.IngressACL) > 0 || len(sub.EgressACL) > 0 {
				return true
			}
		}
	}
	return false
}

// Effective returns the config with `inactive:` subtrees removed — the
// view the validator, differ, and dataplane see. The full tree (with
// inactive objects) is what renders, persists, and round-trips.
func (c *Config) Effective() *Config {
	out := c.Clone()
	for name, ifc := range out.Interfaces {
		if ifc.Inactive {
			delete(out.Interfaces, name)
			continue
		}
		for vid, sub := range ifc.VLANs {
			if sub.Inactive {
				delete(ifc.VLANs, vid)
			}
		}
	}
	for _, t := range out.Routing.Tables {
		for p, rt := range t.Routes {
			if rt.Inactive {
				delete(t.Routes, p)
			}
		}
	}
	if out.MPLS != nil {
		for l, lr := range out.MPLS.Labels {
			if lr.Inactive {
				delete(out.MPLS.Labels, l)
			}
		}
	}
	for _, g := range out.Forwarding.Groups {
		for mn, m := range g.Members {
			if m.Inactive {
				delete(g.Members, mn)
			}
		}
	}
	return out
}

// sortedKeys returns map keys in deterministic order — the canonical
// printer, differ, and FibID assignment all depend on stable iteration.
func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func sortedVIDs(m map[uint16]*Subinterface) []uint16 {
	ks := make([]uint16, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	return ks
}

func sortedPrefixes(m map[netip.Prefix]Route) []netip.Prefix {
	ks := make([]netip.Prefix, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool {
		if c := ks[i].Addr().Compare(ks[j].Addr()); c != 0 {
			return c < 0
		}
		return ks[i].Bits() < ks[j].Bits()
	})
	return ks
}

// sortedLabels returns label-route keys ascending (deterministic printing/diff).
func sortedLabels(m map[uint32]*LabelRoute) []uint32 {
	ks := make([]uint32, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	return ks
}

func sortedAddrs(m map[netip.Addr]MAC) []netip.Addr {
	ks := make([]netip.Addr, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].Compare(ks[j]) < 0 })
	return ks
}

func sortedBGPNeighbors(m map[netip.Addr]*BGPNeighbor) []netip.Addr {
	ks := make([]netip.Addr, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].Compare(ks[j]) < 0 })
	return ks
}
