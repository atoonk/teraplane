package config

// The differ: diff(active, candidate) -> ordered change-set -> rendered
// plan. Change-sets are the engine's internal currency (docs/DESIGN-MGMT.md
// §6): full-document replace and one-route PATCH both normalize to the
// same []Change, so there is exactly one apply path.
//
// Phase 2 granularity: interface changes decompose into port-scope changes
// (driver/queues/zerocopy/cores, interface add/delete — applied by closing
// and reopening ports, Terraform's forces-replace) and live changes (VLAN
// subinterfaces, addresses, table bindings, bridge membership — applied
// through worker mailboxes without touching forwarding).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
)

type Verb string

const (
	Add     Verb = "add"
	Modify  Verb = "modify"
	Delete  Verb = "delete"
	Replace Verb = "replace" // delete+create of the same key (port restart)
)

type Kind string

// Kind rank drives apply order: creates ascending, deletes descending.
const (
	KindPort     Kind = "port"         // rank 0 — port restart
	KindTable    Kind = "table"        // rank 1 — live (create)
	KindVLAN     Kind = "vlan"         // rank 2 — live subinterface lifecycle
	KindBinding  Kind = "binding"      // rank 3 — live FIB rebind
	KindBridge   Kind = "bridge"       // rank 4 — live L2 membership/mode
	KindIRB      Kind = "irb"          // rank 5 — live BVI (bridge-domain gateway)
	KindAddress  Kind = "address"      // rank 6 — live
	KindNeighbor Kind = "neighbor"     // rank 7 — live
	KindRoute    Kind = "route"        // rank 8 — live
	KindNAT      Kind = "nat"          // rank 9 — live (rules/roles) or restart (enable/disable)
	KindACL      Kind = "acl"          // rank 10 — live (filters/attach) or restart (direction on/off)
	KindMTU      Kind = "mtu"          // rank 11 — live egress MTU
	KindVXLAN    Kind = "vxlan"        // rank 12 — live VXLAN tunnel membership (after routes: underlay first)
	KindTunnel   Kind = "tunnel"       // rank 13 — GRE tunnel interfaces (declarative reconcile); the routes into them are KindRoute
	KindLB       Kind = "loadbalancer" // rank 14 — L4 load balancer (live; restart only when a feature node appears or goes)
	KindBond     Kind = "bond"         // rank 15 — link-bundle member set (declarative reconcile)
	// KindFlows covers system flows + system dpi: the flow table and the
	// application classifier. Both are built when the runner starts, so any
	// change is a port restart rather than a live update. Emitting the change
	// is the point: without it, `dpi { enable; }` added to a running router
	// committed successfully and did nothing at all.
	KindFlows Kind = "flows" // rank 17 — flow tracking + classification (restart)
	// KindGeo covers system geoip. Unlike flows/dpi it is a LIVE update: the
	// geo table is compiled off to the side and swapped in atomically, so a
	// database change never restarts a port. Ranked after ACL because a geo
	// term is meaningless until the table it reads is loaded.
	KindGeo Kind = "geoip" // rank 18 — geo database (live)
	// KindDPDK covers system dpdk: the EAL settings every `driver dpdk` port
	// shares. The EAL is initialised once per process and never again, so
	// this change can be applied only by a daemon that has not opened a
	// dpdk port yet; the engine refuses it otherwise (restart required).
	// Emitting it is what makes that refusal possible: a silent no-op would
	// commit "hugepages off" and change nothing.
	KindDPDK Kind = "dpdk" // rank 17 (with flows) — EAL settings (daemon restart)
	KindBGP  Kind = "bgp"  // reconciled centrally (not via applyOne); plan/event only
	// KindBMP covers the routing { bmp { } } receiver. Like BGP it is
	// reconciled centrally in the commit path, and like BGP it never restarts a
	// port: the receiver is a TCP listener and a provenance tracker, both of
	// which live entirely beside the datapath.
	KindBMP Kind = "bmp"
	// KindWeb covers system { web { } }, the read-only status listener, and
	// KindMetrics covers system { metrics { } }. Both are TCP listeners
	// beside the datapath, reconciled centrally like BMP, and never restart
	// a port. Metrics used to be undiffed: a live edit committed and did
	// nothing, the exact silence a diff exists to prevent.
	KindWeb     Kind = "web"
	KindMetrics Kind = "metrics"
	// KindSystem covers `system hostname`. The name is stamped into every NAT
	// log record, so a change re-pushes the NAT logging pipeline when there is
	// one and is otherwise only recorded. It used to be undiffed: `show diff`
	// and the commit both answered "No changes." and then committed one.
	KindSystem Kind = "system"
	// KindWireguard covers the SOFT wireguard state: peers, endpoints,
	// allowed-ips, keepalives and preshared keys. Reconciled centrally
	// (reconcileWireguardLocked) like BGP. The hard attrs (key, listen port
	// and addresses) are a KindWireguard change of their own, per interface:
	// the same reconcile restarts that interface's node, and no port. A route
	// into a wireguard interface is a KindRoute like any other route.
	KindWireguard Kind = "wireguard" // rank 16 — reconciled centrally; applyOne no-op
	// KindMPLS covers the whole `mpls {}` block: interface enablement and the
	// static label routes, applied as ONE declarative reconcile
	// (Runner.SetMPLS diffs desired-vs-applied inside a single mailbox
	// round-trip). Ranked after routes/tables so label routes' next hops and
	// pop tables exist first. Labelled IP routes diff as KindRoute like any
	// other route (the apply re-reads the full Route from effective config).
	KindMPLS Kind = "mpls" // rank 19 — live declarative reconcile
	// KindForwarding covers the whole `forwarding {}` block: groups, members
	// and policies, applied as ONE declarative reconcile. Ranked last: a
	// member's next-hop must resolve against routes and addresses that already
	// exist, and a policy runs inside the ingress classify node the ACL diff
	// may just have created. Weight/member/policy edits are live; the restart
	// flag is set only when the graph itself must change (the classify node
	// appears or disappears, or the flow table has to come up).
	KindForwarding Kind = "forwarding" // rank 20 — live declarative reconcile
)

func rank(k Kind) int {
	switch k {
	case KindPort:
		return 0
	case KindTable:
		return 1
	case KindVLAN:
		return 2
	case KindBinding:
		return 3
	case KindBridge:
		return 4
	case KindIRB:
		return 5
	case KindAddress:
		return 6
	case KindNeighbor:
		return 7
	case KindRoute:
		return 8
	case KindNAT:
		return 9
	case KindFlows, KindDPDK:
		return 17
	case KindGeo:
		return 18
	case KindVXLAN:
		return 12
	case KindTunnel:
		return 13
	case KindLB:
		return 14
	case KindBond:
		return 15
	case KindWireguard:
		return 16
	case KindMPLS:
		return 19
	case KindForwarding:
		return 20
	case KindACL:
		return 10
	case KindMTU:
		return 11
	case KindBGP, KindBMP, KindWeb, KindMetrics, KindSystem:
		// Reconciled centrally in commitLocked rather than via applyOne, so the
		// rank only decides where they sit in the rendered plan. Kept adjacent
		// to the other late, config-level kinds.
		return 21
	default:
		// Loud, not permissive: an unranked kind used to sort silently into the
		// middle of the plan (ACL landed on its documented rank by coincidence,
		// MTU did not and tied with it). Sorting last is the safe default, and
		// the panic in tests catches the omission at the point it is introduced.
		return 99
	}
}

// Change is one element of a change-set.
type Change struct {
	Kind Kind   `json:"kind"`
	Verb Verb   `json:"verb"`
	Path string `json:"path"`          // human identity, e.g. "route main 10.9.0.0/16"
	Old  string `json:"old,omitempty"` // rendered values for the plan
	New  string `json:"new,omitempty"`

	// Typed payloads for apply (set per Kind).
	Route *RouteChange    `json:"route,omitempty"`
	Neigh *NeighborChange `json:"neighbor,omitempty"`
	If    *IfChange       `json:"interface,omitempty"` // port/vlan/binding/bridge/address kinds
	Table string          `json:"table,omitempty"`     // KindTable
	IRB   *IRBChange      `json:"irb,omitempty"`       // KindIRB
	VXLAN *VXLANChange    `json:"vxlan,omitempty"`     // KindVXLAN

	// PortRestart marks changes applied by closing and reopening ports. It is
	// not one port: the whole runner is rebuilt, so every port goes dark and
	// every flow, NAT session and load-balancer connection is forgotten.
	PortRestart bool `json:"portRestart,omitempty"`
	// RestartWhy names what about this change cannot be applied to a running
	// dataplane ("first NAT rule"). Set whenever PortRestart is.
	RestartWhy string `json:"restartWhy,omitempty"`
	// RestartCost is what the restart takes with it on the running router
	// ("all ports, 1200 flows, 40 NAT sessions"). A diff of two configs cannot
	// know it; the engine fills it in (Engine.Validate).
	RestartCost string `json:"restartCost,omitempty"`
}

type RouteChange struct {
	Table   string       `json:"table"`
	Prefix  netip.Prefix `json:"prefix"`
	NextHop netip.Addr   `json:"nextHop,omitempty"` // unset for delete
}

type NeighborChange struct {
	IP  netip.Addr `json:"ip"`
	MAC MAC        `json:"mac,omitempty"` // unset for delete
}

// VXLANChange carries a bridge domain's DESIRED VXLAN state (KindVXLAN). The
// runner reconciles declaratively: it diffs the desired remotes against what it
// has applied and adds/removes tunnels per remote (a VNI or local change
// rebuilds them all). Config is nil on delete (vxlan block removed).
type VXLANChange struct {
	Bridge string       `json:"bridge"`
	Config *VXLANConfig `json:"config,omitempty"`
}

// IRBChange carries a bridge domain's BVI binding (KindIRB): which irb
// interface unit is its L3 gateway. The runner creates/destroys the BVI for
// that binding; the gateway's addresses/NAT/ACL ride the irb interface itself.
type IRBChange struct {
	Bridge      string `json:"bridge"`
	L3Interface string `json:"l3Interface,omitempty"` // "" = unbind (pure L2)
	MAC         *MAC   `json:"mac,omitempty"`
}

// IfChange addresses a logical interface (VID 0 = the untagged main
// interface) plus the value relevant to the Kind.
type IfChange struct {
	Device string        `json:"device"`
	VID    uint16        `json:"vid,omitempty"`
	Prefix *netip.Prefix `json:"prefix,omitempty"` // KindAddress
	Table  string        `json:"table,omitempty"`  // KindBinding (new value)
	Bridge string        `json:"bridge,omitempty"` // KindBridge  (new; "" = L3)
	MTU    int           `json:"mtu,omitempty"`    // KindMTU (new value; 0 = default)
}

func lifName(dev string, vid uint16) string {
	if vid == 0 {
		return dev
	}
	return fmt.Sprintf("%s vlan %d", dev, vid)
}

// portAttrsWhy names the port attributes that differ between two PortAttrs
// values, spelled as the configuration spells them. The summary on the plan
// line shows only some of them (a linux-cp edit used to read
// "driver=afpacket -> driver=afpacket"), so the reason has to carry the name.
func portAttrsWhy(o, w Interface) string {
	var names []string
	add := func(differs bool, name string) {
		if differs {
			names = append(names, name)
		}
	}
	add(o.Driver != w.Driver, "driver")
	add(o.Queues != w.Queues, "queues")
	add(o.ZeroCopy != w.ZeroCopy, "zerocopy")
	add(o.Generic != w.Generic, "generic")
	add(!reflect.DeepEqual(o.Cores, w.Cores), "cores")
	add(!reflect.DeepEqual(o.Memif, w.Memif), "memif")
	add(!reflect.DeepEqual(o.Vhost, w.Vhost), "vhost-user")
	add(!reflect.DeepEqual(o.DPDK, w.DPDK), "dpdk")
	add(!reflect.DeepEqual(o.Tailscale, w.Tailscale), "tailscale")
	add(!reflect.DeepEqual(o.Wireguard, w.Wireguard), "wireguard")
	add(o.Mac != w.Mac, "mac")
	add(!reflect.DeepEqual(o.LinuxCP, w.LinuxCP), "linux-cp")
	add(!reflect.DeepEqual(o.VLANs, w.VLANs), "vlan linux-cp")
	if len(names) == 0 {
		// A field added to PortAttrs and not named above. The guard test
		// TestPortAttrsWhyNamesEveryAttribute fails before this is reached.
		return "port attributes changed"
	}
	return "port " + strings.Join(names, ", ") + " changed"
}

// greOnly reports whether i is a GRE tunnel interface and nothing else: no
// driver, no control-plane twin, no subinterfaces. Such an interface is a
// lookup key and an encapsulation on every worker, not a port.
func greOnly(i *Interface) bool {
	return i != nil && i.Tunnel != nil && i.Driver == "" && i.LinuxCP == nil && len(i.VLANs) == 0 &&
		i.Tailscale == nil && i.Wireguard == nil && i.Bond == nil && i.Loopback == nil
}

// Diff computes the ordered change-set turning old into new.
func Diff(old, new *Config) []Change {
	var adds, dels []Change
	add := func(c Change) { adds = append(adds, c) }
	del := func(c Change) { dels = append(dels, c) }

	// interfaces
	names := unionKeys(old.Interfaces, new.Interfaces)
	for _, n := range names {
		o, has0 := old.Interfaces[n]
		w, has1 := new.Interfaces[n]
		switch {
		case !has0 && greOnly(w), !has1 && greOnly(o):
			// A GRE tunnel has no port. The runner creates and removes one on
			// running workers (SetGRE), so the tunnel change below is the
			// whole of it and nothing restarts.
		case !has0:
			add(Change{Kind: KindPort, Verb: Add, Path: "port " + n,
				New: ifSummary(w), If: &IfChange{Device: n}, PortRestart: true, RestartWhy: "new port"})
		case !has1:
			del(Change{Kind: KindPort, Verb: Delete, Path: "port " + n,
				Old: ifSummary(o), If: &IfChange{Device: n}, PortRestart: true, RestartWhy: "port removed"})
		case !reflect.DeepEqual(o.PortAttrs(), w.PortAttrs()):
			add(Change{Kind: KindPort, Verb: Replace, Path: "port " + n,
				Old: attrSummary(o), New: attrSummary(w),
				If: &IfChange{Device: n}, PortRestart: true, RestartWhy: portAttrsWhy(o.PortAttrs(), w.PortAttrs())})
			// a port replace reprograms everything on it; fine-grained
			// changes for this interface would be redundant
		default:
			if o.Wireguard != nil && w.Wireguard != nil &&
				!reflect.DeepEqual(o.Wireguard.hardAttrs(), w.Wireguard.hardAttrs()) {
				// The key or where the node listens: the engine restarts this
				// interface's node and nothing else (reconcileWireguardLocked).
				oldS, newS := wgHardSummary(o.Wireguard, w.Wireguard)
				add(Change{Kind: KindWireguard, Verb: Modify, Path: "wireguard " + n,
					Old: oldS, New: newS + " (the wireguard node restarts: peers re-handshake)"})
			}
			diffLogical(n, 0, logicalOf(o), logicalOf(w), add, del)
			for _, vid := range unionVIDs(o.VLANs, w.VLANs) {
				os, hasO := o.VLANs[vid]
				ws, hasW := w.VLANs[vid]
				path := fmt.Sprintf("vlan %s.%d", n, vid)
				switch {
				case !hasO:
					// Adding the FIRST subinterface to an AF_XDP port reopens
					// it. The NIC's RX VLAN offloads are reconciled at bind
					// time (internal/afxdp/vlanoffload_linux.go), and a card
					// that strips tags in hardware would otherwise misclassify
					// every frame on the new subinterface to the parent port —
					// no drop, no counter, exactly the failure the reconciler
					// exists to prevent. Only the first: once a port carries
					// one subinterface the offloads are already off.
					c := Change{Kind: KindVLAN, Verb: Add, Path: path,
						New: subSummary(ws), If: &IfChange{Device: n, VID: vid}}
					if len(o.VLANs) == 0 && w.Driver == "afxdp" {
						c.PortRestart, c.RestartWhy = true, "first VLAN on an afxdp port"
					}
					add(c)
				case !hasW:
					del(Change{Kind: KindVLAN, Verb: Delete, Path: path,
						Old: subSummary(os), If: &IfChange{Device: n, VID: vid}})
				default:
					diffLogical(n, vid, logicalOfSub(os, o.MTU), logicalOfSub(ws, w.MTU), add, del)
				}
			}
		}
	}

	// tables (set only; routes below). Live in Phase 2: create allocates a
	// table instance; delete only requires nothing references it
	// (validator) — instances are never freed, names keep their FibID.
	for _, n := range unionKeys(old.Routing.Tables, new.Routing.Tables) {
		_, has0 := old.Routing.Tables[n]
		_, has1 := new.Routing.Tables[n]
		switch {
		case !has0:
			add(Change{Kind: KindTable, Verb: Add, Path: "table " + n, Table: n})
		case !has1:
			del(Change{Kind: KindTable, Verb: Delete, Path: "table " + n, Table: n})
		}
	}

	// bridge domains: membership changes are the KindBridge changes emitted
	// by diffLogical; a domain's own address(es) make it an IRB gateway (a
	// BVI), emitted here as KindIRB.
	for _, n := range unionKeys(old.Bridges, new.Bridges) {
		o, w := old.Bridges[n], new.Bridges[n]
		if bridgeIRBEqual(o, w) {
			continue
		}
		verb := Modify
		if !irbActive(o) {
			verb = Add
		} else if !irbActive(w) {
			verb = Delete
		}
		ch := Change{Kind: KindIRB, Verb: verb, Path: "bridge-domain " + n,
			Old: irbSummary(o), New: irbSummary(w),
			IRB: &IRBChange{Bridge: n}}
		if w != nil {
			ch.IRB.L3Interface = w.L3Interface
			ch.IRB.MAC = w.MAC
		}
		if verb == Delete {
			del(ch)
		} else {
			add(ch)
		}
	}
	// VXLAN (KindVXLAN): a domain's vxlan block. One declarative change per
	// domain whose desired VXLAN state differs; the runner diffs remotes itself.
	for _, n := range unionKeys(old.Bridges, new.Bridges) {
		o, w := old.Bridges[n], new.Bridges[n]
		var ov, wv *VXLANConfig
		if o != nil {
			ov = o.VXLAN
		}
		if w != nil {
			wv = w.VXLAN
		}
		if vxlanEqual(ov, wv) {
			continue
		}
		verb := Modify
		if ov == nil {
			verb = Add
		} else if wv == nil {
			verb = Delete
		}
		ch := Change{Kind: KindVXLAN, Verb: verb, Path: "bridge-domain " + n + " vxlan",
			Old: vxlanSummary(ov), New: vxlanSummary(wv),
			VXLAN: &VXLANChange{Bridge: n, Config: wv}}
		// Note this is NOT a port restart, even when the EVPN twin moves. The
		// twins are standalone Linux devices reconciled live by the engine
		// (reconcileEVPNTwinsLocked); making them ride a restart rebuilt every
		// TAP and dropped every BGP and OSPF session the router held, for a
		// change to one bridge domain.
		if verb == Delete {
			del(ch)
		} else {
			add(ch)
		}
	}

	// GRE (KindTunnel): one coarse declarative change if the set of tunnel
	// interfaces differs — SetGRE reconciles it all. The routes into a tunnel
	// are not part of it: they diff as KindRoute.
	if greSummary(old) != greSummary(new) {
		add(Change{Kind: KindTunnel, Verb: Modify, Path: "gre",
			Old: greSummary(old), New: greSummary(new)})
	}

	// Wireguard (KindWireguard): one coarse declarative change when any
	// interface's SOFT wireguard state (peers and their knobs) differs — the
	// engine's central reconcile applies it live on the running device, no
	// port restart. Hard attrs are in PortAttrs and diff as a KindPort
	// replace above.
	if wgSummary(old) != wgSummary(new) {
		add(Change{Kind: KindWireguard, Verb: Modify, Path: "wireguard",
			Old: wgSummary(old), New: wgSummary(new)})
	}

	// Bond (KindBond): one coarse declarative change if any bond's member set
	// differs — SetBond reconciles the members live (re-classify + rebuild the
	// hash buckets), keeping surviving flows put.
	if bondSummary(old) != bondSummary(new) {
		add(Change{Kind: KindBond, Verb: Modify, Path: "bond",
			Old: bondSummary(old), New: bondSummary(new)})
	}

	// neighbors — live
	for ip := range unionAddrKeys(old.Routing.Neighbors, new.Routing.Neighbors) {
		o, has0 := old.Routing.Neighbors[ip]
		w, has1 := new.Routing.Neighbors[ip]
		path := "neighbor " + ip.String()
		switch {
		case !has0:
			add(Change{Kind: KindNeighbor, Verb: Add, Path: path,
				New: w.String(), Neigh: &NeighborChange{IP: ip, MAC: w}})
		case !has1:
			del(Change{Kind: KindNeighbor, Verb: Delete, Path: path,
				Old: o.String(), Neigh: &NeighborChange{IP: ip}})
		case o != w:
			add(Change{Kind: KindNeighbor, Verb: Modify, Path: path,
				Old: o.String(), New: w.String(), Neigh: &NeighborChange{IP: ip, MAC: w}})
		}
	}

	// routes per table — live
	for _, tn := range unionKeys(old.Routing.Tables, new.Routing.Tables) {
		var oldR, newR map[netip.Prefix]Route
		if t := old.Routing.Tables[tn]; t != nil {
			oldR = t.Routes
		}
		if t := new.Routing.Tables[tn]; t != nil {
			newR = t.Routes
		}
		pfxs := map[netip.Prefix]Route{}
		for p := range oldR {
			pfxs[p] = Route{}
		}
		for p := range newR {
			pfxs[p] = Route{}
		}
		for _, p := range sortedPrefixes(pfxs) {
			o, has0 := oldR[p]
			w, has1 := newR[p]
			path := fmt.Sprintf("route %s %s", tn, p)
			switch {
			case !has0:
				add(Change{Kind: KindRoute, Verb: Add, Path: path,
					New:   routeActionStr(w),
					Route: &RouteChange{Table: tn, Prefix: p, NextHop: w.NextHop}})
			case !has1:
				del(Change{Kind: KindRoute, Verb: Delete, Path: path,
					Old:   routeActionStr(o),
					Route: &RouteChange{Table: tn, Prefix: p}})
			// comments don't reprogram the FIB; discard/next-table/tunnel flips
			// do, even though both sides are hopless and sameHops alone would
			// miss them (a route moved from one tunnel to another included).
			// So do the weights and the label stacks: the same hops with other
			// weights or labels are another forwarding decision, and with no
			// change emitted the commit succeeded and the dataplane kept the
			// old one until the next restart.
			case !sameHops(o.Hops(), w.Hops()) || o.Discard != w.Discard || o.NextTable != w.NextTable ||
				o.Tunnel != w.Tunnel ||
				!sameHopWeights(o.HopWeights(), w.HopWeights()) || !sameHopLabels(o.HopLabels(), w.HopLabels()):
				add(Change{Kind: KindRoute, Verb: Modify, Path: path,
					Old: routeActionStr(o), New: routeActionStr(w),
					Route: &RouteChange{Table: tn, Prefix: p, NextHop: w.NextHop}})
			}
		}
	}

	// NAT: one change covering interface roles + rules. Enabling or
	// disabling the feature flips the graph (port restart); editing rules
	// or roles while enabled is live.
	if c := diffNAT(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}

	// ACL: one change covering filters + attachments. A direction's feature
	// node appearing/disappearing (first ingress or egress attach, or the
	// last removed) flips the graph (port restart); editing filters or
	// attachments while that direction is already active is live.
	if c := diffACL(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}

	// Flow tracking and classification: both are wired when the runner starts,
	// so every change restarts. A silent no-op here is worse than a restart:
	// the operator reads "commit complete" and believes classification is on.
	if c := diffGeo(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}
	if c := diffFlows(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}
	if c := diffDPDK(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}

	// Load balancer: P0 re-tables on any change (the lb4 feature node appears,
	// disappears, or its VIP program is rebuilt). Later phases make backend
	// churn live via the API, outside the config diff.
	if c := diffLB(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}

	// Intent-Based Forwarding: one change covering groups, members, policies
	// and their attachments, reconciled declaratively like MPLS.
	if c := diffForwarding(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}
	if c := diffMPLS(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}
	// BGP: one change covering the whole speaker (local-as/router-id/listen +
	// neighbors). Never a port restart — reconciled live in the engine's commit
	// path (add/remove/change neighbors, or enable/disable the block).
	if c := diffBGP(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}
	if c := diffBMP(old, new); c != nil {
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}
	if old.System.Hostname != new.System.Hostname {
		add(Change{Kind: KindSystem, Verb: Modify, Path: "system hostname",
			Old: old.System.Hostname, New: new.System.Hostname})
	}
	for _, c := range []*Change{diffWeb(old, new), diffMetrics(old, new)} {
		if c == nil {
			continue
		}
		if c.Verb == Delete {
			del(*c)
		} else {
			add(*c)
		}
	}

	// order: creates/modifies ascending rank, then deletes descending rank
	stableSortByRank(adds, false)
	stableSortByRank(dels, true)
	return append(adds, dels...)
}

// diffBGP emits one change covering the whole embedded BGP speaker. It is never
// a port restart; the engine reconciles it live (or restarts just the speaker
// when a global parameter changes). Observability only — apply is a no-op.
// diffMPLS emits one change covering the whole mpls block (interface
// enablement + static label routes); the apply is a declarative reconcile.
func diffMPLS(old, new *Config) *Change {
	if reflect.DeepEqual(old.MPLS, new.MPLS) || (old.MPLS.empty() && new.MPLS.empty()) {
		return nil
	}
	summary := func(c *Config) string {
		if c.MPLS.empty() {
			return "off"
		}
		return fmt.Sprintf("%d interfaces, %d labels", len(c.MPLS.Interfaces), len(c.MPLS.Labels))
	}
	switch {
	case old.MPLS.empty() && !new.MPLS.empty():
		return &Change{Kind: KindMPLS, Verb: Add, Path: "mpls", New: summary(new)}
	case !old.MPLS.empty() && new.MPLS.empty():
		return &Change{Kind: KindMPLS, Verb: Delete, Path: "mpls", Old: summary(old)}
	default:
		return &Change{Kind: KindMPLS, Verb: Modify, Path: "mpls", Old: summary(old), New: summary(new)}
	}
}

func diffBGP(old, new *Config) *Change {
	if reflect.DeepEqual(old.Routing.BGP, new.Routing.BGP) {
		return nil
	}
	summary := func(c *Config) string {
		b := c.Routing.BGP
		if b == nil {
			return "off"
		}
		return fmt.Sprintf("as%d rid %s, %d neighbors", b.LocalAS, b.RouterID, len(b.Neighbors))
	}
	switch {
	case old.Routing.BGP == nil:
		return &Change{Kind: KindBGP, Verb: Add, Path: "bgp", New: summary(new)}
	case new.Routing.BGP == nil:
		return &Change{Kind: KindBGP, Verb: Delete, Path: "bgp", Old: summary(old)}
	default:
		// The summary alone read the same on both sides for every edit that
		// is not the AS, the router-id or the neighbor count (a filter rule,
		// `multipath`, one neighbor's settings), so the line names what
		// changed, and says so when the change costs sessions.
		o, n := old.Routing.BGP, new.Routing.BGP
		what := bgpChanged(o, n)
		const most = 6
		if len(what) > most {
			what = append(what[:most:most], fmt.Sprintf("and %d more", len(what)-most))
		}
		newText := summary(new)
		if len(what) > 0 {
			newText += "; changed: " + strings.Join(what, ", ")
		}
		if BGPSpeakerRestart(o, n) {
			newText += " (the speaker restarts: every session resets)"
		}
		return &Change{Kind: KindBGP, Verb: Modify, Path: "bgp", Old: summary(old), New: newText}
	}
}

// BGPSpeakerRestart reports whether a change from old to new touches a setting
// a running speaker cannot take: the local AS, the router-id, or multipath
// (which decides whether the speaker keeps equal-best paths at all). Such a
// commit stops and starts the speaker, so every session resets. Everything
// else is reconciled live. The engine asks the same function (through
// bgp.NeedsRestart), so the plan line and the commit cannot disagree.
func BGPSpeakerRestart(old, new *BGPConfig) bool {
	return old.LocalAS != new.LocalAS || old.RouterID != new.RouterID ||
		old.Multipath != new.Multipath
}

// BGPNeighborResets reports whether a change to one neighbor cannot be made
// in place, so its session is dropped and re-established: the peer AS,
// remove-private-as, the source address, or the prefix limit. Any change to
// the limit counts, switching warn-only on or off included, because that
// decides whether the speaker is given the limit at all.
func BGPNeighborResets(o, n *BGPNeighbor) bool {
	return o.PeerAS != n.PeerAS || o.RemovePrivateAS != n.RemovePrivateAS ||
		o.LocalAddress != n.LocalAddress ||
		o.MaxPrefix != n.MaxPrefix || o.MaxPrefixThreshold != n.MaxPrefixThreshold ||
		o.MaxPrefixWarnOnly != n.MaxPrefixWarnOnly
}

// bgpChanged names the parts of the bgp block that differ, in a fixed order.
func bgpChanged(o, n *BGPConfig) []string {
	var what []string
	if o.LocalAS != n.LocalAS {
		what = append(what, "local-as")
	}
	if o.RouterID != n.RouterID {
		what = append(what, "router-id")
	}
	if o.Multipath != n.Multipath {
		if n.Multipath {
			what = append(what, "multipath on")
		} else {
			what = append(what, "multipath off")
		}
	}
	if !reflect.DeepEqual(o.Redistribute, n.Redistribute) {
		what = append(what, "redistribute")
	}
	names := map[string]bool{}
	for name := range o.Filters {
		names[name] = true
	}
	for name := range n.Filters {
		names[name] = true
	}
	for _, name := range sortedKeys(names) {
		of, nf := o.Filters[name], n.Filters[name]
		switch {
		case of == nil:
			what = append(what, "filter "+name+" added")
		case nf == nil:
			what = append(what, "filter "+name+" removed")
		case !reflect.DeepEqual(of, nf):
			what = append(what, "filter "+name)
		}
	}
	ips := make([]netip.Addr, 0, len(o.Neighbors)+len(n.Neighbors))
	for ip := range o.Neighbors {
		ips = append(ips, ip)
	}
	for ip := range n.Neighbors {
		if _, both := o.Neighbors[ip]; !both {
			ips = append(ips, ip)
		}
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
	for _, ip := range ips {
		on, nn := o.Neighbors[ip], n.Neighbors[ip]
		switch {
		case on == nil:
			what = append(what, "neighbor "+ip.String()+" added")
		case nn == nil:
			what = append(what, "neighbor "+ip.String()+" removed")
		case BGPNeighborResets(on, nn):
			what = append(what, "neighbor "+ip.String()+" (its session resets)")
		case !reflect.DeepEqual(on, nn):
			what = append(what, "neighbor "+ip.String())
		}
	}
	return what
}

// diffBMP emits one change covering the BMP receiver. Apply is a no-op; the
// engine restarts or stops the listener in its commit path.
func diffBMP(old, new *Config) *Change {
	if reflect.DeepEqual(old.Routing.BMP, new.Routing.BMP) {
		return nil
	}
	summary := func(c *Config) string {
		b := c.Routing.BMP
		if b == nil {
			return "off"
		}
		return fmt.Sprintf("listen %s, table %s", b.Listen, tableOrMain(b.Table))
	}
	switch {
	case old.Routing.BMP == nil:
		return &Change{Kind: KindBMP, Verb: Add, Path: "bmp", New: summary(new)}
	case new.Routing.BMP == nil:
		return &Change{Kind: KindBMP, Verb: Delete, Path: "bmp", Old: summary(old)}
	default:
		return &Change{Kind: KindBMP, Verb: Modify, Path: "bmp", Old: summary(old), New: summary(new)}
	}
}

// diffWeb emits one change covering the status listener. Reconciled
// centrally (reconcileWebLocked), never a port restart.
func diffWeb(old, new *Config) *Change {
	if reflect.DeepEqual(old.System.Web, new.System.Web) {
		return nil
	}
	summary := func(c *Config) string {
		w := c.System.Web
		if w == nil {
			return "off"
		}
		return fmt.Sprintf("listen %s:%d, allow %d prefix(es)", listenOrAny(w.Listen), w.EffectivePort(), len(w.Allow))
	}
	switch {
	case old.System.Web == nil:
		return &Change{Kind: KindWeb, Verb: Add, Path: "system web", New: summary(new)}
	case new.System.Web == nil:
		return &Change{Kind: KindWeb, Verb: Delete, Path: "system web", Old: summary(old)}
	default:
		return &Change{Kind: KindWeb, Verb: Modify, Path: "system web", Old: summary(old), New: summary(new)}
	}
}

// diffMetrics emits one change covering the Prometheus listener.
func diffMetrics(old, new *Config) *Change {
	if reflect.DeepEqual(old.System.Metrics, new.System.Metrics) {
		return nil
	}
	summary := func(c *Config) string {
		m := c.System.Metrics
		if m == nil {
			return "off"
		}
		return fmt.Sprintf("listen %s:%d", listenOrAny(m.Listen), m.Port)
	}
	switch {
	case old.System.Metrics == nil:
		return &Change{Kind: KindMetrics, Verb: Add, Path: "system metrics", New: summary(new)}
	case new.System.Metrics == nil:
		return &Change{Kind: KindMetrics, Verb: Delete, Path: "system metrics", Old: summary(old)}
	default:
		return &Change{Kind: KindMetrics, Verb: Modify, Path: "system metrics", Old: summary(old), New: summary(new)}
	}
}

// natRoles returns each logical interface's NAT role, for role-change
// detection independent of the rest of the interface config.
func natRoles(c *Config) map[string]string {
	out := map[string]string{}
	for name, ifc := range c.Interfaces {
		if ifc.NAT != "" {
			out[name] = ifc.NAT
		}
		for vid, sub := range ifc.VLANs {
			if sub.NAT != "" {
				out[fmt.Sprintf("%s.%d", name, vid)] = sub.NAT
			}
		}
	}
	return out
}

// aclAttachments returns each logical interface's ingress/egress filter lists,
// for attachment-change detection independent of the rest of the interface.
func aclAttachments(c *Config) map[string][2][]string {
	out := map[string][2][]string{}
	add := func(key string, ing, egr []string) {
		if len(ing) > 0 || len(egr) > 0 {
			out[key] = [2][]string{ing, egr}
		}
	}
	for name, ifc := range c.Interfaces {
		add(name, ifc.IngressACL, ifc.EgressACL)
		for vid, sub := range ifc.VLANs {
			add(fmt.Sprintf("%s.%d", name, vid), sub.IngressACL, sub.EgressACL)
		}
	}
	return out
}

// aclDirections reports whether the ingress and egress classify nodes belong in
// the graph. A forwarding policy is evaluated INSIDE the ingress node, so it
// counts as ingress: attaching one where no ACL is attached makes the node
// appear, which is a graph change and so a port restart.
func aclDirections(c *Config) (ingress, egress bool) {
	// Flow tracking hooks into the ingress node, so `system flows` puts it
	// on the arc for every interface (runner aclHasIngress).
	ingress = c.System.Flows.Tracking()
	for _, ifc := range c.Interfaces {
		ingress = ingress || len(ifc.IngressACL) > 0 || ifc.ForwardingPolicy != ""
		egress = egress || len(ifc.EgressACL) > 0
		for _, sub := range ifc.VLANs {
			ingress = ingress || len(sub.IngressACL) > 0 || sub.ForwardingPolicy != ""
			egress = egress || len(sub.EgressACL) > 0
		}
	}
	return
}

// forwardingAttachments is the attach map a diff compares: logical interface →
// policy name.
func forwardingAttachments(c *Config) map[string]string {
	out := map[string]string{}
	for name, ifc := range c.Interfaces {
		if ifc.ForwardingPolicy != "" {
			out[name] = ifc.ForwardingPolicy
		}
		for vid, sub := range ifc.VLANs {
			if sub.ForwardingPolicy != "" {
				out[fmt.Sprintf("%s.%d", name, vid)] = sub.ForwardingPolicy
			}
		}
	}
	return out
}

func diffForwarding(old, new *Config) *Change {
	defsEqual := reflect.DeepEqual(old.Forwarding, new.Forwarding)
	oldAtt, newAtt := forwardingAttachments(old), forwardingAttachments(new)
	if defsEqual && reflect.DeepEqual(oldAtt, newAtt) {
		return nil
	}
	// Two things force a restart: the ingress classify node appearing or
	// disappearing (a graph change), and the flow table having to come up
	// (it is built when the runner starts). Everything else — weights,
	// members, whole groups, policy terms — is a live reconcile, because a
	// running flow keeps the member it was assigned either way.
	why := classifyWhy(old, new, true, false)
	if why == "" && old.FlowTableNeeded() != new.FlowTableNeeded() {
		why = flowTableWhy(old, new)
	}
	restart := why != ""
	summary := func(c *Config) string {
		if c.Forwarding.empty() && len(forwardingAttachments(c)) == 0 {
			return "off"
		}
		return fmt.Sprintf("%d groups, %d policies, %d attachments",
			len(c.Forwarding.Groups), len(c.Forwarding.Policies), len(forwardingAttachments(c)))
	}
	used := func(c *Config) bool { return !c.Forwarding.empty() || len(forwardingAttachments(c)) > 0 }
	switch {
	case !used(old) && used(new):
		return &Change{Kind: KindForwarding, Verb: Add, Path: "forwarding", New: summary(new), PortRestart: restart, RestartWhy: why}
	case used(old) && !used(new):
		return &Change{Kind: KindForwarding, Verb: Delete, Path: "forwarding", Old: summary(old), PortRestart: restart, RestartWhy: why}
	default:
		return &Change{Kind: KindForwarding, Verb: Modify, Path: "forwarding",
			Old: summary(old), New: summary(new), PortRestart: restart, RestartWhy: why}
	}
}

func diffACL(old, new *Config) *Change {
	// The named policers are part of the ACL program: a term's `rate-limit
	// <name>` resolves to one when the program is compiled. Left out of this
	// comparison, a policer's rate or burst edited on its own was no change at
	// all: the commit succeeded and the old bucket kept metering until a restart.
	filtersEqual := reflect.DeepEqual(old.ACL, new.ACL) && reflect.DeepEqual(old.Policers, new.Policers)
	attachEqual := reflect.DeepEqual(aclAttachments(old), aclAttachments(new))
	if filtersEqual && attachEqual {
		return nil
	}
	oldUsed, newUsed := old.aclUsed(), new.aclUsed()
	// a feature node appears or disappears → the graph changes → port restart.
	// So does the first term that needs the flow table: the table is built and
	// handed to the workers when the runner starts, so a `state` term committed
	// live onto a router with no flow tracking saw every packet as untracked and
	// a default-deny filter dropped all of it. (The last such term going away
	// needs nothing: the table stays until the next restart.)
	why := classifyWhy(old, new, true, true)
	if why == "" && !old.FlowTableNeeded() && new.FlowTableNeeded() {
		why = flowTableWhy(old, new)
	}
	restart := why != ""
	summary := func(c *Config) string {
		if len(c.Policers) > 0 {
			return fmt.Sprintf("%d filters, %d policers, %d attachments", len(c.ACL), len(c.Policers), len(aclAttachments(c)))
		}
		return fmt.Sprintf("%d filters, %d attachments", len(c.ACL), len(aclAttachments(c)))
	}
	switch {
	case !oldUsed && newUsed:
		return &Change{Kind: KindACL, Verb: Add, Path: "acl", New: summary(new), PortRestart: restart, RestartWhy: why}
	case oldUsed && !newUsed:
		return &Change{Kind: KindACL, Verb: Delete, Path: "acl", Old: summary(old), PortRestart: restart, RestartWhy: why}
	default:
		return &Change{Kind: KindACL, Verb: Modify, Path: "acl",
			Old: summary(old), New: summary(new), PortRestart: restart, RestartWhy: why}
	}
}

func diffNAT(old, new *Config) *Change {
	oldOn, newOn := !old.NAT.empty(), !new.NAT.empty()
	rulesEqual := reflect.DeepEqual(old.NAT, new.NAT)
	rolesEqual := reflect.DeepEqual(natRoles(old), natRoles(new))
	if rulesEqual && rolesEqual {
		return nil
	}
	summary := func(c *Config) string {
		roles := len(natRoles(c))
		return fmt.Sprintf("%d rules, %d pools, %d interface roles",
			len(c.NAT.Static)+len(c.NAT.PortForward)+len(c.NAT.Masquerade)+len(c.NAT.CGNAT),
			len(c.NAT.Pools), roles)
	}
	switch {
	case !oldOn && newOn:
		return &Change{Kind: KindNAT, Verb: Add, Path: "nat",
			New: summary(new), PortRestart: true, RestartWhy: "first NAT rule"}
	case oldOn && !newOn:
		return &Change{Kind: KindNAT, Verb: Delete, Path: "nat",
			Old: summary(old), PortRestart: true, RestartWhy: "last NAT rule removed"}
	default:
		// both present (or only roles changed with no rules): live update
		return &Change{Kind: KindNAT, Verb: Modify, Path: "nat",
			Old: summary(old), New: summary(new)}
	}
}

// diffLB emits one change covering the whole load balancer. The VIP program is
// pushed to running workers (Runner.SetLB builds the Maglev tables once and
// the workers swap pointers), so a backend, a weight, a mode or a whole VIP
// is a live change. What is not live is the graph: lb4, lb4-rev and lb6 are
// feature nodes that exist only while a VIP of their family does, so the
// first and the last VIP of a family reopen the ports. Same rule as diffACL
// has for its directions.
func diffLB(old, new *Config) *Change {
	if reflect.DeepEqual(old.LoadBalancer, new.LoadBalancer) {
		return nil
	}
	oldOn, newOn := !old.LoadBalancer.empty(), !new.LoadBalancer.empty()
	summary := func(c *Config) string { return fmt.Sprintf("%d vips", len(c.LoadBalancer.VIPs)) }
	o4, o6 := old.LBNodes()
	n4, n6 := new.LBNodes()
	why := ""
	switch {
	case !o4 && n4:
		why = "first load-balancer VIP"
	case o4 && !n4:
		why = "last load-balancer VIP removed"
	case !o6 && n6:
		why = "first IPv6 load-balancer VIP"
	case o6 && !n6:
		why = "last IPv6 load-balancer VIP removed"
	}
	c := &Change{Kind: KindLB, Path: "loadbalancer", PortRestart: why != "", RestartWhy: why}
	switch {
	case !oldOn && newOn:
		c.Verb, c.New = Add, summary(new)
	case oldOn && !newOn:
		c.Verb, c.Old = Delete, summary(old)
	default:
		c.Verb, c.Old, c.New = Modify, summary(old), summary(new)
	}
	return c
}

// LBNodes reports which load-balancer feature nodes this config puts in the
// graph: lb4 with lb4-rev, and lb6. The runner builds the graph from this and
// the diff plans a port restart when it changes, so the two cannot disagree.
func (c *Config) LBNodes() (v4, v6 bool) {
	v4 = len(c.LoadBalancer.VIPs) > 0 || c.Workloads
	for _, v := range c.LoadBalancer.VIPs {
		if v.Address.Is6() && !v.Address.Is4() {
			v6 = true
		}
	}
	return v4, v6
}

// classifyWhy names the graph change behind an ACL or forwarding restart: the
// input or output classify node appearing or disappearing. Three things put
// the input node in the graph (a filter, a forwarding policy, flow tracking),
// so the reason names the ones that actually moved.
func classifyWhy(old, new *Config, in, out bool) string {
	oIn, oOut := aclDirections(old)
	nIn, nOut := aclDirections(new)
	var parts []string
	if in && oIn != nIn {
		// The node is new: name what the new config has. It is gone: name
		// what the old one had.
		cfg := new
		if oIn {
			cfg = old
		}
		filt, pol := false, false
		for _, ifc := range cfg.Interfaces {
			filt = filt || len(ifc.IngressACL) > 0
			pol = pol || ifc.ForwardingPolicy != ""
			for _, sub := range ifc.VLANs {
				filt = filt || len(sub.IngressACL) > 0
				pol = pol || sub.ForwardingPolicy != ""
			}
		}
		pick := func(appears, goes string) string {
			if nIn {
				return appears
			}
			return goes
		}
		if filt {
			parts = append(parts, pick("first input filter", "last input filter removed"))
		}
		if pol {
			parts = append(parts, pick("first forwarding policy", "last forwarding policy removed"))
		}
		if cfg.System.Flows.Tracking() {
			parts = append(parts, pick("flow tracking turned on", "flow tracking turned off"))
		}
	}
	if out && oOut != nOut {
		if nOut {
			parts = append(parts, "first output filter")
		} else {
			parts = append(parts, "last output filter removed")
		}
	}
	return strings.Join(parts, " and ")
}

// flowTableWhy is the reason for a restart that exists to build the flow
// table, or to drop it.
func flowTableWhy(old, new *Config) string {
	if !old.FlowTableNeeded() && new.FlowTableNeeded() {
		return "first term that needs the flow table"
	}
	return "last term that needs the flow table removed"
}

// diffFlows emits one change covering `system flows` and `system dpi`. Both
// subsystems are constructed by runner.Start, so there is no live-update path
// for either: any difference is a port restart, and saying so is what makes
// the commit honest.
func diffFlows(old, new *Config) *Change {
	oldF, newF := old.System.Flows, new.System.Flows
	oldD, newD := old.System.DPI, new.System.DPI
	if reflect.DeepEqual(oldF, newF) && reflect.DeepEqual(oldD, newD) {
		return nil
	}
	on := func(c *Config) bool {
		return c.System.Flows.Tracking() ||
			(c.System.DPI != nil && c.System.DPI.Enable)
	}
	summary := func(c *Config) string {
		parts := ""
		if c.System.Flows.Tracking() {
			parts = "flow tracking"
			if e := c.System.Flows.Export; e != nil {
				parts += fmt.Sprintf(" + export to %d collector(s)", len(e.Collectors))
			}
		}
		if c.System.DPI != nil && c.System.DPI.Enable {
			if parts != "" {
				parts += " + "
			}
			parts += "classification"
		}
		if parts == "" {
			parts = "off"
		}
		return parts
	}
	dpiOn := func(c *Config) bool { return c.System.DPI != nil && c.System.DPI.Enable }
	what := func(c *Config) string {
		switch t, d := c.System.Flows.Tracking(), dpiOn(c); {
		case t && d:
			return "flow tracking and classification"
		case d:
			return "classification"
		default:
			return "flow tracking"
		}
	}
	switch {
	case !on(old) && on(new):
		return &Change{Kind: KindFlows, Verb: Add, Path: "system flows",
			New: summary(new), PortRestart: true, RestartWhy: what(new) + " turned on"}
	case on(old) && !on(new):
		return &Change{Kind: KindFlows, Verb: Delete, Path: "system flows",
			Old: summary(old), PortRestart: true, RestartWhy: what(old) + " turned off"}
	default:
		why := flowsRestartWhy(oldF, newF)
		if why == "" && !reflect.DeepEqual(oldD, newD) {
			switch o, n := dpiOn(old), dpiOn(new); {
			case !o && n:
				why = "classification turned on"
			case o && !n:
				why = "classification turned off"
			default:
				why = "classification settings changed"
			}
		}
		return &Change{Kind: KindFlows, Verb: Modify, Path: "system flows",
			Old: summary(old), New: summary(new), PortRestart: why != "", RestartWhy: why}
	}
}

// flowsRestartWhy tells a `system flows` edit that the workers can take live
// (empty) from one that rebuilds them (the reason). The table and the export
// buffer are sized and attached once, and the packet path reads them
// lock-free, so capacity, the export block appearing or disappearing, and its
// queue depth restart the ports. Timeouts and everything inside the export
// block that the drain goroutine owns — collectors, active timeout, template
// interval, the interface list — are applied by Runner.SetFlows.
func flowsRestartWhy(o, n *FlowsConfig) string {
	if ot, nt := o.Tracking(), n.Tracking(); ot != nt {
		if nt {
			return "flow tracking turned on"
		}
		return "flow tracking turned off"
	}
	switch {
	case o == nil && n == nil:
		return "" // only `system dpi` differs; diffFlows names that
	case o == nil:
		return "flow settings added"
	case n == nil:
		return "flow settings removed"
	}
	if o.MaxFlows != n.MaxFlows {
		return "flow table resized"
	}
	oe, ne := o.Export, n.Export
	if (oe == nil) != (ne == nil) {
		if ne != nil {
			return "flow export turned on"
		}
		return "flow export turned off"
	}
	if oe != nil && oe.EffectiveQueueDepth() != ne.EffectiveQueueDepth() {
		return "flow export queue resized"
	}
	return ""
}

// diffGeo emits one change covering `system geoip`. A geo table is recompiled
// and swapped atomically, so every difference is a live update, not a restart.
func diffGeo(old, new *Config) *Change {
	if reflect.DeepEqual(old.System.GeoIP, new.System.GeoIP) {
		return nil
	}
	summary := func(c *Config) string {
		g := c.System.GeoIP
		if g == nil {
			return "off"
		}
		n := 0
		if g.CountryDatabase != "" {
			n++
		}
		if g.ASNDatabase != "" {
			n++
		}
		return fmt.Sprintf("%d database(s)", n)
	}
	switch {
	case old.System.GeoIP == nil:
		return &Change{Kind: KindGeo, Verb: Add, Path: "system geoip", New: summary(new)}
	case new.System.GeoIP == nil:
		return &Change{Kind: KindGeo, Verb: Delete, Path: "system geoip", Old: summary(old)}
	default:
		return &Change{Kind: KindGeo, Verb: Modify, Path: "system geoip",
			Old: summary(old), New: summary(new)}
	}
}

// diffDPDK emits one change covering `system dpdk`. Nothing applies it live:
// it is a port restart on a daemon that has not started the EAL (the ports
// reopen with the new settings) and a refusal on one that has (engine).
func diffDPDK(old, new *Config) *Change {
	if reflect.DeepEqual(old.System.DPDK, new.System.DPDK) {
		return nil
	}
	summary := func(c *Config) string {
		d := c.System.DPDK
		if d == nil {
			return "defaults"
		}
		parts := []string{}
		if d.Hugepages != "" {
			parts = append(parts, "hugepages="+d.Hugepages)
		}
		if d.MemoryMB != 0 {
			parts = append(parts, fmt.Sprintf("memory=%dMB", d.MemoryMB))
		}
		if d.LogLevel != "" {
			parts = append(parts, "log-level="+d.LogLevel)
		}
		if len(d.EALArgs) > 0 {
			parts = append(parts, fmt.Sprintf("eal-args=%v", d.EALArgs))
		}
		if len(parts) == 0 {
			return "defaults"
		}
		return strings.Join(parts, ",")
	}
	switch {
	case old.System.DPDK == nil:
		return &Change{Kind: KindDPDK, Verb: Add, Path: "system dpdk", New: summary(new), PortRestart: true, RestartWhy: "DPDK environment settings"}
	case new.System.DPDK == nil:
		return &Change{Kind: KindDPDK, Verb: Delete, Path: "system dpdk", Old: summary(old), PortRestart: true, RestartWhy: "DPDK environment settings"}
	default:
		return &Change{Kind: KindDPDK, Verb: Modify, Path: "system dpdk",
			Old: summary(old), New: summary(new), PortRestart: true, RestartWhy: "DPDK environment settings"}
	}
}

// irbActive reports whether a bridge domain has a BVI (an L3 interface bound).
func irbActive(b *BridgeDomain) bool { return b != nil && b.L3Interface != "" }

// bridgeIRBEqual reports whether two bridge domains have identical BVI binding.
func bridgeIRBEqual(a, b *BridgeDomain) bool {
	if irbActive(a) != irbActive(b) {
		return false
	}
	if !irbActive(a) {
		return true // neither is an IRB gateway
	}
	return a.L3Interface == b.L3Interface && reflect.DeepEqual(a.MAC, b.MAC)
}

func irbSummary(b *BridgeDomain) string {
	if !irbActive(b) {
		return "(no gateway)"
	}
	s := b.L3Interface
	if b.MAC != nil {
		s += " mac=" + b.MAC.String()
	}
	return s
}

// logical is the live-changeable slice of a (sub)interface.
type logical struct {
	Addrs  []netip.Prefix
	Table  string
	Bridge string
	MTU    int
	// The default an unset MTU stands for, and whether an MTU change restarts
	// a wireguard node: both only for the plan's wording.
	MTUDefault int
	Wireguard  bool
}

func logicalOf(i *Interface) logical {
	l := logical{Addrs: i.Addrs, Table: i.Table, Bridge: i.Bridge, MTU: i.MTU, MTUDefault: 1500}
	switch {
	case i.Wireguard != nil:
		l.MTUDefault, l.Wireguard = 1420, true // tundev.WireguardDefaultMTU
	case i.Tailscale != nil:
		l.MTUDefault = 1280 // tundev.DefaultMTU
	}
	return l
}

// logicalOfSub resolves a subinterface's EFFECTIVE MTU: its own when set,
// else the parent interface's (Cisco/Junos-style inheritance). Diffing the
// effective value means a parent-MTU change automatically emits KindMTU
// changes for every inheriting subinterface.
func logicalOfSub(s *Subinterface, parentMTU int) logical {
	mtu := s.MTU
	if mtu == 0 {
		mtu = parentMTU
	}
	return logical{Addrs: s.Addrs, Table: s.Table, Bridge: s.Bridge, MTU: mtu}
}

// diffLogical emits address/binding/bridge changes for one logical
// interface present on both sides.
func diffLogical(dev string, vid uint16, o, w logical, add, del func(Change)) {
	name := lifName(dev, vid)
	if tableOrMain(o.Table) != tableOrMain(w.Table) {
		add(Change{Kind: KindBinding, Verb: Modify, Path: "binding " + name,
			Old: tableOrMain(o.Table), New: tableOrMain(w.Table),
			If: &IfChange{Device: dev, VID: vid, Table: tableOrMain(w.Table)}})
	}
	if o.Bridge != w.Bridge {
		verb := Modify
		oldS, newS := o.Bridge, w.Bridge
		if oldS == "" {
			oldS = "(routed)"
		}
		if newS == "" {
			newS = "(routed)"
		}
		add(Change{Kind: KindBridge, Verb: verb, Path: "bridge " + name,
			Old: oldS, New: newS,
			If: &IfChange{Device: dev, VID: vid, Bridge: w.Bridge}})
	}
	if o.MTU != w.MTU {
		// A wireguard device and its encrypt padding are built for one MTU, so
		// this change restarts the node (engine.reconcileWireguardLocked). The
		// plan says so: it is the one MTU change that costs a re-handshake.
		newMTU := mtuLabel(w)
		if w.Wireguard {
			newMTU += " (the wireguard node restarts: peers re-handshake)"
		}
		add(Change{Kind: KindMTU, Verb: Modify, Path: "mtu " + name,
			Old: mtuLabel(o), New: newMTU,
			If: &IfChange{Device: dev, VID: vid, MTU: w.MTU}})
	}
	oldSet := map[netip.Prefix]bool{}
	for _, a := range o.Addrs {
		oldSet[a] = true
	}
	newSet := map[netip.Prefix]bool{}
	for _, a := range w.Addrs {
		newSet[a] = true
	}
	for _, a := range w.Addrs {
		if !oldSet[a] {
			a := a
			add(Change{Kind: KindAddress, Verb: Add,
				Path: fmt.Sprintf("address %s %s", name, a), New: a.String(),
				If: &IfChange{Device: dev, VID: vid, Prefix: &a}})
		}
	}
	for _, a := range o.Addrs {
		if !newSet[a] {
			a := a
			del(Change{Kind: KindAddress, Verb: Delete,
				Path: fmt.Sprintf("address %s %s", name, a), Old: a.String(),
				If: &IfChange{Device: dev, VID: vid, Prefix: &a}})
		}
	}
}

func stableSortByRank(cs []Change, desc bool) {
	for i := 1; i < len(cs); i++ {
		for j := i; j > 0; j-- {
			less := rank(cs[j].Kind) < rank(cs[j-1].Kind)
			if desc {
				less = rank(cs[j].Kind) > rank(cs[j-1].Kind)
			}
			if !less {
				break
			}
			cs[j], cs[j-1] = cs[j-1], cs[j]
		}
	}
}

func ifSummary(i *Interface) string {
	parts := []string{"driver=" + i.Driver}
	if i.Queues > 0 {
		parts = append(parts, fmt.Sprintf("queues=%d", i.Queues))
	}
	for _, a := range i.Addrs {
		parts = append(parts, a.String())
	}
	if i.Bridge != "" {
		parts = append(parts, "bd="+i.Bridge)
	}
	if i.MTU != 0 {
		parts = append(parts, fmt.Sprintf("mtu=%d", i.MTU))
	}
	for _, vid := range sortedVIDs(i.VLANs) {
		parts = append(parts, fmt.Sprintf("vlan%d", vid))
	}
	return strings.Join(parts, " ")
}

// mtuLabel renders an interface's MTU for the plan. An unset MTU means the
// kind's own default, which is not 1500 for the two userspace tunnels.
func mtuLabel(l logical) string {
	if l.MTU != 0 {
		return fmt.Sprintf("%d", l.MTU)
	}
	d := l.MTUDefault
	if d == 0 {
		d = 1500
	}
	return fmt.Sprintf("default(%d)", d)
}

func attrSummary(i *Interface) string {
	parts := []string{"driver=" + i.Driver}
	if i.Queues > 0 {
		parts = append(parts, fmt.Sprintf("queues=%d", i.Queues))
	}
	if i.ZeroCopy {
		parts = append(parts, "zerocopy")
	}
	if i.Generic {
		parts = append(parts, "generic")
	}
	if len(i.Cores) > 0 {
		parts = append(parts, fmt.Sprintf("cores=%v", i.Cores))
	}
	if m := i.Memif; m != nil {
		parts = append(parts, fmt.Sprintf("memif(socket=%s,id=%d)", m.Socket, m.ID))
	}
	if d := i.DPDK; d != nil {
		s := "dpdk(device=" + d.Device
		if d.DevArgs != "" {
			s += ",devargs=" + d.DevArgs
		}
		parts = append(parts, s+")")
	}
	if ts := i.Tailscale; ts != nil {
		// Every knob shows up here (a diff whose Old and New render identically
		// is useless), EXCEPT the key itself: only where it is read from.
		s := fmt.Sprintf("tailscale(hostname=%s", ts.Hostname)
		if ts.AuthKeyFile != "" {
			s += ",auth-key-file=" + ts.AuthKeyFile
		}
		if ts.StateDir != "" {
			s += ",state-dir=" + ts.StateDir
		}
		if ts.LoginServer != "" {
			s += ",login-server=" + ts.LoginServer
		}
		if ts.Port != 0 {
			s += fmt.Sprintf(",port=%d", ts.Port)
		}
		if ts.Transport != "" {
			s += ",transport=" + ts.Transport
		}
		if ts.TransportAddress.IsValid() {
			s += ",transport-address=" + ts.TransportAddress.String()
		}
		if ts.TransportAddress6.IsValid() {
			s += ",transport-address6=" + ts.TransportAddress6.String()
		}
		if ts.NoTransportChecksum {
			s += ",no-transport-checksum"
		}
		if ts.Ephemeral {
			s += ",ephemeral"
		}
		if len(ts.AdvertiseRoutes) > 0 {
			s += fmt.Sprintf(",advertise=%d", len(ts.AdvertiseRoutes))
		}
		if ts.AdvertiseExitNode {
			s += ",advertise-exit-node"
		}
		if ts.AcceptRoutes {
			s += ",accept-routes"
		}
		parts = append(parts, s+")")
	}
	if wg := i.Wireguard; wg != nil {
		// Only the HARD attrs land here (PortAttrs carries wg.hardAttrs()),
		// and the private key is summarized by PRESENCE, never by value: a
		// key rotation must render distinguishable Old/New without either
		// side of the plan carrying key material.
		s := fmt.Sprintf("wireguard(listen-port=%d", wg.ListenPort)
		if wg.ListenAddress.IsValid() {
			s += ",listen-address=" + wg.ListenAddress.String()
		}
		if wg.ListenAddress6.IsValid() {
			s += ",listen-address6=" + wg.ListenAddress6.String()
		}
		switch {
		case wg.PrivateKeyFile != "":
			s += ",private-key-file=" + wg.PrivateKeyFile
		case wg.PrivateKey != "":
			s += fmt.Sprintf(",private-key=(inline, fp %s)", wgKeyFingerprint(wg.PrivateKey))
		}
		parts = append(parts, s+")")
	}
	if i.Mac != "" {
		parts = append(parts, "mac="+i.Mac)
	}
	return strings.Join(parts, " ")
}

// wgKeyFingerprint renders a short non-reversible identifier for an inline
// key so a rotation shows distinguishable Old/New in a plan without the plan
// carrying the key: the first 6 hex chars of SHA-256 over the base64 text.
func wgKeyFingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:3])
}

func subSummary(s *Subinterface) string {
	var parts []string
	for _, a := range s.Addrs {
		parts = append(parts, a.String())
	}
	if s.Table != "" && s.Table != "main" {
		parts = append(parts, "table="+s.Table)
	}
	if s.Bridge != "" {
		parts = append(parts, "bd="+s.Bridge)
	}
	return strings.Join(parts, " ")
}

func tableOrMain(t string) string {
	if t == "" {
		return "main"
	}
	return t
}

// RenderPlan renders a change-set Terraform-style.
func RenderPlan(cs []Change) string {
	if len(cs) == 0 {
		return "No changes.\n"
	}
	var b strings.Builder
	var nAdd, nMod, nDel int
	for _, c := range cs {
		var sym string
		switch c.Verb {
		case Add:
			sym, nAdd = "+", nAdd+1
		case Modify:
			sym, nMod = "~", nMod+1
		case Delete:
			sym, nDel = "-", nDel+1
		case Replace:
			sym, nMod = "-/+", nMod+1
		}
		fmt.Fprintf(&b, "%s %s", sym, c.Path)
		switch {
		case c.Verb == Modify || c.Verb == Replace:
			fmt.Fprintf(&b, "  %s -> %s", c.Old, c.New)
		case c.New != "":
			fmt.Fprintf(&b, "  %s", c.New)
		case c.Old != "":
			fmt.Fprintf(&b, "  %s", c.Old)
		}
		if c.PortRestart {
			b.WriteString("  " + c.restartNote())
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Plan: %d to add, %d to change, %d to delete.\n", nAdd, nMod, nDel)
	return b.String()
}

// restartNote is the marker a restarting change carries in the rendered plan:
// "(port restart: first NAT rule; all ports, 1200 flows, 40 NAT sessions)".
// The reason comes from the diff and the cost from the running router; either
// may be absent (a diff of two files has no running router).
func (c Change) restartNote() string {
	s := "(port restart"
	if c.RestartWhy != "" {
		s += ": " + c.RestartWhy
	}
	if c.RestartCost != "" {
		if c.RestartWhy != "" {
			s += "; "
		} else {
			s += ": "
		}
		s += c.RestartCost
	}
	return s + ")"
}

// --- key-union helpers -------------------------------------------------------

func unionKeys[V any](a, b map[string]V) []string {
	m := map[string]bool{}
	for k := range a {
		m[k] = true
	}
	for k := range b {
		m[k] = true
	}
	return sortedKeys(m)
}

func unionVIDs(a, b map[uint16]*Subinterface) []uint16 {
	m := map[uint16]*Subinterface{}
	for k := range a {
		m[k] = nil
	}
	for k := range b {
		m[k] = nil
	}
	return sortedVIDs(m)
}

func unionAddrKeys(a, b map[netip.Addr]MAC) map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for k := range a {
		m[k] = true
	}
	for k := range b {
		m[k] = true
	}
	return m
}

// sameHops reports whether two next-hop sets are identical (order-sensitive; the
// config preserves next-hop order).
func sameHops(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameHopWeights(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// sameHopLabels compares per-hop label stacks. A nil stack and an empty one
// are the same (an unlabelled path).
func sameHopLabels(a, b [][]uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i]) != len(b[i]) {
			return false
		}
		for j := range a[i] {
			if a[i][j] != b[i][j] {
				return false
			}
		}
	}
	return true
}

// routeActionStr renders a route's action for diff display: "via <hops>",
// "discard", "next-table <name>" or "tunnel <interface>".
func routeActionStr(r Route) string {
	switch {
	case r.Discard:
		return "discard"
	case r.NextTable != "":
		return "next-table " + r.NextTable
	case r.Tunnel != "":
		return "tunnel " + r.Tunnel
	default:
		// Weights and labels are shown only when the route has them, so a
		// plain route reads as before and a weight or label edit does not
		// render as "via A, B" on both sides.
		w, l := r.HopWeights(), r.HopLabels()
		if w == nil && l == nil {
			return "via " + hopsStr(r.Hops())
		}
		hops := r.Hops()
		parts := make([]string, len(hops))
		for i, h := range hops {
			parts[i] = h.String()
			if i < len(w) {
				parts[i] += fmt.Sprintf(" weight %d", w[i])
			}
			if i < len(l) && len(l[i]) > 0 {
				parts[i] += fmt.Sprintf(" labels %v", l[i])
			}
		}
		return "via " + strings.Join(parts, ", ")
	}
}

func hopsStr(hops []netip.Addr) string {
	if len(hops) == 1 {
		return hops[0].String()
	}
	parts := make([]string, len(hops))
	for i, h := range hops {
		parts[i] = h.String()
	}
	return strings.Join(parts, ", ")
}

func vxlanEqual(a, b *VXLANConfig) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if a == nil {
		return true
	}
	if a.VNI != b.VNI || a.Local != b.Local || a.EVPN != b.EVPN || len(a.Remotes) != len(b.Remotes) {
		return false
	}
	for i := range a.Remotes {
		if a.Remotes[i] != b.Remotes[i] {
			return false
		}
	}
	return true
}

func vxlanSummary(v *VXLANConfig) string {
	if v == nil {
		return ""
	}
	s := fmt.Sprintf("vni %d local %s remotes %s", v.VNI, v.Local, hopsStr(v.Remotes))
	if v.EVPN {
		s += " evpn"
	}
	return s
}

// bondSummary is a canonical string of all bond interfaces + their ordered
// member lists, so the differ emits a single reconcile when any member set
// changes (a member-only change is otherwise invisible to the interface loop).
func bondSummary(c *Config) string {
	var b strings.Builder
	for _, name := range sortedKeys(c.Interfaces) {
		if bd := c.Interfaces[name].Bond; bd != nil {
			fmt.Fprintf(&b, "if %s [", name)
			for i, m := range bd.Members {
				if i > 0 {
					b.WriteString(",")
				}
				b.WriteString(m)
			}
			fmt.Fprintf(&b, "] min=%d;", bd.MinLinks)
		}
	}
	return b.String()
}

// greSummary is a canonical string of all GRE tunnel interfaces, so the differ
// can emit a single reconcile when any of them changes.
func greSummary(c *Config) string {
	var b strings.Builder
	for _, name := range sortedKeys(c.Interfaces) {
		if tn := c.Interfaces[name].Tunnel; tn != nil {
			fmt.Fprintf(&b, "if %s %s->%s", name, tn.Source, tn.Destination)
			// The table is where the tunnel decapsulates into and resolves its
			// underlay endpoint; a change rebinds the tunnel.
			if t := c.Interfaces[name].Table; t != "" {
				fmt.Fprintf(&b, " table=%s", t)
			}
			// The key and sequence flags are part of the tunnel's on-wire encap and
			// MUST be in the summary: otherwise a key/sequence-only change produces an
			// identical summary, no KindTunnel reconcile is emitted, and the dataplane
			// keeps encapsulating with the old key while `show tunnels` reports the new.
			if tn.Key != nil {
				fmt.Fprintf(&b, " key=%d", *tn.Key)
			}
			if tn.Sequence {
				b.WriteString(" seq")
			}
			b.WriteString(";")
		}
	}
	return b.String()
}

// wgHardSummary renders the hard attributes of a wireguard block for the plan,
// before and after. NO KEY MATERIAL: a key file is named by its path, and a
// changed inline key is only said to have changed.
func wgHardSummary(o, w *WireguardConfig) (string, string) {
	one := func(c *WireguardConfig) string {
		parts := []string{fmt.Sprintf("listen-port %d", c.ListenPort)}
		if c.ListenAddress.IsValid() {
			parts = append(parts, "listen-address "+c.ListenAddress.String())
		}
		if c.ListenAddress6.IsValid() {
			parts = append(parts, "listen-address "+c.ListenAddress6.String())
		}
		if c.PrivateKeyFile != "" {
			parts = append(parts, "private-key-file "+c.PrivateKeyFile)
		}
		return strings.Join(parts, " ")
	}
	oldS, newS := one(o), one(w)
	if o.PrivateKey != w.PrivateKey {
		newS += " private-key changed"
	}
	return oldS, newS
}

// wgSummary is a canonical string of every wireguard interface's SOFT state —
// the peer set with endpoints, allowed-ips, keepalives and preshared-key
// files — so the differ emits a single central reconcile when any of it
// changes. Hard attrs
// (key, listen port/addresses) are excluded: they are a change of their own
// (wgHardSummary), because they restart the node and these do not.
// NO KEY MATERIAL: peers are identified by public key (safe and standard, the
// same identifier `wg show` prints), preshared keys by file path only.
func wgSummary(c *Config) string {
	var b strings.Builder
	for _, name := range sortedKeys(c.Interfaces) {
		wg := c.Interfaces[name].Wireguard
		if wg == nil {
			continue
		}
		fmt.Fprintf(&b, "if %s", name)
		for _, pname := range sortedKeys(wg.Peers) {
			p := wg.Peers[pname]
			fmt.Fprintf(&b, " peer %s pub=%s", pname, p.PublicKey)
			if p.Endpoint.IsValid() {
				fmt.Fprintf(&b, " ep=%s", p.Endpoint)
			}
			if len(p.AllowedIPs) > 0 {
				fmt.Fprintf(&b, " allowed=%v", p.AllowedIPs)
			}
			if p.PersistentKeepalive != 0 {
				fmt.Fprintf(&b, " ka=%d", p.PersistentKeepalive)
			}
			if p.PresharedKeyFile != "" {
				fmt.Fprintf(&b, " psk-file=%s", p.PresharedKeyFile)
			}
		}
		b.WriteString(";")
	}
	return b.String()
}
