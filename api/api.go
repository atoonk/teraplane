// Package api defines the wire types of the teraplane management API — the
// shared vocabulary of the server, the Go client, and the CLI. It has no
// dependencies on the daemon so importing the client stays light.
//
// Every response uses the envelope (snapd-shaped):
//
//	{"type":"sync","status":200,"result":...}
//	{"type":"error","status":409,"error":{"message":...,"kind":...,"value":...}}
package api

import "encoding/json"

// Version is the API version segment: /v1.
const Version = "v1"

// Response is the envelope on every reply.
type Response struct {
	Type   string          `json:"type"` // sync | error
	Status int             `json:"status"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Error is the structured error body. Kind is a stable enum clients
// switch on; Message is for humans; Value carries structured context.
type Error struct {
	Message string          `json:"message"`
	Kind    ErrorKind       `json:"kind"`
	Value   json.RawMessage `json:"value,omitempty"`
}

// Precondition is the value carried by a 412. The generation is in the
// message too, but clients are told to switch on kind and never to parse
// messages, so a client that must retry against the current generation needs
// it as a number.
type Precondition struct {
	Expected uint64 `json:"expected"`
	Current  uint64 `json:"current"`
}

type ErrorKind string

const (
	KindValidation   ErrorKind = "validation"   // 400: config/body invalid
	KindForbidden    ErrorKind = "forbidden"    // 403: caller may not use the API
	KindNotFound     ErrorKind = "not-found"    // 404
	KindConflict     ErrorKind = "conflict"     // 409: already exists / body-URL mismatch
	KindPrecondition ErrorKind = "precondition" // 412: If-Match generation mismatch
	KindInternal     ErrorKind = "internal"     // 500
)

// Status is GET /v1/status.
type Status struct {
	Hostname   string `json:"hostname,omitempty"` // system { hostname X; }
	Version    string `json:"version"`
	APIVersion string `json:"apiVersion"`
	Generation uint64 `json:"generation"` // active config generation
	Workers    int    `json:"workers"`
	UptimeSec  int64  `json:"uptimeSec"`
	// ConfirmDeadline is set while a confirmed commit awaits confirmation
	// (RFC 3339); the config auto-rolls back at that time.
	ConfirmDeadline string `json:"confirmDeadline,omitempty"`
	// ConfirmGeneration is the commit that armed the pending timer. A client
	// confirming it should name it (If-Match), or it may cancel an
	// auto-rollback somebody else is relying on.
	ConfirmGeneration uint64 `json:"confirmGeneration,omitempty"`
	// Degraded lists management-plane actions that could not be completed and
	// that an operator must know about: an inverse that failed while reverting
	// a commit, or an auto-rollback that could not be applied. The engine keeps
	// serving (docs/DESIGN-MGMT.md 6: "never a wedged engine"), but the running
	// state may not match what the config says. Newest last. After those come
	// the conditions that hold right now and wait on the operator: a BGP
	// neighbor its prefix limit shut down (gone once it is cleared).
	Degraded []DegradedNote `json:"degraded,omitempty"`
}

// DegradedNote is one recorded management-plane failure.
type DegradedNote struct {
	Time   string `json:"time"`   // RFC 3339
	Detail string `json:"detail"` // what could not be done
}

// ConfigDoc is GET /v1/config/{active,candidate} with ?format=json,
// and the body of PUT /v1/config/candidate (JSON form).
type ConfigDoc struct {
	Generation uint64          `json:"generation,omitempty"` // active only
	Text       string          `json:"text,omitempty"`       // canonical config language
	JSON       json.RawMessage `json:"config,omitempty"`     // typed-model JSON
}

// DiffResult is GET /v1/config/diff and the result of validate/commit.
type DiffResult struct {
	Plan    string   `json:"plan"` // rendered, human-readable
	Changes []Change `json:"changes"`
	// Warnings are consequences of the candidate configuration worth stating
	// before it is committed. Never a reason the check failed: a check that
	// fails returns an error instead.
	Warnings []string `json:"warnings,omitempty"`
	// Publishes and ConfirmPending are what a commit of the candidate would do
	// besides the changes: they are set by the check of the candidate
	// (POST /v1/config/validate), not by the diff.
	//
	// Publishes is true when a commit would make a new generation. It can be true
	// with no change planned: the candidate then differs from what runs only in
	// parts that are inactive or in comments, and a commit of it is still a
	// commit, with a new generation and an entry in the rollback ring.
	Publishes bool `json:"publishes,omitempty"`
	// ConfirmPending is the generation of a commit that waits to be confirmed, or
	// 0. A commit that makes a new generation makes that one permanent: its timer
	// is taken away, and it is not rolled back.
	ConfirmPending uint64 `json:"confirmPending,omitempty"`
}

// Change mirrors config.Change for the wire.
type Change struct {
	Kind        string `json:"kind"`
	Verb        string `json:"verb"`
	Path        string `json:"path"`
	Old         string `json:"old,omitempty"`
	New         string `json:"new,omitempty"`
	PortRestart bool   `json:"portRestart,omitempty"` // applied by rebuilding the dataplane: every port reopens
	// RestartWhy is what about the change needs that ("new port") and
	// RestartCost what it takes with it on this router ("all ports, 1200
	// flows, 40 NAT sessions"). Both are set only with PortRestart.
	RestartWhy  string `json:"restartWhy,omitempty"`
	RestartCost string `json:"restartCost,omitempty"`
}

// CommitRequest is POST /v1/config/commit.
type CommitRequest struct {
	Comment string `json:"comment,omitempty"`
	// ConfirmSeconds arms auto-rollback: unless POST /v1/config/commit/confirm
	// (or another commit) arrives in time, the last confirmed config re-applies.
	ConfirmSeconds int `json:"confirmSeconds,omitempty"`
}

// CommitRecord is one rollback-ring entry (GET /v1/config/commits).
type CommitRecord struct {
	Index      int    `json:"index"` // 0 = current active, 1 = previous, ...
	Generation uint64 `json:"generation"`
	Time       string `json:"time"` // RFC 3339
	Comment    string `json:"comment,omitempty"`
}

// CommitResult reports what a commit did.
type CommitResult struct {
	Generation uint64   `json:"generation"`
	Changes    []Change `json:"changes"`
	Plan       string   `json:"plan"`
	// Warnings are configurations that are legal and were applied, but whose
	// consequences are worth stating in numbers before they are met on a live
	// box. A capacity ceiling is the archetype: oversubscription is how a pool
	// is meant to be used, so refusing it would be wrong, but the ceiling is
	// invisible in every `show` command until the day it binds.
	Warnings []string `json:"warnings,omitempty"`
	// Persisted is false when the commit APPLIED but its configuration file
	// could not be written: it is running and in the rollback ring, and will
	// not survive a restart until the cause is fixed. It is reported rather
	// than raised as an error, because retrying a commit that already took
	// effect is the wrong thing for a client to do.
	Persisted    bool   `json:"persisted"`
	PersistError string `json:"persistError,omitempty"`
	// Resaved is true when this call wrote a running configuration that an
	// earlier commit had applied and could not write. Nothing else changed.
	Resaved bool `json:"resaved,omitempty"`
}

// RouteNextHop is one path of a (possibly weighted) multipath route.
type RouteNextHop struct {
	NextHop string `json:"nextHop"`
	Weight  uint16 `json:"weight,omitempty"` // 0 or 1 = equal-cost; >1 = weighted ECMP
}

// RouteRequest is POST /v1/routes (imperative convenience — a
// transaction of one flowing through the same engine). For a single-path route set
// NextHop; for ECMP set NextHops (two or more), optionally with per-path Weight.
type RouteRequest struct {
	Table    string         `json:"table,omitempty"` // default "main"
	Prefix   string         `json:"prefix"`
	NextHop  string         `json:"nextHop,omitempty"`
	NextHops []RouteNextHop `json:"nextHops,omitempty"` // ECMP; takes precedence over NextHop
	// Discard writes a discard (blackhole) route: matching packets are dropped
	// and counted as discard-route. Excludes nextHop and nextHops.
	Discard bool `json:"discard,omitempty"`
}

// RouteBatchRequest is POST /v1/routes:batch — an atomic, all-or-nothing
// set of route operations (one commit).
type RouteBatchRequest struct {
	Table   string         `json:"table,omitempty"`   // default "main"
	Replace bool           `json:"replace,omitempty"` // true: routes REPLACES the table's static routes
	Routes  []RouteRequest `json:"routes"`
	Delete  []string       `json:"delete,omitempty"` // prefixes to remove (ignored with replace)
}

// Route is one FIB entry in GET /v1/state/routes.
type Route struct {
	Table    string         `json:"table"`
	Prefix   string         `json:"prefix"`
	NextHop  string         `json:"nextHop,omitempty"`
	NextHops []RouteNextHop `json:"nextHops,omitempty"` // ECMP members (weight set when unequal-cost)
	Origin   string         `json:"origin"`             // static | connected | local
	Iface    string         `json:"interface,omitempty"`
	Resolved bool           `json:"resolved"`
}

// FailedQueueAdvice is what an operator reads about a failed queue, in the log, the metric
// and `show interfaces`.
const FailedQueueAdvice = "Restart Teraplane to use a failed queue again, unless its reason says that this does not help. " +
	"A commit that restarts the ports does the same, but is refused while a net_ena port is open. Until then the queue's traffic is lost; other queues and ports go on."

// Interface is one entry in GET /v1/state/interfaces.
type Interface struct {
	Name   string `json:"name"`
	Driver string `json:"driver"`
	// Parent is the device a VLAN subinterface row rides ("eno2" for
	// "eno2.100"); empty on a device's own row. The name cannot say this: a
	// port over a kernel VLAN device is itself called "vlan.2154".
	Parent    string   `json:"parent,omitempty"`
	MAC       string   `json:"mac"`
	Queues    int      `json:"queues"`
	MTU       int      `json:"mtu"` // effective egress L3 MTU (unset: 1500, or a tunnel's own)
	Addresses []string `json:"addresses,omitempty"`
	VLANs     []int    `json:"vlans,omitempty"`
	Bridge    string   `json:"bridge,omitempty"` // L2 bridge-domain membership; "" = routed
	Table     string   `json:"table"`
	Inactive  bool     `json:"inactive,omitempty"` // deactivated in config
	RxPackets uint64   `json:"rxPackets"`          // post-classification, main interface
	RxBytes   uint64   `json:"rxBytes"`
	TxPackets uint64   `json:"txPackets"`
	TxBytes   uint64   `json:"txBytes"`

	// memif operational state (driver memif only). MemifConnected is the
	// operational up/down: a configured memif with no peer is admin-up but
	// operationally down.
	MemifSocket    string `json:"memifSocket,omitempty"`
	MemifConnected bool   `json:"memifConnected,omitempty"`
	// vhost-user operational state (driver vhostuser only): the listen socket and
	// whether a guest (QEMU) has connected.
	VhostSocket    string `json:"vhostSocket,omitempty"`
	VhostConnected bool   `json:"vhostConnected,omitempty"`
	// VhostGuestMTU is the MTU the frontend named for the guest (QEMU's
	// host_mtu=) via NET_SET_MTU; 0 when it sent none. Informational: the
	// interface's own mtu is what the dataplane enforces.
	VhostGuestMTU int `json:"vhostGuestMTU,omitempty"`
	// dpdk identity (driver dpdk only), read from the PMD when the port was
	// opened. DpdkDevice is what the EAL was given (a PCI address or a vdev
	// string) and DpdkDriver the PMD that claimed it. DpdkCoexists says
	// whether the kernel still has a netdev for the port (bifurcated ConnectX,
	// a vdev over a kernel interface); false means the NIC is the dataplane's
	// alone and host-stack traffic leaves it by injection. DpdkLinkUp and
	// DpdkSpeedMbps are the link now, as the daemon's link monitor reads it
	// (the PMD, polled, or the kernel netdev under the device), with the
	// speed in Mbit/s the PMD reports. DpdkLinkUnknown says the link is not
	// known (a device with no link to read, a read that failed, a port
	// restart): neither up nor down, and DpdkLinkUp is false then.
	DpdkDevice      string `json:"dpdkDevice,omitempty"`
	DpdkDriver      string `json:"dpdkDriver,omitempty"`
	DpdkCoexists    bool   `json:"dpdkCoexists,omitempty"`
	DpdkLinkUp      bool   `json:"dpdkLinkUp,omitempty"`
	DpdkSpeedMbps   uint32 `json:"dpdkSpeedMbps,omitempty"`
	DpdkLinkUnknown bool   `json:"dpdkLinkUnknown,omitempty"`
	// Link is the operational state of the port's link: the carrier of the
	// kernel netdev an afpacket, afpacketmmap, afxdp or mlx5 port is opened
	// on, followed by netlink notifications. A driver that does not report
	// carrier at all (operstate "unknown") reads up; one that reports it lost
	// (down, lower-layer-down) reads down. A VLAN unit has its port's. Empty on other interfaces:
	// memif, vhost-user and dpdk have the fields above, a bond has show bonds.
	Link LinkState `json:"link,omitempty"`
	// LinkSince is when the daemon saw Link become what it is, RFC 3339 UTC:
	// when it first saw it, kept across port restarts while it does not
	// change. Empty when Link is unknown.
	LinkSince string `json:"linkSince,omitempty"`
	// LinkReason says why Link is down or unknown when that is not the
	// carrier; empty otherwise.
	LinkReason LinkReason `json:"linkReason,omitempty"`
	// Eligible says whether routing may use the interface. It follows Link
	// with a hold on the way back: a link that goes down makes the interface
	// ineligible at once, and one that comes back makes it eligible once it
	// has stayed up for the up hold. The up hold is a second, and flap
	// damping lengthens it for a link that was lost again lately: 2, 4, 8
	// and 16 seconds (at most 20), halving for every 10 seconds the link
	// stays up. A link that cannot be read, or a port restart, changes
	// nothing. Always true with link-follow disabled (LinkFollowDisabled).
	// Present, true or false, on the interfaces that have Link and on irb
	// units; absent on the others, which routing may always use.
	Eligible *bool `json:"eligible,omitempty"`
	// OperReason says why Eligible is what it is when that is not simply a
	// link that reads up: what the link was read as (carrier, admin-down,
	// lower-layer-down, dormant, testing, not-present, gone), or what is
	// keeping the answer (hold-up, hold-down, restarting, unreadable,
	// unverified, stale, not-open, identity-uncertain), or
	// link-follow-disabled. An irb unit has no link: it is eligible while a
	// member of its bridge domain is (a VXLAN member counts as one), and
	// says no-members or members-down when it is not. Empty otherwise.
	OperReason string `json:"operReason,omitempty"`
	// HoldRemainingMs is how long, in milliseconds, until a pending
	// decision falls due: the up hold (OperReason hold-up), the down hold or
	// a restart grace. Absent when none is pending.
	HoldRemainingMs int64 `json:"holdRemainingMs,omitempty"`
	// DampLevel is the losses flap damping counts against the link and has
	// not decayed yet: each one doubles the up hold. Absent at 0.
	DampLevel int `json:"dampLevel,omitempty"`
	// Flaps counts the changes of Eligible, not of Link, since the ports
	// were last opened: a loss and the recovery after it are two, and a link
	// that goes up and down inside its up hold adds none for the recovery
	// that never happened. The first decision after the port opens is not
	// one. LastFlap is when the last of them happened, RFC 3339 UTC. Both
	// absent while there has been none.
	Flaps    uint64 `json:"flaps,omitempty"`
	LastFlap string `json:"lastFlap,omitempty"`
	// LinkFollowDisabled is `link-follow disable` on the interface (or on
	// the port of a VLAN unit): routing uses it whatever Link reads.
	LinkFollowDisabled bool `json:"linkFollowDisabled,omitempty"`
	// GSO passthrough counters (driver vhostuser); present only when non-zero,
	// i.e. when GSO passthrough is enabled and has seen super-frames.
	GSO *GSOStats `json:"gso,omitempty"`

	// RxKernelDrops is how many packets the KERNEL discarded on this port's
	// receive ring because the dataplane did not read them fast enough
	// (AF_PACKET tp_drops). It is loss this router caused but no dataplane
	// counter can see: it happens before the packet ever reaches the graph,
	// and it does not appear in the netdev's own rx_dropped either, so on the
	// wire it is indistinguishable from a lossy link. A worker that lingers
	// anywhere (a long feature chain, draining a userspace tunnel queue)
	// shows up here and nowhere else. Drivers afpacket (tp_drops) and afxdp
	// (the summed XSK rx counters; Xsk below has the breakdown).
	RxKernelDrops uint64 `json:"rxKernelDrops,omitempty"`

	// RxNicDrops is what the NIC itself shed at its receive ring before the
	// datapath saw it (mlx5 rx_out_of_buffer + rx_discards_phy, via private
	// ethtool stats; on a dpdk port the PMD's own imissed + rx_nombuf, which
	// is the same event read from the other side of the kernel; with a
	// Mellanox card only imissed, the packets its rings had no buffer for).
	// Unlike RxKernelDrops this is not an XSK/AF_PACKET counter; at high pps
	// it is usually the dominant loss and appears in no other counter here.
	// Physical Ethernet ports only; 0 elsewhere.
	RxNicDrops uint64 `json:"rxNicDrops,omitempty"`

	// TxDrops is packets this port forwarded correctly and then failed to send
	// (a permanent sendmmsg error: interface gone, frame over the MTU). Like
	// RxKernelDrops it carries no drop reason in the graph, so it is loss the
	// router caused and cannot otherwise account for. TxLastError names the
	// errno behind the most recent one. Driver afpacket only.
	TxDrops     uint64 `json:"txDrops,omitempty"`
	TxLastError string `json:"txLastError,omitempty"`

	// RxOversize is frames the kernel delivered larger than one packet
	// buffer, which happens when a receive-side offload (GRO/LRO) coalesces
	// several segments into a super-frame. They cannot be forwarded and are
	// dropped here. Non-zero means one ethtool setting is costing most of the
	// interface's throughput. Driver afpacket only.
	RxOversize uint64 `json:"rxOversize,omitempty"`

	// RxRingMismatch is packets the low-latency AF_PACKET receive ring took
	// off the socket queue that were not the packet their ring slot described.
	// It is zero on a kernel that behaves as the ring expects; above zero the
	// port is forwarding packets it cannot vouch for, and the remedy is the
	// block ring: TERAPLANE_AFPACKET_LOW_LATENCY=0 and a restart. Driver
	// afpacket only.
	RxRingMismatch uint64 `json:"rxRingMismatch,omitempty"`

	// FailedQueues is how many of the port's queues have failed and must not be
	// relied on, receive and transmit counted separately, and QueueError why one
	// of them did. FailedQueueAdvice says what to do. Drivers dpdk and mlx5.
	FailedQueues int    `json:"failedQueues,omitempty"`
	QueueError   string `json:"queueError,omitempty"`

	// PeerMemoryFaults is how many times the interface gave up a peer
	// connection because the shared memory the peer provides became
	// inaccessible, in use or already during the handshake. The interface
	// waits for a new one. Like the port's other counters it starts at 0
	// again when the port restarts. What made the memory inaccessible is not
	// known here: the peer can have made the file behind it smaller, or the
	// host can have had no page to supply. Drivers memif and vhostuser only.
	PeerMemoryFaults uint64 `json:"peerMemoryFaults,omitempty"`

	// TxOversize is packets forwarded to this port that its backend could
	// not send whole: longer than the AF_XDP UMEM chunk or the afpacket
	// frame the port was opened with, or, on a vhost-user port, than the
	// guest's receive buffer when the guest did not negotiate mergeable
	// buffers. Counted inside TxDrops as well; named here because the fix
	// is a size (the port's mtu ceiling, the guest's buffers), not
	// congestion.
	TxOversize uint64 `json:"txOversize,omitempty"`

	// Xsk carries the disaggregated kernel XSK counters (driver afxdp only;
	// present when any is non-zero). Each names a different failure mode, so
	// they are never summed in the UI.
	Xsk *XskStats `json:"xsk,omitempty"`
}

// XskStats is the kernel-side AF_XDP statistics breakdown (XDP_STATISTICS).
// Kept disaggregated because each counter implies a DIFFERENT fix.
type XskStats struct {
	RxDropped   uint64 `json:"rxDropped,omitempty"`   // dropped before the ring (XDP program / unserved queues)
	RxInvalid   uint64 `json:"rxInvalid,omitempty"`   // invalid rx descriptors
	RxRingFull  uint64 `json:"rxRingFull,omitempty"`  // rx ring full: the worker did not consume in time
	FillEmpty   uint64 `json:"fillEmpty,omitempty"`   // fill ring empty: frames not recycled back in time
	TxInvalid   uint64 `json:"txInvalid,omitempty"`   // invalid tx descriptors
	TxRingEmpty uint64 `json:"txRingEmpty,omitempty"` // tx ring empty wakeups (informational)

	// Syscall counters: what the receive and transmit loops are doing with
	// system calls, which is the usual question when a queue moves fewer
	// packets than its CPU time suggests it should.
	// Tuning is the NAPI setting the AF_XDP library applied to the interface
	// ("defer=2 flush=200µs"), or "untuned". These are HOST netdev settings:
	// they affect the kernel's own traffic on that NIC and are restored when the
	// daemon stops cleanly, so they are reported rather than applied silently.
	Tuning string `json:"tuning,omitempty"`

	Received        uint64 `json:"received,omitempty"`        // frames consumed from the rx ring
	Polls           uint64 `json:"polls,omitempty"`           // blocking poll(2) calls on receive
	Kicks           uint64 `json:"kicks,omitempty"`           // sendto(2) transmit kicks issued
	KicksSuppressed uint64 `json:"kicksSuppressed,omitempty"` // kicks skipped because need-wakeup showed the driver awake
}

// PacketsPerPoll is how many packets each receive syscall paid for: the
// batching efficiency of the receive loop. A loaded zero-copy queue reads in
// the dozens; near 1 means a syscall per packet. 0 when the loop never had to
// block, which is the ideal.
func (s XskStats) PacketsPerPoll() float64 {
	if s.Polls == 0 {
		return 0
	}
	return float64(s.Received) / float64(s.Polls)
}

// GSOStats are the GSO passthrough observability counters for a vhost-user
// interface (see docs/DESIGN-GSO-PASSTHROUGH.md).
type GSOStats struct {
	RxObjects        uint64 `json:"rxObjects"`        // GSO super-frames received
	RxSegments       uint64 `json:"rxSegments"`       // represented MTU segments across them
	Segmented        uint64 `json:"segmented"`        // super-frames segmented at ingress (fallback/off)
	PassObjects      uint64 `json:"passObjects"`      // super-frames forwarded intact (passthrough)
	PassBytes        uint64 `json:"passBytes"`        // bytes forwarded intact
	DropIncompatible uint64 `json:"dropIncompatible"` // dropped: peer can't accept / disconnected
	ChainAllocFail   uint64 `json:"chainAllocFail"`   // chain allocation failures (pool pressure)
	ChainDepthHWM    uint64 `json:"chainDepthHwm"`    // high-water mark of chain depth (buffers)
}

// Neighbor is one ARP/ND entry in GET /v1/state/neighbors.
type Neighbor struct {
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
	Iface string `json:"interface"`
	// State is what KIND of entry this is: `static` (configured, pinned and
	// immune to the wire), `lcp` (imported from the kernel by the Linux
	// Control Plane, whose netlink events own its lifecycle), `reachable`
	// (learned from ARP/ND, expires), or `incomplete` (a route wants it and
	// resolution has not finished).
	State string `json:"state"`
	// Origin is WHO put it there: `config` (a static in the configuration),
	// `kernel` (imported from Linux by linux-cp), `learned` (ARP/ND on the
	// wire), or `route` (a route's next hop, still unresolved -- pairs with
	// State `incomplete`).
	Origin string `json:"origin"`
	// Workers is how many worker replicas hold this entry, and Resolved how
	// many of those have a MAC for it. Both omitted on a single-worker box.
	//
	// Resolved < Workers means the replicas that lack it are dropping traffic
	// for this next hop while this row reads healthy -- workers are
	// shared-nothing, and the merged view shows the resolved copy.
	Workers  int `json:"workers,omitempty"`
	Resolved int `json:"resolved,omitempty"`
}

// Worker is one entry in GET /v1/state/workers.
type Worker struct {
	ID   int `json:"id"`
	Core int `json:"core"` // -1 = unpinned
	// Queues are the hardware queues this worker owns ("eno2:q0"), empty on
	// topologies where that is not a per-worker property. Multi-queue
	// placement is otherwise invisible: two configs that forward identically
	// can put a NIC's queues on entirely different workers.
	Queues []string `json:"queues,omitempty"`
	// Idle is what the worker does when no packets arrive: "polls" (its CPU
	// is always busy) or "sleeps".
	Idle      string `json:"idle"`
	RxPackets uint64 `json:"rxPackets"`
	TxPackets uint64 `json:"txPackets"`
	Drops     uint64 `json:"drops"`
}

// GraphNode is one entry in GET /v1/state/graph.
type GraphNode struct {
	Name    string  `json:"name"`
	Calls   uint64  `json:"calls"`
	Vectors uint64  `json:"vectors"`
	VecCall float64 `json:"vectorsPerCall"`
	// Off is set on a feature node that a commit took out of the packet
	// path: it is listed for the counters it gathered before, and no packet
	// reaches it now.
	Off bool `json:"off,omitempty"`
}

// BridgeDomain is one L2 bridge domain in GET /v1/state/bridge-domains.
type BridgeDomain struct {
	Name         string   `json:"name"`
	Members      []string `json:"members,omitempty"`    // interfaces switched into it
	BVI          string   `json:"bvi,omitempty"`        // l3-interface (irb.N), if any
	BVIMAC       string   `json:"bviMac,omitempty"`     // the BVI gateway MAC
	VNI          uint32   `json:"vni,omitempty"`        // VXLAN VNI (0 = not a VXLAN domain)
	VXLANLocal   string   `json:"vxlanLocal,omitempty"` // local VTEP address
	VXLANRemotes []string `json:"vxlanRemotes,omitempty"`
	// EVPN reports whether the domain learns its members from BGP EVPN, and
	// VXLANLearned which remote VTEPs it currently has. They are reported
	// separately from VXLANRemotes because an EVPN domain's configured list is
	// empty by design -- without this, a working domain and a broken one look
	// identical in every command an operator would run.
	EVPN bool `json:"evpn,omitempty"`
	// EVPNTwin describes the domain's Linux twin: the devices, whether it is
	// up, and why not otherwise. A domain whose twin is missing otherwise
	// looks exactly like a healthy one whose fabric is quiet -- both report an
	// empty learned list.
	EVPNTwin        []string `json:"evpnTwin,omitempty"`
	EVPNTwinUp      bool     `json:"evpnTwinUp,omitempty"`
	EVPNTwinProblem string   `json:"evpnTwinProblem,omitempty"`
	// EVPNRefused counts remote VTEPs rejected by the per-domain cap: the
	// fabric is advertising more than this router will build tunnels to.
	EVPNRefused  int        `json:"evpnRefused,omitempty"`
	VXLANLearned []string   `json:"vxlanLearned,omitempty"`
	MACs         []MACEntry `json:"macs,omitempty"` // learned/static L2-FIB entries
}

// MACEntry is one L2-FIB (MAC address table) entry.
type MACEntry struct {
	MAC   string `json:"mac"`
	Iface string `json:"iface"`
	// EVPNVTEP names the remote VTEP a station was programmed from, when it
	// came from a received Type-2 route. Empty for anything else. A station
	// learned off a decapsulated frame is otherwise indistinguishable, and
	// telling them apart is the difference between EVPN working and
	// flood-and-learn covering for it not working.
	EVPNVTEP string `json:"evpnVtep,omitempty"`
	Static   bool   `json:"static"`
	AgeEp    uint32 `json:"ageEpochs"`         // BridgeTicks since last seen
	Workers  int    `json:"workers,omitempty"` // how many workers learned it
}

// TunnelInfo is one GRE tunnel in GET /v1/state/tunnels. There are no
// per-tunnel encap/decap counters in the dataplane, so none are reported.
type TunnelInfo struct {
	Name        string  `json:"name"`
	Source      string  `json:"source"`
	Destination string  `json:"destination"`
	Key         *uint32 `json:"key,omitempty"`
	Sequence    bool    `json:"sequence,omitempty"`
}

// BondInfo is one link bundle in GET /v1/state/bonds: its members with each
// member's egress (TX) packet count, so an operator can see the load spread.
type BondInfo struct {
	Name     string `json:"name"`
	Mac      string `json:"mac"`
	MinLinks int    `json:"minLinks,omitempty"`
	// State is "up" when the bond has a member to send on, "down" when it
	// has none, and "down (below min-links)" when it has members it could
	// use but fewer than min-links.
	State   string           `json:"state"`
	Lacp    *BondLACPInfo    `json:"lacp,omitempty"` // absent for a static bond
	Members []BondMemberInfo `json:"members"`
}

// BondLACPInfo is this router's end of an LACP bundle (IEEE 802.1AX).
type BondLACPInfo struct {
	Mode           string `json:"mode"` // active | passive
	Rate           string `json:"rate"` // fast | slow: how often the partner is asked to send
	SystemPriority uint16 `json:"systemPriority"`
	System         string `json:"system"` // the system ID: the bond's MAC
	Key            uint16 `json:"key"`
	// RxDropped counts slow-protocol frames that never reached the protocol,
	// router-wide: a member flooding them, or more than the queue holds.
	RxDropped uint64 `json:"rxDropped"`
}

// BondMemberLACP is one member link's LACP state. The state strings are the
// eight flags of the LACPDU in wire order, a letter when set and a dash when
// clear: Activity, Fast timeout, aGgregation, Synchronization, Collecting,
// Distributing, defaulted, expired. A member carries traffic at "AFGSCD--"
// on both ends (the first two letters depend on mode and rate).
type BondMemberLACP struct {
	State string `json:"state"` // detached | waiting | attached | collecting | distributing
	// Detail is State and, when the member carries nothing for a reason the
	// state does not name, the reason: "attached (link down)",
	// "waiting (below min-links)", "detached (no partner)".
	Detail   string `json:"detail"`
	Selected string `json:"selected"` // selected | unselected | standby
	Receive  string `json:"receive"`  // port-disabled | expired | defaulted | current
	Port     uint16 `json:"port"`     // this end's LACP port number
	Flags    string `json:"flags"`

	// The partner as last heard. Absent until an LACPDU arrives, and again
	// once the partner has been silent for the timeout.
	Partner *BondLACPPartner `json:"partner,omitempty"`

	RxPDUs   uint64 `json:"rxPdus"`
	TxPDUs   uint64 `json:"txPdus"`
	RxBad    uint64 `json:"rxBad"`    // slow-protocol frames that did not parse
	RxLoop   uint64 `json:"rxLoop"`   // LACPDUs carrying this router's own system ID
	Expiries uint64 `json:"expiries"` // times the partner went silent
}

// BondLACPPartner is the other end of a member link, from its LACPDUs.
type BondLACPPartner struct {
	SystemPriority uint16 `json:"systemPriority"`
	System         string `json:"system"`
	Key            uint16 `json:"key"`
	PortPriority   uint16 `json:"portPriority"`
	Port           uint16 `json:"port"`
	Flags          string `json:"flags"`
}

// BondMemberInfo is one member link of a bond. TX is per-member (egress hashes
// each frame to one member); RX is per physical ingress port (a frame classifies
// to the bond, but the port it arrived on is counted separately).
type BondMemberInfo struct {
	Name    string          `json:"name"`
	Port    uint16          `json:"port"`
	Up      bool            `json:"up"`   // in the load-balance set: link up and, with LACP, distributing
	Link    bool            `json:"link"` // the member's own link is up, whether or not the bond uses it
	RxPkts  uint64          `json:"rxPkts"`
	RxBytes uint64          `json:"rxBytes"`
	TxPkts  uint64          `json:"txPkts"`
	TxBytes uint64          `json:"txBytes"`
	Lacp    *BondMemberLACP `json:"lacp,omitempty"`
}

// PolicerInfo is one policer in GET /v1/state/policers, joining the configured
// rate with the runtime conform/exceed counters.
type PolicerInfo struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // "named" or "inline"
	Rate    uint64 `json:"rate"`
	PPS     bool   `json:"pps"`
	Burst   uint64 `json:"burst,omitempty"`
	Conform uint64 `json:"conform"`
	Exceed  uint64 `json:"exceed"`
}

// Table is one routing table (VRF) in GET /v1/state/tables.
type Table struct {
	Name       string   `json:"name"`
	Routes     int      `json:"routes"`               // FIB entries in this table
	Interfaces []string `json:"interfaces,omitempty"` // routed interfaces bound to it
}

// TraceRequest is POST /v1/trace: arm tracing for the next Count packets.
type TraceRequest struct {
	Count int `json:"count"`
}

// PacketTrace is one traced packet's path through the forwarding graph
// (GET /v1/trace), e.g. ["rx","ethernet-input","ip4-input","ip4-lookup",...].
type PacketTrace struct {
	Path []string `json:"path"`
}

// Event is one SSE message on GET /v1/events. The `event:` field carries
// Type; `id:` carries ID (monotonic — reconnect with Last-Event-ID to
// resume); `data:` is the JSON body below.
type Event struct {
	ID   uint64          `json:"id"`
	Type EventType       `json:"type"`
	Time string          `json:"time"` // RFC 3339
	Data json.RawMessage `json:"data,omitempty"`
}

type EventType string

const (
	EventCommit       EventType = "commit"        // CommitEvent
	EventAutoRollback EventType = "auto-rollback" // CommitEvent
	EventConfirm      EventType = "confirm"       // {} — pending commit confirmed
	EventRoute        EventType = "route"         // RouteEvent — RIB best-path changes
	// EventDegraded fires when the management plane could not complete
	// something it had already started: a revert whose inverse failed, or an
	// auto-rollback that could not be applied. Payload: DegradedNote.
	EventDegraded EventType = "degraded" // DegradedNote
	// The runtime transitions the rate sampler notices between its ticks
	// (once a second): the state of things, not configuration.
	EventBGPNeighbor     EventType = "bgp-neighbor"     // BGPNeighborEvent — session state changed
	EventLink            EventType = "link"             // LinkEvent — a port's operational link changed
	EventFlowTable       EventType = "flow-table"       // FlowTableEvent — at capacity, or recovered
	EventExportCollector EventType = "export-collector" // ExportCollectorEvent — a collector stopped taking datagrams, or resumed
	EventNATPool         EventType = "nat-pool"         // NATPoolEvent — a pool ran out of ports, or recovered
	// Reported by the dataplane's own monitors as they happen, and published
	// within a second.
	EventBond EventType = "bond" // BondEvent — a bond, or one member of it, changed state
	EventVRRP EventType = "vrrp" // VRRPEvent — a virtual router changed state, priority or checksum form
	EventDHCP EventType = "dhcp" // DHCPEvent — a DHCP client changed state, or its address or router
	EventBFD  EventType = "bfd"  // BFDEvent — a BFD session changed state
)

// BFDEvent is a state change of one BFD session. States are admin-down, down,
// init and up; Diag is why it went down (none, detection-time-expired,
// neighbor-signaled-down, admin-down).
type BFDEvent struct {
	Interface string `json:"interface"` // eth0, or eth0.100 for a VLAN
	Peer      string `json:"peer"`
	From      string `json:"from"`
	To        string `json:"to"`
	Diag      string `json:"diag"`
}

// DHCPEvent is a state change of one DHCP client. States are init, selecting,
// requesting, bound, renewing and rebinding. Address and Router are the
// lease the client holds after the change, empty when it holds none.
type DHCPEvent struct {
	Interface string `json:"interface"` // eth0, or eth0.100 for a VLAN
	From      string `json:"from"`
	To        string `json:"to"`
	Address   string `json:"address,omitempty"`
	Router    string `json:"router,omitempty"`
}

// VRRPEvent is a change of one virtual router. What is "state" (From and To
// are init, backup, active, or removed), "priority" (what it advertises,
// which a tracked interface lowers) or "checksum" (the form it sends: rfc or
// pseudo-header). Detail says why, or who the Active Router is.
type VRRPEvent struct {
	Interface string `json:"interface"` // eth0, or eth0.100 for a VLAN
	VRID      uint8  `json:"vrid"`
	Family    string `json:"family"` // ipv4 | ipv6
	What      string `json:"what"`
	From      string `json:"from"`
	To        string `json:"to"`
	Detail    string `json:"detail,omitempty"`
}

// BondEvent is a state change of a bond (Member empty) or of one member.
// The states are the ones `show bonds` prints: "up", "down",
// "down (below min-links)" for a bond; "distributing", "attached (link
// down)", "active", "link down", "removed" and the like for a member.
type BondEvent struct {
	Bond   string `json:"bond"`
	Member string `json:"member,omitempty"`
	From   string `json:"from"`
	To     string `json:"to"`
}

// BGPNeighborEvent is a session state transition of one neighbor, or, with
// Reason set and no From or To, the router holding the neighbor out of its
// speaker because routing uses none of its links ("held: link down on
// eth1", with those Interfaces) or its source address cannot be used ("held:
// source address 100.64.0.1 is not available", or "held: the BGP speaker of
// table blue has 10.0.0.1, ...", with none), or releasing it ("hold released").
// When what ended the hold is another source address, the release says which
// ("hold released: its session is sourced from 10.0.0.1 now, ..."), with the
// Interfaces of that one: the link it was held for may still be down.
type BGPNeighborEvent struct {
	Address    string   `json:"address"`
	PeerAS     uint32   `json:"peerAS"`
	Table      string   `json:"table,omitempty"`
	From       string   `json:"from,omitempty"`
	To         string   `json:"to,omitempty"`
	Reason     string   `json:"reason,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"`
}

// LinkEvent is an operational link change on a port whose backend reports
// one, as the daemon's link monitor reads it, once per change (a port that
// flaps faster than once a second has its last state published at the end of
// the second): a memif or vhost-user peer connecting or leaving, a dpdk port's
// PMD (or the netdev under it) gaining or losing carrier, an afpacket, afxdp
// or mlx5 port's netdev gaining or losing carrier.
type LinkEvent struct {
	Interface string `json:"interface"`
	Driver    string `json:"driver"`
	Up        bool   `json:"up"`
}

// FlowTableEvent fires when the flow table starts refusing new flows
// (TableFull grew since the last tick) and again when it stops.
type FlowTableEvent struct {
	Full     bool `json:"full"`
	Active   int  `json:"active"`
	Capacity int  `json:"capacity"`
}

// ExportCollectorEvent fires when a flow-export collector's send failures
// grow (Failing) and when datagrams get through again after that.
type ExportCollectorEvent struct {
	Address   string `json:"address"`
	Format    string `json:"format"`
	Failing   bool   `json:"failing"`
	LastError string `json:"lastError,omitempty"`
}

// NATPoolEvent fires when PAT starts dropping because no port can be had, and when
// it stops. See NATState.OutOfPorts for what that can mean.
type NATPoolEvent struct {
	Exhausted  bool   `json:"exhausted"`
	OutOfPorts uint64 `json:"outOfPorts"`
}

// RouteEvent reports FIB changes from a dynamic source (best-path
// changes: install/withdraw/replace, human-rendered ops).
//
// Ops lists at most the first RouteEventMaxOps changes; Total counts them all.
// A full-table change (a transit session lost) would otherwise put a million
// lines into one event, and the replay ring keeps hundreds of events.
//
// A change of the connected networks (an interface's link, a DHCP lease, a
// virtual router's or a tailnet's address) has Source "connected" and says
// what started it in Cause: "link", "dhcp", "vrrp" or "tailscale". Its Ops
// begin with the connected networks it installed ("add main 10.0.0.0/24 dev
// eth0 (connected)"), withdrew ("del main 10.0.0.0/24 (connected eth0)") or
// moved to another interface, which the other route changes then follow.
// For a link, Interfaces names the interfaces whose eligibility changed.
type RouteEvent struct {
	Source     string   `json:"source"`
	Cause      string   `json:"cause,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"`
	Ops        []string `json:"ops"`
	Total      int      `json:"total"`
}

// RouteEventMaxOps is the most changes one RouteEvent lists.
const RouteEventMaxOps = 256

// CommitEvent is the payload of commit / auto-rollback events.
type CommitEvent struct {
	Generation uint64   `json:"generation"`
	Comment    string   `json:"comment,omitempty"`
	Changes    []Change `json:"changes"`
	Confirm    bool     `json:"confirmPending,omitempty"` // awaiting confirmation
}

// RibSource is one registered ephemeral source (GET /v1/rib/sources).
type RibSource struct {
	Name       string `json:"name"`
	Distance   uint8  `json:"distance"`
	TTLSeconds int    `json:"ttlSeconds,omitempty"`
	ExpiresAt  string `json:"expiresAt,omitempty"` // RFC 3339; lease deadline
	Routes     int    `json:"routes"`
}

// RibSourceRequest is PUT /v1/rib/sources/{name}.
type RibSourceRequest struct {
	Distance   uint8 `json:"distance,omitempty"`   // 0 = default (10)
	TTLSeconds int   `json:"ttlSeconds,omitempty"` // 0 = no lease
}

// RibRoute is one route in agent pushes and RIB listings.
type RibRoute struct {
	Table   string `json:"table,omitempty"` // default "main"
	Prefix  string `json:"prefix"`
	NextHop string `json:"nextHop"`
	Metric  uint32 `json:"metric,omitempty"`
}

// RibRoutesRequest is POST /v1/rib/sources/{name}/routes[:sync].
type RibRoutesRequest struct {
	Routes []RibRoute `json:"routes"`
}

// --- load balancer (docs/DESIGN-LB.md) --------------------------------------

// LBAgentRequest registers or refreshes a load-balancer health agent
// (PUT /v1/lb/agents/{name}).
type LBAgentRequest struct {
	TTLSeconds int `json:"ttlSeconds,omitempty"` // 0 = no lease
}

// LBBackend is one backend an agent pushes for a VIP. Weight 0 = drained
// (existing flows stay pinned, no new flows).
type LBBackend struct {
	Address string `json:"address"`
	Weight  uint16 `json:"weight"`
}

// LBBackendSync is the declarative live backend set for one VIP
// (POST /v1/lb/agents/{name}/vips/{vip}/backends:sync). An empty set withdraws
// the agent's backends for that VIP.
type LBBackendSync struct {
	Backends []LBBackend `json:"backends"`
}

// LBAgentInfo lists a registered health agent (GET /v1/state/lb/agents).
type LBAgentInfo struct {
	Name       string `json:"name"`
	TTLSeconds int    `json:"ttlSeconds,omitempty"`
	ExpiresAt  string `json:"expiresAt,omitempty"` // RFC 3339; lease deadline
	Backends   int    `json:"backends"`
}

// SessionTables is GET /v1/state/session-tables: the two shared session
// tables, lb-dnat first, then endpoint-policy. Both are always listed: a
// table that does not exist now (no DNAT VIP, no endpoint policy) has its
// limit and its counters, and no sessions.
type SessionTables struct {
	Tables []SessionTable `json:"tables"`
}

// SessionTable is one session table. Sessions, not map keys. The gauges are
// of the one table all workers share; the counters count since the ports
// were last started.
//
// A session is in one class at a time. It is unanswered until a packet comes
// back. A TCP session that was answered is half-open until the side that
// opened it acknowledges the answer; from then on it is an established
// connection, and stays one with a FIN from one side. It is finished after a
// RST or a FIN from each side. When the table is full, a new connection
// takes the place of the oldest finished one (ended a second ago or more),
// then of the oldest unanswered session (a second old), then of the oldest
// half-open one (five seconds after its first answer), then of an answered
// datagram flow (UDP or ICMP) found silent for thirty seconds. An established
// connection never makes way, and an answered session of any other protocol
// (SCTP, for one) leaves only when it expires. A UDP flow that gets no reply
// stays unanswered however much it sends. In endpoint-policy the record of
// a TCP connection's later fragments is unanswered when it is made; with
// the datagram flows once fragments from the same side have kept coming (a
// second one a quarter of a second or more after the first), where it makes
// way after thirty seconds of silence; and an established connection once
// fragments have gone both ways. ICMP errors
// that the endpoint policy permits (destination unreachable, which
// fragmentation-needed is, time exceeded, parameter problem) are forwarded
// without a session: they are in none of these counts and are never refused
// for want of room.
type SessionTable struct {
	Name    string `json:"name"`    // lb-dnat | endpoint-policy
	Present bool   `json:"present"` // the table exists now

	Active     int `json:"active"`     // sessions in the table
	Unanswered int `json:"unanswered"` // of those: nothing has come back
	HalfOpen   int `json:"halfOpen"`   // TCP, answered, handshake not complete
	Finished   int `json:"finished"`   // TCP, ended by a RST or a FIN from each side
	// AnsweredDatagrams: UDP flows and ICMP exchanges with a packet in
	// return (the datagram class). In endpoint-policy the count also has
	// the continuing one-way TCP fragment records: later fragments seen in
	// one direction only that have kept coming. They are kept and make way
	// by the same rule.
	AnsweredDatagrams int `json:"answeredDatagrams"`
	Limit             int `json:"limit"`     // system session-limits
	HighWater         int `json:"highWater"` // highest observed session count, sampled ten times a second, on reads, and when admission finds the table full

	Created uint64 `json:"created"`
	Expired uint64 `json:"expired"` // removed after their idle limit
	Evicted uint64 `json:"evicted"` // removed to admit a new connection: the sum of the four below
	// Evictions by the class the session was in.
	EvictedFinished   uint64 `json:"evictedFinished"`
	EvictedUnanswered uint64 `json:"evictedUnanswered"`
	EvictedHalfOpen   uint64 `json:"evictedHalfOpen"`
	EvictedDatagrams  uint64 `json:"evictedDatagrams"`
	// Replaced: sessions removed because a new connection took their tuple:
	// a SYN on a connection that had ended, or, in lb-dnat, a SYN through
	// another VIP on a TCP mapping that was finished, unanswered or half-open.
	Replaced uint64 `json:"replaced"`
	// Retired, lb-dnat only: sessions that were in the table when the last
	// DNAT VIP was removed and the table went with it. created = active +
	// expired + evicted + replaced + retired, exactly, in a table at rest;
	// read while a table works, the two sides can differ by a few
	// sessions, because the counters are read one shard after the other.
	Retired uint64 `json:"retired,omitempty"`
	// Refused: packets of new connections dropped because the table could
	// not take them (drop reason lb-dnat-full or endpoint-policy-full): it
	// was full and the search found no session to make way, or it was over
	// a limit that had been lowered. Packets, not connections: a client that retransmits its SYN
	// into a full table is counted for each one.
	Refused uint64 `json:"refused"`
	// Conflicts, lb-dnat only: packets of new connections dropped because
	// their reply would be indistinguishable from that of a mapping through
	// another VIP address or VIP port which the store still holds (drop
	// reason lb-dnat-conflict). What holds a mapping: an established or
	// half-closed TCP connection; a UDP flow, answered or not, until it
	// expires; a TCP mapping nobody answered for its first second, or
	// half-open for its first five; and any mapping that has not expired
	// when the new packet is not a bare SYN.
	Conflicts uint64 `json:"conflicts,omitempty"`
}

// LBState is GET /v1/state/lb — configured VIPs with per-backend counters.
type LBState struct {
	Enabled bool        `json:"enabled"`
	VIPs    []LBVIPInfo `json:"vips,omitempty"`
}

// LBVIPInfo is one VIP service and its live backends.
type LBVIPInfo struct {
	Name     string          `json:"name,omitempty"`
	Address  string          `json:"address"`
	Protocol string          `json:"protocol"` // tcp | udp
	Port     uint16          `json:"port"`
	Mode     string          `json:"mode"` // dsr-l2 | dsr-encap | dnat
	Backends []LBBackendInfo `json:"backends,omitempty"`
}

// LBBackendInfo is one backend with its forward-direction counters.
type LBBackendInfo struct {
	Address string `json:"address"`
	Weight  uint16 `json:"weight"`
	Drained bool   `json:"drained,omitempty"` // weight 0: pinned flows only, no new flows
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ForwardingState is GET /v1/state/forwarding — Intent-Based Forwarding
// (docs/DESIGN-IBF.md): the groups, their members with both the operator's
// administrative state and the router's measured health, and the policy terms
// with how many flows each has decided.
type ForwardingState struct {
	Enabled     bool                  `json:"enabled"`
	Groups      []ForwardingGroupInfo `json:"groups,omitempty"`
	Terms       []ForwardingTermInfo  `json:"terms,omitempty"`
	Attachments map[string]string     `json:"attachments,omitempty"` // interface -> policy
	Redecided   uint64                `json:"redecided"`             // flows that had to choose again
	// AppResteered counts flows moved once their application became known —
	// the late binding an `application` term asks for. Separate from Redecided
	// because that one means a path went away and this one means the policy
	// worked; alerting on them together would page somebody about a feature.
	AppResteered uint64 `json:"appResteered"`
	// AppRewalks counts every late-binding re-walk, moved or not: what
	// reconciles summed per-term FLOWS with the number of unique flows.
	AppRewalks uint64 `json:"appRewalks"`
	NoMember   uint64 `json:"noMember"` // packets dropped: no eligible member
}

// ForwardingGroupInfo is one group and its members.
type ForwardingGroupInfo struct {
	Name      string                 `json:"name"`
	Table     string                 `json:"table"`
	Fallback  string                 `json:"fallback"` // fib | drop
	Members   []ForwardingMemberInfo `json:"members,omitempty"`
	Fallbacks uint64                 `json:"fallbacks"` // matched, nothing eligible, routed normally
	Drops     uint64                 `json:"drops"`     // matched, nothing eligible, dropped
	Decisions uint64                 `json:"decisions"` // FLOWS assigned to one of its members
	// UntrackedPackets counts packets this group steered with no flow record
	// behind them (the flow table is off, a later fragment, an ICMP error, a
	// full table). Kept apart from Decisions so a flow count stays a flow
	// count.
	UntrackedPackets uint64 `json:"untrackedPackets"`
	// EligSource is where this group's per-destination eligibility comes from:
	// "speaker" (the embedded BGP speaker's own accepted paths) or "bmp" (a
	// feed from an external daemon such as FRR). Empty when the group does not
	// use eligibility. EligDetail describes that source in words.
	EligSource string `json:"eligSource,omitempty"`
	EligDetail string `json:"eligDetail,omitempty"`
}

// ForwardingMemberInfo is one member. Admin and Health are the two independent
// facts; State is what they add up to, which is what the datapath acts on.
type ForwardingMemberInfo struct {
	Name         string `json:"name"`
	NextHop      string `json:"nextHop,omitempty"`
	Interface    string `json:"interface,omitempty"`
	Weight       uint16 `json:"weight"`
	Admin        string `json:"admin"`                  // enabled | drain | disabled
	AdminReason  string `json:"adminReason,omitempty"`  // config drain | operator[: note]
	Health       string `json:"health"`                 // healthy | degraded | down
	HealthReason string `json:"healthReason,omitempty"` // link down | next-hop unresolved | ...
	State        string `json:"state"`                  // active | degraded | draining | down
	SharePct     int    `json:"sharePct"`               // share of new IPv4 flows
	// SharePct6 is the share of new IPv6 flows. A member carries only the
	// family its next-hop belongs to (a tunnel carries both), so a group that
	// mixes families splits the two independently and one of these can be 0
	// while the other is not.
	SharePct6 int `json:"sharePct6"`
	// Buckets / Buckets6 are the raw bucket counts the percentages are derived
	// from. A display needs them to tell "takes a sliver" apart from "takes
	// none" when a share rounds down to 0%, and to know that a group HAS an
	// IPv6 table even while every member of it is down.
	Buckets  int    `json:"buckets"`
	Buckets6 int    `json:"buckets6"`
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
	// BGP eligibility, a third dimension beside Admin and Health.
	//
	// EligBound says whether the member is gated at all. EligBinding is
	// "inferred" (matched on the path's NEXT_HOP) or "explicit" (matched on the
	// peer named by bgp-neighbor). Coverage is the AGGREGATE answer — all,
	// partial, none — and deliberately does not answer "can this member carry
	// destination X", which is what the explain command is for. EligState is
	// the freshness of the route provenance feed for this member's routing
	// table, which is a property of the FEED and not of the member: a feed that
	// disconnects does not make a member unhealthy.
	EligBound   bool   `json:"eligBound,omitempty"`
	EligBinding string `json:"eligBinding,omitempty"`
	EligTarget  string `json:"eligTarget,omitempty"` // the peer address, machine-readable
	// EligPeer is that peer rendered for a human: "transit-b (198.51.100.3)"
	// when the operator gave it a name, the bare address otherwise.
	EligPeer  string `json:"eligPeer,omitempty"`
	Coverage  string `json:"coverage,omitempty"`
	Coverage6 string `json:"coverage6,omitempty"`
	EligState string `json:"eligState,omitempty"`
	// EligSession is the BGP SESSION state of the bound peer, which is a
	// different fact from EligState above and must never be read as the same
	// one. With a BMP feed the sessions belong to another daemon entirely: they
	// can all be up while the feed that reports them is stale, and an operator
	// shown one number for both would go looking in the wrong place.
	EligSession string `json:"eligSession,omitempty"`
}

// ForwardingTermInfo is one policy term and how many flows it has decided.
type ForwardingTermInfo struct {
	Policy string `json:"policy"`
	Term   string `json:"term"`
	Match  string `json:"match"`
	Group  string `json:"group,omitempty"` // "" = forward fib
	// Hits counts FLOWS this term decided. UntrackedPackets counts packets it
	// steered with no flow behind them; the two are separate so a column
	// headed FLOWS is never showing packets.
	Hits             uint64 `json:"hits"`
	UntrackedPackets uint64 `json:"untrackedPackets"`
}

// ForwardingAdminRequest is PUT /v1/forwarding/groups/{group}/members/{member}/admin:
// the operator's administrative state for one member, memory-only and
// independent of the member's measured health.
type ForwardingAdminRequest struct {
	Admin string `json:"admin,omitempty"` // enabled | drain | disabled
	// Health is the operator's assertion about the path's quality:
	// "degraded" (keep taking new flows, at degraded-weight% of the configured
	// weight) or "healthy" (withdraw the assertion). It is a SEPARATE
	// dimension from Admin — draining and degrading compose — and measured
	// health still wins, so asserting degraded on a member whose link is down
	// changes nothing.
	Health string `json:"health,omitempty"`
	Note   string `json:"note,omitempty"`
}

// ForwardingExplain is POST /v1/forwarding/explain — a dry run of a policy for
// one flow tuple: which term matched, which group it names, which members are
// candidates, and which one this flow would take.
type ForwardingExplain struct {
	Interface string `json:"interface"`
	Policy    string `json:"policy,omitempty"`
	Term      string `json:"term,omitempty"` // "" = nothing matched
	Group     string `json:"group,omitempty"`
	Decision  string `json:"decision"` // member | fib | drop
	Member    string `json:"member,omitempty"`
	// SourcePort is the source port the answer was computed for, echoed so a
	// caller knows which 5-tuple was modelled. 0 means none was supplied.
	SourcePort int `json:"sourcePort,omitempty"`
	// Definite says whether Member is THE answer. It is false when the tuple
	// was incomplete — a TCP/UDP query with no source port, which the real
	// hash mixes — and then the answer is the candidate set, not one member.
	Definite bool                      `json:"definite"`
	Members  []ForwardingExplainMember `json:"members,omitempty"`
	Note     string                    `json:"note,omitempty"`
	// EligState is the freshness of the per-destination eligibility data this
	// answer rests on: "off" when no group here uses it, else pending, fresh,
	// stale or expired.
	EligState string `json:"eligState,omitempty"`
	// EligSource and EligDetail say where that data comes from — the embedded
	// speaker or a BMP feed — because "stale" means something different, and is
	// fixed somewhere different, depending on which.
	EligSource string `json:"eligSource,omitempty"`
	EligDetail string `json:"eligDetail,omitempty"`
}

// ForwardingExplainMember is one member's candidacy in a dry run.
type ForwardingExplainMember struct {
	Name  string `json:"name"`
	State string `json:"state"`
	// SharePct is this member's share of NEW FLOWS in the queried address
	// family, so an IPv6 query reports IPv6 shares.
	SharePct int `json:"sharePct"`
	// Candidate marks a member this flow could land on. With a complete tuple
	// exactly one is also Chosen; with no source port, every candidate is
	// reachable and which one depends on the port.
	Candidate bool   `json:"candidate,omitempty"`
	Chosen    bool   `json:"chosen,omitempty"`
	Why       string `json:"why,omitempty"` // why it is not a candidate
	// EligBound says whether per-destination eligibility applies to this member
	// at all; EligReason is the specific answer for the queried destination:
	// has-path, no-path-to-destination, no-eligibility-data, eligibility-expired,
	// or not-gated. The three refusals are separate on purpose — they mean
	// different things and are fixed differently, even though the traffic sees
	// the same fallback.
	EligBound  bool   `json:"eligBound,omitempty"`
	EligReason string `json:"eligReason,omitempty"`
	// EligPeer names the BGP peer whose accepted routes decide this member's
	// eligibility — "transit-b (198.51.100.3)" when it has a name. Distinct
	// from where the member forwards, which is its next-hop.
	EligPeer string `json:"eligPeer,omitempty"`
	// EligSession is the bound peer's SESSION state, separate from the
	// freshness of the provenance that reported it.
	EligSession string `json:"eligSession,omitempty"`
}

// RateSample is one point of the in-memory rate history the daemon keeps
// (GET /v1/rates): what the counters did over one sampling step, divided by
// the measured elapsed time. Bit rates are L1 (on-wire, with framing added
// back for Ethernet drivers), the figure teractl monitor prints. The total
// series also carries the two gauges a dashboard wants beside traffic.
type RateSample struct {
	Time    int64   `json:"t"` // unix seconds, the END of the step
	RxPps   float64 `json:"rxPps"`
	RxBps   float64 `json:"rxBps"`
	TxPps   float64 `json:"txPps"`
	TxBps   float64 `json:"txBps"`
	DropPps float64 `json:"dropPps"`
	// Flows and NATSessions are gauges at the sample time; total series only.
	Flows       int `json:"flows,omitempty"`
	NATSessions int `json:"natSessions,omitempty"`
}

// Rates is GET /v1/rates: the last Window of samples at Step-second
// resolution -- one-second samples for the last ten minutes, one-minute
// means for the last day -- per interface and in total. Total is the sum
// over physical ports (sub-interfaces are not counted twice).
type Rates struct {
	Sampled    bool                    `json:"sampled"` // false: the sampler is not running
	Window     string                  `json:"window"`
	Step       int                     `json:"step"` // seconds per sample
	Total      []RateSample            `json:"total,omitempty"`
	Interfaces map[string][]RateSample `json:"interfaces,omitempty"`
}

// ListenerState is one plain-TCP listener the daemon may run beside the
// unix socket: whether it is configured, where it is bound, and -- when it is
// configured and NOT bound -- why. Configured stays true then, so "not
// configured" is never reported for a block that is present.
type ListenerState struct {
	Configured bool   `json:"configured"`
	Listen     string `json:"listen,omitempty"`
	Error      string `json:"error,omitempty"`
}

// WebState is GET /v1/state/web: the built-in read-only status page
// (`system { web { ... } }` or -web), and beside it the Prometheus
// listener (`system { metrics { ... } }` or -metrics), since the two are
// reconciled together.
type WebState struct {
	ListenerState
	// Allow is the source allow-list. Empty means the listener is on
	// loopback and only loopback clients are served.
	Allow []string `json:"allow,omitempty"`
	// Requests counts every request the listener saw; Rejected the ones
	// refused (403) because the client's address is not in Allow.
	Requests uint64        `json:"requests"`
	Rejected uint64        `json:"rejected"`
	Metrics  ListenerState `json:"metrics"`
}

// BMPState is GET /v1/state/bmp — the BGP Monitoring Protocol receiver: the
// provenance feed an external routing daemon (FRR) sends, which is what makes
// per-destination forwarding eligibility possible without the embedded speaker.
type BMPState struct {
	Configured bool   `json:"configured"`
	Listen     string `json:"listen,omitempty"`
	Table      string `json:"table,omitempty"`
	Connected  bool   `json:"connected"`
	// Error is why a CONFIGURED receiver is not running -- a listen address
	// that does not exist, or a port already in use. Configured stays true, so
	// that "not configured" is never reported for a block that is present.
	Error string `json:"error,omitempty"`
	// State is the freshness of the provenance table this feed produced:
	// pending, fresh, stale or expired. Not a session state.
	State string `json:"state,omitempty"`
	// Peers is what the feed said about the monitored SESSIONS.
	Peers []BMPPeerInfo `json:"peers,omitempty"`
	// Counters, in the order an operator reads them when a feed is not doing
	// what they expect.
	Connects    uint64 `json:"connects"`
	Disconnects uint64 `json:"disconnects"`
	Messages    uint64 `json:"messages"`
	Routes      uint64 `json:"routes"`
	PeerUps     uint64 `json:"peerUps"`
	PeerDowns   uint64 `json:"peerDowns"`
	// Allow is who may feed this receiver. Empty means the listener is on
	// loopback, where the operating system already answers the question.
	Allow []string `json:"allow,omitempty"`
	// Rejected counts connections closed unread because the sender's address
	// was not in the `allow` list. Non-zero means someone is trying to feed
	// this router, or the list is wrong -- both worth an operator's attention,
	// since what a feed says decides which members hold a path.
	Rejected uint64 `json:"rejected"`
	// IdleDrops counts connections dropped for not producing a complete view
	// in time, which is how a silent socket is stopped from holding the single
	// connection slot against the real sender.
	IdleDrops uint64 `json:"idleDrops"`
	// PeersDropped counts per-peer records not stored because the peer table
	// was full.
	PeersDropped uint64 `json:"peersDropped"`
	// PrePolicy counts route monitoring messages ignored for being pre-policy.
	// A non-zero value is a misconfiguration on the sender: pre-policy is what
	// a peer SENT, and eligibility is about what the router ACCEPTED.
	PrePolicy uint64 `json:"prePolicy"`
	// PrePolicyEmpty counts pre-policy messages with no prefix in them — the
	// end-of-RIB markers a sender emits whatever its monitor mode. Benign, and
	// separate so the count above means what it says.
	PrePolicyEmpty uint64 `json:"prePolicyEmpty"`
	// Unbound counts messages about peers no forwarding member is bound to.
	// Entirely normal on a router with many sessions and few members.
	Unbound     uint64 `json:"unbound"`
	ParseErrors uint64 `json:"parseErrors"`
	LastError   string `json:"lastError,omitempty"`
}

// BMPPeerInfo is one monitored session as the feed described it.
type BMPPeerInfo struct {
	Addr string `json:"addr"`
	// Peer is the address rendered the way the operator wrote it, with the
	// neighbor name when they gave one.
	Peer  string `json:"peer,omitempty"`
	Up    bool   `json:"up"`
	Since string `json:"since,omitempty"`
	// Stale marks a session whose state is only what the feed said before it
	// went away. Nobody is checking it now.
	Stale bool `json:"stale"`
	// Bound says a forwarding member's eligibility depends on this peer.
	Bound bool `json:"bound"`
}

// BGPState is GET /v1/state/bgp — the embedded speaker's config and peers.
type BGPState struct {
	Enabled   bool              `json:"enabled"`
	LocalAS   uint32            `json:"localAS,omitempty"`
	RouterID  string            `json:"routerID,omitempty"`
	Sources   string            `json:"sources,omitempty"`
	Neighbors []BGPNeighborInfo `json:"neighbors,omitempty"`
	// Filters is per-table filtering health: whether the running policy is the
	// one the configuration asks for. Reported because the failure it describes
	// is otherwise invisible -- a filter that did not install looks exactly
	// like a peer that sent nothing.
	Filters []BGPFilterHealth `json:"filters,omitempty"`
	// RPKICaches and Stations are the RPKI caches and BMP stations of each
	// table's speaker: every speaker connects to them itself.
	RPKICaches []BGPCache   `json:"rpkiCaches,omitempty"`
	Stations   []BGPStation `json:"stations,omitempty"`
	Ranges     []BGPRange   `json:"ranges,omitempty"`
}

// BGPRange is a group's listen-range: a peer that connects from it becomes a
// neighbor of the group.
type BGPRange struct {
	Group     string   `json:"group"`
	Prefixes  []string `json:"prefixes"`
	Limit     int      `json:"limit"`
	Neighbors int      `json:"neighbors"` // those there are now
	Refused   uint64   `json:"refused"`   // connections refused at the limit
}

// BGPCache is one speaker's connection to an RPKI cache.
type BGPCache struct {
	Table     string `json:"table"`
	Address   string `json:"address"` // <ip>:<port>
	Up        bool   `json:"up"`
	Serial    uint32 `json:"serial"`
	RecordsV4 uint32 `json:"recordsV4"`
	RecordsV6 uint32 `json:"recordsV6"`
}

// BGPStation is one speaker's connection to a BMP station.
type BGPStation struct {
	Table   string `json:"table"`
	Address string `json:"address"` // <ip>:<port>
	Up      bool   `json:"up"`
}

// BGPFilterState is what a speaker's filtering is doing. It mirrors
// internal/bgp.PolicyState, which this package cannot import; the two are joined
// at one conversion point in the server's state handler.
type BGPFilterState string

const (
	// FilterEnforced: the running policy is the committed one.
	FilterEnforced BGPFilterState = "enforced"
	// FilterStale: the committed filters could not be built, so the PREVIOUS
	// ones are still enforcing. Safe, but not what the config asks for.
	FilterStale BGPFilterState = "stale-previous-generation"
	// FilterDenyAll: the filters could not be installed and there was no earlier
	// generation to keep, so every route is refused in that direction.
	FilterDenyAll BGPFilterState = "deny-all"
	// FilterUnfiltered: the deny-all fallback failed too and routes are flowing
	// with no filtering. The only unsafe state.
	FilterUnfiltered BGPFilterState = "UNFILTERED"
	// FilterWasUnfiltered: enforcing again, but this speaker ran unfiltered at
	// some point in its life and will say so until it is rebuilt.
	FilterWasUnfiltered BGPFilterState = "recovered-from-unfiltered"
)

// BGPFilterHealth is one speaker's filtering state, per routing table.
type BGPFilterHealth struct {
	Table string         `json:"table"`
	State BGPFilterState `json:"state"`
	Error string         `json:"error,omitempty"`
	Since string         `json:"since,omitempty"`
}

// BGPNeighborFilters is GET /v1/state/bgp/neighbors/{ip}/filters — the filter
// chain the speaker is running for one peer, read back from the speaker itself.
type BGPNeighborFilters struct {
	Neighbor   string               `json:"neighbor"`
	Configured BGPConfiguredFilters `json:"configured"`
	Installed  []BGPInstalledPolicy `json:"installed"`
}

// BGPConfiguredFilters is what the committed configuration attaches to the peer,
// so the two can be compared side by side.
type BGPConfiguredFilters struct {
	Import []string `json:"import,omitempty"`
	Export []string `json:"export,omitempty"`
}

// BGPInstalledPolicy is one direction's effective chain, in evaluation order.
type BGPInstalledPolicy struct {
	Direction     string             `json:"direction"`
	Assigned      bool               `json:"assigned"`
	DefaultAction string             `json:"defaultAction,omitempty"`
	Rules         []BGPInstalledRule `json:"rules,omitempty"`
}

// BGPInstalledRule is one statement as the speaker holds it.
type BGPInstalledRule struct {
	Statement string `json:"statement"`
	Action    string `json:"action"`
	Match     string `json:"match,omitempty"`
	SetAction string `json:"setAction,omitempty"`
}

// BGPPrefixLimit is a neighbor's max-prefix configuration and whether the peer
// is currently over it. Exceeding it tears the session down unless WarnOnly.
type BGPPrefixLimit struct {
	Max       uint32 `json:"max"`
	Threshold uint8  `json:"threshold,omitempty"`
	WarnOnly  bool   `json:"warnOnly,omitempty"`
	Over      bool   `json:"over,omitempty"`
	// Tripped: the session is shut down for this limit and stays down until
	// `clear bgp neighbor`. Over is false by then, because a peer that was
	// torn down has no prefixes left to count.
	Tripped bool `json:"tripped,omitempty"`
}

// PortAttachRequest is POST /v1/ports/{name} — hot-plug an existing interface
// (already in the daemon's netns) as an ephemeral dataplane port.
type PortAttachRequest struct {
	// Pod mode (Kubernetes): a /32 route to PodIP with the port answering ARP
	// for the shared link-local Gateway.
	PodIP   string `json:"podIP,omitempty"`   // pod IP (installs a /32 to this port)
	Gateway string `json:"gateway,omitempty"` // shared gateway to ARP-answer (e.g. 169.254.1.1)
	// Address mode (labs): a plain interface address + connected route.
	Address   string `json:"address,omitempty"`   // interface address, CIDR ("10.0.0.1/30")
	NATInside bool   `json:"natInside,omitempty"` // mark NAT-inside (masquerade applies to its traffic)
}

// PortInfo is one ephemeral port (POST /v1/ports result, GET /v1/ports rows).
type PortInfo struct {
	Name      string `json:"name"`
	Port      uint16 `json:"port"` // physical port slot
	IfID      uint16 `json:"ifID"` // logical interface id
	Address   string `json:"address,omitempty"`
	NATInside bool   `json:"natInside,omitempty"`
	// Offloads: the port carries checksum and segmentation offload with each
	// frame, so the interface and its peer may keep theirs on. When false the
	// daemon forwards a frame as it reads it, and whoever made the interface
	// must turn checksum and segmentation offload off on both of its ends, or
	// TCP and UDP arrive with checksums nobody finished.
	Offloads bool `json:"offloads,omitempty"`
	// NoUDPSegmentation narrows Offloads on a kernel older than Linux 6.2,
	// which drops a UDP segmentation super-frame on its way to the port:
	// whoever made the interface keeps the other offloads and turns
	// tx-udp-segmentation off on the peer.
	NoUDPSegmentation bool `json:"noUDPSegmentation,omitempty"`
}

// PortPolicyRule is one NetworkPolicy allow rule (docs/DESIGN-K8S-NETPOL.md).
// Proto 0 = any protocol; PortLo=PortHi=0 = any port (the packet's
// destination port). The peer is either a shared prefix set (peerSet != 0)
// or an inline peer prefix.
type PortPolicyRule struct {
	PeerSet uint32 `json:"peerSet,omitempty"` // shared prefix-set ID; 0 = use peer
	Peer    string `json:"peer,omitempty"`    // IPv4 prefix, e.g. "10.42.0.0/24"
	Proto   uint8  `json:"proto,omitempty"`
	PortLo  uint16 `json:"portLo,omitempty"`
	PortHi  uint16 `json:"portHi,omitempty"`
}

// PrefixSetRequest is PUT /v1/prefix-sets/{id} (replace membership) and, with
// add/remove, PATCH /v1/prefix-sets/{id} (membership delta — the endpoint
// churn path). Prefix sets are generic dataplane objects; policy program
// rules reference them by ID.
type PrefixSetRequest struct {
	Prefixes []string `json:"prefixes,omitempty"` // PUT: full membership
	Add      []string `json:"add,omitempty"`      // PATCH: members to add
	Remove   []string `json:"remove,omitempty"`   // PATCH: members to remove
}

// PrefixSetInfo is one set (GET /v1/prefix-sets rows).
type PrefixSetInfo struct {
	ID       uint32 `json:"id"`
	Hosts    int    `json:"hosts"`    // /32 members
	Prefixes int    `json:"prefixes"` // broader members
}

// PortPolicyRequest is PUT /v1/ports/{name}/policy — install a pod's
// NetworkPolicy programs. hasIngress/hasEgress distinguish "no policy
// selects the pod" (direction default-allow) from "selected with zero rules"
// (deny-all). hostGateway, when set, installs the global node-source
// allowance (kubelet probes). The engine's policy compiler is the intended
// caller; this endpoint is the P1 seam and debugging aid.
type PortPolicyRequest struct {
	HasIngress  bool             `json:"hasIngress,omitempty"`
	Ingress     []PortPolicyRule `json:"ingress,omitempty"`
	HasEgress   bool             `json:"hasEgress,omitempty"`
	Egress      []PortPolicyRule `json:"egress,omitempty"`
	HostGateway string           `json:"hostGateway,omitempty"` // IPv4 prefix
}

// K8sState is GET /v1/state/k8s — the Kubernetes pod-identity subsystem.
type K8sState struct {
	Enabled      bool          `json:"enabled"`
	Connected    bool          `json:"connected"`
	Node         string        `json:"node,omitempty"`
	Pods         int           `json:"pods"`
	LastSyncSecs int64         `json:"lastSyncSecs"`
	Pods_        []PodIdentity `json:"identities,omitempty"`
}

// PodIdentity is one pod's identity metadata (podIP -> workload).
type PodIdentity struct {
	IP             string            `json:"ip"`
	Namespace      string            `json:"namespace"`
	Name           string            `json:"name"`
	ServiceAccount string            `json:"serviceAccount,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
}

// LinuxCPState is GET /v1/state/linux-cp — the Linux Control Plane's mirrors.
type LinuxCPState struct {
	Enabled bool              `json:"enabled"`
	Pairs   []LinuxCPPairInfo `json:"pairs,omitempty"`
}

// LinuxCPPairInfo is one interface <-> Linux TAP mirror and what it has imported.
type LinuxCPPairInfo struct {
	Interface string `json:"interface"`         // the dataplane interface
	HostIf    string `json:"hostIf"`            // the paired Linux TAP
	Table     string `json:"table,omitempty"`   // VRF imported routes land in ("" = main)
	Ifindex   int    `json:"ifindex,omitempty"` // the TAP's Linux ifindex
	Up        bool   `json:"up"`                // the TAP is administratively up
	Routes    int    `json:"routes"`            // routes imported from this interface's daemons
	Neighbors int    `json:"neighbors"`         // neighbors imported here
}

// MPLSState is GET /v1/state/mpls — MPLS enablement, the label routes, and
// the aggregate label-switching counters.
type MPLSState struct {
	Enabled    bool            `json:"enabled"`
	Interfaces []string        `json:"interfaces,omitempty"` // MPLS-enabled interfaces
	Labels     []MPLSLabelInfo `json:"labels,omitempty"`     // static label routes
	// Aggregate counters, summed across workers.
	Switched      uint64 `json:"switched"` // transit (swap / PHP) packets
	SwitchedBytes uint64 `json:"switchedBytes"`
	Imposed       uint64 `json:"imposed"` // IP -> MPLS pushes
	ImposedBytes  uint64 `json:"imposedBytes"`
	Disposed      uint64 `json:"disposed"` // MPLS -> IP pops (v4 + v6)
	DisposedBytes uint64 `json:"disposedBytes"`
}

// MPLSLabelInfo is one label route as programmed.
type MPLSLabelInfo struct {
	Label uint32   `json:"label"`
	Op    string   `json:"op"`            // swap | php | pop
	Out   []uint32 `json:"out,omitempty"` // out-label stack (swap)
	// Payload is set on a pop (disposition) only: ipv4 | ipv6 | any, where
	// "any" is an LDP-learned label whose family the dataplane reads off the
	// wire. Empty on swap/php, which carry no payload family.
	Payload string `json:"payload,omitempty"`
	Table   string `json:"table,omitempty"`  // pop VRF ("" = ingress-bound)
	Source  string `json:"source,omitempty"` // static | linux-cp
	// Shadowed marks a linux-cp label hidden by a static one for the same
	// value (static wins; the conflict is surfaced, not silent).
	Shadowed bool   `json:"shadowed,omitempty"`
	Pkts     uint64 `json:"pkts"` // per-label packets (eos+non-eos)
	Bytes    uint64 `json:"bytes"`
}

// BGPPeerRoutes is GET /v1/state/bgp/neighbors/{ip}/routes — a peer's received
// (adj-rib-in) or advertised (adj-rib-out) routes.
type BGPPeerRoutes struct {
	Neighbor  string     `json:"neighbor"`
	Direction string     `json:"direction"` // "received" | "advertised"
	Routes    []BGPRoute `json:"routes,omitempty"`
}

// BGPRoute is one prefix in a peer's adj-rib-in/out view.
type BGPRoute struct {
	Prefix    string `json:"prefix"`
	NextHop   string `json:"nextHop,omitempty"`
	ASPath    string `json:"asPath,omitempty"`
	LocalPref uint32 `json:"localPref,omitempty"`
}

// BGPNeighborInfo is one peer and its live session state + counters.
type BGPNeighborInfo struct {
	// Description is the operator's text for the neighbor.
	Description string `json:"description,omitempty"`
	// Group is the group the neighbor takes settings from, Families what the
	// session is configured to exchange ("ipv4", "ipv6").
	Group    string   `json:"group,omitempty"`
	Families []string `json:"families,omitempty"`
	// Dynamic is a neighbor its group's listen-range made. TTLSecurity is how many
	// hops away it may be (0 = any), MD5 whether its segments are signed; the
	// drops are what came without.
	Dynamic     bool   `json:"dynamic,omitempty"`
	TTLSecurity uint8  `json:"ttlSecurity,omitempty"`
	MD5         bool   `json:"md5,omitempty"`
	TTLDrops    uint64 `json:"ttlDrops,omitempty"`
	MD5Drops    uint64 `json:"md5Drops,omitempty"`
	// LocalAS is the AS our side of this session has, IBGP whether that makes
	// it an internal one: a neighbor can have a local-as of its own.
	LocalAS uint32 `json:"localAS,omitempty"`
	IBGP    bool   `json:"ibgp,omitempty"`
	// Import/Export are the filter names the configuration attaches to this
	// neighbor. Empty means default-deny applies with nothing to permit, i.e.
	// the peer exchanges nothing in that direction.
	Import []string `json:"import,omitempty"`
	Export []string `json:"export,omitempty"`
	// PrefixLimit is the ceiling on prefixes this peer may send, nil when there
	// is none configured.
	PrefixLimit *BGPPrefixLimit `json:"prefixLimit,omitempty"`
	// ShutdownReason says why an IDLE session is down when the speaker shut it
	// down deliberately -- a tripped prefix limit reads IDLE like anything else.
	ShutdownReason string `json:"shutdownReason,omitempty"`
	// Source is the router's address the session is sourced from, or will be.
	// PlannedSource is set only when a restart of the router would choose
	// another one: a session keeps its source when an address is added beside
	// it. LastSource is the address the last established session was from since
	// the daemon started, and is set when there was one: while the session is
	// down it is used again at once when it can be again, its link included.
	// NextSource is set only while the session is down and has two sources to
	// try, the planned one and the last one: they take turns of about a minute,
	// and this is the one that is next. Not while the neighbor is shut down, or
	// the link of that one is. `local-address` pins one.
	Source        string `json:"source,omitempty"`
	PlannedSource string `json:"plannedSource,omitempty"`
	LastSource    string `json:"lastSource,omitempty"`
	NextSource    string `json:"nextSource,omitempty"`
	// Held says why the router keeps the session down itself: routing uses
	// none of the links of a directly connected neighbor ("link down on
	// eth1", "bond0 below min-links", "eth1 is up, in hold-up"), or the
	// address it is sourced from cannot be used: the router does not have it
	// ("source address 100.64.0.1 is not available"), or another table's BGP
	// speaker uses it ("the BGP speaker of table blue has 10.0.0.1, and only
	// one table can use an address for BGP"). HeldInterfaces is those links' interfaces, none for
	// an address, HeldSince since when (RFC 3339), and HeldSecs for how long,
	// by the router's clock, as UptimeSecs is. The session starts by itself
	// when a link is used again or the address can be used; it is not an
	// administrative shutdown.
	Held           string   `json:"held,omitempty"`
	HeldInterfaces []string `json:"heldInterfaces,omitempty"`
	HeldSince      string   `json:"heldSince,omitempty"`
	HeldSecs       int64    `json:"heldSecs,omitempty"`
	// NotStarted says why a neighbor that is neither held nor shut down has
	// no session yet: the speaker refused it. NotStartedRetrying says the
	// router tries again by itself; without it the neighbor waits for the
	// commit that installs its filters.
	NotStarted         string `json:"notStarted,omitempty"`
	NotStartedRetrying bool   `json:"notStartedRetrying,omitempty"`

	Address        string `json:"address"`
	PeerAS         uint32 `json:"peerAS"`
	Table          string `json:"table,omitempty"`          // configured VRF ("" = main)
	SessionState   string `json:"sessionState"`             // IDLE | ACTIVE | OPENSENT | ESTABLISHED | ...
	Received       uint64 `json:"received"`                 // prefixes received (adj-rib-in)
	Accepted       uint64 `json:"accepted"`                 // prefixes accepted
	UptimeSecs     int64  `json:"uptimeSecs,omitempty"`     // session uptime, seconds
	MsgRcvd        uint64 `json:"msgRcvd"`                  // total BGP messages received
	MsgSent        uint64 `json:"msgSent"`                  // total BGP messages sent
	HoldTime       uint64 `json:"holdTime,omitempty"`       // configured hold time (seconds)
	Keepalive      uint64 `json:"keepalive,omitempty"`      // configured keepalive interval (seconds)
	NegotiatedHold uint64 `json:"negotiatedHold,omitempty"` // negotiated hold time (seconds)
}

// RibEntry is one candidate in GET /v1/rib — statuses and reasons
// included (the observability substrate).
type RibEntry struct {
	Table      string `json:"table"`
	Prefix     string `json:"prefix"`
	NextHop    string `json:"nextHop,omitempty"`
	Source     string `json:"source"`
	Distance   uint8  `json:"distance"`
	Metric     uint32 `json:"metric,omitempty"`
	Status     string `json:"status"` // active | shadowed | unresolved
	ShadowedBy string `json:"shadowedBy,omitempty"`
	Reason     string `json:"reason,omitempty"`
	Interface  string `json:"interface,omitempty"`
	// Recursive resolution detail: the on-link hop actually programmed,
	// and the route that resolved it (set when != NextHop's own subnet).
	ImmediateNextHop string `json:"immediateNextHop,omitempty"`
	ResolvedVia      string `json:"resolvedVia,omitempty"`
	// Discard: installed, this candidate drops what it matches. Either it is
	// a discard route itself (no NextHop), or none of its next hops gives a
	// path and at least one lies inside a discard route, which ResolvedVia
	// names. A next hop inside a discard beside one that resolves adds
	// nothing: the route forwards over the paths it has.
	Discard bool `json:"discard,omitempty"`
	// NextTable: this candidate is a next-table route (a VRF leak). It has no
	// next hop; what it matches is looked up again in the table named here.
	NextTable string `json:"nextTable,omitempty"`
	// Tunnel: this candidate is a route into a tunnel interface (GRE or
	// WireGuard). It has no next hop; what it matches is sent into the
	// interface named here.
	Tunnel string `json:"tunnel,omitempty"`
	// NextHops is a multipath route's next hops as configured or learned
	// (a floating static route's: those of the distance selection chose),
	// when it has more than one. Some of them may be unusable (their
	// interface is down): Paths is what the route forwards over.
	NextHops []string `json:"nextHops,omitempty"`
	// Paths is the resolved path set of an active route: each on-link next
	// hop and the interface it leaves by. NextHop, Interface,
	// ImmediateNextHop and ResolvedVia describe the first of them; for a
	// multipath route NextHop is then the configured next hop that path
	// comes from, never one that gives no path.
	Paths []RibPath `json:"paths,omitempty"`
}

// RibPath is one resolved path of a RIB entry (RibEntry.Paths).
type RibPath struct {
	NextHop   string `json:"nextHop"`
	Interface string `json:"interface"`
	Weight    uint16 `json:"weight,omitempty"` // unequal-cost multipath; absent at 0 and 1
}

// RibStats is GET /v1/rib/stats: how the RIB recomputed after its changes.
//
// A change to a prefix that no next hop is reached through is answered for
// that prefix alone (incremental). Anything else recomputes every table from
// the connected subnets up (full), which takes time in proportion to the
// number of routes and holds up commits and other route changes meanwhile.
type RibStats struct {
	Incremental         uint64 `json:"incremental"`         // settles answered for the changed prefixes alone
	IncrementalPrefixes uint64 `json:"incrementalPrefixes"` // prefixes those rescored
	Full                uint64 `json:"full"`                // settles that recomputed every table
	// Full, by cause: a connected or local route or a source's distance
	// changed (base); a changed prefix covers a next hop (resolver).
	FullBase        uint64  `json:"fullBase"`
	FullResolver    uint64  `json:"fullResolver"`
	FullSeconds     float64 `json:"fullSeconds"`     // total time in full settles
	LastFullSeconds float64 `json:"lastFullSeconds"` // the most recent one
	MaxFullSeconds  float64 `json:"maxFullSeconds"`  // the longest one
	LastFullCause   string  `json:"lastFullCause,omitempty"`
	NextHops        int     `json:"nextHops"` // distinct next hops the RIB tracks
	// Set only with TERAPLANE_RIB_VERIFY: incremental settles re-run in full
	// and compared. A mismatch is a defect in the incremental path.
	VerifyOK       uint64 `json:"verifyOK,omitempty"`
	VerifyMismatch uint64 `json:"verifyMismatch,omitempty"`
}

// RouteLookup is GET /v1/state/lookup?ip=&table= — the layered
// explanation behind "show route lookup <ip>": what the RIB decided and
// why, and what the dataplane actually has installed.
type RouteLookup struct {
	IP    string     `json:"ip"`
	Table string     `json:"table"`
	RIB   *RibMatch  `json:"rib,omitempty"` // control-plane view (nil = no match)
	FIB   *FIBLookup `json:"fib,omitempty"` // dataplane truth (worker 0)
}

// RibMatch explains the RIB's longest-prefix match: the winner and every
// competing candidate with its status.
type RibMatch struct {
	Prefix         string     `json:"prefix"`
	Best           RibEntry   `json:"best"`
	Candidates     []RibEntry `json:"candidates"`
	InactiveLonger []string   `json:"inactiveLonger,omitempty"` // longer prefixes that exist but cannot win
}

// FIBLookup is the dataplane's answer: the actual trie match on worker 0
// followed through the adjacency to the wire.
type FIBLookup struct {
	Matched       bool   `json:"matched"`
	Prefix        string `json:"prefix,omitempty"` // includes glean /32 host routes
	Origin        string `json:"origin,omitempty"` // static | connected | local
	NextHop       string `json:"nextHop,omitempty"`
	Interface     string `json:"interface,omitempty"`
	OutputPort    uint16 `json:"outputPort"`
	Resolved      bool   `json:"resolved"` // adjacency has a MAC
	NeighborMAC   string `json:"neighborMac,omitempty"`
	NeighborState string `json:"neighborState,omitempty"`
	// ViaTable is set when the lookup traversed a next-table route leak; the
	// remaining fields then describe the path as resolved in that target table.
	ViaTable string `json:"viaTable,omitempty"`
	// Discard is set when the matched route is a discard (blackhole) route:
	// packets are dropped at lookup, counted as discard-route. There is no
	// next-hop or egress interface.
	Discard bool `json:"discard,omitempty"`
}

// PingRequest is POST /v1/ping — router-originated IPv4 echo.
type PingRequest struct {
	IP        string `json:"ip"`
	Table     string `json:"table,omitempty"` // default "main"
	Count     int    `json:"count,omitempty"` // default 3, max 20
	TimeoutMs int    `json:"timeoutMs,omitempty"`
}

// PingResult reports the outcome. RTTs are approximate (control-plane
// measured): reachability truth, not a latency benchmark.
type PingResult struct {
	IP       string      `json:"ip"`
	Table    string      `json:"table"`
	Sent     int         `json:"sent"`
	Received int         `json:"received"`
	Replies  []PingReply `json:"replies"`
}

type PingReply struct {
	Seq   int     `json:"seq"`
	OK    bool    `json:"ok"`
	RTTMs float64 `json:"rttMs,omitempty"`
	Note  string  `json:"note,omitempty"` // timeout / no route / resolving ...
}

// Counted reports whether anything has been counted. With no rule left the counts of the
// rules before stay.
func (s NATState) Counted() bool {
	return s.SNAT|s.DNAT|s.Passthrough|s.SessCreated|s.OutOfPorts|s.FragDrops|
		s.StaleReturns|s.Hairpin|s.EIFAccepted != 0 || len(s.Failures) != 0
}

// NATState is GET /v1/state/nat — rules with hit counters plus totals.
type NATState struct {
	Enabled     bool   `json:"enabled"`
	SNAT        uint64 `json:"snat"`                  // source rewrites
	DNAT        uint64 `json:"dnat"`                  // destination rewrites
	Passthrough uint64 `json:"passthrough"`           // matched no rule
	SessCreated uint64 `json:"sessCreated,omitempty"` // PAT sessions created
	SessExpired uint64 `json:"sessExpired,omitempty"` // PAT sessions reaped
	// SessCleared is PAT sessions ended by a clear command, a change of the rules, or a port
	// that becomes reserved. A session past its timeout that such a walk removes first counts
	// here too, and not as expired. Created less expired less cleared is SessActive, except
	// while a commit replaces the session store: until every worker has the next one, the
	// sessions in the old store are in neither.
	SessCleared uint64 `json:"sessCleared,omitempty"`
	SessActive  int    `json:"sessActive,omitempty"` // live PAT sessions
	// The expiry sweep: sessions it has looked at, positions of its wheel in which
	// a visit ended with sessions left, and how many seconds it is behind (its
	// schedule against the clock, or the age of the oldest such position). The
	// lag is zero when it keeps up. A few positions with work left are normal at
	// a high rate of new sessions: that number matters when it grows. They say
	// how the sweep is doing, not how late any one session ends. SweepPasses is
	// the ticks of the sweep, eight a second while it runs and keeps up.
	SweepPasses   uint64 `json:"sweepPasses,omitempty"`
	SweepExamined uint64 `json:"sweepExamined,omitempty"`
	SweepOwing    int    `json:"sweepOwing,omitempty"`
	SweepLagSec   int    `json:"sweepLagSec,omitempty"`
	// SweepWaitSec is not zero after the system clock was set back: the sweep's
	// schedule waits so many seconds for the clock to catch up, and idle sessions
	// may stay longer until then. Positions of the wheel with work left are still
	// finished.
	SweepWaitSec int `json:"sweepWaitSec,omitempty"`
	// OutOfPorts is PAT drops because no port could be had: the pool is out of ports, or
	// the subscriber's own ports are (its deterministic block, its port blocks, the address
	// it keeps), or there is no room for another port block on its external address. Other
	// addresses can still have free ports.
	OutOfPorts uint64 `json:"outOfPorts,omitempty"`
	Exhausted  bool   `json:"exhausted,omitempty"` // OutOfPorts grew within the last second (the sampler's reading)
	FragDrops  uint64 `json:"fragDrops,omitempty"` // non-first fragments dropped: unknown subscriber
	// StaleReturns is packets refused because the inside host they would reach
	// is covered by no rule any more (its range was taken out of a rule). The
	// sessions themselves end when the commit that removed the range succeeds.
	StaleReturns uint64 `json:"staleReturns,omitempty"`
	Hairpin      uint64 `json:"hairpin,omitempty"`  // inside host reached an inside external
	Mappings     int    `json:"mappings,omitempty"` // live endpoint-independent mappings
	// Subscribers is the live subscriber count, O(1). NOT omitempty: a soak
	// uses this for leak and steady-state claims, and "field absent" must never
	// be indistinguishable from "no subscribers". `show nat subscribers`
	// remains the detailed operator view; this is the cheap aggregate.
	Subscribers int                `json:"subscribers"`
	EIFAccepted uint64             `json:"eifAccepted,omitempty"` // inbound admitted onto a live mapping
	Rules       []NATRuleInfo      `json:"rules,omitempty"`
	Sessions    *NATSessionSummary `json:"sessions,omitempty"` // per-protocol + pool occupancy
	Timeouts    *NATTimeouts       `json:"timeouts,omitempty"` // live idle timeouts (seconds)
	// Deterministic is set when subscribers get fixed port blocks by
	// arithmetic, which is what makes `show nat forward/reverse` answerable.
	Deterministic *NATDeterministic `json:"deterministic,omitempty"`
	// Failures is the refusal table, carried here so /metrics can export it.
	// "Customers are being refused" is the event an operator pages on, and it
	// existed only in the CLI: the gauges say a resource is nearly gone, this
	// says service is already being denied and names what did it.
	Failures []NATFailure `json:"failures,omitempty"`
	// PCP is set when the Port Control Protocol server is on: how many
	// external ports subscribers hold by request rather than by traffic.
	PCP *NATPCPSummary `json:"pcp,omitempty"`
}

// NATPCPSummary is the PCP server's headline numbers, carried on NATState so
// /metrics and `show nat` get them without a second call.
type NATPCPSummary struct {
	Leases   int    `json:"leases"`
	Requests uint64 `json:"requests"`
	Epoch    uint32 `json:"epoch"`
}

// NATSessionSummary breaks the session table down without listing it.
type NATSessionSummary struct {
	TCP   int           `json:"tcp"`
	UDP   int           `json:"udp"`
	ICMP  int           `json:"icmp"`
	Other int           `json:"other,omitempty"`
	Pools []NATPoolInfo `json:"pools,omitempty"`
}

// NATPoolInfo is one external address's port occupancy — the number an
// operator watches to see how close a masquerade address is to exhaustion.
type NATPoolInfo struct {
	Address   string `json:"address"`
	PortsUsed int    `json:"portsUsed"`
	PortsFree int    `json:"portsFree"`
	// Util is the fraction of the address's BINDING resource in use — the
	// larger of the port and block-grid occupancies below, because either one
	// running out refuses the next subscriber.
	//
	// It was ports alone, which under port-block allocation is the wrong
	// number by two orders of magnitude: an address seating its last possible
	// subscriber at a 512-port block reports 0.8%.
	Util float64 `json:"util"` // 0..1
	// BlocksUsed and BlocksCap are 64-port grid slots on this address. Zero
	// when dynamic port-block allocation does not apply to it.
	BlocksUsed int `json:"blocksUsed,omitempty"`
	BlocksCap  int `json:"blocksCap,omitempty"`
	// BlockUtil is grid occupancy on its own, so an operator can see WHICH of
	// the two resources is the wall without doing the division.
	BlockUtil float64 `json:"blockUtil,omitempty"`
}

// NATTimeouts are the live session idle timeouts, in seconds.
type NATTimeouts struct {
	TCPEstablished int `json:"tcpEstablished"`
	TCPTransitory  int `json:"tcpTransitory,omitempty"`
	TCPClosed      int `json:"tcpClosed,omitempty"`
	UDP            int `json:"udp"`
	ICMP           int `json:"icmp"`
}

// NATSessionList is GET /v1/state/nat/sessions — a bounded page of sessions
// plus the total that matched the filter.
type NATSessionList struct {
	Sessions []NATSession `json:"sessions"`
	Matched  int          `json:"matched"`  // sessions matching the filter
	Returned int          `json:"returned"` // sessions in this response
	Limit    int          `json:"limit,omitempty"`
}

// NATSubscriber is one subscriber — the accounting unit above the flow, and
// the thing an abuse report names.
type NATSubscriber struct {
	Address  string `json:"address"`
	Table    string `json:"table,omitempty"`
	Sessions int    `json:"sessions"`
	Ports    int    `json:"ports"`              // external ports held (one per inside socket)
	External string `json:"external,omitempty"` // the address it is paired with
	// Blocks is port blocks held, and BlockIdleSecs how long this subscriber
	// has been idle against its hold-down (0 = not idle). Together they name
	// the holder of grid capacity that the aggregate counters only total up:
	// a subscriber with blocks but no sessions and no ports is either inside
	// its hold-down or stranded, and telling those apart from outside the
	// process was impossible before these were exported.
	Blocks        int `json:"blocks,omitempty"`
	BlockIdleSecs int `json:"blockIdleSecs,omitempty"`
}

// NATSubscriberList is GET /v1/state/nat/subscribers.
type NATSubscriberList struct {
	Subscribers []NATSubscriber `json:"subscribers"`
	Total       int             `json:"total"`
	Limits      *NATLimits      `json:"limits,omitempty"`
}

// NATLimits are the per-subscriber caps in force (0 = unlimited).
type NATLimits struct {
	MaxSessions int `json:"maxSessions"`
	MaxPorts    int `json:"maxPorts"`
}

// NATFailure is one refusal reason and its count — the "why can this
// subscriber not get out" table.
type NATFailure struct {
	Reason string `json:"reason"`
	Count  uint64 `json:"count"`
	Note   string `json:"note,omitempty"`
}

// NATLookup is GET /v1/state/nat/lookup — what the dataplane would do with one
// tuple, and if it would do nothing, why.
type NATLookup struct {
	Found       bool   `json:"found"`
	Direction   string `json:"direction,omitempty"` // outbound | inbound
	Inside      string `json:"inside,omitempty"`
	External    string `json:"external,omitempty"`
	Remote      string `json:"remote,omitempty"`
	Protocol    string `json:"protocol,omitempty"`
	State       string `json:"state,omitempty"`
	IdleSec     uint32 `json:"idleSec,omitempty"`
	TimeoutSec  uint32 `json:"timeoutSec,omitempty"`
	Packets     uint64 `json:"packets,omitempty"`
	Bytes       uint64 `json:"bytes,omitempty"`
	SubSessions int    `json:"subscriberSessions,omitempty"`
	SubPorts    int    `json:"subscriberPorts,omitempty"`
	MaxSessions int    `json:"maxSessions,omitempty"`
	MaxPorts    int    `json:"maxPorts,omitempty"`
	HasMapping  bool   `json:"hasMapping,omitempty"`
	Note        string `json:"note,omitempty"`
}

// NATAttribution is GET /v1/state/nat/forward and /v1/state/nat/reverse — the
// deterministic subscriber ↔ (public address, port block) mapping, computed
// rather than looked up in a log.
type NATAttribution struct {
	Found bool `json:"found"`
	// Subscriber is the inside address; External is its public address, with
	// PortLow-PortHigh the inclusive block it owns there.
	Subscriber string `json:"subscriber,omitempty"`
	External   string `json:"external,omitempty"`
	PortLow    uint16 `json:"portLow,omitempty"`
	PortHigh   uint16 `json:"portHigh,omitempty"`
	Note       string `json:"note,omitempty"`
}

// NATDeterministic describes a live deterministic assignment, for show nat.
type NATDeterministic struct {
	Subscribers   uint64 `json:"subscribers"`
	Addresses     int    `json:"addresses"`
	BlocksPerAddr uint32 `json:"subscribersPerAddress"`
	PortsPerSub   uint32 `json:"portsPerSubscriber"`
}

// PCPLease is one Port Control Protocol mapping: an external port a
// subscriber asked the CGNAT to hold open for it (RFC 6887 MAP or PEER).
type PCPLease struct {
	Opcode     string `json:"opcode"` // map or peer
	Protocol   string `json:"protocol"`
	Subscriber string `json:"subscriber"` // inside address the mapping belongs to
	Table      string `json:"table,omitempty"`
	Internal   string `json:"internal"`         // inside address:port being exposed
	External   string `json:"external"`         // public address:port the world reaches it on
	Remote     string `json:"remote,omitempty"` // PEER only: the remote peer the client named
	Client     string `json:"client"`           // who sent the request (differs under third-party)
	Created    string `json:"created"`          // RFC 3339
	Remaining  int    `json:"remainingSecs"`    // lifetime left, seconds
}

// PCPLeaseList is GET /v1/state/nat/pcp.
type PCPLeaseList struct {
	Enabled bool       `json:"enabled"`
	Leases  []PCPLease `json:"leases"`
	Total   int        `json:"total"`
	Epoch   uint32     `json:"epoch"` // seconds since the server last lost its state
}

// PCPCounter is one named counter in the PCP statistics table.
type PCPCounter struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

// PCPStats is GET /v1/state/nat/pcp/statistics: requests by opcode, replies
// by result, silent drops by reason, and the lease lifecycle. Every request
// the server saw lands in exactly one of Responses or Drops, so the two
// tables together account for Requests.
type PCPStats struct {
	Enabled   bool         `json:"enabled"`
	Requests  uint64       `json:"requests"`
	Opcodes   []PCPCounter `json:"opcodes"`
	Responses []PCPCounter `json:"responses"`
	Drops     []PCPCounter `json:"drops"`
	Refusals  []PCPCounter `json:"refusals"` // refusals that also count under Responses, by cause
	Leases    []PCPCounter `json:"leases"`   // created, adopted, refreshed, deleted, expired, cleared
	Active    int          `json:"active"`
	Epoch     uint32       `json:"epoch"`
}

// PCPClearRequest is POST /v1/nat/pcp/clear. An empty Inside clears every
// lease.
type PCPClearRequest struct {
	Inside string `json:"inside,omitempty"`
}

// NATClearRequest is POST /v1/nat/clear-sessions. An empty Inside clears
// every session.
type NATClearRequest struct {
	Inside string `json:"inside,omitempty"`
}

// NATClearResult is the response to POST /v1/nat/clear-sessions.
type NATClearResult struct {
	Cleared int `json:"cleared"`
}

// NATRuleInfo is one NAT rule's per-rule counters (aggregated).
type NATRuleInfo struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"` // static | port-forward | masquerade
	Hits  uint64 `json:"hits"`
	Bytes uint64 `json:"bytes"`
}

// NATSession is one live PAT session — GET /v1/state/nat/sessions.
type NATSession struct {
	Proto    string `json:"proto"`    // tcp | udp
	Inside   string `json:"inside"`   // original inside addr:port
	Remote   string `json:"remote"`   // remote peer addr:port
	External string `json:"external"` // translated external addr:port
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
	AgeSec   int64  `json:"ageSec"`
	Rule     string `json:"rule"`
}

// ACLState is GET /v1/state/acl — filters (with per-term counters and the
// match summary) plus interface attachments.
type ACLState struct {
	Enabled     bool             `json:"enabled"`
	Denies      uint64           `json:"implicitDenies"` // packets hit by the implicit final deny
	Filters     []ACLFilterInfo  `json:"filters,omitempty"`
	Attachments []ACLAttachInfo  `json:"attachments,omitempty"`
	Policers    []ACLPolicerInfo `json:"policers,omitempty"`
	// Counters are the named counters of the `count <name>` action. A name
	// used by several terms is one counter.
	Counters []ACLCounterInfo `json:"counters,omitempty"`
	// Rejects is the number of packets answered by a `reject` action.
	Rejects uint64 `json:"rejects,omitempty"`
}

// ACLCounterInfo is one named counter (`count <name>` in a term).
type ACLCounterInfo struct {
	Name    string `json:"name"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ACLPolicerInfo is one named policer's conform/exceed packet totals.
type ACLPolicerInfo struct {
	Name    string `json:"name"`
	Conform uint64 `json:"conform"` // packets within rate (permitted)
	Exceed  uint64 `json:"exceed"`  // packets over rate (dropped)
}

// ACLFilterInfo is one filter with its terms.
type ACLFilterInfo struct {
	Name          string        `json:"name"`
	DefaultAction string        `json:"defaultAction,omitempty"`
	DefaultHits   uint64        `json:"defaultHits,omitempty"`
	Terms         []ACLTermInfo `json:"terms"`
}

// ACLTermInfo is one term: its match summary, action and counters.
type ACLTermInfo struct {
	Name   string `json:"name"`
	Match  string `json:"match"` // human-readable match criteria ("any" if none)
	Action string `json:"action"`
	Hits   uint64 `json:"hits"`
	Bytes  uint64 `json:"bytes"`
}

// ACLAttachInfo is one interface's attachments, in order.
type ACLAttachInfo struct {
	Interface string   `json:"interface"`
	Ingress   []string `json:"ingress,omitempty"`
	Egress    []string `json:"egress,omitempty"`
}

// Counters is GET /v1/state/counters.
type Counters struct {
	RxPackets uint64            `json:"rxPackets"`
	RxBytes   uint64            `json:"rxBytes"`
	TxPackets uint64            `json:"txPackets"`
	TxBytes   uint64            `json:"txBytes"`
	Panics    uint64            `json:"panics"`          // recovered worker panics; always 0 in health
	Drops     map[string]uint64 `json:"drops,omitempty"` // by reason, nonzero only
	// GSO is present once the software GSO segmenter has run: TSO/GSO
	// super-frames split into wire-sized packets because their egress (a
	// tunnel, bridge member, or offload-less port) cannot carry them whole.
	// The consumed originals also appear in Drops as the non-loss
	// "gso-segmented"; failures appear as "gso-bad-frame" / "no-buffer".
	Segmentation *GSOSegmentation `json:"gsoSegmentation,omitempty"`
	// TunnelGRO is present once either of the tunnel's aggregations has run:
	// merging decrypted inner TCP on the way out, splitting coalesced outer
	// ciphertext on the way in. SplitBadDesc is LOSS.
	TunnelGRO *TunnelGRO `json:"tunnelGro,omitempty"`
	// Bridge is present once any bridge-domain forwarding has happened. Its
	// clone failures in particular are loss that no drop reason accounts for:
	// a flooded frame that could not be copied to every member simply does not
	// reach some of them.
	Bridge *BridgeCounters `json:"bridge,omitempty"`
	// Icmp is present once the router has generated ICMP control messages of
	// its own: Time Exceeded (TTL expiry) or Frag Needed / Packet Too Big
	// (MTU). A climbing TimeExceeded with no traceroute running usually means
	// a forwarding loop; either one names the check that failed when packets
	// silently vanish and the sender sees nothing (the error may be dropped on
	// its way back, e.g. by a WireGuard peer's cryptokey routing).
	Icmp *IcmpGenerated `json:"icmpGenerated,omitempty"`
	// Resolver is present once ARP/ND has done anything. RequestsSent with no
	// matching RepliesLearned is the signature of a next-hop that cannot be
	// resolved (requests leave, nothing comes back).
	Resolver *ResolverCounters `json:"resolver,omitempty"`
	// HostStack is the embedded host stack's egress path (nil when the stack
	// has never sent anything).
	HostStack *HostStackCounters `json:"hostStack,omitempty"`
	// FragNoL4 counts non-first IPv4 fragments an L4 ACL or NAT term matched
	// L3-only (no ports present). A high rate can indicate fragment-based
	// ACL evasion.
	FragNoL4 uint64 `json:"fragNoL4,omitempty"`
	// TCPMSSClamped counts the forwarded TCP SYNs whose MSS option an
	// interface's tcp-mss lowered.
	TCPMSSClamped uint64 `json:"tcpMssClamped,omitempty"`
}

// IcmpGenerated counts ICMP error/control messages the router originated.
type IcmpGenerated struct {
	TimeExceeded uint64 `json:"timeExceeded,omitempty"` // ICMP/ICMPv6 Time Exceeded (rate-limited per worker)
	PacketTooBig uint64 `json:"packetTooBig,omitempty"` // ICMP Frag Needed / ICMPv6 Packet Too Big
}

// HostStackCounters summarises the embedded host stack's egress path -- the
// path locally originated traffic takes, BGP included. Drops are broken out by
// reason: "no-kernel-port" and "no-table" are configuration problems that will
// never clear on their own, while "arp-pending" resolves itself. A session
// stuck in ACTIVE with a climbing no-kernel-port count needs a different fix
// from one with a climbing arp-pending count.
type HostStackCounters struct {
	Enqueued    uint64 `json:"enqueued,omitempty"`
	Sent        uint64 `json:"sent,omitempty"`
	Injected    uint64 `json:"injected,omitempty"`
	SuperFrames uint64 `json:"superFrames,omitempty"`
	SendErrors  uint64 `json:"sendErrors,omitempty"`
	// QueueHighWater is the deepest the egress queue (2048 packets) has
	// been. InjectBatches counts the commands that carried packets into the
	// graph and InjectPackets the packets in them: their ratio is the mean
	// batch, 1 at a trickle and up to 64 under a burst.
	QueueHighWater uint64 `json:"queueHighWater,omitempty"`
	// GraphQueueHighWater is the deepest the queue of packets waiting for
	// the forwarding graph (4096) has been, and DropGraphQueueFull the
	// packets dropped because it was full.
	GraphQueueHighWater uint64 `json:"graphQueueHighWater,omitempty"`
	DropGraphQueueFull  uint64 `json:"dropGraphQueueFull,omitempty"`
	InjectBatches       uint64 `json:"injectBatches,omitempty"`
	InjectPackets       uint64 `json:"injectPackets,omitempty"`

	DropQueueFull uint64 `json:"dropQueueFull,omitempty"`
	// DropRefused counts packets for the graph that the dataplane had no
	// buffer for; its own drop counters give the reason.
	DropRefused     uint64 `json:"dropRefused,omitempty"`
	DropMalformed   uint64 `json:"dropMalformed,omitempty"`
	DropSuperFrame  uint64 `json:"dropSuperFrame,omitempty"`
	DropNoDataplane uint64 `json:"dropNoDataplane,omitempty"`
	DropNoRoute     uint64 `json:"dropNoRoute,omitempty"`
	DropArpPending  uint64 `json:"dropArpPending,omitempty"`
	DropLocal       uint64 `json:"dropLocal,omitempty"`
	DropNoTable     uint64 `json:"dropNoTable,omitempty"`
	// DropNoKernelPort counts packets whose egress port has no kernel netdev
	// (memif/vhost-user). Locally originated traffic cannot leave that way, so
	// any nonzero value is a config-shape problem, not a transient.
	DropNoKernelPort uint64 `json:"dropNoKernelPort,omitempty"`
}

// ResolverCounters summarises ARP and ND activity across all workers.
type ResolverCounters struct {
	ArpRequestsSent    uint64 `json:"arpRequestsSent,omitempty"`
	ArpRepliesSent     uint64 `json:"arpRepliesSent,omitempty"`
	ArpRepliesLearned  uint64 `json:"arpRepliesLearned,omitempty"`
	ArpRequestsLearned uint64 `json:"arpRequestsLearned,omitempty"`
	ArpGratuitous      uint64 `json:"arpGratuitous,omitempty"`
	ArpNotForUs        uint64 `json:"arpNotForUs,omitempty"`
	ArpMalformed       uint64 `json:"arpMalformed,omitempty"`
	// ArpLearnRefused and NdLearnRefused count wire learns the per-interface
	// learn cap turned away. Non-zero means some interface is at its ceiling:
	// either a host is spraying sender addresses, or the segment genuinely has
	// more neighbours than the cap allows. Until an interface hits the cap
	// these stay absent.
	ArpLearnRefused uint64 `json:"arpLearnRefused,omitempty"`
	// ArpPinOverruled and NdPinOverruled count dynamic updates refused because
	// a static or a kernel-imported entry already owns the address -- the
	// anti-spoofing pin doing its job, and the only signal that it had to.
	ArpPinOverruled uint64 `json:"arpPinOverruled,omitempty"`
	// ArpAddrConflict and NdAddrConflict count frames in which another
	// station used one of the router's own addresses as its sender (ARP), its
	// source (a neighbour solicitation) or its target (an advertisement),
	// from a MAC that is not the router's. Such a frame is never learned;
	// non-zero means a duplicate address on the segment, or a spoof.
	ArpAddrConflict   uint64 `json:"arpAddrConflict,omitempty"`
	NdSolicitsSent    uint64 `json:"ndSolicitsSent,omitempty"`
	NdAdvertsSent     uint64 `json:"ndAdvertsSent,omitempty"`
	NdAdvertsLearned  uint64 `json:"ndAdvertsLearned,omitempty"`
	NdSolicitsLearned uint64 `json:"ndSolicitsLearned,omitempty"`
	NdNotForUs        uint64 `json:"ndNotForUs,omitempty"`
	NdMalformed       uint64 `json:"ndMalformed,omitempty"`
	// NdAdvertsNoEntry counts neighbour advertisements discarded for a target
	// we hold no entry for (RFC 4861 §7.2.5).
	NdAdvertsNoEntry uint64 `json:"ndAdvertsNoEntry,omitempty"`
	NdLearnRefused   uint64 `json:"ndLearnRefused,omitempty"`
	NdPinOverruled   uint64 `json:"ndPinOverruled,omitempty"`
	NdAddrConflict   uint64 `json:"ndAddrConflict,omitempty"`
}

// BridgeCounters summarises L2 bridge-domain activity across all workers.
type BridgeCounters struct {
	KnownUnicast uint64 `json:"knownUnicast"`        // forwarded by MAC-table hit
	Flooded      uint64 `json:"flooded"`             // unknown unicast / broadcast / multicast
	FloodCopies  uint64 `json:"floodCopies"`         // clones produced by flooding
	Hairpin      uint64 `json:"hairpin,omitempty"`   // dst learned on the ingress interface: filtered
	NoMembers    uint64 `json:"noMembers,omitempty"` // flood with no other members
	LearnFull    uint64 `json:"learnFull,omitempty"` // learns refused at max table load
	OwnFull      uint64 `json:"ownFull,omitempty"`   // a gateway or virtual router MAC that found no room in the MAC table
	CloneFail    uint64 `json:"cloneFail,omitempty"` // flood clone dropped: pool empty, or a chain
	Aged         uint64 `json:"aged,omitempty"`      // entries removed by the bridge tick
	BviPunt      uint64 `json:"bviPunt,omitempty"`   // frames redirected L2->L3 for a BVI
	BviInject    uint64 `json:"bviInject,omitempty"` // frames a BVI sourced back into the domain
}

// GSOSegmentation is the software-segmentation activity summary (distinct
// from the per-interface GSOStats above, which counts vhost passthrough).
type GSOSegmentation struct {
	FramesSegmented uint64 `json:"framesSegmented"`        // super-frames split
	SegmentsOut     uint64 `json:"segmentsOut"`            // packets produced
	DropNoBuffer    uint64 `json:"dropNoBuffer,omitempty"` // splits aborted: pool exhausted
	DropBadFrame    uint64 `json:"dropBadFrame,omitempty"` // splits refused: invalid descriptor
}

// TunnelGRO is the tunnel's aggregation activity: inner TCP merged on egress,
// coalesced outer ciphertext split on ingress (docs/RESULTS rounds 32-34).
type TunnelGRO struct {
	MergedSegs   uint64 `json:"mergedSegs,omitempty"`   // inner segments that rode a train
	Trains       uint64 `json:"trains,omitempty"`       // trains built (one graph traversal each)
	SplitDgrams  uint64 `json:"splitDgrams,omitempty"`  // datagrams recovered from coalesced ciphertext
	SplitTrains  uint64 `json:"splitTrains,omitempty"`  // coalesced super-datagrams split
	SplitBadDesc uint64 `json:"splitBadDesc,omitempty"` // dropped: descriptor unusable (LOSS)
}

// TailscaleState is the operational state of one `driver tailscale` interface: a
// tailnet node whose WireGuard is terminated in the dataplane
// (docs/DESIGN-TAILSCALE.md). Addresses are LEARNED from the tailnet, not
// configured.
type TailscaleState struct {
	Interface string   `json:"interface"`
	Hostname  string   `json:"hostname,omitempty"`  // node name in the tailnet
	Self      string   `json:"self,omitempty"`      // name control reports for us
	Addresses []string `json:"addresses,omitempty"` // assigned by the tailnet
	Online    bool     `json:"online"`
	// AdvertiseRoutes are the subnet-router prefixes this node offers;
	// AdvertiseExitNode means it also offers itself as an exit node
	// (Tailscale's --advertise-exit-node).
	AdvertiseRoutes   []string        `json:"advertiseRoutes,omitempty"`
	AdvertiseExitNode bool            `json:"advertiseExitNode,omitempty"`
	Ephemeral         bool            `json:"ephemeral,omitempty"`
	StateDir          string          `json:"stateDir,omitempty"`
	Peers             []TailscalePeer `json:"peers,omitempty"`
	LastError         string          `json:"lastError,omitempty"`
	RxPackets         uint64          `json:"rxPackets"` // tailnet -> our graph
	RxBytes           uint64          `json:"rxBytes"`
	TxPackets         uint64          `json:"txPackets"` // our graph -> tailnet
	TxBytes           uint64          `json:"txBytes"`
	// TxDrops: outbound (graph -> wireguard) queue overflowed (tunnel
	// congested). TxUndeliverable: a packet did not fit wireguard's read
	// buffer (MTU mismatch). Different fixes, so never summed.
	TxDrops         uint64 `json:"txDrops"`
	TxUndeliverable uint64 `json:"txUndeliverable,omitempty"`
	RxDrops         uint64 `json:"rxDrops"` // inbound queue full: the worker fell behind
	// Transport is where the OUTER (encrypted) traffic is carried:
	// "kernel" (a kernel UDP socket) or "dataplane" (this forwarding plane).
	Transport    string `json:"transport,omitempty"`
	OuterRx      uint64 `json:"outerRx,omitempty"`
	OuterRxDrops uint64 `json:"outerRxDrops,omitempty"`
	OuterTx      uint64 `json:"outerTx,omitempty"`
	OuterTxErrs  uint64 `json:"outerTxErrs,omitempty"`
	// Datagrams refused by the transport before the dataplane was asked, and
	// packets that left by a path the transport cannot see. Together these
	// account for every packet that is encrypted but never reaches OuterTx.
	OuterTxRefClosed uint64 `json:"outerTxRefClosed,omitempty"`
	OuterTxRefGeneve uint64 `json:"outerTxRefGeneve,omitempty"` // peer-relay Geneve, unsupported here
	OuterTxRefFamily uint64 `json:"outerTxRefFamily,omitempty"`
	// OuterRxShards is how many receive queues (and wireguard receive
	// goroutines) drain the outer transport. 1 is a single reader.
	OuterRxShards int `json:"outerRxShards,omitempty"`
	// Inline-decrypt experiment counters (TERAPLANE_WG_FASTPATH).
	FastPathDecrypted uint64 `json:"fastPathDecrypted,omitempty"`
	FastPathPunted    uint64 `json:"fastPathPunted,omitempty"`
	FastPathFailed    uint64 `json:"fastPathFailed,omitempty"`    // AEAD rejects: forged or corrupted ciphertext
	FastPathReplayed  uint64 `json:"fastPathReplayed,omitempty"`  // replay-window rejects: duplicated or reordered delivery
	FastPathUnallowed uint64 `json:"fastPathUnallowed,omitempty"` // dropped by cryptokey routing: inner source not permitted for that peer
	// Inline-ENCRYPT experiment (TERAPLANE_WG_TX_FASTPATH), the send-side twin.
	TxFastPathEncrypted      uint64 `json:"txFastPathEncrypted,omitempty"`
	TxFastPathPunted         uint64 `json:"txFastPathPunted,omitempty"`
	TxFastPathNoRoute        uint64 `json:"txFastPathNoRoute,omitempty"`        // no peer owns the destination
	TxFastPathNoSession      uint64 `json:"txFastPathNoSession,omitempty"`      // no keypair may send yet (rekey pending)
	TxFastPathNonceExhausted uint64 `json:"txFastPathNonceExhausted,omitempty"` // session must rekey before it can send again
	TxFastPathSendErr        uint64 `json:"txFastPathSendErr,omitempty"`        // SendBuffers failed (usually no endpoint yet)
	TxFastPathNoDevice       uint64 `json:"txFastPathNoDevice,omitempty"`       // no wireguard device published yet (no handshake has completed)
	TxQueued                 int    `json:"txQueued"`
	RxQueued                 int    `json:"rxQueued"`
}

// TailscalePeer is one tailnet peer seen from a tailscale interface.
type TailscalePeer struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
	Routes    []string `json:"routes,omitempty"` // subnets the peer advertises
	Online    bool     `json:"online"`
	// ExitNodeOption: the peer offers itself as an exit node.
	ExitNodeOption bool `json:"exitNodeOption,omitempty"`
}

// TailscaleStateList is the response of GET /v1/state/tailscale.
type TailscaleStateList struct {
	Interfaces []TailscaleState `json:"interfaces,omitempty"`
}

// WireguardPeer is one statically configured peer of a wireguard interface,
// as `show wireguard` and GET /v1/state/wireguard report it. Peers are
// identified by public key (the identifier `wg show` prints); key material
// never appears here.
type WireguardPeer struct {
	// Name is the peer's config name (peer <name> { ... }); empty for a peer
	// still draining on the device after removal from config.
	Name string `json:"name"`
	// PublicKey is the peer's public key, base64.
	PublicKey string `json:"publicKey"`
	// Endpoint is the peer's ip:port as the device holds it: the CONFIGURED
	// one. This wireguard-go has no classic endpoint roaming, so no address is
	// ever learned from a packet; a peer that moves is still sent to here.
	Endpoint string `json:"endpoint,omitempty"`
	// LastHandshake is the RFC 3339 time of the last completed handshake;
	// empty = never (the peer is unreachable, or a key is wrong).
	LastHandshake string `json:"lastHandshake,omitempty"`
	// RxBytes/TxBytes are decrypted-payload byte counts for this peer.
	RxBytes uint64 `json:"rxBytes"`
	TxBytes uint64 `json:"txBytes"`
	// AllowedIPs is the peer's cryptokey routing: inner sources accepted from
	// it, inner destinations encrypted to it.
	AllowedIPs []string `json:"allowedIps,omitempty"`
	// PersistentKeepalive is the keepalive interval in seconds; 0 = off.
	PersistentKeepalive int `json:"persistentKeepalive,omitempty"`
}

// WireguardState is the operational state of one `driver wireguard`
// interface: a static WireGuard endpoint terminated in the dataplane.
type WireguardState struct {
	Interface string `json:"interface"`
	// PublicKey is THIS node's public key (derived from its private key):
	// what a far side configures as its peer.
	PublicKey      string          `json:"publicKey,omitempty"`
	ListenPort     uint16          `json:"listenPort,omitempty"`
	ListenAddress  string          `json:"listenAddress,omitempty"`
	ListenAddress6 string          `json:"listenAddress6,omitempty"`
	Peers          []WireguardPeer `json:"peers,omitempty"`
	// LastError says why a configured interface is not running (bad key file
	// permissions, port claimed); empty when healthy.
	LastError string `json:"lastError,omitempty"`
	// Inner-seam counters: decrypted packets entering the graph (Rx) and
	// routed packets handed to wireguard for encryption (Tx).
	RxPackets       uint64 `json:"rxPackets"`
	RxBytes         uint64 `json:"rxBytes"`
	TxPackets       uint64 `json:"txPackets"`
	TxBytes         uint64 `json:"txBytes"`
	TxDrops         uint64 `json:"txDrops"`
	TxUndeliverable uint64 `json:"txUndeliverable"`
	RxDrops         uint64 `json:"rxDrops"`
	TxQueued        int    `json:"txQueued"`
	RxQueued        int    `json:"rxQueued"`
	// Outer-transport counters: the encrypted UDP carried by the dataplane.
	OuterRx       uint64 `json:"outerRx,omitempty"`
	OuterRxDrops  uint64 `json:"outerRxDrops,omitempty"`
	OuterTx       uint64 `json:"outerTx,omitempty"`
	OuterTxErrs   uint64 `json:"outerTxErrs,omitempty"`
	OuterRxShards int    `json:"outerRxShards,omitempty"`
	// OuterRxEvicted counts datagrams dropped from a full receive queue to
	// admit a handshake (TERAPLANE_WG_ADMIT=0 disables that behaviour).
	OuterRxEvicted uint64 `json:"outerRxEvicted,omitempty"`
	// Inline-crypto fast paths (default on). Decrypted/Encrypted staying flat
	// while Punted climbs means the fast path is not engaging — the failure
	// mode worth alerting on; the per-reason counters say why.
	FastPathDecrypted        uint64 `json:"fastPathDecrypted,omitempty"`
	FastPathPunted           uint64 `json:"fastPathPunted,omitempty"`
	FastPathFailed           uint64 `json:"fastPathFailed,omitempty"`
	FastPathReplayed         uint64 `json:"fastPathReplayed,omitempty"`
	FastPathUnallowed        uint64 `json:"fastPathUnallowed,omitempty"`
	TxFastPathEncrypted      uint64 `json:"txFastPathEncrypted,omitempty"`
	TxFastPathPunted         uint64 `json:"txFastPathPunted,omitempty"`
	TxFastPathNoRoute        uint64 `json:"txFastPathNoRoute,omitempty"`
	TxFastPathNoSession      uint64 `json:"txFastPathNoSession,omitempty"`
	TxFastPathNonceExhausted uint64 `json:"txFastPathNonceExhausted,omitempty"`
	TxFastPathSendErr        uint64 `json:"txFastPathSendErr,omitempty"`
	TxFastPathNoDevice       uint64 `json:"txFastPathNoDevice,omitempty"`
}

// WireguardStateList is the response of GET /v1/state/wireguard.
type WireguardStateList struct {
	Interfaces []WireguardState `json:"interfaces,omitempty"`
}

// NATLogging is the state of the CGNAT attribution log: the event buffer, the
// port-block allocator that feeds it, and the collectors it is exported to.
//
// The question this answers is "is my attribution log actually working" — which
// is not the same as "is it configured". A collector with zero sent records and
// a rising drop count looks identical to a healthy one in a config dump.
type NATLogging struct {
	Enabled bool `json:"enabled"`

	// Buffer is the bounded queue between the dataplane and the exporter.
	// Dropped is the number that never reached a collector, and is the field to
	// alert on: it is the only way this feature can lie.
	Capacity int    `json:"capacity"`
	Pending  int    `json:"pending"`
	Emitted  uint64 `json:"emitted"`
	Dropped  uint64 `json:"dropped"`
	// DroppedRecords is the half of Dropped that is a real hole in attribution.
	// DroppedRefusals is the other half: bounded by the half-shard reservation
	// and provokable by anyone who can cause refusals, so alerting on the total
	// lets that traffic bury the signal.
	DroppedRecords  uint64 `json:"droppedRecords"`
	DroppedRefusals uint64 `json:"droppedRefusals"`

	// Blocks describes the port-block allocator. Without it the block event
	// stream is empty, so an operator seeing no records looks here first.
	BlocksEnabled bool   `json:"blocksEnabled"`
	BlockSize     int    `json:"blockSize,omitempty"`
	MaxBlocks     int    `json:"maxBlocks,omitempty"`
	BlockIdleSecs int    `json:"blockIdleSecs,omitempty"`
	BlocksLive    int64  `json:"blocksLive"`
	BlocksFreed   uint64 `json:"blocksFreed"`
	// GridUsed and GridCap total the 64-port block grid across every
	// block-managed external address, and GridFull counts allocations refused
	// because an address had ports free but no grid room.
	//
	// Reported here because this is the page an operator opens after turning
	// port blocks on, and grid occupancy — not port occupancy — is what decides
	// how many subscribers the pool can still seat.
	GridUsed int    `json:"gridUsed,omitempty"`
	GridCap  int    `json:"gridCap,omitempty"`
	GridFull uint64 `json:"gridFull,omitempty"`

	InterimInterval   int `json:"interimInterval,omitempty"`
	ObservationDomain int `json:"observationDomain,omitempty"`
	// RateLimited counts records a per-class limit suppressed. Non-zero means
	// the stream is being thinned; the limit is doing its job, but the number
	// is what tells you how much was behind it.
	RateLimited uint64 `json:"rateLimited"`

	Collectors []NATLogCollector `json:"collectors,omitempty"`
}

// NATLogCollector is one export destination and how it is faring.
type NATLogCollector struct {
	Address string   `json:"address"`
	Port    int      `json:"port"`
	Format  string   `json:"format"`
	Events  []string `json:"events"`
	Sent    uint64   `json:"sent"`
	Failed  uint64   `json:"failed"`
	LastErr string   `json:"lastError,omitempty"`
	// Transport is how the last datagram left: "kernel" (a UDP socket on
	// the host's routing) or "dataplane via <interface>" (injected into the
	// forwarding graph, for a collector behind a port the kernel has no
	// netdev for, such as dpdk on vfio). Empty until one has been sent.
	Transport string `json:"transport,omitempty"`
}

// NATLogTestResult is the outcome of `teractl test nat logging`: a synthetic
// attribution record pushed through the real pipeline.
type NATLogTestResult struct {
	Injected bool   `json:"injected"`
	Note     string `json:"note,omitempty"`
}

// NATConsistency is GET /v1/state/nat/consistency -- the CGNAT store's
// invariant walk: over the session index, the expiry wheel and the free list of the sessions,
// and how the counts of mappings, subscribers and protocols agree with them. The indexes of
// the mappings and of the subscribers are not looked at. Checked is false when NAT is not configured, so a caller can
// tell "nothing is wrong" apart from "nothing was checked". CountsSkipped says
// that the store was too busy to compare the counts; the rest was checked. A script that
// wants a full check has to look at it, not only at Count. CountsOpen is set as well if
// what kept the store busy did not move during the check.
type NATConsistency struct {
	Checked       bool           `json:"checked"`
	CountsSkipped bool           `json:"countsSkipped,omitempty"`
	CountsOpen    bool           `json:"countsOpen,omitempty"`
	Violations    []NATViolation `json:"violations"`
	Count         int            `json:"count"`
}

// NATNotChecked is the Check of a NATViolation that is not damage: a part of the session
// index was left out, because to check it would have stopped forwarding for too long. It is
// in Count, for the store has not been found clean.
const NATNotChecked = "index-not-checked"

// NATViolation is one broken invariant, named so it can be acted on.
type NATViolation struct {
	Check  string `json:"check"`
	Index  uint32 `json:"index,omitempty"`
	Detail string `json:"detail"`
}

// FlowState is GET /v1/state/flows — the generic flow table's summary
// (docs/DESIGN-DPI.md §7). Enabled=false means `system flows` is absent or
// off and the datapath is not tracking.
type FlowState struct {
	Enabled bool `json:"enabled"`

	Active   int `json:"active"`
	Capacity int `json:"capacity"`
	TCP      int `json:"tcp"`
	UDP      int `json:"udp"`
	ICMP     int `json:"icmp"`
	Other    int `json:"other"`

	Created uint64 `json:"created"`
	Expired uint64 `json:"expired"`
	Cleared uint64 `json:"cleared"`
	// TableFull counts creates refused because the table was at capacity, and
	// IndexFull those refused by a full index shard. Both mean flows went
	// untracked, which for a stateful policy means packets fell through to the
	// default action — so they are alert-worthy, not curiosities.
	TableFull uint64 `json:"tableFull"`
	IndexFull uint64 `json:"indexFull"`
	// Full is the sampler's present-tense reading of TableFull: a create was
	// refused within the last second. The counter says it ever happened; this
	// says it is happening, and it is what a health indicator should follow.
	Full bool `json:"full,omitempty"`

	IndexUsed    int `json:"indexUsed"`
	IndexEntries int `json:"indexEntries"`
	// Per-family live counts. Both families share one table implementation and
	// one set of commands, so these exist to answer the one question the
	// combined number cannot: "is IPv6 actually being tracked?"
	V4Active int `json:"v4Active"`
	V6Active int `json:"v6Active"`

	// Export reports the IPFIX flow exporter, when one is configured.
	Export FlowExport `json:"export"`

	Flows    []Flow `json:"flows,omitempty"`
	Matched  int    `json:"matched"`  // flows matching the filter
	Returned int    `json:"returned"` // flows in this response
	Limit    int    `json:"limit,omitempty"`
}

// FlowExport is the IPFIX flow exporter's health.
type FlowExport struct {
	Enabled       bool                  `json:"enabled"`
	Collectors    []FlowExportCollector `json:"collectors,omitempty"`
	ActiveTimeout int                   `json:"activeTimeout,omitempty"` // seconds between interim records of a live flow
	Records       uint64                `json:"records"`                 // flow records the datapath buffered for export
	Interim       uint64                `json:"interim"`                 // of which interim (active-timeout) records
	Exported      uint64                `json:"exported"`                // unidirectional records written to the collectors
	Dropped       uint64                `json:"dropped"`                 // records lost to a full buffer — an attribution hole
	Buffered      int                   `json:"buffered"`                // records waiting for the next drain
	Messages      uint64                `json:"messages"`                // datagrams sent, all collectors
	SendFails     uint64                `json:"sendFails"`               // datagrams a collector did not take, all collectors
	LastError     string                `json:"lastError,omitempty"`
}

// FlowExportCollector is one collector's share of FlowExport.
type FlowExportCollector struct {
	Address   string `json:"address"` // host:port
	Format    string `json:"format"`  // ipfix | netflow-v9
	Messages  uint64 `json:"messages"`
	SendFails uint64 `json:"sendFails"`
	Templates uint64 `json:"templates"` // template messages sent
	LastError string `json:"lastError,omitempty"`
	// Transport is "kernel" or "dataplane via <interface>", as for
	// NATLogCollector.
	Transport string `json:"transport,omitempty"`
	// Failing is the sampler's judgement, the one the export-collector event
	// follows: a send failed and fewer than two have succeeded since. SendFails
	// and LastError are history; this is now.
	Failing bool `json:"failing,omitempty"`
}

// FlowExportTestResult is the outcome of `teractl test flows export`: a
// synthetic flow record pushed through the real pipeline.
type FlowExportTestResult struct {
	Injected bool   `json:"injected"`
	Note     string `json:"note,omitempty"`
}

// Flow is one tracked conversation, in the initiator's orientation.
type Flow struct {
	Proto  string `json:"proto"`
	Source string `json:"source"`          // addr:port as the initiator sent it
	Dest   string `json:"dest"`            // addr:port
	Table  string `json:"table,omitempty"` // VRF, when not the default
	State  string `json:"state"`           // how far the transport has come: new | syn-sent | established | closing | closed
	// Admission is what the filters make of the conversation: observed (no
	// packet of it has passed them, its packets are new or invalid), admitted
	// (its packets are established), or pickup (a TCP connection admitted in
	// its middle: established, but a SYN is new). Empty from a daemon that
	// does not say.
	Admission string `json:"admission,omitempty"`
	Packets   uint32 `json:"packets"`
	Bytes     uint64 `json:"bytes"`
	AgeSec    uint32 `json:"ageSec"`
	IdleSec   uint32 `json:"idleSec"`
	SeenReply bool   `json:"seenReply"`
	// Application classification, empty when classification is off.
	Application string `json:"application,omitempty"` // the named app, or ""
	Protocol    string `json:"protocol,omitempty"`    // the carrying protocol (TLS, HTTP)
	AppState    string `json:"appState,omitempty"`    // classifying | classified | unknown
	// Path is the forwarding decision this flow is holding
	// (docs/DESIGN-IBF.md): a member name, "fib" for normal routing, "drop",
	// or empty when no policy applied to it. It answers "why did this flow go
	// there" without correlating anything.
	Path string `json:"path,omitempty"`
}

// DPIState is GET /v1/state/dpi — application classification's health
// (docs/DESIGN-DPI.md §7).
type DPIState struct {
	Enabled bool   `json:"enabled"`
	Engine  string `json:"engine,omitempty"`  // "nDPI"
	Version string `json:"version,omitempty"` // the linked engine's release
	// Applications is how many the engine can name; a config term naming
	// something outside this set fails at commit.
	Applications int `json:"applications"`

	InFlight int `json:"inFlight"` // flows being classified right now
	Capacity int `json:"capacity"` // concurrent classifications the box allows

	Classified   uint64 `json:"classified"`   // finished with an application
	UnknownFinal uint64 `json:"unknownFinal"` // finished without one
	GaveUp       uint64 `json:"gaveUp"`       // budget or deadline forced the answer
	// Orphaned counts flows that vanished mid-classification (expiry, clear).
	// Nonzero is normal under churn; it is here because it is the counter that
	// would grow without bound if classifier state ever leaked.
	Orphaned uint64 `json:"orphaned"`
	// AtCapacity counts flows that went unclassified because the box was at
	// its concurrent-classification limit — the number to alert on.
	AtCapacity uint64 `json:"atCapacity"`

	PacketsFed uint64 `json:"packetsFed"`
	BytesFed   uint64 `json:"bytesFed"`

	// The pre-identification window, measured (docs/DESIGN-DPI.md §5.2).
	// ProvisionalPackets/Bytes is traffic permitted only because
	// classification was still pending where a deny would otherwise have
	// applied. AppDeniedFlows counts flows an application term denied once
	// identified, and LeakedPackets/Bytes is what those flows carried BEFORE
	// identification — the leak a deny rule cannot avoid, reported rather
	// than hidden.
	ProvisionalPackets uint64 `json:"provisionalPackets"`
	ProvisionalBytes   uint64 `json:"provisionalBytes"`
	AppDeniedFlows     uint64 `json:"appDeniedFlows"`
	LeakedPackets      uint64 `json:"leakedPackets"`
	LeakedBytes        uint64 `json:"leakedBytes"`

	PacketBudget    int `json:"packetBudget"`
	ClassifyTimeout int `json:"classifyTimeout"`
}

// AppState is GET /v1/state/applications — what is flowing, by application.
type AppState struct {
	Enabled bool  `json:"enabled"`
	Apps    []App `json:"applications,omitempty"`
	// Classifying and Unknown are reported separately from named applications:
	// "not yet known" and "never knowable" are different operational facts and
	// folding either into a total hides the one that matters.
	Classifying App `json:"classifying"`
	Unknown     App `json:"unknown"`
	// Known is the set of application names this build's classifier can
	// report, returned only when asked for. It is what an `application` term
	// may name, so an operator writing policy can check a name instead of
	// discovering at commit that it does not exist.
	Known []string `json:"known,omitempty"`
}

// App is one application's live traffic.
type App struct {
	Name    string `json:"name,omitempty"`
	Flows   int    `json:"flows"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// FlowClearResult is POST /v1/flows/clear.
type FlowClearResult struct {
	Cleared int `json:"cleared"`
}

// GeoIPState is the geo-IP feature's health, for `show geoip` and metrics.
type GeoIPState struct {
	Enabled bool `json:"enabled"`
	// Sources describes each loaded database file.
	Sources []GeoIPSource `json:"sources,omitempty"`
	// Country/ASN network counts and value counts of the compiled table.
	Countries    int `json:"countries"`
	ASNs         int `json:"asns"`
	NetsCountry4 int `json:"netsCountry4"`
	NetsCountry6 int `json:"netsCountry6"`
	NetsASN4     int `json:"netsAsn4"`
	NetsASN6     int `json:"netsAsn6"`
	// LoadedUnix is when the table was compiled; AgeSeconds is derived for
	// convenience, since "is my geo data stale" is the first operational
	// question.
	LoadedUnix int64 `json:"loadedUnix,omitempty"`
	AgeSeconds int64 `json:"ageSeconds,omitempty"`
	// Lookups counts packets that resolved a geo field; NoDB counts geo terms
	// evaluated with no table loaded (a term matching nothing, silently, is
	// exactly what this makes visible).
	Lookups uint64 `json:"lookups"`
	NoDB    uint64 `json:"noDatabase"`
}

// GeoIPSource is one loaded database file.
type GeoIPSource struct {
	Path        string `json:"path"`
	Type        string `json:"type"`        // the file's own database_type
	Kind        string `json:"kind"`        // country | asn | country+asn
	BuildUnix   int64  `json:"buildUnix"`   // when the vendor built the file
	Attribution string `json:"attribution"` // the licence's required credit line
}

// GeoIPLookup is the answer to `show geoip <ip>`: what the router thinks one
// address is.
type GeoIPLookup struct {
	Address string `json:"address"`
	Found   bool   `json:"found"`
	Country string `json:"country,omitempty"` // ISO 3166-1 alpha-2
	ASN     uint32 `json:"asn,omitempty"`
}

// GeoIPDownloadResult is the outcome of `teractl request geoip download`.
type GeoIPDownloadResult struct {
	Provider string `json:"provider"`
	URL      string `json:"url"`
	Path     string `json:"path,omitempty"` // where the file landed
	Bytes    int64  `json:"bytes,omitempty"`
	Reloaded bool   `json:"reloaded"` // the running table was swapped
	DryRun   bool   `json:"dryRun,omitempty"`
	Note     string `json:"note,omitempty"`
}

// GeoIPDownloadRequest is `teractl request geoip download`'s parameters.
type GeoIPDownloadRequest struct {
	Provider string `json:"provider,omitempty"` // dbip (default) | ipinfo
	ASN      bool   `json:"asn,omitempty"`      // fetch the ASN database, not country
	Token    string `json:"token,omitempty"`    // IPinfo's credential; DB-IP needs none
	Dest     string `json:"dest,omitempty"`     // where the file lands; empty = default
	DryRun   bool   `json:"dryRun,omitempty"`   // print the URL, fetch nothing
}

// TrafficState is the answer to `show traffic`: live flows aggregated by a geo
// dimension (country or AS number), optionally filtered to one application.
type TrafficState struct {
	// Enabled is false when no geo database is loaded; the buckets are empty
	// and the CLI says so rather than printing an all-unknown table.
	Enabled bool `json:"enabled"`
	// Dimension is what the rows are grouped by: "country" or "asn", and which
	// end: "src" or "dst".
	Dimension string `json:"dimension"`
	Direction string `json:"direction"`
	// App is the application filter in effect, empty when none.
	App     string          `json:"app,omitempty"`
	Buckets []TrafficBucket `json:"buckets"`
}

// TrafficBucket is one dimension value's traffic. Country is a two-letter code
// ("--" for un-geolocated) for a country dimension; ASN is the AS number for an
// asn dimension.
type TrafficBucket struct {
	Country string `json:"country,omitempty"`
	ASN     uint32 `json:"asn,omitempty"`
	Flows   int    `json:"flows"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// VRRPState is GET /v1/state/vrrp: every virtual router this router takes
// part in (RFC 9568), and the VRRP packets it received and did not use.
type VRRPState struct {
	Routers  []VRRPInfo    `json:"routers"`
	Discards []VRRPDiscard `json:"discards,omitempty"`
	// RxDropped counts advertisements lost inside this router before the
	// protocol saw them: more arrived than it reads at a time.
	RxDropped uint64 `json:"rxDropped,omitempty"`
	// RxOtherDropped is the same for advertisements of virtual routers not
	// configured on the interface they arrived on (other routers' groups).
	// They are read only to be counted, and never at the cost of this
	// router's own.
	RxOtherDropped uint64 `json:"rxOtherDropped,omitempty"`
	// NotRunning are the configured virtual routers that do not run.
	NotRunning []VRRPNotRunning `json:"notRunning,omitempty"`
}

// VRRPNotRunning is a configured virtual router that does not run, and why.
type VRRPNotRunning struct {
	Interface string `json:"interface"`
	VRID      uint8  `json:"vrid"`
	Family    string `json:"family"`
	Reason    string `json:"reason"`
}

// VRRPInfo is one virtual router: a VRID on an interface, for one address
// family. A group with IPv4 and IPv6 addresses is two virtual routers.
type VRRPInfo struct {
	Interface string `json:"interface"` // eth0, or eth0.100 for a VLAN
	VRID      uint8  `json:"vrid"`
	Family    string `json:"family"`  // ipv4 | ipv6
	Version   uint8  `json:"version"` // 3, or 2
	State     string `json:"state"`   // init | backup | active
	// StateSeconds is how long it has been in that state.
	StateSeconds float64  `json:"stateSeconds"`
	Addresses    []string `json:"addresses"` // the virtual addresses
	// Follows is the virtual router this one takes its state from ("eth0
	// vrrp 10"): it is Active exactly while that one is, and sends no
	// advertisements of its own. Empty for a router that runs the protocol.
	Follows string `json:"follows,omitempty"`
	// Subnets are the subnets its addresses bring to the interface while it
	// is Active (`address 192.168.0.1/24` in a following group).
	Subnets    []string `json:"subnets,omitempty"`
	VirtualMAC string   `json:"virtualMac"`
	Source     string   `json:"source"` // where this router's advertisements come from
	// Priority is what this router advertises. ConfiguredPriority is what
	// the configuration gives it: higher than Priority while a tracked
	// interface with a decrement is down.
	Priority           uint8 `json:"priority"`
	ConfiguredPriority uint8 `json:"configuredPriority"`
	// Owner: the virtual addresses are the interface's own, so the priority
	// is 255 and this router is Active whenever it is up.
	Owner   bool `json:"owner,omitempty"`
	Preempt bool `json:"preempt"`
	Accept  bool `json:"accept"`
	// LinkUp is the interface under the virtual router. Down holds it in init.
	LinkUp bool `json:"linkUp"`
	// Tracks are the other interfaces whose link it follows (`track`).
	// HeldBy is the one that is down and holds it in init, if any.
	Tracks []VRRPTrackInfo `json:"tracks,omitempty"`
	HeldBy string          `json:"heldBy,omitempty"`
	// AdvertiseInterval is the configured interval, in seconds.
	AdvertiseInterval float64 `json:"advertiseInterval"`
	// Active is the Active Router: this one when State is active, the last
	// one heard when backup. Absent until a Backup has heard one.
	Active *VRRPActive `json:"active,omitempty"`
	// ActiveDownInterval is how long a Backup waits without an advertisement
	// before it takes over, in seconds.
	ActiveDownInterval float64 `json:"activeDownInterval"`
	// Checksum is the form of the checksum in this router's IPv4 version 3
	// advertisements: "rfc" (RFC 9568: the message alone) or "pseudo-header"
	// (what several implementations send). Empty for IPv6 and for version 2,
	// which have one form each. ChecksumConfigured: the form is the
	// configuration's (`checksum`); otherwise it is the one the peers showed
	// they need.
	Checksum           string       `json:"checksum,omitempty"`
	ChecksumConfigured bool         `json:"checksumConfigured,omitempty"`
	Counters           VRRPCounters `json:"counters"`
}

// VRRPTrackInfo is an interface a virtual router tracks.
type VRRPTrackInfo struct {
	Interface string `json:"interface"`
	// Decrement is what the priority drops by while the interface is down.
	// Absent: the router leaves the virtual router for as long.
	Decrement uint8 `json:"decrement,omitempty"`
	LinkUp    bool  `json:"linkUp"`
}

// VRRPActive describes the Active Router of a virtual router.
type VRRPActive struct {
	Address           string  `json:"address"`
	Local             bool    `json:"local,omitempty"` // it is this router
	Priority          uint8   `json:"priority"`
	AdvertiseInterval float64 `json:"advertiseInterval"` // seconds
}

// VRRPCounters counts what one virtual router saw and did.
type VRRPCounters struct {
	AdvertsRx        uint64 `json:"advertsRx"`
	AdvertsTx        uint64 `json:"advertsTx"`
	BecameActive     uint64 `json:"becameActive"`
	PriorityZeroRx   uint64 `json:"priorityZeroRx"` // the Active Router said it was stopping
	PriorityZeroTx   uint64 `json:"priorityZeroTx"`
	VersionMismatch  uint64 `json:"versionMismatch,omitempty"`  // dropped: the other VRRP version
	IntervalMismatch uint64 `json:"intervalMismatch,omitempty"` // another interval (version 2: dropped)
	AddressMismatch  uint64 `json:"addressMismatch,omitempty"`  // another address list (counted, still used)
	OwnerDiscards    uint64 `json:"ownerDiscards,omitempty"`    // dropped: this router owns the addresses
	OwnSource        uint64 `json:"ownSource,omitempty"`        // dropped: sent from this router's own address
}

// VRRPDiscard counts received VRRP packets that reached no virtual router:
// a bad checksum or TTL, or a VRID that is not configured on the interface.
type VRRPDiscard struct {
	Interface string `json:"interface"`
	Reason    string `json:"reason"`
	Packets   uint64 `json:"packets"`
}

// DHCPState is GET /v1/state/dhcp: every DHCP client and the lease it holds.
type DHCPState struct {
	Leases []DHCPInfo `json:"leases"`
}

// DHCPInfo is one DHCP client. Address, Router and Server are empty and the
// times 0 while it holds no lease.
type DHCPInfo struct {
	Interface string `json:"interface"` // eth0, or eth0.100 for a VLAN
	State     string `json:"state"`
	Address   string `json:"address,omitempty"` // with the prefix length, 192.0.2.7/24
	Router    string `json:"router,omitempty"`
	Server    string `json:"server,omitempty"`
	// LeaseSeconds is the length of the lease: 4294967295 is infinite.
	LeaseSeconds uint32 `json:"leaseSeconds"`
	// ExpiresIn is the seconds until the lease runs out, never below 0, and
	// -1 for an infinite lease.
	ExpiresIn int64 `json:"expiresIn"`
	// Unused says why a lease is held but not used: it collides with an
	// address or network the router already has in the interface's table.
	// Empty when the lease is used, or there is none.
	Unused string `json:"unused,omitempty"`
}

// BFDState is GET /v1/state/bfd: every BFD session, by interface then peer.
type BFDState struct {
	Sessions []BFDInfo `json:"sessions"`
}

// BFDInfo is one BFD session. A peer no interface reaches has no Interface and
// a Reason, and its state stays down.
type BFDInfo struct {
	Interface   string   `json:"interface,omitempty"` // eth0, or eth0.100 for a VLAN
	Table       string   `json:"table"`
	Peer        string   `json:"peer"`
	Local       string   `json:"local,omitempty"`
	State       string   `json:"state"`
	RemoteState string   `json:"remoteState"`
	Diag        string   `json:"diag"` // none, detection-time-expired, neighbor-signaled-down, admin-down
	TxMs        int64    `json:"txMs"`
	DetectMs    int64    `json:"detectMs"`
	Since       string   `json:"since"` // RFC 3339 UTC time of the last state change, empty if none
	Downs       uint64   `json:"downs"`
	Clients     []string `json:"clients"` // "static [table ]prefix", "bgp peer"
	Reason      string   `json:"reason,omitempty"`
}

// LinkState is a port's link (Interface.Link).
type LinkState string

const (
	LinkUp   LinkState = "up"
	LinkDown LinkState = "down"
	// LinkUnknown is a link that is not known (Interface.LinkReason says why).
	LinkUnknown LinkState = "unknown"
)

// LinkReason is why a port's link is down or unknown when that is not its
// carrier (Interface.LinkReason).
type LinkReason string

const (
	// LinkReasonNetdevGone: down. The netdev the port opened was deleted (or
	// moved to another namespace); a device of the same name is not the
	// port's. A commit that restarts the ports opens it again.
	LinkReasonNetdevGone LinkReason = "netdev-gone"
	// LinkReasonPortsNotOpen: unknown. The ports are not open: a port restart
	// is in progress, or one failed and so did the restore of the previous
	// configuration (the dataplane is down).
	LinkReasonPortsNotOpen LinkReason = "ports-not-open"
	// LinkReasonNetdevUnreadable: unknown. The netdev cannot be read now; it is
	// read again until it can.
	LinkReasonNetdevUnreadable LinkReason = "netdev-unreadable"
)
