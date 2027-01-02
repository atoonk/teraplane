package dataplane

import (
	"encoding/binary"
	"time"
)

// MaxFrame is the maximum packets per frame.
const MaxFrame = 256

// Frame is the unit of work passed between nodes: a vector of buffer
// indices. Fixed-size array so frames are pool-recycled with zero allocation.
type Frame struct {
	Buffers [MaxFrame]BufferID
	N       int
}

// NodeID indexes Dataplane.Nodes.
type NodeID uint16

// NodeFn processes one whole frame. It is the only dynamically dispatched
// call in the hot path, and it happens once per <=256 packets.
type NodeFn func(dp *Dataplane, n *Node, in *Frame)

// Node is a graph node plus its runtime state and counters.
type Node struct {
	Name    string
	Fn      NodeFn
	Calls   uint64 // frames dispatched
	Vectors uint64 // packets dispatched
	Cycles  uint64 // accumulated Fn cycles (raw; profiling path only, see profiler.go)

	nextNames []string
	next      []NodeID // resolved arcs: local next index -> NodeID
	open      []*Frame // per-arc output frame being filled during a dispatch
	usedArcs  []uint8  // arcs touched during the current dispatch, in first-use order
}

// NumNext returns the node's arc count.
func (n *Node) NumNext() int { return len(n.next) }

type pendingFrame struct {
	node  NodeID
	frame *Frame
}

// Source is a packet input backend (memio.Source, afpacket.Handle, a future
// AF_XDP port); the graph never sees it — only the runners call Read.
type Source interface {
	// Read receives one burst: it allocates up to max buffers from dp.Pool,
	// writes packets into them, appends their IDs to f, and returns how
	// many it produced. Returning 0 means "idle right now" for live
	// backends and "dry" for finite ones.
	Read(dp *Dataplane, f *Frame, max int) int
	// Close releases the backend (no-op for in-memory sources).
	Close() error
}

// Sink is a packet output backend. Write consumes a frame of outbound
// packets and takes ownership of (frees or recycles) its buffers. Optional:
// when nil, the built-in tx node counts and frees.
type Sink interface {
	Write(dp *Dataplane, f *Frame)
	Close() error
}

// PlainSink is a Sink that can take a run of ordinary packets: all of them leave
// by the same port, and each is a single buffer. Like Write, WritePlain takes
// ownership of them.
type PlainSink interface {
	Sink
	WritePlain(dp *Dataplane, port uint16, ids []BufferID)
}

// Dataplane is one single-threaded graph runtime: one worker thread with its
// own graph replica. Multi-worker later = multiple independent Dataplane
// instances (shared-nothing).
type Dataplane struct {
	Pool  *BufferPool
	Nodes []Node
	Adj   []Adjacency

	// workerID is this dataplane replica's worker index (worker i drains tunnel
	// shard i). Set once at bring-up; used to keep the inline-decrypt fastpath
	// on-core (pass the receiving worker down to tsconn so decrypt+forward stay
	// on one core).
	workerID int

	// Adjacency lifecycle (lifecycle.go): refcount per index (owned by FIB
	// entries) + retired-index free list. Control-plane rate only.
	adjRefs []uint32
	adjFree []uint32

	connectedPlan   ConnectedPlan // in force: what reconcileConnected reads
	connectedWalked ConnectedPlan // the last plan whose walk finished (ReconcileConnected)
	lossRevs        []uint64      // by interface: the loss stamp whose neighbors were last forgotten (lossApplied)
	// the tables whose gleans the current batch of route changes must
	// review at its end (ReviewGleans)
	gleanReview4 []*V4Fib
	gleanReview6 []*V6Fib
	// exact prefix claims, each key's in interface order (connected.go)
	connectedClaims map[ConnectedKey][]connectedClaim

	// ifFree recycles logical interface ids retired by ephemeral-port removal
	// (ephemeral_port.go). Only that path pushes here: config-owned interfaces
	// tombstone without reuse (see RemoveInterface).
	ifFree []uint16

	// Forwarding objects (fwd.go): the load-balance pool for ECMP. A FIB leaf is
	// a forwarding handle; kind 0 = adjacency (index into Adj, the fast path),
	// kind 1 = load-balance (index into lb). Refcounted like adjacencies, owned by
	// FIB entries, control-plane rate only. Empty until a multipath route exists.
	lb     []loadBalance
	lbRefs []uint32
	lbFree []uint32

	// IPv4 forwarding tables: dense instance array + external-ID map
	// (config only) + per-interface binding (hot path, one load).
	v4Fibs    []*V4Fib
	v4FibByID map[FibID]uint16
	ifV4Fib   []uint16

	// IPv6 forwarding tables: same model (fib6.go / neighbor6.go).
	v6Fibs    []*V6Fib
	v6FibByID map[FibID]uint16
	ifV6Fib   []uint16

	// L2 family (l2fib.go / l2.go): bridge domains + the shared MAC table.
	// ifL2Bd[ifID] = bridge-domain index + 1; 0 = interface is routed.
	bds          []*BridgeDomain
	bdByID       map[BdID]uint16
	ifL2Bd       []uint16
	l2fib        *L2Fib
	l2OutputNode NodeID
	l2FloodNode  NodeID
	l2Missed     int // 1 + the entries in l2fib when l2-input first missed one in this run (l2Hit)
	L2           L2Stats

	// VXLAN (vxlan.go): decap lookup (VNI, remote-VTEP) -> tunnel. Egress uses the
	// ifEntry.vxlanTun pointer (no per-packet map lookup). nil until a tunnel exists.
	vxlanDecap map[uint64]*vxlanTunnel
	// vxlanFreeIfIDs are interface ids of torn-down VXLAN tunnels, available
	// for the next tunnel. Interface ids are uint16 and were never reused, so
	// a bridge domain whose members come from BGP EVPN -- where a remote peer
	// decides how often they churn -- walked the id space toward WRAPPING into
	// the range real ports occupy. A per-domain cap on LIVE tunnels does not
	// bound that; only reuse does.
	vxlanFreeIfIDs []uint16

	// GRE (gre.go): decap lookup (outer-src, outer-dst) -> tunnel, for a proto-47
	// arrival diverted at ip4-local. nil until a GRE tunnel exists.
	greDecap map[uint64]*greTunnel
	// GRE over IPv6 (gre6.go): decap lookup by outer v6 (src,dst), diverted at
	// ip6-local. nil until a GRE-over-IPv6 tunnel exists.
	greDecap6 map[greKey6]*greTunnel
	Gre       GreStats // GRE decap counters (docs/DESIGN-GRE.md)

	// MPLS (mpls.go): the label FIB, the label-object pool (forwarding-object
	// kind fwdMplsLabel: pre-built label stacks), per-interface ingress
	// enablement, and the cached node entries. mplsFib is nil until MPLS is
	// configured; the classifier's per-interface gate keeps 0x8847 out before
	// that. hasMpls gates the scalar-mode panic (MPLS is vector-only, the
	// features/BVI precedent).
	mplsFib         *MplsFib
	mplsLbl         []mplsLabelObj
	mplsLblRefs     []uint32
	mplsLblFree     []uint32
	ifMpls          []bool
	hasMpls         bool
	mplsInputNode   NodeID
	mplsRewriteNode NodeID
	mplsImposeNode  NodeID
	mplsOutputNode  NodeID
	dropNode        NodeID
	Mpls            MplsStats

	// ip4LookupNode is the ip4-lookup graph entry, used by scalar-mode VXLAN
	// egress to recirculate the encapsulated outer packet for underlay
	// resolution (the scalar analog of the vector L2OutNextEncap -> ip4-lookup arc).
	// ip6LookupNode is its v6 twin (local-stack injection), cached for the same
	// reason: a per-dispatch NodeByName lookup on a hot path.
	ip4LookupNode NodeID
	ip6LookupNode NodeID
	// ip4LocalLookupNode / ip6LocalLookupNode are the entries for a packet
	// the router originated that names its table (localtable.go).
	ip4LocalLookupNode NodeID
	ip6LocalLookupNode NodeID

	// ip4RewriteNode / ip6RewriteNode are the rewrite graph entries, cached for
	// the software GSO segmenter (gso.go): segments re-enter the rewrite node
	// that found their super-frame oversize, so they traverse the same egress
	// logic (TTL, encap, output features) as ordinary packets.
	ip4RewriteNode NodeID
	ip6RewriteNode NodeID

	// localStack, when non-nil, is the userspace host TCP/IP stack (hoststack /
	// gVisor netstack) that terminates traffic addressed to the router's own
	// addresses: ip4-local/ip6-local hand it inbound packets, and it originates
	// packets back via InjectLocal. nil = disabled (traffic drops as ErrLocal).
	localStack LocalStack

	// puntSink, when non-nil, is the Linux Control Plane (internal/lcp): for an
	// interface flagged lcp, the control-plane consumption nodes (arp-input,
	// ip4-local/ip6-local) hand it the full L2 frame instead of processing it,
	// so the paired Linux TAP (and the daemon on it) owns ARP/ND/for-us traffic.
	puntSink Punt

	// IRB/BVI (bvi.go): cached graph entry points for the L2<->L3 crossings.
	// bvi-output bridges a BVI-sourced frame into its domain; the input
	// nodes receive frames l2-flood punts up to a BVI for L3 (ARP/ND/mcast).
	bviOutputNode NodeID
	bviLocalNode  NodeID // the router's own frames: no egress filter
	ip4InputNode  NodeID
	ip6InputNode  NodeID
	arpInputNode  NodeID
	hasBVI        bool // any bridge domain has a BVI: IRB is vector-mode only
	ownMissing    bool // an own MAC found no room in the MAC table (restoreOwn)
	hasBond       bool // any interface is a link bundle: gate the tx member-select
	hasTCPMSS     bool // any interface clamps the TCP MSS: gate the per-packet check
	tcpMSSIfs     int  // how many do (SetInterfaceTCPMSS)
	// LACP (lacp.go): the consumer of slow-protocol frames, and per physical
	// port what an LACP bond member may receive (lacpRx) and whether it may
	// send anything but LACP (lacpTx: true = it may not). Both stay empty
	// until a bond runs LACP.
	slowSink SlowSink
	lacpRx   []uint8
	lacpTx   []bool
	// VRRP (vrrp.go): hasVRRP is set while any interface has a virtual
	// router, and gates every VRRP check in the packet path; vrrpSink is the
	// consumer of advertisements.
	hasVRRP  bool
	vrrpSink VRRPSink
	// DHCP (dhcp.go): hasDHCP is set while any interface runs a client and
	// gates the check in the packet path; dhcpSink consumes the replies.
	hasDHCP  bool
	dhcpSink DHCPSink
	// BFD (bfd.go): hasBFD is set while any interface runs BFD and gates the
	// check in the local nodes; bfdSink consumes the control packets.
	hasBFD  bool
	bfdSink BFDSink

	Sink   Sink                                         // optional custom sink
	TxHook func(id BufferID, m *PacketBuffer, b []byte) // test hook; nil in benchmarks

	// Counters. Rx* are owned by the runner; Tx*/Drops by tx/drop nodes.
	RxPackets uint64
	RxBytes   uint64
	TxPackets uint64
	TxBytes   uint64
	txGroups  *txGroups // scratch of portGroups, made when it is first needed
	TxPerIf   []uint64  // packets, by physical port (parent-row TX; counted at tx)
	RxPerIf   []uint64  // packets, by logical interface (post-classification)
	// Parallel byte counters and the logical-keyed TX slices that give
	// per-subinterface TX (counted at ip4/ip6-rewrite, where the adjacency
	// carries the logical egress interface; the physical TxPerIf above stays
	// authoritative for the parent row and also catches locally-originated TX).
	TxBytesPerIf    []uint64 // bytes, by physical port
	RxBytesPerIf    []uint64 // bytes, by logical interface
	TxPerIfLog      []uint64 // packets, by logical egress interface
	TxBytesPerIfLog []uint64 // bytes, by logical egress interface
	// Per-PHYSICAL-PORT RX, counted at ingress before classification (which
	// rewrites InputIf to the logical interface). RxPerIf above is keyed by the
	// logical interface, so a bond member's RX lands on the bond, not the member;
	// these recover per-member RX (show bond). Ordinary ports also get counted.
	RxPerPort      []uint64 // packets, by physical ingress port
	RxBytesPerPort []uint64 // bytes, by physical ingress port
	Drops          [NumErrors]uint64
	parked         int // buffers of packets that wait for a neighbor, see parkedShare
	parkedLate     int // those of them that only wait for the end of the run, see answerLater

	EthernetInput NodeID // graph entry for received frames

	byName      map[string]NodeID
	pending     []pendingFrame
	splits      []gsoSplit // super-frames that the node that runs has segmented
	inNode      bool       // RunPending runs
	answered    []uint32   // adjacencies to complete when it has nothing left to run
	inSegments  bool       // a node runs again inside itself, for the segments of a super-frame
	frameFree   []*Frame
	hasFeatures bool // IPv4 feature nodes present: graph-only, no scalar
	// featureArcs: which registered feature nodes are on each arc (feature_arc.go).
	featureArcs [numFeatureArcs]featureArc
	ifs         interfaces // logical interface table (interface.go)
	txNode      NodeID     // for locally generated packets (ARP)
	gsoPorts    []uint8    // per physical port: GSOCap* mask of super-frame types TX carries intact

	// Software GSO segmentation (gso.go): when a super-frame chain must egress a
	// chain-incapable interface (tunnel, BVI, loopback, uncapable port), it is
	// split into MTU-sized packets in software. gsoScratch is
	// the per-worker linearization buffer (lazy; a worker that never segments
	// never allocates it); GSO counts the outcomes.
	gsoScratch []byte
	GSO        GSOStats

	// Neighbor subsystem (neighbor.go / arp.go). Control-plane state:
	// consulted at ARP rate, never per forwarded packet.
	neighbors map[neighborKey]*Neighbor
	// learnedPerIf counts WIRE-LEARNED (NeighborReachable) entries per
	// interface, across both address families, so the learn cap is a map read
	// rather than a table walk -- walking on every new address would make an
	// address-spraying attack quadratic instead of bounded. Only
	// setNeighborState and dropNeighbor/dropNeighbor6 touch it.
	learnedPerIf map[uint16]int
	neighbors6   map[neighbor6Key]*Neighbor
	// primedPerIf counts the entries PrimeNeighbors made and nothing has
	// answered or claimed yet, per interface, both families: their own bound
	// (MaxPrimedPerIf), apart from the learn budget. neighborprime.go.
	primedPerIf map[uint16]int
	Prime       PrimeStats
	// neighborsOn and neighbors6On index the entries of neighbors and
	// neighbors6 by interface, so that what a lost link forgets
	// (forgetLearnedNeighbors) is a walk of that interface's entries and not
	// of the whole table: an irb unit takes a loss stamp for every member's
	// loss, often with nothing learned on it. Only putNeighbor(6) and
	// dropNeighbor(6) touch them.
	neighborsOn  map[uint16]map[uint32]struct{}
	neighbors6On map[uint16]map[IP6]struct{}

	// The neighbors whose glean route may have to go, for ReapGleans.
	gleansDue  []neighborKey
	gleansDue6 []neighbor6Key

	// NeighborPublish, when set (by the multi-worker runner), is called on the
	// worker goroutine whenever THIS replica learns a neighbor dynamically
	// (ARP/ND reply), so the runner can fan the result to every peer replica —
	// resolving the RSS/queue-0 ownership limitation (docs/DESIGN-ARP.md). nil in
	// standalone/single-worker use, where learning stays local. The apply side
	// (ApplyNeighborEvent) does NOT emit, so a published update cannot loop.
	NeighborPublish func(NeighborEvent)
	Arp             ArpStats
	Nd              NdStats
	// ndRefreshSec/ndRefreshN rate-limit handing a neighbor advertisement to
	// the peer replicas (see processND). Per replica and touched only from that
	// replica's own goroutine, so they need no synchronisation.
	ndRefreshSec int64
	ndRefreshN   int
	Clock        func() time.Time // test hook; nil = time.Now
	// SessionClock is a test hook for the session tables' clock
	// (sess_clock.go); nil = SessionNowNS.
	SessionClock func() int64
	clockNanos   int64       // per-batch cached clock (ns), stamped at the ACL node when a policer is active
	ping         pingSession // router-originated ping (icmp.go)

	// ICMP Time Exceeded generation (icmp.go). Rate-limited per worker so a
	// routing loop or a low-TTL flood can't turn the router into an ICMP-error
	// amplifier. Shared across v4 and v6.
	teLastNs     int64  // last Time-Exceeded emission, dp clock nanoseconds
	TimeExceeded uint64 // ICMP/ICMPv6 Time Exceeded messages generated
	ptbLastNs    int64  // last Frag-Needed / Packet-Too-Big emission (own 20/s limiter)
	PacketTooBig uint64 // ICMP Frag Needed / ICMPv6 Packet Too Big messages generated

	// Panics counts recovered panics on this worker (packet processing or a
	// live-config command). It should always be 0 — any non-zero value is a
	// latent bug the runner's recover backstop contained instead of letting it
	// crash the daemon. Written only on the worker goroutine.
	Panics uint64

	// FragNoL4 counts non-first IPv4 fragments a TCP/UDP ACL or NAT term saw and
	// classified L3-only (no port match, no port rewrite) — the safe handling of
	// packets whose L4 header isn't present. A high rate can indicate a
	// fragment-based ACL-evasion attempt. See docs/DESIGN-ROBUSTNESS.md.
	FragNoL4 uint64
	// TCPMSSClamped4/6 count the SYNs whose MSS option tcp-mss lowered.
	TCPMSSClamped4, TCPMSSClamped6 uint64

	// NAT (nat.go): per-worker role table + compiled rule set + counters.
	// Present only when NAT is configured; nat == nil = no rules.
	natRole []uint8
	natVec  *natVector // for the look ahead of nat44; nil until there is a masquerade rule
	nat     *natTable
	Nat     NatStats
	// natInFrag is set while natTranslateFragment runs natTranslate for a
	// fragment; natRuleS/natRuleD are the rules natCount last saw per side.
	natInFrag          bool
	natRuleS, natRuleD int32
	// natHairpinSess is left by natReturnCg and natICMPErrorIn when they restore
	// a packet through a session: whether that session is a hairpinned one.
	natHairpinSess bool

	// L4 load balancer (lb.go): per-worker compiled Maglev VIP program.
	// Present only when a load balancer is configured; lb4 == nil = no VIPs.
	lb4 *lbTable
	// lbFlow is the per-worker flow-affinity cache (lb_flow.go): it pins an
	// established flow to its backend so it survives a backend-set change. It
	// PERSISTS across SetLB (unlike lb4, which is rebuilt); nil = no VIPs.
	lbFlow *flowCache
	// lb6 / lbFlow6 are the IPv6 twins (lb6.go).
	lb6     *lbTable6
	lbFlow6 *flowCache6

	// Present only when ACLs are attached; acl == nil = no ACLs. Shared by the
	// acl-input (ingress) and acl-output (egress) nodes.
	acl *aclState

	// hasOutFilter: some interface has an output filter, so an input's permit
	// is not the last word and admission waits for the exit (flow_admit.go).
	hasOutFilter bool

	// flowSec is this vector's wall clock in unix seconds, stamped once per
	// frame by the ACL node so per-packet flow work never reads the clock.
	flowSec int64

	// dpi is this worker's classification state (dpi.go): its own classifier
	// instance and its own slab of in-flight flows, owned exclusively. nil =
	// classification off.
	dpi *dpiWorker

	// fwd is this worker's Intent-Based Forwarding program (forwarding.go):
	// the attached policies, the groups and their bucket tables, and the
	// member set with its runtime liveness. nil = not configured, and no node
	// on the packet path looks at it.
	fwd *fwdState

	// fwdElig is per-destination forwarding eligibility, one view per routing
	// table (fwd_elig.go). Deliberately NOT part of fwd: BGP churn replaces
	// these many times between config commits, and rebuilding the forwarding
	// program for a route update would rebuild every group's bucket table with
	// it. Indexed by fwdMember.eligTab.
	fwdElig []fwdEligView

	// geo holds the compiled geo-IP table behind an atomic pointer
	// (geo_table.go). nil pointer inside = no database loaded; geo terms then
	// match nothing and count the miss.
	geo geoState

	// The generic flow tables (flow_table.go), SHARED across workers like the
	// NAT store and the policy conntrack — RSS is not symmetric, so a flow's
	// two directions land on different workers. nil = flow tracking off; the
	// ACL node's stateless path never touches them. One per family: same
	// implementation, same semantics, different address width.
	flows  *flowTable
	flows6 *flowTable6

	// Endpoint policy (pol_node.go): per-worker per-endpoint policy programs
	// + the shared policy conntrack. nil = nothing policied (the
	// endpoint-policy node's global short-circuit). Generic; the Kubernetes
	// NetworkPolicy compiler is one producer.
	pol *polState
	Pol PolStats

	// Prefix sets (prefix_set.go): generic ID-referenced address sets that
	// match-time consumers (policy programs today) point at. Per-worker,
	// mutated in place through the mailbox; nil until first use.
	pfxSets map[uint32]*prefixSet

	// Tracing (off = one predictable branch per frame).
	tracing   bool
	traceLeft int
	traceIdx  map[BufferID]int
	Traces    [][]string

	// Per-node cycle profiling (profiler.go, off = one predictable branch per
	// frame). When on, RunPending brackets each node's Fn with cyclesNow() and
	// accumulates into Node.Cycles. profOverhead is the calibrated empty-bracket
	// cost (per Fn dispatch) subtracted at report time. Investigation-only
	// (docs/RESULTS-K8S-DATAPATH); the production hot path leaves it off.
	profiling    bool
	profOverhead uint64

	// udpClaims are userspace endpoints that claimed a local UDP port
	// (udpsock.go); hasUDPSinks gates the per-packet check. udp6Claims is the
	// IPv6 twin (a port may be claimed per family independently).
	//
	// A slice with a linear scan, deliberately not a map: the lookup runs once
	// per ciphertext packet on the forwarding worker, a router claims a handful
	// of ports at most, and hashing the port cost a measured 7% of the worker
	// at the 100G rig's tunnel ceiling (RESULTS-TAILSCALE-HEAD2HEAD round 29).
	udpClaims    []udpClaim
	hasUDPSinks  bool
	udp6Claims   []udp6Claim
	hasUDP6Sinks bool

	// tunAdjs caches the egress adjacencies of each userspace tunnel
	// interface, keyed (ifID<<2 | connected<<1 | v6): the shared one every
	// route through the tunnel uses, and the one its connected routes use.
	// See tunnelAdjFor (tunnelrx.go).
	tunAdjs map[uint32]uint32

	// tunnelGRO enables tunnel-ingress TCP aggregation (tunnelgro.go).
	tunnelGRO bool

	// directRx accumulates inner packets the inline-decrypt fastpath adds
	// DIRECTLY on this worker (DirectTunnelAdd), skipping the tundev self-queue
	// round trip (two locks + an extra copy + an eventfd per packet, measured
	// at ~23% of a saturated worker core). Flushed once per worker iteration
	// by the tunnel source (FlushDirectTunnel); Flush only queues pending
	// frames (SendFrame), so adding mid-graph-dispatch is safe.
	directRx   *TunnelRxBatch
	directRxIf uint16

	// TunnelGRO reports both aggregations, reported by show counters.
	TunnelGRO TunnelGROStats

	// Packet capture (off = one predictable branch per frame). See capture.go.
	capturing bool
	capPorts  []bool // dense set: capture frames on port p when capPorts[p]
	capIfSet  []bool // dense set: capture packets on logical ifID when capIfSet[id] (GRE tunnels: inner IP; BVIs: L2 frames)
	capDir    uint8  // bit0=ingress, bit1=egress
	capFilter CaptureFilter
	capLeft   int // remaining per-worker budget
	capBuf    []CapturedPacket
}

// ArcDef binds a node's arc index — the constant its classifier writes into
// the nexts array — to a destination node name. Because the index travels
// with the name, the order of Arc arguments to AddNode is irrelevant:
// reordering them cannot silently reroute packets, unlike a bare name list
// where position defined meaning.
type ArcDef struct {
	Index uint8
	Node  string
}

// Arc declares one outgoing arc: "packets classified to `index` go to
// `node`". Use a node-specific constant for the index (EthNextIP4,
// NextForward, ...) so the classifier and the graph wiring share one name.
func Arc(index uint8, node string) ArcDef { return ArcDef{Index: index, Node: node} }

// AddNode registers a node with its outgoing arcs. Arc indexes must form a
// dense 0..n-1 set — a gap or duplicate is a wiring bug and panics immediately,
// at registration, rather than misrouting packets at runtime. Destination names
// resolve in Build.
//
// A node that makes a packet's header longer or shorter needs a case in borderCases
// (buffer_border_test.go): nothing else notices that it is missing there.
func (dp *Dataplane) AddNode(name string, fn NodeFn, arcs ...ArcDef) NodeID {
	if dp.byName == nil {
		dp.byName = make(map[string]NodeID)
	}
	next := make([]string, len(arcs))
	for _, a := range arcs {
		if int(a.Index) >= len(arcs) {
			panic("dataplane: node " + name + " arc " + a.Node +
				" has index out of range (arc indexes must be dense 0..n-1)")
		}
		if next[a.Index] != "" {
			panic("dataplane: node " + name + " declares arc index twice (" +
				next[a.Index] + " and " + a.Node + ")")
		}
		next[a.Index] = a.Node
	}
	id := NodeID(len(dp.Nodes))
	dp.Nodes = append(dp.Nodes, Node{Name: name, Fn: fn, nextNames: next})
	dp.byName[name] = id
	return id
}

// NodeByName returns a registered node's ID.
func (dp *Dataplane) NodeByName(name string) (NodeID, bool) {
	id, ok := dp.byName[name]
	return id, ok
}

// Build resolves arc names to node IDs and sizes per-arc runtime state.
func (dp *Dataplane) Build() {
	for i := range dp.Nodes {
		n := &dp.Nodes[i]
		n.next = make([]NodeID, len(n.nextNames))
		for j, name := range n.nextNames {
			id, ok := dp.byName[name]
			if !ok {
				panic("dataplane: node " + n.Name + " references unknown next node " + name)
			}
			n.next[j] = id
		}
		n.open = make([]*Frame, len(n.next))
		n.usedArcs = make([]uint8, 0, len(n.next))
	}
	if dp.pending == nil {
		dp.pending = make([]pendingFrame, 0, 64)
	}
}

// ResetAfterPanic reclaims all transient state after a recovered panic aborted
// a batch mid-pipeline: the pending queue is dropped and every buffer returns to
// the pool. It is safe only between batches — which is exactly when the worker's
// recover backstop runs — because no buffer is legitimately in flight then, so
// the only outstanding buffers are the aborted batch's, which must be reclaimed
// to avoid a per-panic leak. The dropped Frame structs are garbage-collected;
// only the fixed-size buffer pool needs explicit reclamation.
func (dp *Dataplane) ResetAfterPanic() {
	dp.pending = dp.pending[:0]
	dp.splits, dp.inNode, dp.inSegments = nil, false, false
	for i := range dp.Nodes { // frames that a node had begun
		n := &dp.Nodes[i]
		for _, arc := range n.usedArcs {
			n.open[arc] = nil
		}
		n.usedArcs = n.usedArcs[:0]
	}
	dp.directRx = nil
	if s, ok := dp.Sink.(interface{ ResetAfterPanic() }); ok {
		s.ResetAfterPanic() // it may hold packets that it had not handed on
	}
	for i := range dp.Adj {
		dp.Adj[i].pending = nil // ResetToFull reclaims parked ids; a later release would double-own them
	}
	dp.parked, dp.parkedLate = 0, 0
	dp.l2Missed = 0
	// dp.answered stays: those neighbors are known, and the next run completes their
	// adjacencies. If the panic was in completing one, completeAnswered has taken that one out.
	dp.Pool.ResetToFull()
}

// GetFrame takes a frame from the free list (allocating only if empty, which
// happens a bounded number of times before steady state).
func (dp *Dataplane) GetFrame() *Frame {
	if n := len(dp.frameFree); n > 0 {
		f := dp.frameFree[n-1]
		dp.frameFree = dp.frameFree[:n-1]
		f.N = 0
		return f
	}
	return &Frame{}
}

// PutFrame recycles a frame.
func (dp *Dataplane) PutFrame(f *Frame) {
	dp.frameFree = append(dp.frameFree, f)
}

// SendFrame queues a frame for dispatch to a node. The frame must be non-empty.
func (dp *Dataplane) SendFrame(to NodeID, f *Frame) {
	dp.pending = append(dp.pending, pendingFrame{node: to, frame: f})
}

// EnqueueByNext distributes an input frame's buffers onto per-arc output
// frames according to the parallel nexts array, then queues every touched
// frame for dispatch. It does one cursor operation per *run* of equal next
// indices, so a homogeneous frame costs a single bulk copy and divergence
// degrades gracefully into shorter runs. Packets with the same next stay in
// order; per-arc output can never exceed MaxFrame because the input frame is
// itself capped at MaxFrame.
func (dp *Dataplane) EnqueueByNext(n *Node, in *Frame, nexts *[MaxFrame]uint8) {
	if len(dp.splits) != 0 || dp.inSegments {
		dp.enqueueSplits(n, in, nexts)
		return
	}
	i, count := 0, in.N
	for i < count {
		arc := nexts[i]
		j := i + 1
		// Usually all packets take the same arc: eight at a time first.
		for same := uint64(arc) * 0x0101010101010101; j+8 <= count && binary.LittleEndian.Uint64(nexts[j:]) == same; {
			j += 8
		}
		for j < count && nexts[j] == arc {
			j++
		}
		f := n.open[arc]
		if f == nil {
			f = dp.GetFrame()
			n.open[arc] = f
			n.usedArcs = append(n.usedArcs, arc)
		}
		f.N += copy(f.Buffers[f.N:], in.Buffers[i:j])
		i = j
	}
	dp.sendOpen(n)
}

// sendOpen queues the frames that a node has begun for its next nodes.
func (dp *Dataplane) sendOpen(n *Node) {
	for _, arc := range n.usedArcs {
		dp.SendFrame(n.next[arc], n.open[arc])
		n.open[arc] = nil
	}
	n.usedArcs = n.usedArcs[:0]
}

// RunPending drains the pending-frame queue to completion: FIFO, with the
// length re-read every iteration because dispatching a node appends that node's
// output frames to the same queue. Every packet travels input->output within
// one call, on one goroutine, with no queues between internal nodes.
//
// Neighbors that answered on the way are completed at the end, which sends the
// packets that waited for them (completeAnswered).
func (dp *Dataplane) RunPending() {
	dp.inNode = true
	for i := 0; i < len(dp.pending) || dp.completeAnswered(); i++ {
		p := dp.pending[i] // copy: Fn may append and reallocate dp.pending
		n := &dp.Nodes[p.node]
		dp.countNode(n, p.frame)
		if dp.profiling {
			t0 := cyclesNow()
			n.Fn(dp, n, p.frame)
			n.Cycles += cyclesNow() - t0
		} else {
			n.Fn(dp, n, p.frame)
		}
		for _, s := range dp.splits { // the node did not hand its frame on by EnqueueByNext
			dp.SendFrame(s.to, s.segs)
		}
		dp.splits = dp.splits[:0]
		dp.PutFrame(p.frame)
	}
	dp.inNode = false
	dp.l2Missed = 0
	dp.pending = dp.pending[:0]
}

// countNode is what is done for each frame that a node gets, before it does.
func (dp *Dataplane) countNode(n *Node, f *Frame) {
	n.Calls++
	n.Vectors += uint64(f.N)
	if dp.tracing {
		dp.traceFrame(n.Name, f)
	}
	if dp.Pool.dbg != nil {
		for _, id := range f.Buffers[:f.N] {
			dp.Pool.checkPacket(id, n.Name)
		}
	}
}

// RunVector runs the vector-mode forwarding loop: fill an input frame from
// the source, dispatch it through the graph to completion, repeat. Returns
// the number of packets processed (may be < maxPackets if the source runs
// dry or the pool is exhausted).
func (dp *Dataplane) RunVector(src Source, frameSize, maxPackets int) int {
	if frameSize > MaxFrame {
		frameSize = MaxFrame
	}
	done := 0
	for done < maxPackets {
		want := frameSize
		if r := maxPackets - done; r < want {
			want = r
		}
		f := dp.GetFrame()
		n := src.Read(dp, f, want)
		if n == 0 {
			dp.PutFrame(f)
			break
		}
		if dp.tracing {
			dp.traceArm(f)
		}
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
		if dp.tracing {
			dp.traceDisarm()
		}
		done += n
	}
	dp.RxPackets += uint64(done)
	return done
}

// RunReads is RunVector for a source whose reads may wait. It goes on after a
// read that brought more than an eighth of a frame, as packets come fast then and
// the next read need not wait for long, but only until longest has passed since
// start: bursts with pauses between them bring much in every read too. So it
// ends within longest and the wait of one read. The clock is read only after a
// read that brought much.
func (dp *Dataplane) RunReads(src Source, frameSize, maxPackets int, start time.Time, longest time.Duration) int {
	frameSize = min(frameSize, MaxFrame)
	done := 0
	for done < maxPackets {
		want := min(frameSize, maxPackets-done)
		f := dp.GetFrame()
		n := src.Read(dp, f, want)
		if n == 0 {
			dp.PutFrame(f)
			break
		}
		if dp.tracing {
			dp.traceArm(f)
		}
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
		if dp.tracing {
			dp.traceDisarm()
		}
		done += n
		if n <= frameSize/8 || time.Since(start) >= longest {
			break
		}
	}
	dp.RxPackets += uint64(done)
	return done
}
