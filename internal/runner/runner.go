// Package runner owns dataplane worker lifecycle: it opens I/O backends
// from the typed config, programs one private Dataplane per worker, and
// runs each worker as a pinned goroutine with a command mailbox.
//
// The mailbox is the publication mechanism from docs/DESIGN-MGMT.md §7: workers
// drain it between vector batches and apply mutations to their own private
// structures. The control plane NEVER touches worker state — it sends commands
// and waits for acks (a mailbox round-trip is also the grace period / barrier).
// The control plane waits for the workers; it never stops them.
package runner

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/pktio"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

// Command runs on a worker goroutine with exclusive access to its
// Dataplane. Commands must be self-contained (no references into
// control-plane-mutable state).
type Command func(*dataplane.Dataplane)

// Worker is one dataplane replica bound to one I/O source/sink.
type Worker struct {
	ID   int
	mbox chan Command
	dp   *dataplane.Dataplane
	io   ioPort
	stop chan struct{}
	done chan struct{}
	core int // the CPU of the `cores` list, -1 = none
	// unplaced is set when the kernel refused to put the worker there.
	unplaced atomic.Bool
	// queues names the hardware queues this worker owns ("eno2:q0"), for `show
	// workers`. Empty on shapes where a worker's queues are not a property
	// worth stating (one worker over every port). Set once at construction,
	// read by Stats.
	queues []string
	// idle is io's say in whether the worker sleeps when it has no packets
	// (workeridle.go); nil when io has none.
	idle idlePoller
	// lastTick is when forwardOnce last expired neighbors. lastTurn is when the
	// last turn of a worker that may sleep ended; its next turn is timed from
	// there, so what it did in between (commands, a sleep) counts as that turn's
	// time. A worker that polls does not set it. polls is what idlePolls said
	// when it was last asked.
	lastTick, lastTurn time.Time
	polls              bool
	// panicLogs bounds how many recovered panics this worker writes a stack
	// for; touched only from the worker goroutine (recoverPanic).
	panicLogs int

	// pend is the worker's wake flag: it is set (release) AFTER a command is in
	// mbox or stop is closed, and the loop checks it (acquire) once per batch,
	// only then paying for the channel select in drainMailbox. One atomic load
	// (~0.2 ns) replaces a 3-case selectgo (~28 ns) at spin rate — profiled at
	// ~12% of a saturated worker core. ORDERING CONTRACT (do not reorder):
	//   sender:  w.mbox <- cmd   THEN  w.pend.Store(true)   (use w.post)
	//   stopper: close(w.stop)   THEN  w.pend.Store(true)   (use w.requestStop)
	//   worker:  if w.pend.Load() { w.pend.Store(false); drainMailbox() }
	// The worker CLEARS BEFORE draining, so a flag set concurrently with the
	// drain survives to the next iteration (worst case one spurious empty
	// drain, never a lost wakeup). A Load that sees true is guaranteed to find
	// the command/closed stop because the channel operation happened before the
	// Store that made it see true. ExecEach's wg.Wait() (which holds r.mu)
	// depends on this being airtight: a lost wakeup there deadlocks the whole
	// control plane.
	pend atomic.Bool

	// wakefd is the control-plane wake eventfd: post()/requestStop() write it so
	// a command or stop unparks the worker immediately instead of waiting out
	// whatever it is blocked in. Two shapes feed it (see newWorker) — a
	// waitPoller backend polls it in the worker's own idleSleep; every other
	// backend takes it via AddWaitFD and folds it into the poll inside its own
	// Read. -1 only when the backend does neither, i.e. it truly spins and the
	// pend flag alone suffices. Written under the same ordering contract
	// as pend (set pend, THEN kick wakefd). The worker must not close it when it
	// exits: it can leave on the pend flag alone, while requestStop still has the
	// write ahead of it, and the number may by then be another file's. The
	// stopping side closes it (closeWake).
	wakefd atomic.Int32

	// worker-local poll scratch (adaptive sleep), reused each sleep.
	pollfds []int32
	pollSet []unix.PollFd

	// RxPackets/TxPackets etc. live on dp; read via Exec snapshots.
}

// waitPoller is the optional capability a Source implements to support adaptive
// polling: arm wake-on-work (returning false if work is already pending, so the
// worker must NOT sleep) and enumerate the eventfds to poll while asleep. A
// backend that doesn't implement it is polled by spinning, exactly as before.
type waitPoller interface {
	ArmWait() bool
	WaitFDs(dst []int32) []int32
}

// post enqueues a command and wakes the worker (see the pend ordering contract).
func (w *Worker) post(cmd Command) {
	w.mbox <- cmd
	w.pend.Store(true)
	w.kickWake()
}

// requestStop signals the worker to exit and wakes it. Callers wait on w.done,
// and then call closeWake.
func (w *Worker) requestStop() {
	close(w.stop)
	w.pend.Store(true)
	w.kickWake()
}

// kickWake nudges a sleeping worker's control-plane eventfd (no-op when adaptive
// polling is off). Ordering: callers set pend BEFORE this, so a worker that is
// arming its sleep either sees pend on its pre-sleep recheck or is woken here.
func (w *Worker) kickWake() {
	if fd := w.wakefd.Load(); fd >= 0 {
		var one [8]byte
		one[0] = 1
		_, _ = unix.Write(int(fd), one[:])
	}
}

// closeWake closes the wake eventfd. The caller makes sure that the worker is
// done, or never ran, and that every post and requestStop has returned: Runner
// makes them all under r.mu, and none once Stop has asked the workers to stop.
func (w *Worker) closeWake() {
	if fd := w.wakefd.Swap(-1); fd >= 0 {
		unix.Close(int(fd))
	}
}

type ioPort interface {
	dataplane.Source
	dataplane.Sink
}

// Runner is the set of workers plus the mapping from config names to
// dataplane identifiers (ports, logical interface IDs, FIB IDs, bridge
// IDs). Ports are fixed for the runner's lifetime (port changes = new
// runner); the logical mappings mutate under mapMu as VLANs/tables/bridges
// come and go.
type Runner struct {
	Workers []*Worker

	mapMu   sync.RWMutex
	Ports   map[string]uint16           // device name → physical port
	IfIDs   map[config.LogicalIf]uint16 // logical interface → ifID
	FibIDs  map[string]dataplane.FibID  // table name → FibID (create-only)
	BdIDs   map[string]dataplane.BdID   // bridge name → BdID (create-only)
	PortMAC map[string][6]byte
	// bridgeSeed is what makes this router's default gateway MACs its own
	// (bviMAC): the address of one of its ports, read once, when the first
	// worker is programmed.
	bridgeSeed     [6]byte
	bridgeSeedOnce sync.Once
	// vhostPorts tracks vhost-user backends by device name (operational state).
	vhostPorts map[string]*vhostuser.Port
	// vhostQueuePorts are the per-queue forwarding ports of a multiqueue
	// vhost-user interface (nil for single-queue) — summed for stats.
	vhostQueuePorts map[string][]*vhostuser.Port
	// memifPorts tracks memif backends by device name so the API/CLI can read
	// their operational (peer-connected) state without touching the hot path.
	memifPorts map[string]*memif.Port
	// tunnelSplitters are the per-worker egress splitters for tailscale interfaces
	// (see tailscale.go); empty when no tailscale interface is configured.
	tunnelSplitters []*tunnelSplitSink
	// tsAddrs is the set of tailnet-assigned addresses currently programmed per
	// tailscale interface, so a changed assignment withdraws the old one. Under
	// mapMu.
	tsAddrs map[uint16][]netip.Prefix
	// tsAddrMu makes the two writers of those addresses take turns: the node
	// reporting a new set (SetTailscaleAddrs) and a commit moving the interface
	// to another table (Rebind). Each reads the set and then changes the
	// workers; interleaved, one would withdraw from the table the other had
	// just left and the address would stay behind in it.
	tsAddrMu sync.Mutex
	// udpClaimed tracks live dataplane UDP port claims (UDPPortBusy), so a
	// second transport cannot silently steal a port. Under mapMu.
	udpClaimed map[uint16]bool
	// tunnelSource is worker 0's tunnel ingress drain (nil without tailscale). It is
	// tunnelSources[0]; the outer-transport TX queue lives only here.
	tunnelSource0 *tunnelSource
	// tunnelSources is one tunnel-ingress drain per forwarding SHARD, indexed by
	// worker id (0..tunnelShardN-1). Sharding the decrypted-inner-packet forwarding
	// across workers lifts the worker-0-only funnel (round 58); with tunnelShardN==1
	// only tunnelSources[0] exists and behaviour is the pre-sharding single drainer.
	tunnelSources []*tunnelSource
	// tunnelShardN is how many workers share the tunnel-ingress forwarding (a power
	// of two, capped by the queue/worker count). 1 = no sharding.
	tunnelShardN int
	// outerTx is worker 0's outer-transport TX queue (tailscale ciphertext),
	// created by wrapSource; nil when no tailscale interface is configured.
	// outerTx is the SHARDED outer-transport TX queue set, one per worker.
	outerTx *outerTxShards
	// outerNoChecksum omits the UDP checksum on built outer datagrams
	// (config: tailscale no-transport-checksum).
	outerNoChecksum atomic.Bool
	// bviAddrs are the addresses currently programmed on each BVI (bridge
	// domain gateway, docs/DESIGN-IRB.md), by its ifID: what a KindIRB change
	// strips when the domain lets go of the irb unit. Two writers put
	// addresses on a BVI, the binding (programBVI, SetBridgeIRB) and an
	// address change on the bound unit (AddAddress, RemoveAddress), and both
	// keep this list: a list only the binding kept left every address added
	// while bound on the BVI after the unbind, with its connected route.
	bviAddrs map[uint16][]netip.Prefix
	// staticNbr is where each configured static neighbor is installed. A
	// static neighbor names no interface: it belongs to whichever one holds
	// its subnet, and under a bridge gateway that interface comes and goes
	// with the binding. The config alone cannot say where an entry was put
	// (the interface may be gone by the time it is asked), so the place is
	// recorded and SyncStaticNeighbors moves an entry when its owner changed.
	nbrMu     sync.Mutex
	staticNbr map[netip.Addr]staticNbrAt
	// vxlanApplied is what is really PROGRAMMED per bridge domain. It has its
	// own type rather than reusing config.VXLANConfig: its member list is the
	// union of the two writers below, not anything an operator wrote, and a
	// reader who saw *config.VXLANConfig reasonably assumed it was the config.
	vxlanApplied map[string]*appliedVXLAN
	// vxlanStatic is the configured vxlan block per domain and vxlanLearned the
	// EVPN-learned remote VTEPs (internal/runner/evpn.go). Kept apart because
	// each writer must reconcile without withdrawing the other's members.
	vxlanStatic  map[string]*config.VXLANConfig
	vxlanLearned map[string]map[netip.Addr]bool
	// vxlanLearnedMACs are the Type-2 stations per domain (MAC -> the VTEP it
	// lives behind) and vxlanAppliedMACs the ones really in the L2FIB.
	vxlanLearnedMACs map[string]map[[6]byte]netip.Addr
	vxlanAppliedMACs map[string]map[[6]byte]netip.Addr
	// vxlanMu serializes a whole delta-and-program for one domain, so a config
	// commit and an EVPN update cannot interleave into a lost member.
	vxlanMu sync.Mutex
	// greTuns maps a GRE tunnel interface name -> its applied state (ifID +
	// endpoints), for the KindTunnel reconcile (docs/DESIGN-GRE.md). The routes
	// into a tunnel are not kept here: they are RIB routes (rib.KindTunnel).
	greTuns map[string]greTunState
	// bonds maps a bond interface name -> its applied state (ifID + member set),
	// for the KindBond live reconcile (docs/DESIGN-BOND.md).
	bonds map[string]bondApplied
	// MPLS applied state (mpls.go): enabled ifIDs plus the two label-route
	// layers — static config and the LCP netlink mirror (static wins a
	// collision) — with per-label fingerprints of what is programmed.
	// Labelled IP routes are NOT tracked here — they ride the RIB.
	// mplsMu serializes the whole compute-delta-then-program sequence. mapMu
	// alone is not enough: it is dropped before the Exec that programs the
	// workers, so the static writer (the commit goroutine) and the netlink
	// writer (the LCP watcher) could commit bookkeeping in one order and land
	// their Execs in the other, leaving a label programmed wrong forever —
	// the fingerprint diff then suppresses every future repair. Always taken
	// OUTSIDE mapMu and outside Exec's r.mu; never the reverse.
	mplsMu sync.Mutex
	// testHookMplsReconcile, when non-nil, runs between a reconcile's merge
	// and the Exec that programs it — the window mplsMu exists to close. Nil
	// in production; only the serialization test sets it, because an
	// atomicity violation is invisible to -race (both writers do lock the
	// maps correctly; what breaks is the ORDER the two halves land in). A
	// field rather than a package var so it dies with its Runner.
	testHookMplsReconcile func()
	mplsIfApplied         map[uint16]bool
	mplsStaticLabels      map[uint32]mplsDesiredLabel
	mplsLcpLabels         map[uint32]mplsDesiredLabel
	mplsLabelApplied      map[uint32]string

	// Load balancer (lb.go): the last-applied config (VIP definitions + static
	// seeds) and the API backend overlay (vip name -> live backends, all agents
	// merged, pushed by the engine). Both feed buildLBConfig; guarded by mapMu.
	// lbDNATStore is the shared reverse-session table for dnat VIPs (one per
	// generation, the same pointer for every worker); nil when no VIP uses dnat.
	lbCfg  *config.Config
	lbAPI  map[string][]LBBackendEntry
	lbSvcs []ServiceVIP // Kubernetes service overlay (docs/DESIGN-K8S-CNI.md M1b)

	// The last LB program pushed to the workers, and the lock that makes
	// build-compare-push atomic. An identical re-program is skipped (pushLB);
	// nil means "nothing pushed yet", so the first push after boot or a port
	// restart always runs. Not covered by mapMu: it is written after the
	// worker fan-out, which must not happen under that lock.
	lbPushMu  sync.Mutex
	lbTables  dataplane.MaglevCache // the Maglev tables every worker shares
	lbPushed  *dataplane.LBConfig
	lbPushed6 *dataplane.LBConfig6
	// polCT is the shared NetworkPolicy conntrack (policy.go), created on the
	// first program push and pointed to by every worker (the NAT-store shape).
	polCT       *dataplane.PolConntrack
	lbDNATStore *dataplane.LBDNATStore
	// sessLimits are the configured limits of those two tables, kept here so
	// that a table made later starts with its limit; lbDNATRetired holds the
	// counters of DNAT stores that have come and gone (sessions.go). Both
	// under mapMu.
	sessLimits    config.SessionLimitsConfig
	lbDNATRetired SessionTable
	// sessExpMu is held by an expiry tick while it walks the tables, and by
	// the retirement of the DNAT store while it takes the store's last
	// counters, so that the two never overlap. Taken before mapMu.
	sessExpMu sync.Mutex
	// Test hooks, nil outside tests: buildLBConfig calls lbAfterSnapshot
	// once it has read the desired state, pushLB calls lbBeforeFanout before
	// it hands the program to the workers.
	lbAfterSnapshot func()
	lbBeforeFanout  func()

	// Intent-Based Forwarding (forwarding.go): the last-applied config and the
	// runtime member state the engine pushes (admin + health), plus the member
	// id allocator. Ids must be STABLE for a member's identity across commits
	// — a flow carries one, and re-numbering members because a sibling's
	// weight changed would make every flow in the group re-decide. Guarded by
	// mapMu.
	fwdCfg     *config.Config
	fwdRuntime map[FwdMemberRef]FwdMemberRuntime
	fwdIDs     map[fwdMemberIdentity]uint16
	fwdNextID  uint16
	// Per-destination eligibility bookkeeping (forwarding_elig.go): the stable
	// target-bit allocation per routing table, the dense view index the
	// datapath uses to find a table without a map probe, and each table's
	// freshness for observability. Guarded by mapMu.
	eligBits    map[eligTargetKey]uint32
	eligNextBit map[string]uint
	eligTabs    map[string]uint8
	eligState   map[string]dataplane.EligState

	frameSize int
	// portIfIndex maps physical port -> kernel ifindex for the host stack's GSO
	// egress; 0 means the port has no kernel netdev (memif/vhost-user, or a
	// detached ephemeral port). Populated at Start for every netdev-backed
	// driver -- afxdp included, which is what native BGP on an AF_XDP box
	// sends through.
	//
	// Published as an immutable snapshot rather than mutated in place:
	// ResolveEgressInTable reads it on the host-stack packet path while
	// AttachPort/DetachPort rewrite it, and an in-place `append` reassigns the
	// slice header -- a lock-free reader could otherwise observe the new length
	// against the old backing array. Readers do one atomic load. Start writes
	// it once before any reader exists (no worker or API goroutine has been
	// spawned yet); every later writer holds mapMu and replaces the whole
	// slice.
	portIfIndex atomic.Pointer[[]int]
	portGSO     []uint8 // physical port -> dataplane.GSOCap* mask of super-frame types TX carries intact
	closeAll    []func() error
	// dpdkShared is the packet memory that workers share with their dpdk ports, or nil (dpdkshared_linux.go).
	dpdkShared *sharedMemory
	shareDpdk  bool // there may be such memory

	// Ephemeral (hot-plugged) afpacket ports — docs/DESIGN-K8S-CNI.md M0.
	// inplacePort is the single afxdp port whose UMEM becomes the worker's
	// buffer pool in in-place mode (TERAPLANE_AFXDP_INPLACE=1, single-worker
	// shape only; the multi-queue shape resolves its per-queue pools inline).
	inplacePort *afxdp.Port
	// inplaceDeclinedOnce gates the one log line for a port whose mtu puts
	// it past in-place mode (afxdpInplace).
	inplaceDeclinedOnce sync.Once

	// afMulti is the single-worker afpacket MultiPort (nil in every other
	// branch); pktioMulti is its packetio twin (TERAPLANE_AFPACKET_PKTIO=1).
	// Exactly one is non-nil on the afpacket driver and hot-plug goes to it;
	// every other branch rejects hot-plug. ephPorts tracks live ephemeral
	// ports by device name; guarded by mapMu.
	afMulti    *afpacket.MultiPort
	pktioMulti *pktio.MultiPort
	ephPorts   map[string]*ephPort

	// connected is the connected-route plan last sent to the workers
	// (connected.go).
	connected connectedPub

	// tunnelPorts marks ports that are userspace tunnels (no kernel netdev):
	// their traffic must go through the graph, never out a raw socket.
	// Written only during Start (programTailscale), read lock-free thereafter.
	tunnelPorts map[uint16]bool
	// injectPorts marks dpdk ports with no kernel netdev (vfio-bound, or a
	// vdev the config names for nothing): host-stack egress goes through
	// the graph as it does for a tunnel, because there is no socket to
	// write to. Distinct from tunnelPorts because addAddr reads that one
	// for tunnel adjacency, which a dpdk port must not get. Written only
	// during Start (openDpdkDevice), read lock-free thereafter.
	injectPorts map[uint16]bool

	// hostInjFibs is InjectHostBatch's scratch (the table each packet of the
	// burst in hand is looked up in), kept so a burst allocates nothing.
	hostInjMu   sync.Mutex
	hostInjFibs []int64
	// fibReady is set by the first ApplyRoutes: before it the FIB is empty
	// and its "no route" means nothing. Read by resolveLocalUDPEgress.
	fibReady atomic.Bool
	// dpdkNoNetdev names the dpdk interfaces whose port has no usable kernel
	// netdev, decided in Start and read by the opener so both agree.
	dpdkNoNetdev map[string]bool
	// dpdkDevs holds each open dpdk device by interface name, for the port
	// counters and identity `show interfaces` reports (DpdkPort).
	dpdkDevs sync.Map
	// dpdkLinks is what the link follower needs of each open dpdk device
	// (dpdkLink), under mapMu: written by the opener, deleted at close.
	dpdkLinks map[string]dpdkLink
	// portMTUCap is the MTU a port is capped at below the pool's own ceiling
	// by the frame its backend was opened with: a dpdk PMD that would not
	// take the tier's MTU, an AF_XDP UMEM chunk, an afpacket or mlx5 frame
	// (PortMTUCeiling). Under mapMu.
	portMTUCap map[string]int
	// netdevMTUOrig is, per kernel-netdev port whose MTU the runner raised
	// (ensureNetdevMTU), the MTU it found and restores at close. Its keys are
	// also the record of which ports ARE kernel netdevs, which is what lets a
	// live mtu edit raise the netdev too without touching an unrelated device
	// that happens to share a tunnel's name (the kernel's own gre0). Under mapMu.
	netdevMTUOrig map[string]int
	// poolBufSize is how much a packet buffer holds in every worker's pool,
	// chosen from the config at Start (config.PoolBufSize). It cannot
	// change while the runner lives, so an mtu above what it carries is
	// refused at commit (PoolMTUCeiling).
	poolBufSize int
	// queuesDefaulted has the ports whose queue count this runner's start
	// took from the hardware, the configuration giving none (resolveQueues),
	// and that count. Written once, before the workers start.
	queuesDefaulted map[string]int
	// procsRaised says that this runner needs GOMAXPROCS raised (goprocs.go).
	procsRaised bool

	// AF_PACKET handles and AF_XDP ports by physical port, for the kernel's
	// own RX drop counters (KernelRxDrops). Both backends report cumulative
	// per-handle totals; kdropsBase carries the totals of handles that have
	// since detached (ephemeral-port churn), so a re-attached port never
	// under-counts. kdrops holds the last published total per port and
	// kdropsMu makes concurrent readers safe.
	afHandles  map[uint16]*afpacket.Handle
	pktioPorts map[uint16][]*pktio.Port
	xdpPorts   map[uint16][]*afxdp.Port
	kdrops     map[uint16]uint64
	kdropsBase map[uint16]uint64
	// mismatchBase is the same carry-over for RxRingMismatch.
	mismatchBase map[uint16]uint64
	kdropsMu     sync.Mutex
	mu           sync.Mutex // guards Exec fan-out ordering (single sequencer)
	stopOnce     sync.Once

	// Cross-worker dynamic-neighbor publication (multi-worker only). A worker
	// that learns a neighbor (ARP/ND reply) pushes it here; publishNeighbors
	// drains, coalesces, and fans it to every replica via ExecEach so all
	// resolve consistently (docs/DESIGN-ARP.md queue-0 ownership). nil channel =
	// single worker (learning stays local).
	neighEvents chan dataplane.NeighborEvent
	// neighRefresh carries refresh-only events (an IPv6 advertisement this
	// replica could not use). Separate and smaller on purpose: they originate
	// from unauthenticated packets any host on the segment can send, so a flood
	// of them must not be able to displace the create-capable learns above.
	neighRefresh chan dataplane.NeighborEvent
	neighStop    chan struct{}
	neighWG      sync.WaitGroup
	// The link monitor (link.go). linkWG is its goroutines (the monitor and
	// the peer poller; the PMD poller has linkPMDDone); linkMu guards every
	// other field here. Lock order:
	// linkMu, then noteMu.
	linkStop     chan struct{}
	linkWG       sync.WaitGroup
	linkPMDDone  chan struct{} // closed when the PMD poller has ended: not in linkWG, its stop is bounded (linkPMDJoin)
	linkMu       sync.Mutex
	linkWatches  map[string]*linkWatch // port name -> the port, whatever its source (linksource.go)
	linkByIndex  map[int][]string      // ifindex -> the ports on that netdev (netlink reads one device for all of them)
	linkPollKick chan struct{}         // a read a machine is owed, handed to the peer poller (pollKick)
	linkPMDKick  chan struct{}         // the same, handed to the poller of the sources that may block
	operWake     chan struct{}         // the monitor is to look at the deadlines again (operKick)
	// linkOpenAt is when the backend open of each port began (before a dpdk
	// Open, which waits for carrier, and before an AF_XDP bind), and
	// linkStartAt when this runner's opening of the ports began: the physical
	// restart a port's grace runs from, for a port with no time of its own.
	// Written before the monitor starts.
	linkOpenAt  map[string]time.Time
	linkStartAt time.Time
	link        map[string]linkReading // interface -> its link, as last seen
	linkCarry   map[string]linkCarried // what the runner this one replaced last saw and noted (StartCarrying)
	linkNoters  map[string]*linkNoter  // interface -> its change logging (linkNoteGap)
	linkStopped bool                   // the monitor stopped: no more notes, links unknown
	// Whether routing may use each followed port (operlink.go): one machine
	// per port the link monitor follows, fed by the monitor's reads. linkMu
	// guards the machines, the carry and operLast; what is published of them
	// (operView, operRev) is read with no lock.
	operMachines map[string]*operMachine             // by port name, as linkWatches
	operCarry    map[string]operCarried              // what the runner this one replaced knew of each port's device (StartCarrying): read, never written
	operLast     time.Time                           // the time of the last input to a machine: none is given an earlier one
	operView     atomic.Pointer[map[string]OperLink] // port -> routing may use it, and its last loss; a map is never written once stored
	operRev      atomic.Uint64                       // grows with each change of an OperEligible answer, and once when the first reads are made
	operBell     atomic.Bool                         // a revision was recorded that the hook has not been rung for
	operQuiet    atomic.Bool                         // the first reads and bonds are being made: ring for nothing yet (runWatches)
	operHook     atomic.Pointer[func()]              // SetOperHook
	// The raw readings' doorbells (linkview.go): linkRawBell is a change not
	// rung for yet, linkHooks what OnLinkChange set, under linkHookMu alone.
	linkRawBell atomic.Bool
	linkHookMu  sync.Mutex
	linkHooks   map[uint64]func()
	linkHookSeq uint64
	operPrime   map[*operMachine]operPrimeState // the up hold each machine is in (operprime.go)
	primeBell   atomic.Bool                     // an up hold began that the prime hook has not been rung for
	primeHook   atomic.Pointer[func()]          // SetPrimeHook
	// testBridgeHook is called as each SetBridge begins (SetTestBridgeHook).
	testBridgeHook func(dev string, vid uint16, bridge string)
	// bondStop/bondWG drive the bond monitor (bondsync.go): member link
	// state, and LACP for the bonds that run it. bondMu serializes everything
	// that works out a bond's member state and writes it to the workers, and
	// guards the fields from bondSig to bondSeen but bondRead, which is under
	// linkMu.
	bondStop  chan struct{}
	bondWG    sync.WaitGroup
	bondMu    sync.Mutex
	bondSig   map[string]string              // bond -> the member state last written to the workers
	bondUp    map[string]bool                // bond -> it has a member to send on
	bondLooks map[string]map[string]bondLook // bond -> member -> its link at the bond's last look (syncBond)
	bondRead  map[string]map[string]bondLook // bond -> member -> as read for its machine's bundle (bondFeed); under linkMu
	lacp      map[string]*lacpBond           // the bonds that run LACP (lacp.go)
	lacpInit  bool                           // lacp has been built from the bonds
	// lacpBye holds, per bond, the leaving LACPDUs of a bundle that was given
	// up (lacpDiscard) until the bond's next syncBond sends them.
	bondAnnounced int             // interfaces announced by bondAnnounce (tests read it)
	annHold       bool            // a commit is being applied: a bond that comes up waits (bondMu)
	annHeld       map[string]bool // the bonds that came up meanwhile (bondMu)
	lacpBye       map[string][]dataplane.RawFrame
	// bondSeen is each bond's state as last reported (bondReport), so a
	// change is logged once.
	bondSeen map[string]bondSeen
	noteMu   sync.Mutex
	notes    []any // state changes not yet collected (DrainNotices)
	// The hooks rung when a bond's bondUp changes (AddBondHook),
	// after bondMu is released: bondBell says one is owed.
	bondHookMu sync.Mutex
	bondHooks  []*func()
	bondBell   atomic.Bool
	// bondWake wakes the bond monitor (bondKick): a member's reading changed.
	// Made before the link monitor starts, never replaced.
	bondWake chan struct{}
	// linkState, when set, answers for a member's link in place of the link
	// monitor's reading (tests).
	linkState func(string) bool
	// clock, when set, is the time a commit's bond change happens at (tests
	// that own the monitor's clock).
	clock func() time.Time
	// slow receives slow-protocol frames from the workers. Created at boot
	// when the configuration has a bond, never replaced.
	slow *slowSink
	// slowTx, when set, takes the LACPDUs instead of the workers (tests).
	slowTx func([]dataplane.RawFrame)

	// VRRP (vrrp.go). vrrpMu serializes everything that drives the virtual
	// routers and writes their state to the workers, and guards vrrp. It is
	// taken before bondMu, never after.
	vrrpMu sync.Mutex
	vrrp   vrrpState
	vrrpWG sync.WaitGroup
	// vrrpRx receives advertisements from the workers. Created once, never
	// replaced. vrrpWake wakes the monitor (vrrpKick).
	vrrpRx       *vrrpSink
	vrrpWake     chan struct{}
	vrrpWakeOnce sync.Once
	// vrrpSeen is the last known reading of each link VRRP reads (vrrpReading),
	// kept across the reads that fail after it. vrrpSeenMu guards it.
	vrrpSeenMu sync.Mutex
	vrrpSeen   map[config.Link]bool

	// DHCP clients (dhcp.go). dhcpMu serializes everything that drives them
	// and writes their leases to the workers, and guards dhcp. It is taken
	// after tsAddrMu (Rebind), never before. dhcpRx receives the replies from
	// the workers: created once, never replaced.
	dhcpMu sync.Mutex
	dhcp   dhcpState
	dhcpWG sync.WaitGroup
	dhcpRx dhcpSink

	// BFD sessions (bfd.go), the same way: bfdMu guards bfd and serializes
	// what drives the sessions; bfdRx receives the control packets from the
	// workers, created once, never replaced. bfdTx, when set, takes the
	// packets in place of ExecOne/InjectLocalFrom (tests).
	bfdMu sync.Mutex
	bfd   bfdState
	bfdWG sync.WaitGroup
	bfdRx bfdSink
	bfdTx func([]LocalInject)

	// natCGStore is the shared CGNAT session table, handed to every worker so
	// masquerade works multi-queue. nil when no masquerade/cgnat rule is
	// configured. natStoreKey fingerprints the config the store was built from
	// (external addresses + reserved ports); an unchanged key means a commit can
	// keep the store, and its sessions, alive.
	natCGStore  *dataplane.CGStoreHandle
	natStoreKey string
	// natLeaving are the stores that have been replaced while the workers can still have
	// them, and natGone has the counts of the stores before.
	// mapMu keeps all of this in step with natCGStore (setNATStore, retireNATStores,
	// natTotals).
	natLeaving []*dataplane.CGStoreHandle
	natGone    dataplane.CGTotals
	// natFrags is the NAT fragment table (dataplane/nat_frag.go), shared by
	// every worker and kept across commits; built on first use.
	natFrags     *dataplane.NATFragTable
	natFragsOnce sync.Once
	// natReserved is the reserved-port set of the last config (port-forwards
	// and dataplane UDP listeners, per external address). The store is told
	// what to add before the workers get the rules and what to drop after.
	natReserved map[uint32][]uint16
	// lastNATConfig is the config the current NAT program came from, kept so
	// observability can name a rule from a session's external address. A commit writes it,
	// under mapMu.
	lastNATConfig *config.Config
	// natLog is the attribution-log pipeline (natlog.go). nil unless a
	// `nat { logging { } }` block is configured.
	natLog *natLogger
	// natSweep drives the port-block hold-down from the control plane. Separate
	// from natLog because blocks are reclaimed whether or not an exporter is
	// configured.
	natSweep *natBlockSweeper
	// pcp is the Port Control Protocol service (pcp.go). nil unless
	// `nat { pcp { } }` is configured with a store to pin into. Atomic
	// because the API goroutine reads it (show, clear) while a commit
	// replaces it.
	pcp atomic.Pointer[pcpService]

	// flows is the shared generic flow table (flows.go), handed to every
	// worker like the NAT store. nil when the config needs none
	// (config.FlowTableNeeded). flowShape fingerprints the sizing it was
	// built from.
	//
	// Atomic because a live commit builds or retires the table
	// (execWithFlows) while API goroutines read it.
	flows     atomic.Pointer[dataplane.FlowHandle]
	flowShape flowShape
	flowSweep *flowSweeper
	// sessExpiry is the timer that expires the sessions of the DNAT store
	// and the policy conntrack (sessions.go). Guarded by mu.
	sessExpiry *sessionExpiry
	// sessNow is a test hook: the session clock (dataplane.SessionNowNS)
	// as the expiry timer reads it. nil = that clock.
	sessNow func() int64
	// aclTrackFlows is the TrackFlows the workers' ACL program was last
	// pushed with: SetFlows compares it to decide whether `flows { enable; }`
	// was just switched, which the ACL program carries.
	aclTrackFlows bool

	// dpi is the process-wide classification state: one classifier instance
	// per worker plus the shared application registry (dpi.go). nil = off.
	dpi *dpiSet

	// flowExport drains ended-flow records into IPFIX (flowexport.go).
	// nil = no collector configured.
	flowExport *flowExporter

	// geo is the compiled geo-IP table shared by every worker (geo.go). It is
	// an atomic pointer, not a plain field: a database download reloads it from
	// an HTTP handler goroutine while `show geoip` reads it from another, so
	// the swap and the reads must not race. The commit path and the download
	// handler are serialized above this by the engine; the atomic guards the
	// concurrent readers.
	// nil = no database configured.
	geo atomic.Pointer[geoSet]
}

// afpacketRxTimeout is the afpacket idle-poll cap (MultiPort.PollTimeout): how
// long a worker parks before draining its mailbox, i.e. the latency floor for
// locally-originated TX (host stack, ARP, ping) when RX is idle. Overridable via
// AFPACKET_RX_US knob (microseconds) for host-stack TX tuning.
var afpacketRxTimeout = func() time.Duration {
	if v := envknob.Get("AFPACKET_RX_US"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Microsecond
		}
	}
	return afpacket.DefaultPollTimeout
}()

// InterfaceMTUs reads back the L3 MTU worker 0's dataplane holds for each of
// the logical interfaces given: for one with no mtu set, its default (a
// tunnel's is not 1500). One round-trip for all of them, as LinkLocals6: the
// interface listing is sampled every second.
func (r *Runner) InterfaceMTUs(lifs []config.LogicalIf) map[config.LogicalIf]int {
	out := make(map[config.LogicalIf]int, len(lifs))
	if len(lifs) == 0 {
		return out
	}
	r.mapMu.RLock()
	ids := make(map[config.LogicalIf]uint16, len(lifs))
	for _, lif := range lifs {
		if id, ok := r.IfIDs[lif]; ok {
			ids[lif] = id
		}
	}
	r.mapMu.RUnlock()
	r.execWorker0(func(dp *dataplane.Dataplane) {
		for lif, id := range ids {
			out[lif] = int(dp.InterfaceMTU(id))
		}
	})
	return out
}

// FrameSize returns the batch size (a restart reuses it).
func (r *Runner) FrameSize() int { return r.frameSize }

// IfID resolves a logical interface (read-locked; handlers race commits).
func (r *Runner) IfID(lif config.LogicalIf) (uint16, bool) {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	id, ok := r.IfIDs[lif]
	return id, ok
}

// IfPresent reports whether lif is an interface of this runner. A runner with
// no interface map (the bare Runner some engine tests use, which programs
// nothing) has every interface.
func (r *Runner) IfPresent(lif config.LogicalIf) bool {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	if r.IfIDs == nil {
		return true
	}
	_, ok := r.IfIDs[lif]
	return ok
}

// IfNames returns ifID → display name.
func (r *Runner) IfNames() map[uint16]string {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	out := make(map[uint16]string, len(r.IfIDs))
	for lif, id := range r.IfIDs {
		if lif.VLAN != 0 || lif.Device == config.IRBDevice { // irb.0 is a unit
			out[id] = fmt.Sprintf("%s.%d", lif.Device, lif.VLAN)
		} else {
			out[id] = lif.Device
		}
	}
	return out
}

// FibID resolves a table name.
func (r *Runner) FibID(name string) (dataplane.FibID, bool) {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	id, ok := r.FibIDs[tableOr(name)]
	return id, ok
}

// FibName resolves a FibID back to its table name (for observability, e.g. a
// next-table leak's target). Empty if unknown.
func (r *Runner) FibName(id dataplane.FibID) string {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	for n, f := range r.FibIDs {
		if f == id {
			return n
		}
	}
	return ""
}

// TableNames returns the configured routing tables (VRFs), "main" first then
// the rest sorted.
func (r *Runner) TableNames() []string {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	rest := make([]string, 0, len(r.FibIDs))
	for n := range r.FibIDs {
		if n != "main" {
			rest = append(rest, n)
		}
	}
	sort.Strings(rest)
	return append([]string{"main"}, rest...)
}

// PortOf returns a device's physical port index. Hot-plug (AttachPort /
// DetachPort) rewrites the map at runtime, so this takes mapMu: an unlocked
// read races the CNI attach path and can trip Go's concurrent map read/write
// throw, which kills the daemon.
func (r *Runner) PortOf(dev string) uint16 {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	return r.Ports[dev]
}

// PortIndex reports a device's physical port and whether it has one at all.
// Virtual interfaces (tailscale, tunnels, loopback, bonds) have none, and for
// those PortOf's zero value is indistinguishable from port 0, so anything
// reading per-port counters by name must use this instead.
func (r *Runner) PortIndex(dev string) (uint16, bool) {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	p, ok := r.Ports[dev]
	return p, ok
}

// TxPort returns what a frame injected for dev names as its port (the
// dataplane's RawFrame.Port): a physical interface's own port, or for a bond
// its logical interface, which the dataplane resolves to a member per frame.
func (r *Runner) TxPort(dev string) (uint16, bool) {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	if p, ok := r.Ports[dev]; ok {
		return p, true
	}
	if b, ok := r.bonds[dev]; ok {
		return b.ifID, true
	}
	return 0, false
}

// portIfIndexes returns the current port -> kernel-ifindex snapshot. The
// result is never mutated in place; treat it as read-only.
func (r *Runner) portIfIndexes() []int {
	if p := r.portIfIndex.Load(); p != nil {
		return *p
	}
	return nil
}

// PortIfIndex is the kernel ifindex a port was opened on (0: none, or no
// such port).
func (r *Runner) PortIfIndex(port uint16) int {
	if pif := r.portIfIndexes(); int(port) < len(pif) {
		return pif[port]
	}
	return 0
}

// verifyPortIfIndexes re-resolves each netdev-backed interface and reports the
// first whose kernel ifindex no longer matches what Start published. Ports
// with no netdev (memif/vhost-user, ifindex 0) are skipped -- there is nothing
// to re-resolve.
func (r *Runner) verifyPortIfIndexes(ifNames []string) error {
	pif := r.portIfIndexes()
	for i, n := range ifNames {
		if i >= len(pif) || pif[i] == 0 {
			continue
		}
		_, idx, err := ifaceMACIndex(n)
		if err != nil {
			return fmt.Errorf("interface %s vanished while its sockets were opening: %w", n, err)
		}
		if idx != pif[i] {
			return fmt.Errorf("interface %s changed kernel ifindex while its sockets were opening (%d -> %d); "+
				"it was renamed or replugged -- restart once the interfaces are stable", n, pif[i], idx)
		}
	}
	return nil
}

// setPortIfIndexLocked publishes a new port -> ifindex table with port set to
// idx, growing it if needed. Callers hold mapMu.
func (r *Runner) setPortIfIndexLocked(port uint16, idx int) {
	old := r.portIfIndexes()
	n := len(old)
	if int(port) >= n {
		n = int(port) + 1
	}
	next := make([]int, n)
	copy(next, old)
	next[port] = idx
	r.portIfIndex.Store(&next)
}

// trackAFHandle registers an AF_PACKET handle under its physical port so
// KernelRxDrops can poll it.
func (r *Runner) trackAFHandle(port uint16, h *afpacket.Handle) {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	if r.afHandles == nil {
		r.afHandles = map[uint16]*afpacket.Handle{}
		r.kdrops = map[uint16]uint64{}
	}
	r.afHandles[port] = h
}

// trackPktioPort registers a packetio adapter port under its physical port so
// KernelRxDrops can poll it -- the packetio twin of trackAFHandle.
// A multi-queue interface is SEVERAL adapter ports under one logical port
// (mlx5 opens one per hardware queue), so this appends and the readers sum --
// the same shape trackXDPPort uses, and for the same reason: assigning would
// leave every queue but the last uncounted.
func (r *Runner) trackPktioPort(port uint16, p *pktio.Port) {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	if r.pktioPorts == nil {
		r.pktioPorts = map[uint16][]*pktio.Port{}
	}
	if r.kdrops == nil {
		r.kdrops = map[uint16]uint64{}
	}
	r.pktioPorts[port] = append(r.pktioPorts[port], p)
}

// untrackPktioPort drops a port's adapter (detach), folding its accumulated
// kernel drops into the port's base exactly as untrackAFHandle does.
func (r *Runner) untrackPktioPort(port uint16) {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	for _, p := range r.pktioPorts[port] {
		if mm, _ := p.BackendCounter("copy_mismatch"); mm > 0 {
			if r.mismatchBase == nil {
				r.mismatchBase = map[uint16]uint64{}
			}
			r.mismatchBase[port] += mm
		}
		if drops := p.KernelDrops(); drops > 0 {
			if r.kdropsBase == nil {
				r.kdropsBase = map[uint16]uint64{}
			}
			r.kdropsBase[port] += drops
		}
	}
	delete(r.pktioPorts, port)
}

// untrackAFHandle drops a port's handle (detach), folding the total it already
// accumulated into the port's base: the loss happened, so it stays counted
// even if the port is later re-attached with a fresh handle.
func (r *Runner) untrackAFHandle(port uint16) {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	if h := r.afHandles[port]; h != nil {
		if drops, err := h.KernelDrops(); err == nil && drops > 0 {
			if r.kdropsBase == nil {
				r.kdropsBase = map[uint16]uint64{}
			}
			r.kdropsBase[port] += drops
		}
	}
	delete(r.afHandles, port)
}

// RxOversize reports, per physical port, frames the kernel delivered larger
// than one packet buffer: a receive-side offload (GRO/LRO) coalesced several
// segments into a super-frame this driver cannot forward. Empty for
// non-afpacket ports.
func (r *Runner) RxOversize() map[uint16]uint64 {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	out := map[uint16]uint64{}
	for port, h := range r.afHandles {
		if n := h.RxOversize; n > 0 {
			out[port] = n
		}
	}
	for port, ps := range r.pktioPorts { // the packetio adapter's own counter
		var n uint64
		for _, p := range ps {
			n += p.RxOversize
		}
		if n > 0 {
			out[port] = n
		}
	}
	for port, ps := range r.xdpPorts { // afxdp clips the same way, on its own counter
		var n uint64
		for _, p := range ps {
			n += p.RxOversize
		}
		if n > 0 {
			out[port] = n
		}
	}
	r.mapMu.RLock()
	for dev, p := range r.vhostPorts { // a guest frame larger than one buffer
		n := p.RxOversize()
		for _, qp := range r.vhostQueuePorts[dev] {
			n += qp.RxOversize()
		}
		if n > 0 {
			out[p.Port()] += n
		}
	}
	r.mapMu.RUnlock()
	return out
}

// afxdpTxClosed marks an AF_XDP transmit failure in the errno map returned by
// TxDrops. AF_XDP reports no errno, so a negative sentinel distinguishes "the
// send call failed" from 0, which means no reason is known.
const afxdpTxClosed int32 = -1

// TxDrops returns, per physical port, packets abandoned because the send
// failed permanently, together with the last errno seen on that port. Like
// KernelRxDrops this is loss with no drop reason in the graph: the packet was
// forwarded correctly and then died at the socket. afxdp reports its own
// software TX drops (no TX frame free, or a chain the backstop refused) on the
// same field; it has no errno to report with them.
func (r *Runner) TxDrops() (map[uint16]uint64, map[uint16]int32) {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	drops := make(map[uint16]uint64, len(r.afHandles))
	errnos := make(map[uint16]int32, len(r.afHandles))
	for port, h := range r.afHandles {
		if h.TxDrops > 0 {
			drops[port] = h.TxDrops
			errnos[port] = h.TxLastErrno
		}
	}
	for port, ps := range r.pktioPorts {
		var dropped, errs uint64
		for _, p := range ps {
			dropped += p.TxDropped
			errs += p.TxErrors
		}
		if dropped > 0 {
			drops[port] = dropped
			if errs > 0 {
				// The adapter keeps no errno either; same sentinel as afxdp,
				// meaning "the transmit call failed" rather than congestion.
				errnos[port] = afxdpTxClosed
			}
		}
	}
	for port, ps := range r.xdpPorts {
		var dropped, errs uint64
		for _, p := range ps {
			dropped += p.TxDropped
			errs += p.TxErrors
		}
		if dropped > 0 {
			drops[port] = dropped
			if errs > 0 {
				// AF_XDP carries no errno, so -1 marks "the transmit call
				// itself failed" as distinct from 0, which means the drops were
				// ordinary congestion with no reason attached.
				errnos[port] = afxdpTxClosed
			}
		}
	}
	r.mapMu.RLock()
	for dev, p := range r.vhostPorts { // the guest's RX ring was full, or its buffers too small
		full, over := p.TxDrops(), p.TxOversize()
		for _, qp := range r.vhostQueuePorts[dev] {
			full += qp.TxDrops()
			over += qp.TxOversize()
		}
		if full+over > 0 {
			drops[p.Port()] += full + over
			if full == 0 {
				errnos[p.Port()] = txOversizeOnly
			}
		}
	}
	r.mapMu.RUnlock()
	return drops, errnos
}

// txOversizeOnly marks, in the errno map returned by TxDrops, a port whose
// every transmit drop was a frame its backend could not carry whole (see
// TxOversize): a size problem, not congestion and not a dead socket.
const txOversizeOnly int32 = -2

// TxOversize reports, per physical port, packets forwarded to the port that
// its backend could not send whole: longer than the AF_XDP UMEM chunk or the
// afpacket frame the port was opened with, or than a vhost-user guest's
// receive buffer when the guest did not negotiate mergeable buffers. Each is
// also inside TxDrops; this names the ones whose fix is a size.
func (r *Runner) TxOversize() map[uint16]uint64 {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	out := map[uint16]uint64{}
	for port, ps := range r.pktioPorts {
		var n uint64
		for _, p := range ps {
			n += p.TxOversize
		}
		if n > 0 {
			out[port] = n
		}
	}
	for port, ps := range r.xdpPorts {
		var n uint64
		for _, p := range ps {
			n += p.TxOversize
		}
		if n > 0 {
			out[port] = n
		}
	}
	r.mapMu.RLock()
	for dev, p := range r.vhostPorts {
		n := p.TxOversize()
		for _, qp := range r.vhostQueuePorts[dev] {
			n += qp.TxOversize()
		}
		if n > 0 {
			out[p.Port()] += n
		}
	}
	r.mapMu.RUnlock()
	return out
}

// trackXDPPort registers an AF_XDP socket for kernel-drop and syscall
// accounting. A multi-queue interface opens ONE SOCKET PER QUEUE and they all
// belong to the same logical port, so this appends rather than assigns and the
// readers sum across the queues. Registering only the single-socket shape left
// every multi-queue router with no XSK counters at all: no rx-ring-full, no
// fill-empty, no kernel drops, on exactly the configuration that runs in
// production.
func (r *Runner) trackXDPPort(port uint16, p *afxdp.Port) {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	if r.xdpPorts == nil {
		r.xdpPorts = map[uint16][]*afxdp.Port{}
	}
	if r.kdrops == nil {
		r.kdrops = map[uint16]uint64{}
	}
	r.xdpPorts[port] = append(r.xdpPorts[port], p)
}

// NAPITuning reports, per afxdp port, the NAPI settings the AF_XDP library
// applied to the interface (all queues of a port share one interface, so the
// first socket's answer speaks for the port). Empty for other drivers.
func (r *Runner) NAPITuning() map[uint16]string {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	out := map[uint16]string{}
	for port, ps := range r.xdpPorts {
		for _, p := range ps {
			if t := p.NAPITuning(); t != "" {
				out[port] = t
				break
			}
		}
	}
	return out
}

// XskStats returns the disaggregated kernel XSK counters per afxdp port.
func (r *Runner) XskStats() map[uint16]afxdp.XskStats {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	out := map[uint16]afxdp.XskStats{}
	for port, ps := range r.xdpPorts {
		var sum afxdp.XskStats
		for _, p := range ps {
			st, err := p.Stats()
			if err != nil {
				continue
			}
			sum.RxDropped += st.RxDropped
			sum.RxInvalid += st.RxInvalid
			sum.RxRingFull += st.RxRingFull
			sum.FillEmpty += st.FillEmpty
			sum.TxInvalid += st.TxInvalid
			sum.TxRingEmpty += st.TxRingEmpty
			sum.Received += st.Received
			sum.Polls += st.Polls
			sum.Kicks += st.Kicks
			sum.KicksSuppressed += st.KicksSuppressed
		}
		out[port] = sum
	}
	return out
}

// RxRingMismatch returns, per physical port, how many packets the low-latency
// AF_PACKET ring took off the socket queue that were not the packet their ring
// slot described (packetio's copy_mismatch). It stays at zero on a kernel that
// behaves as the ring expects, and every kernel it has run on does; a value
// here means this one does not, and the remedy is the block ring
// (TERAPLANE_AFPACKET_LOW_LATENCY=0). Ports at zero are left out.
//
// It also says so in the log, once a port, the first time it finds a count:
// the sampler reads this every second, so a kernel that misbehaves is
// reported while the port runs and not only when it closes.
func (r *Runner) RxRingMismatch() map[uint16]uint64 {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	out := map[uint16]uint64{}
	for port, n := range r.mismatchBase {
		out[port] = n
	}
	for port, ps := range r.pktioPorts {
		for _, p := range ps {
			n, _ := p.BackendCounter("copy_mismatch")
			if n == 0 {
				continue
			}
			out[port] += n
			if !p.MismatchSaid.Swap(true) {
				warnRingMismatch(p.Name(), n)
			}
		}
	}
	return out
}

// FailedQueues is what a physical port's failed queues come to: how many,
// receive and transmit counted separately, and why one of them failed.
type FailedQueues struct {
	Count int
	Why   string
}

// FailedQueues returns the physical ports with queues that have failed
// (packetio's ErrQueueFailed; pktio.Port.QueueErr). Without this a dead receive
// queue looks like a quiet link and a dead transmit queue like a full ring. It
// also says so in the log, once for each queue pair, as RxRingMismatch does: the
// sampler asks every second. Each queue has one pktio.Port here, however many
// workers send on it, so it is counted once. Only the ports in pktioPorts are
// asked: an AF_XDP port has no such error today.
func (r *Runner) FailedQueues() map[uint16]FailedQueues {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	out := map[uint16]FailedQueues{}
	for port, ps := range r.pktioPorts {
		for _, p := range ps {
			n, why := p.QueueErr()
			if n == 0 {
				continue
			}
			f := out[port]
			if f.Count == 0 {
				f.Why = why.Error()
			}
			f.Count += n
			out[port] = f
			if !p.FailedSaid.Swap(true) {
				slog.Error("a queue of the network card has failed. "+api.FailedQueueAdvice,
					"interface", p.Name(), "why", why)
			}
		}
	}
	return out
}

// KernelRxDrops returns, per physical port, the cumulative count of packets
// the KERNEL discarded on that port's receive path (AF_PACKET's tp_drops, or
// the summed AF_XDP XSK rx drop counters; see XskStats for the breakdown)
// because the dataplane did not read them in time.
//
// This is the one form of loss a forwarding plane causes but cannot otherwise
// see: it is upstream of every dataplane counter and absent from the netdev's
// rx_dropped, so it is indistinguishable from a lossy link. Both backends
// return cumulative totals; the map here just keeps the last value of ports
// whose handles have since closed. Empty for other drivers.
func (r *Runner) KernelRxDrops() map[uint16]uint64 {
	r.kdropsMu.Lock()
	defer r.kdropsMu.Unlock()
	for port, h := range r.afHandles {
		if drops, err := h.KernelDrops(); err == nil {
			r.kdrops[port] = r.kdropsBase[port] + drops
		}
	}
	for port, ps := range r.pktioPorts {
		var drops uint64
		for _, p := range ps {
			drops += p.KernelDrops()
		}
		r.kdrops[port] = r.kdropsBase[port] + drops
	}
	for port, ps := range r.xdpPorts {
		var drops uint64
		ok := false
		for _, p := range ps {
			if st, err := p.Stats(); err == nil {
				drops += st.RxDrops()
				ok = true
			}
		}
		if ok {
			r.kdrops[port] = r.kdropsBase[port] + drops
		}
	}
	out := make(map[uint16]uint64, len(r.kdrops))
	for port, n := range r.kdrops {
		out[port] = n
	}
	return out
}

// MACOf returns a device's MAC as a display string.
func (r *Runner) MACOf(dev string) string {
	m, _ := r.MACBytes(dev)
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// MACBytes returns a device's MAC and whether the device has one. Callers in
// other packages must use this rather than indexing PortMAC directly — the map
// is rewritten by hot-plug, so an unsynchronized read can crash the daemon.
//
// A bond has no port of its own but does have a MAC: the one its frames
// carry, which its Linux twin must carry too.
func (r *Runner) MACBytes(dev string) ([6]byte, bool) {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	if b, ok := r.bonds[dev]; ok {
		return b.mac, true
	}
	m, ok := r.PortMAC[dev]
	return m, ok
}

// Start opens backends and launches workers programmed with cfg. The
// config must already be validated.
func Start(cfg *config.Config, frameSize int) (*Runner, error) {
	return StartCarrying(cfg, frameSize, nil)
}

// StartCarrying is Start for the runner that replaces another on a port
// restart: carry is what the one that stopped handed over (DHCPHandOver), and
// nil is none. A Start that fails has taken nothing from it.
func StartCarrying(cfg *config.Config, frameSize int, carry *DHCPCarry) (*Runner, error) {
	return start(cfg, frameSize, carry, 0, false)
}

// StartRecovering is StartCarrying for the runner that puts back the
// configuration a port restart could not replace. minPoolBuf is the packet
// buffer size of the runner that was stopped (PoolBufSize), and the new one
// is given buffers at least that large.
//
// A runner's buffers are sized from the configuration it starts on and stay
// that size, so the one that was stopped can have had larger buffers than its
// configuration now asks for: an mtu lowered by a live commit leaves them as
// they were, and an mtu that runner took live (the rollback of that commit,
// when it is a confirmed one) is still to be taken by the one that recovers.
// The buffer size is what is kept. What each port takes below it
// (PortMTUCeiling) is whatever the port gives when it is opened again.
//
// A start writes into cfg (the queue counts it resolves, resolveQueues), so
// a second attempt after one that failed is given a copy of its own.
func StartRecovering(cfg *config.Config, frameSize int, carry *DHCPCarry, minPoolBuf int) (*Runner, error) {
	return start(cfg, frameSize, carry, minPoolBuf, true)
}

// start is Start. minPoolBuf is a lower bound on the packet buffer size (0:
// none), and recovering says the start is StartRecovering's.
func start(cfg *config.Config, frameSize int, carry *DHCPCarry, minPoolBuf int, recovering bool) (*Runner, error) {
	inplace := dpdkInplace()
	if inplace && max(frameSize, 0)%pktio.SmallestSharedVector != 0 {
		slog.Warn("dpdk: packets are copied", "why", "-frame-size is not a multiple of what a card gives at once", "frame-size", frameSize, "card", pktio.SmallestSharedVector)
		inplace = false
	}
	if !inplace {
		return startPorts(cfg, frameSize, carry, minPoolBuf, recovering, false)
	}
	before := cfg.Clone()
	r, err := startPorts(cfg, frameSize, carry, minPoolBuf, recovering, true)
	if _, shared := errors.AsType[sharedOpenError](err); !shared {
		return r, err
	}
	// A device that does not start ends the memory it shares with the others, and the shared memory may have been what
	// another one lacked. With memory of its own for each they may all open.
	slog.Warn("dpdk: a port did not open while the ports share the workers' packet memory; all ports are opened again, and copy packets", "err", err)
	*cfg = *before
	return startPorts(cfg, frameSize, carry, minPoolBuf, recovering, false)
}

// dpdkInplace reports whether dpdk ports are to forward without a copy.
func dpdkInplace() bool { return envknob.Get("DPDK_INPLACE") == "1" }

// sharedOpenError is why a dpdk port did not open while the workers had memory for sharing.
type sharedOpenError struct{ error }

func (e sharedOpenError) Unwrap() error { return e.error }

// startPorts is one attempt of start. share says that dpdk ports may share the workers' packet memory.
func startPorts(cfg *config.Config, frameSize int, carry *DHCPCarry, minPoolBuf int, recovering, share bool) (*Runner, error) {
	if frameSize <= 0 {
		frameSize = 256
	}
	// Before any port opens: a daemon killed with a NIC narrowed or an offload
	// off left it so, and every reconciler below would read that as the host's
	// own setting. Entries of live processes (this one, on a port restart) are
	// skipped.
	afxdp.RecoverHostSettings()
	r := &Runner{
		linkStartAt:      linkNow(), // the physical restart of every port (operAttachLocked)
		Ports:            map[string]uint16{},
		IfIDs:            map[config.LogicalIf]uint16{},
		FibIDs:           map[string]dataplane.FibID{},
		BdIDs:            map[string]dataplane.BdID{},
		PortMAC:          map[string][6]byte{},
		memifPorts:       map[string]*memif.Port{},
		vhostPorts:       map[string]*vhostuser.Port{},
		vhostQueuePorts:  map[string][]*vhostuser.Port{},
		bviAddrs:         map[uint16][]netip.Prefix{},
		vxlanApplied:     map[string]*appliedVXLAN{},
		vxlanStatic:      map[string]*config.VXLANConfig{},
		vxlanLearned:     map[string]map[netip.Addr]bool{},
		vxlanLearnedMACs: map[string]map[[6]byte]netip.Addr{},
		vxlanAppliedMACs: map[string]map[[6]byte]netip.Addr{},
		greTuns:          map[string]greTunState{},
		bonds:            map[string]bondApplied{},

		mplsIfApplied:    map[uint16]bool{},
		mplsStaticLabels: map[uint32]mplsDesiredLabel{},
		mplsLcpLabels:    map[uint32]mplsDesiredLabel{},
		mplsLabelApplied: map[uint32]string{},

		frameSize:   frameSize,
		shareDpdk:   share,
		poolBufSize: max(config.PoolBufSize(cfg), minPoolBuf),
	}
	// deterministic ID assignment: main=0, others sorted at boot; later
	// creations append (create-only, never reused → IDs stay stable)
	r.FibIDs["main"] = 0
	names := make([]string, 0, len(cfg.Routing.Tables))
	for n := range cfg.Routing.Tables {
		if n != "main" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for i, n := range names {
		r.FibIDs[n] = dataplane.FibID(i + 1)
	}
	bdNames := make([]string, 0, len(cfg.Bridges))
	for n := range cfg.Bridges {
		bdNames = append(bdNames, n)
	}
	sort.Strings(bdNames)
	for i, n := range bdNames {
		r.BdIDs[n] = dataplane.BdID(i + 1)
	}

	ifNames := make([]string, 0, len(cfg.Interfaces))
	for n := range cfg.Interfaces {
		if n == config.IRBDevice || cfg.Interfaces[n].Tunnel != nil || cfg.Interfaces[n].Loopback != nil ||
			cfg.Interfaces[n].Bond != nil || cfg.Interfaces[n].Tailscale != nil || cfg.Interfaces[n].Wireguard != nil {
			continue // virtual interfaces (IRB, GRE, loopbacks, bonds, tailscale, wireguard): no port/MAC/socket
		}
		ifNames = append(ifNames, n)
	}
	sort.Strings(ifNames)
	// An interface with no queue count takes the queues the NIC has, capped
	// (queues.go): not choosing should mean the hardware, not one. The config layer cannot
	// do this -- it must not probe hardware, or the same file would validate
	// differently on two machines -- so it happens here, and it has to happen
	// BEFORE anything reads Queues. It used to sit 100 lines further down,
	// after the DPI classifiers had been sized from the count it was about to
	// change: one classifier built, sixteen workers started, and fifteen of
	// them silently classifying nothing.
	defaulted := resolveQueues(cfg, ifNames, hostCPULimits())
	r.queuesDefaulted = defaulted
	if recovering {
		if err := recoveryStartFault(); err != nil {
			r.close()
			return nil, err
		}
	}

	// port -> kernel ifindex, published for the host stack's GSO egress
	// (ResolveEgressInTable). Built here, in the one loop that assigns port
	// indices, so every netdev-backed driver gets it — afxdp included, which
	// is what native BGP on an AF_XDP box sends through. memif/vhost-user
	// have no kernel netdev and stay 0, which ResolveEgressInTable treats as
	// unreachable-from-the-kernel.
	pif := make([]int, len(ifNames))
	for i, n := range ifNames {
		r.Ports[n] = uint16(i)
		var mac [6]byte
		if ifc := cfg.Interfaces[n]; ifc.Driver == "memif" || ifc.Driver == "vhostuser" {
			// memif and vhost-user have no kernel netdev; the MAC comes from config.
			hw, err := net.ParseMAC(ifc.Mac)
			if err != nil || len(hw) != 6 {
				r.close()
				return nil, fmt.Errorf("interface %s: driver %s needs a valid mac: %v", n, ifc.Driver, err)
			}
			copy(mac[:], hw)
		} else if ifc.Driver == "dpdk" && (ifc.Mac != "" || !dpdkHasNetdev(n)) {
			// A dpdk port may have no kernel netdev at all (vfio, a vdev
			// named for nothing): a written mac wins, else the opener fills
			// the address the PMD reports (openDpdkDevice) and the ifindex
			// stays 0 -- host-stack egress then goes by injection
			// (injectPorts), not through a socket on a netdev.
			if ifc.Mac != "" {
				hw, err := net.ParseMAC(ifc.Mac)
				if err != nil || len(hw) != 6 {
					r.close()
					return nil, fmt.Errorf("interface %s: driver dpdk mac %q is not valid: %v", n, ifc.Mac, err)
				}
				copy(mac[:], hw)
			}
			// Whether this port has a usable netdev is decided ONCE, here,
			// and remembered: the opener consults the answer rather than
			// asking sysfs again. A netdev that exists but cannot be read
			// used to leave the ifindex 0 while the port was still counted
			// as netdev-backed, so it was in neither egress path -- every
			// packet the host stack sent out of it was dropped as
			// EgressNoNetdev, silently.
			netdev := dpdkHasNetdev(n)
			if netdev {
				if _, idx, err := ifaceMACIndex(n); err == nil {
					pif[i] = idx
				} else {
					slog.Warn("dpdk: the interface has a netdev that cannot be read; "+
						"treating the port as netdev-less, so host-stack traffic leaves by injection",
						"interface", n, "err", err)
					netdev = false
				}
			}
			if !netdev {
				if r.dpdkNoNetdev == nil {
					r.dpdkNoNetdev = map[string]bool{}
				}
				r.dpdkNoNetdev[n] = true
			}
		} else {
			var err error
			var idx int
			if mac, idx, err = ifaceMACIndex(n); err != nil {
				r.close()
				return nil, err
			}
			pif[i] = idx
		}
		r.PortMAC[n] = mac
	}
	r.portIfIndex.Store(&pif)

	// A bond's members are ports on a kernel netdev: its member I/O (the
	// LACPDUs, the steering of frames to and from a member) is built on
	// that. Validation refuses the case it can see -- a dpdk member
	// addressed by PCI -- but it must not probe hardware, so `driver dpdk`
	// with no device block, or a vdev, gets past it and only the runner can
	// tell whether a netdev is really there.
	for name, ifc := range cfg.Interfaces {
		if ifc.Bond == nil {
			continue
		}
		for _, m := range ifc.Bond.Members {
			if mi := cfg.Interfaces[m]; mi != nil && mi.Driver == "dpdk" && r.dpdkNoNetdev[m] {
				r.close()
				return nil, fmt.Errorf("interface %s: bond member %q is a dpdk port with no kernel netdev: "+
					"bond member I/O on a port without a kernel netdev is not supported; "+
					"bond members need a netdev", name, m)
			}
		}
	}

	// build the shared PAT session store before programming any worker, so
	// natConfigFor (per worker) hands them all the same store pointer.
	r.buildNATStore(cfg)
	// Same for the generic flow table: one table, every worker points at it.
	r.buildFlowTable(cfg)
	r.aclTrackFlows = cfg.System.Flows.Tracking()
	// Classification: one classifier per worker, built before any worker
	// starts so a failure is a start failure rather than a silent degradation.
	nw := 1
	for _, ifc := range cfg.Interfaces {
		if ifc.Queues > nw {
			nw = ifc.Queues
		}
	}
	dset, err := r.buildDPI(cfg, nw)
	if err != nil {
		r.close()
		return nil, err
	}
	r.dpi = dset
	// The geo-IP table, compiled once and shared by every worker (geo.go). A
	// bad database path is a start failure, like a bad collector.
	gset, err := r.buildGeo(cfg)
	if err != nil {
		r.close()
		return nil, err
	}
	r.geo.Store(gset)
	// Flow export, after the classifier so records can carry application
	// names. Built before any worker starts so a bad collector address is a
	// start failure rather than a silent absence of export.
	fexp, err := r.buildFlowExport(cfg)
	if err != nil {
		r.close()
		return nil, err
	}
	if fexp != nil {
		r.flowExport = fexp
		r.flows.Load().SetExporter(fexp.exp)
		// Started with the sweeper below, once the interfaces exist: the
		// first template message names them.
	}

	// newDP builds one worker's forwarder; identical config in every branch
	// below except the output count.
	// Offload passthrough (on by default for afpacket) carries a TSO
	// super-frame as a chain of pool buffers -- up to 33 of the 2048-byte
	// ones -- so a vector of them needs more buffers than the 8192 default:
	// a full 256-packet vector of worst-case chains alone is ~8.4k. The
	// count is derived from the tier so the jumbo tier, whose chains are a
	// quarter the length, does not pay four times the memory for a margin
	// it does not need (poolSizeFor).
	poolSize := workerPoolSize(cfg, r.poolBufSize) // 0 => dataplane default (8192)
	newDP := func(outputs int, pool *dataplane.BufferPool) *dataplane.Dataplane {
		c := dataplane.Config{Routes: -1, Outputs: outputs, PoolSize: poolSize, BufSize: r.poolBufSize, Pool: pool}
		forwarderFeatures(&c, cfg)
		return dataplane.NewForwarder(c)
	}
	var single string
	if len(ifNames) > 0 {
		single = ifNames[0]
	}
	// How many workers share tunnel-ingress forwarding. Only the multi-queue
	// AF_XDP path (below) can shard; every other shape keeps the single drainer.
	r.tunnelShardN = 1
	if len(tunnelTermIfNames(cfg)) > 0 && len(ifNames) == 1 && cfg.Interfaces[single].Queues > 1 {
		q := cfg.Interfaces[single].Queues
		want := tunnelShardsEnv() // 0 = auto: shard across every queue
		if want == 0 {
			want = q
		}
		r.tunnelShardN = clampShards(minInt(want, q))
	}
	if len(ifNames) == 1 && cfg.Interfaces[single].Queues > 1 {
		// multi-queue: exactly one interface, N queues, N workers (one per queue)
		ifc := cfg.Interfaces[single]
		if err := r.shareDpdkMemory(cfg, ifc.Queues); err != nil {
			r.close()
			return nil, err
		}
		ports, err := r.openMultiQueue(cfg, single, ifc.Queues, 0, r.afxdpInplace(cfg, single))
		if err != nil {
			r.close()
			return nil, err
		}
		r.awaitDpdkLinks()
		// afxdp never carries chains (see openMulti); vhost egress is
		// chain-aware. Sized here, at the one place that knows this shape
		// has exactly one port.
		r.portGSO = []uint8{0}
		if ifc.Driver == "vhostuser" {
			r.portGSO[0] = dataplane.GSOCapAll
		}
		for q := 0; q < ifc.Queues; q++ {
			// In-place mode: the worker's buffer pool IS its queue's UMEM, so
			// RX parses in the DMA'd frame and TX submits the same frame back
			// (hairpin completions, set at fleet open). One pool per queue —
			// each XSK socket has a private UMEM.
			pool := r.workerPool(q)
			if ifc.Driver == "afxdp" && r.afxdpInplace(cfg, single) {
				if ap, ok := ports[q].(*afxdp.Port); ok {
					pool = ap.UmemPool()
					if q == 0 {
						slog.Info("afxdp in-place mode: per-queue buffer pools are the UMEMs (TERAPLANE_AFXDP_INPLACE=1)", "iface", single, "queues", ifc.Queues)
					}
				}
			}
			dp := newDP(1, pool)
			if err := r.program(dp, cfg); err != nil {
				r.close()
				return nil, err
			}
			dp.Sink = r.wrapSink(cfg, ports[q])
			dp.SetWorkerID(q)
			r.attachDPI(dp) // after SetWorkerID: each worker owns its own classifier
			core := -1
			if q < len(ifc.Cores) {
				core = ifc.Cores[q]
			}
			r.Workers = append(r.Workers, newWorker(q, dp, r.wrapSource(cfg, ports[q], q), core))
		}
	} else if plan, err := config.PlanQueues(cfg); err != nil {
		// Validation runs the same planner, so this is reachable only for a
		// config that bypassed it; refuse rather than fall through to the
		// single-worker path, which would silently narrow every NIC to one
		// queue (reconcileQueues) -- the outcome the planner exists to avoid.
		r.close()
		return nil, err
	} else if plan != nil {
		// MULTI-INTERFACE topology (multiiface.go; docs/DESIGN-AFXDP.md,
		// "Multi-queue across interfaces"): any driver mix, worker k alone owns
		// receive queue k of every interface that has one and transmit queue k
		// of every interface, through its own workerPort. Every ring keeps one
		// reader or one writer, so there is no lock and no cross-worker handoff
		// anywhere -- the same invariant the vhost two-port bridge below rests
		// on. Which queues a worker owns is the planner's decision, not this
		// code's.
		if err := r.startMultiIface(cfg, plan, defaulted, newDP); err != nil {
			r.close()
			return nil, err
		}
	} else if q, ok := mqBridgeQueues(cfg, ifNames); ok {
		// MULTIQUEUE TWO-PORT BRIDGE (docs/DESIGN-VHOST-USER.md §12): worker k
		// exclusively owns queue pair k of BOTH member interfaces via its own
		// MultiPort, so every vring keeps its single-reader/single-writer
		// discipline — no locks, no cross-worker handoff. ifNames is sorted, so
		// MultiPort position (== dataplane port index) matches r.Ports.
		srvs := make([]*vhostuser.Server, len(ifNames))
		r.portGSO = make([]uint8, len(ifNames))
		for i, n := range ifNames {
			p, err := vhostuser.Open(vhostuser.Config{Name: n, Socket: cfg.Interfaces[n].Vhost.Socket})
			if err != nil {
				r.close()
				return nil, err
			}
			r.vhostPorts[n] = p // connection state / base stats
			r.closeAll = append(r.closeAll, p.Close)
			srvs[i] = p.Server()
			r.portGSO[i] = dataplane.GSOCapAll // vhost egress is chain-aware (see openMulti)
		}
		cores := cfg.Interfaces[single].Cores // first (sorted) interface names the pinning
		for k := 0; k < q; k++ {
			dp := newDP(len(ifNames), nil)
			if err := r.program(dp, cfg); err != nil {
				r.close()
				return nil, err
			}
			qports := make([]*vhostuser.Port, len(srvs))
			for i, s := range srvs {
				qports[i] = s.QueuePort(k)
				r.vhostQueuePorts[ifNames[i]] = append(r.vhostQueuePorts[ifNames[i]], qports[i])
			}
			mp := vhostuser.NewMultiPort(qports...)
			dp.Sink = r.wrapSink(cfg, mp)
			// Every multi-worker path must give its replicas DISTINCT ids:
			// sinks shared across workers pick per-worker scratch by this
			// index, so leaving them all at 0 puts every worker back on one
			// buffer (tundev.Device.scratch).
			dp.SetWorkerID(k)
			r.attachDPI(dp) // after SetWorkerID: each worker owns its own classifier
			core := -1
			if k < len(cores) {
				core = cores[k]
			}
			r.Workers = append(r.Workers, newWorker(k, dp, r.wrapSource(cfg, mp, k), core))
		}
	} else {
		// Single worker over a MultiPort of all interfaces. With no physical
		// interface at all (a tailscale node with no wired port, say) the
		// worker idles over an idlePort instead: the tunnel ingress drain and
		// the outer-transport queue still live on worker 0, so one worker is
		// required either way. Before the idlePort existed this path indexed
		// an empty interface list and the daemon panicked at boot.
		var iop ioPort
		if len(ifNames) == 0 {
			iop = &idlePort{}
		} else {
			mp, err := r.openMulti(cfg, ifNames)
			if err != nil {
				r.close()
				return nil, err
			}
			iop = mp
		}
		// In-place mode is possible only with exactly one afxdp interface
		// (one UMEM); openMulti stashed its port when eligible.
		pool := r.workerPool(0)
		if r.inplacePort != nil {
			pool = r.inplacePort.UmemPool()
		}
		dp := newDP(max(1, len(ifNames)), pool)
		if err := r.program(dp, cfg); err != nil {
			r.close()
			return nil, err
		}
		dp.Sink = r.wrapSink(cfg, iop)
		r.Workers = append(r.Workers, newWorker(0, dp, r.wrapSource(cfg, iop, 0), onlyWorkerCore(cfg, ifNames)))
	}

	// Every socket is bound now, so confirm the kernel ifindexes published
	// above still name the same netdevs. The names were resolved before the
	// drivers opened them; a rename or a replug in that window would leave the
	// host stack transmitting on an interface the dataplane does not own -- it
	// would send, so nothing would look broken. Refuse to start instead: at
	// boot the operator can fix it, whereas a silently mis-bound daemon is
	// found the way the AF_XDP egress bug was.
	if err := r.verifyPortIfIndexes(ifNames); err != nil {
		r.close()
		return nil, err
	}

	// Multi-worker: each replica learns neighbors independently, so publish a
	// learner's result to every peer (set the hook BEFORE launching workers to
	// avoid a race on dp.NeighborPublish).
	if len(r.Workers) > 1 {
		r.neighEvents = make(chan dataplane.NeighborEvent, 1024)
		r.neighRefresh = make(chan dataplane.NeighborEvent, 256)
		r.neighStop = make(chan struct{})
		for _, w := range r.Workers {
			w.dp.NeighborPublish = func(ev dataplane.NeighborEvent) {
				ch := r.neighEvents
				if ev.RefreshOnly {
					// Refresh-only events start life as an advertisement from
					// the segment -- unauthenticated, and emitted for targets
					// nobody here asked about. They get their own, smaller
					// queue so that a flood of them can only ever cost other
					// refreshes: the create-capable learns that ARP and ND
					// resolution actually depend on keep their full 1024.
					// Measured before this split: 30k adverts/s took 96% of the
					// shared queue and kept a BGP session down.
					ch = r.neighRefresh
				}
				select {
				case ch <- ev: // fan-out queued
				default: // full: drop; the neighbor re-learns on the next reply
				}
			}
		}
		r.neighWG.Add(1)
		go r.publishNeighbors()
	}

	// Every worker's dataplane learns which ports may carry a GSO super-frame
	// chain on egress; anywhere else the graph's MTU check treats a super-frame
	// as an ordinary oversize packet (PMTUD). Set before launch: workers read
	// it on the hot path.
	for _, w := range r.Workers {
		for port, types := range r.portGSO {
			w.dp.SetPortGSOTypes(uint16(port), types)
		}
	}

	// The expiry sweeper starts LAST, after every fallible step above has
	// succeeded. It holds the flow table and fans out into workers, and Start's
	// failure paths return without a Stop — so a sweeper started earlier would
	// outlive the runner that owns it, ticking into dead workers forever.
	r.startFlowSweep()
	r.startSessionExpiry()
	if r.flowExport != nil {
		r.flowExport.start()
	}

	r.initWorkerIdle(cfg)
	for _, w := range r.Workers {
		go w.run(r.frameSize)
	}
	// After the workers: the monitor's first act is to write each bond's
	// member state to all of them.
	if carry != nil {
		r.takeLinkCarry(carry.links, carry.linkOwed) // before any monitor notes something of its own
		r.takeOperCarry(carry.oper)
	}
	// The link monitor first: it reads every port and works every bond out
	// from those reads before it says it has started (bondFirst), and the
	// bond monitor goes on from there.
	r.startLinkMonitor(cfg)
	r.startBondMonitor()
	r.startVRRP(cfg)
	if carry != nil {
		// SetDHCP, the last step, takes them: a Start that failed before it
		// left the carry whole for the restore.
		r.dhcp.carry, r.dhcp.late = carry.clients, carry.pending
	}
	r.SetDHCP(cfg) // after the workers: it writes to them
	return r, nil
}

// publishNeighbors drains learned-neighbor events, coalesces a burst by key,
// and applies the batch to every worker replica in one fan-out — so a neighbor
// learned on the queue that received the ARP/ND reply resolves the adjacencies
// of ALL workers, not just the learner's.
//
// Two queues, not one. Create-capable learns (an ARP reply, an ND
// solicitation) come from traffic the router is part of; refresh-only events
// come from advertisements the segment sent us for targets nobody here asked
// about, which any host can produce at will. Keeping them apart means a flood
// of the second kind cannot cost us the first.
func (r *Runner) publishNeighbors() {
	defer r.neighWG.Done()
	type key struct {
		ifID uint16
		v6   bool
		ip4  uint32
		ip6  dataplane.IP6
	}
	kof := func(e dataplane.NeighborEvent) key {
		return key{e.IfID, e.V6, e.IP4, e.IP6}
	}
	// put coalesces by key, but a create-capable event OUTRANKS a refresh-only
	// one for the same neighbor. Plain last-wins would let an advertisement
	// that cannot create an entry displace the solicitation that could, and
	// every replica holding no entry would then get nothing — which an attacker
	// can arrange deliberately by flooding adverts for a real peer's address.
	//
	// Before either, an event learned after a loss of the link outranks one
	// learned before it (NeighborEvent.LossRev), which every replica that
	// cleaned up after the loss refuses: the two queues are drained in no
	// order, and a stale create kept over a fresh refresh would cost the
	// refresh for nothing.
	put := func(batch map[key]dataplane.NeighborEvent, e dataplane.NeighborEvent) {
		k := kof(e)
		if prev, ok := batch[k]; ok && (prev.LossRev > e.LossRev ||
			prev.LossRev == e.LossRev && e.RefreshOnly && !prev.RefreshOnly) {
			return
		}
		batch[k] = e
	}
	apply := func(first dataplane.NeighborEvent) {
		batch := map[key]dataplane.NeighborEvent{}
		put(batch, first)
		for draining := true; draining; {
			select {
			case e := <-r.neighEvents:
				put(batch, e)
			case e := <-r.neighRefresh:
				put(batch, e)
			default:
				draining = false
			}
		}
		evs := make([]dataplane.NeighborEvent, 0, len(batch))
		for _, e := range batch {
			evs = append(evs, e)
		}
		r.ExecEach(func(_ int, dp *dataplane.Dataplane) {
			for _, e := range evs {
				dp.ApplyNeighborEvent(e)
			}
		})
	}
	for {
		select {
		case <-r.neighStop:
			return
		case ev := <-r.neighEvents:
			apply(ev)
		case ev := <-r.neighRefresh:
			apply(ev)
		}
	}
}

// portCarriesVLANs reports whether a physical netdev will see 802.1Q-tagged
// frames, which is the only condition under which the NIC's RX VLAN offloads
// matter (internal/afxdp/vlanoffload_linux.go).
//
// Not simply len(ifc.VLANs) > 0. A bond member is REQUIRED to carry no
// subinterfaces of its own — validate.go refuses a member with any L3 config,
// because the bond owns it — while `bond0.<vid>` routed subinterfaces are a
// supported topology. So the member, which is the netdev afxdp actually binds,
// always answers "no VLANs" while tagged frames arrive on it all day. Asking
// the member alone silently skipped the enforcement on every bonded trunk.
//
// One helper rather than an expression at each open site, so a fourth site
// cannot quietly default to false.
func portCarriesVLANs(cfg *config.Config, dev string) bool {
	if ifc := cfg.Interfaces[dev]; ifc != nil && len(ifc.VLANs) > 0 {
		return true
	}
	for _, ifc := range cfg.Interfaces {
		if ifc.Bond == nil || len(ifc.VLANs) == 0 {
			continue
		}
		for _, m := range ifc.Bond.Members {
			if m == dev {
				return true
			}
		}
	}
	return false
}

// isAFPacketDriver reports whether a config driver string names the afpacket
// backend, including its deprecated alias. The only place the alias string
// appears in this package.
func isAFPacketDriver(d string) bool { return d == "afpacket" || d == "afpacketmmap" }

// openMulti opens ifNames under ONE driver, one queue each, for the single
// worker. A mix of drivers never arrives here: the planner claims it
// (multiiface.go), so the switch below may read the first interface's driver
// for all of them.
func (r *Runner) openMulti(cfg *config.Config, ifNames []string) (ioPort, error) {
	driver := cfg.Interfaces[ifNames[0]].Driver
	if isAFPacketDriver(driver) {
		// "afpacketmmap" is a deprecated alias. There used to be a separate
		// PACKET_MMAP backend; driver afpacket now uses the mmap RX ring itself
		// and measured faster than that backend (whose TPACKET_V2 TX ring lost
		// to sendmmsg), so old configs keep working and everyone lands on one
		// implementation.
		driver = "afpacket"
	}
	switch driver {
	case "afpacket":
		if pktioAFPacketEnabled() {
			return r.openMultiPktioAFPacket(cfg, ifNames)
		}
		if afpacketLowLatencyAsked() {
			slog.Warn("TERAPLANE_AFPACKET_LOW_LATENCY=1 has no effect with TERAPLANE_AFPACKET_PKTIO=0: " +
				"the native AF_PACKET implementation has only the block receive ring")
		}
		hs := make([]*afpacket.Handle, len(ifNames))
		for i, n := range ifNames {
			if err := r.ensureNetdevMTU(n, portMaxMTU(cfg, n)); err != nil {
				return nil, fmt.Errorf("afpacket %w", err)
			}
			h, err := afpacket.Open(n)
			if err != nil {
				return nil, err
			}
			hs[i] = h
			r.closeAll = append(r.closeAll, h.Close)
		}
		mp := afpacket.NewMultiPort(hs...)
		mp.PollTimeout = afpacketRxTimeout // idle poll cap = locally-originated TX latency floor
		r.portGSO = make([]uint8, len(hs))
		for i, h := range hs {
			// VNET_HDR passthrough: chains may egress intact, per type the
			// netdev segments (afpacketGSOTypes).
			r.portGSO[i] = afpacketGSOTypes(ifNames[i], h.GSOEnabled())
			warnUDPGSOReceive(ifNames[i], h.GSOEnabled())
			r.trackAFHandle(uint16(i), h) // port -> handle, for kernel RX-ring drops
		}
		r.afMulti = mp // enables ephemeral-port hot-plug (AttachPort/DetachPort)
		return mp, nil
	case "afxdp":
		ps := make([]*afxdp.Port, len(ifNames))
		inplace := len(ifNames) == 1 && r.afxdpInplace(cfg, ifNames[0]) // one iface = one UMEM
		for i, n := range ifNames {
			ifc := cfg.Interfaces[n]
			// The physical restart of this port: its bind (and an MTU it is
			// given first) may reset the NIC, and its grace runs from here,
			// not from when the first port was opened (operAttachLocked).
			r.markLinkOpen(n)
			if err := r.ensureNetdevMTU(n, portMaxMTU(cfg, n)); err != nil {
				return nil, fmt.Errorf("afxdp %w", err)
			}
			// Library-default UMEM and ring sizes: deeper values were measured
			// and changed nothing (the fill-empty stalls are cadence, not
			// capacity; docs/RESULTS-TAILSCALE-HEAD2HEAD.md round 5). The
			// chunk alone follows the MTU (afxdpFrameSizeFor), and above one
			// chunk the socket goes multi-buffer.
			frame := portFrameFor(cfg, n)
			p, err := afxdp.Open(n, afxdp.Config{Generic: ifc.Generic, ZeroCopy: ifc.ZeroCopy,
				TxReuseRxFrames: inplace, HasVLANs: portCarriesVLANs(cfg, n),
				FrameSize:   afxdpFrameSizeFor(r.poolBufSize, frame),
				MultiBuffer: afxdpMultiBufferFor(frame)})
			if err != nil {
				return nil, err
			}
			ps[i] = p
			r.closeAll = append(r.closeAll, p.Close)
			r.trackXDPPort(uint16(i), p)
			if err := r.checkPortFrame(cfg, n, "afxdp", p.MaxFrame()); err != nil {
				return nil, err
			}
		}
		if inplace {
			r.inplacePort = ps[0]
			slog.Info("afxdp in-place mode: buffer pool is the UMEM (TERAPLANE_AFXDP_INPLACE=1)", "iface", ifNames[0])
		}
		// An XSK socket sends one UMEM frame per packet and cannot carry a
		// buffer chain, so no afxdp port is ever GSO-capable: super-frames are
		// software-segmented before egress. Stated rather than left to a nil
		// slice, so the guarantee survives a refactor.
		r.portGSO = make([]uint8, len(ps))
		return afxdp.NewMultiPort(ps...), nil
	case "mlx5":
		return r.openMultiMlx5(cfg, ifNames)
	case "dpdk":
		return r.openMultiDpdk(cfg, ifNames)
	case "memif":
		ps := make([]*memif.Port, len(ifNames))
		for i, n := range ifNames {
			p, err := r.openMemif(cfg, n)
			if err != nil {
				return nil, err
			}
			ps[i] = p
		}
		return memif.NewMultiPort(ps...), nil
	case "vhostuser":
		ps := make([]*vhostuser.Port, len(ifNames))
		for i, n := range ifNames {
			v := cfg.Interfaces[n].Vhost
			p, err := vhostuser.Open(vhostuser.Config{Name: n, Socket: v.Socket})
			if err != nil {
				return nil, err
			}
			ps[i] = p
			r.vhostPorts[n] = p
			r.closeAll = append(r.closeAll, p.Close)
		}
		// vhost egress is chain-aware and capability-gates per guest itself
		// (passthrough or dropPeer), so the graph may pass chains to it.
		r.portGSO = make([]uint8, len(ps))
		for i := range r.portGSO {
			r.portGSO[i] = dataplane.GSOCapAll
		}
		return vhostuser.NewMultiPort(ps...), nil
	}
	return nil, fmt.Errorf("unknown driver %q", driver)
}

// openMultiQueue opens one interface as N independent queues, returning one
// ioPort per queue (each driven by its own worker). afxdp uses N XSK sockets on
// distinct NIC queues; vhost-user uses ONE backend connection carrying N virtio
// queue pairs (each QueuePort drives one pair). Drivers without a queue concept
// are rejected — the caller only reaches here when Queues > 1.
//
// port is the dataplane port index the interface occupies: 0 for the
// one-interface shape, its position in sorted ifNames for the multi-interface
// one. It was hardcoded to 0, which is exactly the assumption that has to go
// for a second interface to exist.
func (r *Runner) openMultiQueue(cfg *config.Config, name string, queues int, port uint16, inplace bool) ([]ioPort, error) {
	ifc := cfg.Interfaces[name]
	out := make([]ioPort, queues)
	switch ifc.Driver {
	case "afxdp":
		r.markLinkOpen(name) // the physical restart of this port, as in openMulti
		if err := r.ensureNetdevMTU(name, portMaxMTU(cfg, name)); err != nil {
			return nil, fmt.Errorf("afxdp %w", err)
		}
		frame := portFrameFor(cfg, name)
		ports, closeFleet, err := afxdp.OpenMulti(name, queues, afxdp.Config{
			ZeroCopy: ifc.ZeroCopy, Generic: ifc.Generic, HasVLANs: portCarriesVLANs(cfg, name),
			TxReuseRxFrames: inplace, // in-place TX needs region-routed completions
			FrameSize:       afxdpFrameSizeFor(r.poolBufSize, frame),
			MultiBuffer:     afxdpMultiBufferFor(frame)})
		if err != nil {
			return nil, err
		}
		r.closeAll = append(r.closeAll, closeFleet)
		if err := r.checkPortFrame(cfg, name, "afxdp", ports[0].MaxFrame()); err != nil {
			return nil, err
		}
		for q := 0; q < queues; q++ {
			ports[q].Port = port
			out[q] = ports[q]
			// Every queue is a separate XSK socket with its own kernel and
			// syscall counters, and they all belong to this interface's
			// logical port. Without this the whole XSK breakdown --
			// rx-ring-full, fill-empty, kernel drops -- reads zero on every
			// multi-queue router.
			r.trackXDPPort(port, ports[q])
		}
		return out, nil
	case "mlx5":
		return r.openMlx5Queues(cfg, name, queues, queues, port)
	case "dpdk":
		return r.openDpdkQueues(cfg, name, queues, queues, port)
	case "vhostuser":
		// one socket, one guest connection, one control goroutine; N queue pairs.
		// Port is stamped on the connection and inherited by every queue
		// port: it is what the receive side writes into InputIf, and the
		// multi-interface topology gives a vhost interface any index.
		p, err := vhostuser.Open(vhostuser.Config{Name: name, Socket: ifc.Vhost.Socket, Port: port})
		if err != nil {
			return nil, err
		}
		r.vhostPorts[name] = p
		r.closeAll = append(r.closeAll, p.Close)
		srv := p.Server()
		for q := 0; q < queues; q++ {
			qp := srv.QueuePort(q)
			out[q] = qp
			// The per-queue ports carry the forwarding counters (GSO
			// passthrough among them); VhostGSOStats reads them from here.
			r.vhostQueuePorts[name] = append(r.vhostQueuePorts[name], qp)
		}
		return out, nil
	}
	return nil, fmt.Errorf("driver %q does not support multiqueue", ifc.Driver)
}

// mqBridgeQueues reports whether ifNames is the validated multiqueue two-port
// bridge shape (two vhost-user members, equal queues > 1, same bridge domain)
// and returns the queue count. Mirrors config.mqBridgePairOK — validation has
// already accepted the config; this just routes Start to the right topology.
func mqBridgeQueues(cfg *config.Config, ifNames []string) (int, bool) {
	if len(ifNames) != 2 {
		return 0, false
	}
	a, b := cfg.Interfaces[ifNames[0]], cfg.Interfaces[ifNames[1]]
	if a.Driver != "vhostuser" || b.Driver != "vhostuser" {
		return 0, false
	}
	if a.Queues <= 1 || a.Queues != b.Queues {
		return 0, false
	}
	if a.Bridge == "" || a.Bridge != b.Bridge {
		return 0, false
	}
	return a.Queues, true
}

// openMemif opens the master memif interface n as configured and registers it
// for the CLI/API's connection state and for close.
func (r *Runner) openMemif(cfg *config.Config, n string) (*memif.Port, error) {
	m := cfg.Interfaces[n].Memif
	bufSize := uint32(0)
	if m.BufferSize > 0 {
		bufSize = uint32(m.BufferSize)
	}
	p, err := memif.Open(memif.Config{
		Name: n, Socket: m.Socket, ID: m.ID, Mode: memif.ModeEthernet,
		BufferSize: bufSize, Secret: m.Secret, Queues: cfg.Interfaces[n].Queues,
	})
	if err != nil {
		return nil, err
	}
	r.memifPorts[n] = p
	r.closeAll = append(r.closeAll, p.Close)
	// v1 memif does not chain on transmit: one packet, one buffer of the
	// negotiated size. Validation applies the same rule to the config; this
	// is what a live mtu edit is checked against (PortMTUCeiling).
	if bufSize == 0 {
		bufSize = memif.DefaultBufferLen
	}
	l2 := 14
	if portCarriesVLANs(cfg, n) {
		l2 = 18
	}
	r.setPortMTUCap(n, int(bufSize)-l2)
	return p, nil
}

// MemifConnected reports whether the memif backend for device dev currently has
// a peer connected (operational state). ok is false for non-memif interfaces.
func (r *Runner) MemifConnected(dev string) (connected, ok bool) {
	r.mapMu.RLock()
	p := r.memifPorts[dev]
	r.mapMu.RUnlock()
	if p == nil {
		return false, false
	}
	return p.Connected(), true
}

// VhostConnected reports whether a vhost-user interface's guest is connected.
func (r *Runner) VhostConnected(dev string) (connected, ok bool) {
	r.mapMu.RLock()
	p := r.vhostPorts[dev]
	r.mapMu.RUnlock()
	if p == nil {
		return false, false
	}
	return p.Connected(), true
}

// PeerMemoryFaults reports how many times a memif or vhost-user interface gave
// up a peer connection because the shared memory became inaccessible. Zero for
// any other interface.
func (r *Runner) PeerMemoryFaults(dev string) uint64 {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	if p := r.memifPorts[dev]; p != nil {
		return p.PeerFaults()
	}
	if p := r.vhostPorts[dev]; p != nil {
		return p.PeerFaults()
	}
	return 0
}

// VhostGuestMTU reports the MTU a vhost-user interface's frontend named for
// its guest (NET_SET_MTU), 0 when it sent none. ok is false for a non-vhost
// interface.
func (r *Runner) VhostGuestMTU(dev string) (mtu int, ok bool) {
	r.mapMu.RLock()
	p := r.vhostPorts[dev]
	r.mapMu.RUnlock()
	if p == nil {
		return 0, false
	}
	return p.Server().GuestMTU(), true
}

// VhostQueueReady reports whether queue pair qp of a vhost-user interface's
// guest is enabled. ok is false for a non-vhost interface.
func (r *Runner) VhostQueueReady(dev string, qp int) (ready, ok bool) {
	r.mapMu.RLock()
	p := r.vhostPorts[dev]
	r.mapMu.RUnlock()
	if p == nil {
		return false, false
	}
	return p.Server().QueuePairReady(qp), true
}

// VhostGSOStats reports the GSO passthrough counters for a vhost-user
// interface, aggregated across its queue workers (multiqueue bridging drives
// per-queue ports). ok is false for a non-vhost interface. All zero unless GSO
// passthrough is enabled.
func (r *Runner) VhostGSOStats(dev string) (s vhostuser.GSOStats, ok bool) {
	r.mapMu.RLock()
	p := r.vhostPorts[dev]
	qports := r.vhostQueuePorts[dev]
	r.mapMu.RUnlock()
	if p == nil {
		return s, false
	}
	acc := func(g vhostuser.GSOStats) {
		s.RxObjects += g.RxObjects
		s.RxSegments += g.RxSegments
		s.Segmented += g.Segmented
		s.PassObjects += g.PassObjects
		s.PassBytes += g.PassBytes
		s.DropIncompatible += g.DropIncompatible
		s.ChainAllocFail += g.ChainAllocFail
		if g.ChainDepthHWM > s.ChainDepthHWM {
			s.ChainDepthHWM = g.ChainDepthHWM
		}
	}
	acc(p.GSOStats()) // single-queue path forwards through the base port
	for _, qp := range qports {
		acc(qp.GSOStats())
	}
	return s, true
}

// program applies the full config to one (fresh) Dataplane — the boot
// path. Also records name→id mappings (identical across workers because
// iteration order is deterministic).
func (r *Runner) program(dp *dataplane.Dataplane, cfg *config.Config) error {
	r.bridgeSeedOnce.Do(func() {
		r.setBridgeSeed()
		r.bridgeSeed = keepBridgeSeed(r.bridgeSeed)
	})
	// create tables in FibID order so dense indexes match FibIDs
	ids := make([]string, 0, len(r.FibIDs))
	for n := range r.FibIDs {
		ids = append(ids, n)
	}
	sort.Slice(ids, func(i, j int) bool { return r.FibIDs[ids[i]] < r.FibIDs[ids[j]] })
	for _, n := range ids {
		dp.V4FibIndex(r.FibIDs[n])
		dp.V6FibIndex(r.FibIDs[n])
	}

	ifNames := make([]string, 0, len(cfg.Interfaces))
	for n := range cfg.Interfaces {
		if n == config.IRBDevice {
			continue // BVIs are created from bridge-domain l3-interface below
		}
		if cfg.Interfaces[n].Tunnel != nil {
			continue // GRE tunnels are virtual: created in the GRE section below
		}
		if cfg.Interfaces[n].Loopback != nil {
			continue // loopbacks are virtual: created in the loopback section below
		}
		if cfg.Interfaces[n].Bond != nil {
			continue // bonds are virtual: created in the bond section below
		}
		if cfg.Interfaces[n].Tailscale != nil || cfg.Interfaces[n].Wireguard != nil {
			// Tailscale and wireguard devices are virtual: created in
			// programTailscale / programWireguard below.
			// Letting one fall through here was a REAL bug: r.Ports has no
			// entry for it, so `port` defaulted to 0 and the SetPortMAC below
			// overwrote port 0's MAC with zeros (r.PortMAC also has no entry).
			// Every veth rig masked it (the kernel ignores a zero source MAC);
			// on a physical NIC the peer's unicast replies to 00:00:00:00:00:00
			// never pass the MAC filter and ARP resolution dies.
			continue
		}
		ifNames = append(ifNames, n)
	}
	sort.Strings(ifNames)
	for _, name := range ifNames {
		ifc := cfg.Interfaces[name]
		port := r.Ports[name] // multi-queue implies one interface, port 0
		dp.SetPortMAC(port, r.PortMAC[name])
		// untagged main interface: id == port (pre-created by NewForwarder)
		mainIf := port
		r.IfIDs[config.LogicalIf{Device: name}] = mainIf
		r.programLogical(dp, mainIf, logicalCfg{ifc.Table, ifc.Addrs, ifc.Bridge, ifc.MTU, ifc.TCPMSS})
		if ifc.LinuxCP != nil { // Linux Control Plane: punt control traffic to the TAP
			dp.SetInterfaceLCP(mainIf, true)
		}
		vids := make([]int, 0, len(ifc.VLANs))
		for v := range ifc.VLANs {
			vids = append(vids, int(v))
		}
		sort.Ints(vids)
		for _, v := range vids {
			sub := ifc.VLANs[uint16(v)]
			ifID := dp.AddInterface(port, uint16(v))
			r.IfIDs[config.LogicalIf{Device: name, VLAN: uint16(v)}] = ifID
			r.programLogical(dp, ifID, logicalCfg{sub.Table, sub.Addrs, sub.Bridge, effMTU(sub.MTU, ifc.MTU), sub.TCPMSS})
			// The LCP flag is per LOGICAL interface, and ethernet-input rewrites
			// InputIf from the port to the subinterface before any punt site
			// looks at it -- so flagging only the parent (above) meant tagged
			// ARP, ND, control multicast and for-us traffic were never punted,
			// and a routing daemon on a trunk heard nothing from its VLANs.
			if sub.LinuxCP != nil {
				dp.SetInterfaceLCP(ifID, true)
			}
		}
	}

	// bridge-domain gateways: a domain whose l3-interface names an irb unit
	// gets a BVI — a virtual L3 interface routed in and out of the bridged
	// LAN (docs/DESIGN-IRB.md). Created after members are bridged so the
	// domain index is stable.
	bds := make([]string, 0, len(cfg.Bridges))
	for n := range cfg.Bridges {
		bds = append(bds, n)
	}
	sort.Strings(bds)
	for _, n := range bds {
		r.programBVI(dp, cfg, n, cfg.Bridges[n])
	}
	for _, n := range bds { // VXLAN tunnels after members/BVIs exist
		if vx := cfg.Bridges[n].VXLAN; vx != nil {
			for _, remote := range vx.Remotes {
				dp.AddVXLANTunnel(r.BdIDs[n], be32(vx.Local), be32(remote), vx.VNI)
			}
			// Seed the applied state (idempotent across workers). No lock:
			// program runs inside Start, before the runner is published; every
			// writer after that holds vxlanMu.
			r.vxlanApplied[n] = &appliedVXLAN{VNI: vx.VNI, Local: vx.Local,
				Members: append([]netip.Addr(nil), vx.Remotes...)}
			r.setStaticVXLAN(n, vx)
		}
	}

	// Loopback interfaces (docs/DESIGN-LOOPBACK.md): virtual interface pairs.
	// Create each pair once (lower name first), bind + address each end.
	r.programLoopbacks(dp, cfg)
	r.programTailscale(dp, cfg)
	r.programWireguard(dp, cfg)

	// GRE tunnels (docs/DESIGN-GRE.md): virtual routed interfaces. Only the
	// interfaces: the routes into a tunnel, like its underlay routes, are RIB
	// routes and arrive with the RIB's first push (ApplyRoutes).
	r.programGRE(dp, cfg)

	// Bonds (docs/DESIGN-BOND.md): virtual load-balancing interfaces over their
	// physical members. Created after the members' ports exist so a bond can
	// re-classify their ingress and hash egress across them.
	r.programBond(dp, cfg)
	r.programVRRP(dp, cfg) // after every interface it can be on exists
	r.programDHCP(dp)
	r.programBFD(dp)

	// Discard (blackhole) routes and next-table route leaks
	// (docs/DESIGN-NEXT-TABLE.md) are not programmed here: each is a RIB route
	// kind, selected against every other source for its prefix, and it arrives
	// with the RIB's first push (ApplyRoutes).

	// MPLS: interface enablement, static label routes, and labelled IP routes
	// (imposition), programmed directly (mpls.go).
	r.programMPLS(dp, cfg)

	// static neighbors only — routes are the RIB's job (docs/DESIGN-RIB.md):
	// the engine computes selection and programs the FIB via ApplyRoutes
	for ip, mac := range cfg.Routing.Neighbors {
		if err := r.applyNeighbor(dp, cfg, ip, mac); err != nil {
			return err
		}
	}
	// NAT: roles + compiled rules (the nat44 node was added to the graph
	// by natFeature only when rules exist). Programmed after interfaces so
	// role ifIDs resolve.
	dp.SetNAT(r.natConfigFor(cfg))
	r.programPCP(dp, cfg)
	// ACL: compiled filters + attachments (acl-input/acl-output nodes added by
	// the feature helpers only when a direction is used). After interfaces so
	// attachment ifIDs resolve.
	ac, err := r.aclConfigFor(cfg)
	if err != nil {
		return err
	}
	dp.SetACL(ac)
	// The generic flow table (flows.go), shared across workers like the NAT
	// store.
	dp.InitFlowsFromHandle(r.flows.Load())
	// The geo table is a single shared immutable value; every worker points at
	// the same one (geo.go).
	if g := r.geo.Load(); g != nil {
		dp.SetGeoTable(g.table)
	}
	// Classification state for THIS worker is attached by attachDPI, which
	// must run AFTER SetWorkerID — program() runs before the worker knows its
	// own index, and giving every worker instance 0 would put every flow's
	// classification on one classifier and break the ownership rule silently.
	r.attachDPI(dp)
	// Load balancer: VIP program (the lb4 node was added to the graph by
	// lbFeature only when VIPs exist). After interfaces so backend egress ifIDs
	// resolve. Cache the config so a later API-driven SetLBBackends can rebuild
	// the merged program; API backends are re-pushed by the engine after a
	// restart, so boot programs the config seeds only.
	r.mapMu.Lock()
	r.lbCfg = cfg
	r.sessLimits = cfg.System.SessionLimits // before the first table is made
	r.mapMu.Unlock()
	lc, lc6 := r.buildLBConfig(), r.buildLBConfig6()
	r.attachLBStore(&lc)       // the one store, for every worker's copy of the program
	r.lbTables.Fill(&lc, &lc6) // one table per backend list, shared by the workers
	dp.SetLB(lc)
	dp.SetLB6(lc6)
	// Intent-Based Forwarding: groups, members and policies (forwarding.go).
	// After interfaces so member egress ifIDs resolve, and after the flow table
	// because a policy's decisions are stored on flow records. The runtime
	// member state the engine computes is re-pushed after a restart, exactly
	// like LB backends, so boot programs the config's own view.
	r.mapMu.Lock()
	r.fwdCfg = cfg
	r.mapMu.Unlock()
	fc, err := r.forwardingConfigFor()
	if err != nil {
		return err
	}
	dp.SetForwarding(fc)

	return nil
}

// logicalCfg is the live-programmable slice of a (sub)interface.
type logicalCfg struct {
	table  string
	addrs  []netip.Prefix
	bridge string
	mtu    int
	tcpMSS int // config.TCPMSS: 0 = off, config.TCPMSSFromMTU
}

func (r *Runner) programLogical(dp *dataplane.Dataplane, ifID uint16, lc logicalCfg) {
	fib := r.FibIDs[tableOr(lc.table)]
	dp.BindInterfaceV4Fib(ifID, fib)
	dp.BindInterfaceV6Fib(ifID, fib)
	dp.SetInterfaceMTU(ifID, uint16(lc.mtu)) // 0 = the interface's default (1500, or a tunnel's inner MTU)
	dp.SetInterfaceTCPMSS(ifID, dpTCPMSS(lc.tcpMSS))
	if lc.bridge != "" {
		dp.SetInterfaceL2Bridge(ifID, r.BdIDs[lc.bridge])
		return // bridged interfaces carry no addresses (validated)
	}
	for _, a := range lc.addrs {
		r.addAddr(dp, ifID, a)
	}
	// Every routed interface has a link-local (RFC 4291 2.8), whether or not
	// the config lists a global. SetInterfaceLinkLocal6 alone decides who
	// qualifies -- tunnels, bridge and bond members, portless interfaces and
	// MAC-less ones are refused there. Every SetPortMAC caller runs before
	// this (boot, ephemeral attach, loopback pair, tunnel rx), so the
	// derivation is never stale; a live MAC change must call it again.
	dp.SetInterfaceLinkLocal6(ifID)
}

// LinkLocals6 reads back the derived link-local of every logical interface
// from worker 0's dataplane (all replicas derive the same address), keyed
// the way the API names interfaces. Read-back rather than re-derivation, so
// an interface the dataplane could not address is honestly absent.
func (r *Runner) LinkLocals6() map[config.LogicalIf]netip.Addr {
	r.mapMu.RLock()
	ids := make(map[config.LogicalIf]uint16, len(r.IfIDs))
	for lif, id := range r.IfIDs {
		ids[lif] = id
	}
	r.mapMu.RUnlock()
	out := make(map[config.LogicalIf]netip.Addr, len(ids))
	r.execWorker0(func(dp *dataplane.Dataplane) {
		for lif, id := range ids {
			if ll, ok := dp.LinkLocal6(id); ok {
				out[lif] = netip.AddrFrom16(ll)
			}
		}
	})
	return out
}

func (r *Runner) addAddr(dp *dataplane.Dataplane, ifID uint16, a netip.Prefix) {
	// A userspace tunnel (wireguard) has no L2, so the usual connected route
	// with its glean (ARP) adjacency would BLACKHOLE every on-link
	// destination — the ARP request becomes a bare non-IP payload the tunnel
	// drops. The subnet is reached THROUGH the tunnel instead: one shared
	// tunnel adjacency, the terminator picking the peer from the packet's
	// destination (allowed-ips) — exactly wg-quick's "route the wg subnet via
	// the wg device". This is what lets the far end of the link (and a BGP
	// neighbor on it) be reachable at all. A /32 (/128) address installs no
	// prefix route on any kind of interface: it would collide with its own
	// local entry (AddConnectedV4 refuses it for an ordinary port). A link-local
	// address (a configured fe80::x beside the derived one) is the address
	// only: link-local is per link, never a prefix route in a shared table.
	tun := r.tunnelPorts[ifID]
	if a.Addr().Is4() {
		ip := be32(a.Addr())
		dp.SetInterfaceAddr(ifID, ip)
		switch {
		case tun && a.Bits() < 32:
			dp.AddConnectedViaTunnel4(ip&mask32(a.Bits()), uint8(a.Bits()), ifID)
		case !tun:
			dp.AddConnectedV4(ip&mask32(a.Bits()), uint8(a.Bits()), ifID)
		}
	} else {
		ip := dataplane.IP6(a.Addr().As16())
		dp.SetInterfaceAddr6(ifID, ip)
		switch {
		case a.Addr().IsLinkLocalUnicast():
		case tun && a.Bits() < 128:
			dp.AddConnectedViaTunnel6(mask128(ip, a.Bits()), uint8(a.Bits()), ifID)
		case !tun:
			dp.AddConnected6(mask128(ip, a.Bits()), uint8(a.Bits()), ifID)
		}
	}
}

// delAddr removes address a from an interface. rest is what the interface
// keeps: its addresses in the configuration being moved to (nil when every
// address is on its way out, as in a rebind or a removed unit). It is exact,
// never "unknown": every caller has a configuration to read it from.
//
// rest matters because an address is two things here, an IP the interface
// answers for and a connected prefix, and a commit can change one without the
// other. 10.0.0.1/24 -> 10.0.0.1/16 arrives as add(/16) then remove(/24): the
// IP stays and only the /24 connected route goes. Removing "the address" there
// took the IP and its local route as well, and the interface went deaf to an
// address it was still configured with.
func (r *Runner) delAddr(dp *dataplane.Dataplane, ifID uint16, a netip.Prefix, rest []netip.Prefix) {
	keepAddr, keepConn := false, false
	for _, o := range rest {
		if o == a {
			continue
		}
		keepAddr = keepAddr || o.Addr() == a.Addr()
		keepConn = keepConn || o.Masked() == a.Masked()
	}
	if keepAddr {
		if !keepConn {
			r.delConnected(dp, ifID, a, rest)
		}
		return
	}
	if a.Addr().Is4() {
		dp.RemoveInterfaceAddr(ifID, be32(a.Addr()), uint8(a.Bits()))
	} else {
		plen := uint8(a.Bits())
		if a.Addr().IsLinkLocalUnicast() { // installed as the address only (addAddr)
			plen = 128
		}
		dp.RemoveInterfaceAddr6(ifID, dataplane.IP6(a.Addr().As16()), plen)
		if a.Addr().IsLinkLocalUnicast() {
			// An operator may configure the very address the interface
			// derives. Removing it took the derived one with it (same /128,
			// same address), so put it back: an IPv6 interface always has
			// its link-local, config or no config. Idempotent, and refused
			// for anything not entitled to one.
			dp.SetInterfaceLinkLocal6(ifID)
		}
	}
	// The dataplane keeps IPs without prefix lengths, so its own "does another
	// address share this subnet" test is by IP, and it kept the connected
	// route whenever any other address of the interface fell inside it:
	// 10.0.0.2/16 staying behind kept the 10.0.0.0/24 of a removed
	// 10.0.0.1/24, and removing 10.0.0.1/16 and 10.0.0.2/24 together left the
	// /16 behind for good. rest says exactly whether the prefix is still
	// configured.
	if !keepConn {
		r.delConnected(dp, ifID, a, rest)
	}
}

// delConnected removes a's connected route and keeps the address: the half of
// delAddr a prefix-length change needs. Neighbors that another connected
// prefix in rest still reaches keep their host routes.
func (r *Runner) delConnected(dp *dataplane.Dataplane, ifID uint16, a netip.Prefix, rest []netip.Prefix) {
	host := a.Addr().BitLen()
	if a.Bits() >= host || (a.Addr().Is6() && a.Addr().IsLinkLocalUnicast()) {
		return // the address only: addAddr installed no connected route for it
	}
	covered := func(h netip.Addr) bool {
		for _, o := range rest {
			if o != a && o.Bits() < o.Addr().BitLen() && !(o.Addr().Is6() && o.Addr().IsLinkLocalUnicast()) && o.Contains(h) {
				return true
			}
		}
		return false
	}
	if a.Addr().Is4() {
		dp.RemoveConnected4(ifID, be32(a.Addr()), uint8(a.Bits()), func(h uint32) bool {
			return covered(netip.AddrFrom4([4]byte{byte(h >> 24), byte(h >> 16), byte(h >> 8), byte(h)}))
		})
		return
	}
	dp.RemoveConnected6(ifID, dataplane.IP6(a.Addr().As16()), uint8(a.Bits()), func(h dataplane.IP6) bool {
		return covered(netip.AddrFrom16(h))
	})
}

// BVIMAC returns the BVI/gateway MAC for an irb unit interface name (e.g.
// "irb.100") by finding the bridge domain it backs. ok=false if no domain
// binds this unit as its l3-interface.
func (r *Runner) BVIMAC(cfg *config.Config, unitName string) ([6]byte, bool) {
	for name, bd := range cfg.Bridges {
		if bd != nil && bd.L3Interface == unitName {
			return r.bviMAC(name, bd), true
		}
	}
	return [6]byte{}, false
}

// bviMAC returns a bridge domain's BVI MAC: the configured one, or a
// locally administered address made from the domain's name and the address
// of one of the router's ports (bridgeSeed).
//
// The port's address is what makes it this router's. Two routers that both
// call a domain "bd1" are the usual case, not an accident, and with the same
// gateway MAC on one LAN they also share the link-local address derived from
// it: neither can tell the other's VRRP advertisements from its own. The MAC
// is the same in every worker, stays what it is while the router runs
// (keepBridgeSeed), and is the same after a restart for as long as the
// router's first port (by name) is the same one. A router with no port
// address at all (memif ports with no `mac`) keeps an address made from the
// domain's number. A `mac` on the domain pins it for good.
func (r *Runner) bviMAC(name string, bd *config.BridgeDomain) [6]byte {
	if bd.MAC != nil {
		return [6]byte(*bd.MAC)
	}
	if r.bridgeSeed == ([6]byte{}) {
		id := r.BdIDs[name]
		return [6]byte{0x02, 0x00, 0x00, 0x00, byte(id >> 8), byte(id)}
	}
	h := uint32(2166136261)
	for i := 0; i < len(name); i++ {
		h = (h ^ uint32(name[i])) * 16777619
	}
	for _, b := range r.bridgeSeed {
		h = (h ^ uint32(b)) * 16777619
	}
	return [6]byte{0x02, 0xb1, byte(h >> 24), byte(h >> 16), byte(h >> 8), byte(h)}
}

// setBridgeSeed picks the port whose address the default gateway MACs are
// made from: the first by name that has one. It runs once (program), after
// every port that is there at boot has its address.
func (r *Runner) setBridgeSeed() {
	names := make([]string, 0, len(r.PortMAC))
	for n := range r.PortMAC {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if m := r.PortMAC[n]; m != ([6]byte{}) {
			r.bridgeSeed = m
			return
		}
	}
}

// processSeed is the seed the first Runner of this process chose. A commit
// that adds or removes a port starts a new Runner, and the port list it reads
// may begin with another port: it takes the seed over, so that such a commit
// does not move a gateway MAC that hosts have in their neighbor tables. It
// is kept in memory and nowhere on disk: a disk image copied to a second
// router must not give both the same gateway MAC.
var processSeed struct {
	mu  sync.Mutex
	mac [6]byte
}

// keepBridgeSeed returns the seed this process uses: the one chosen first, or
// seed if none was.
func keepBridgeSeed(seed [6]byte) [6]byte {
	processSeed.mu.Lock()
	defer processSeed.mu.Unlock()
	if processSeed.mac == ([6]byte{}) {
		processSeed.mac = seed
	}
	return processSeed.mac
}

// irbUnitOf resolves a bridge domain's l3-interface to its irb unit number
// and config (docs/DESIGN-IRB.md). ok=false for a pure-L2 domain.
func (r *Runner) irbUnitOf(cfg *config.Config, bd *config.BridgeDomain) (uint16, *config.Subinterface, bool) {
	if bd == nil || bd.L3Interface == "" {
		return 0, nil, false
	}
	unit, ok := config.IRBUnit(bd.L3Interface)
	if !ok {
		return 0, nil, false
	}
	irb := cfg.Interfaces[config.IRBDevice]
	if irb == nil || irb.VLANs[unit] == nil {
		return 0, nil, false
	}
	return unit, irb.VLANs[unit], true
}

// programBVI creates a bridge domain's BVI on one worker's dataplane and
// programs the L3 config of the irb unit it is bound to (boot path). No-op
// for a pure-L2 domain.
func (r *Runner) programBVI(dp *dataplane.Dataplane, cfg *config.Config, name string, bd *config.BridgeDomain) {
	unit, sub, ok := r.irbUnitOf(cfg, bd)
	if !ok {
		return
	}
	bvi := dp.AddBVI(r.BdIDs[name], r.bviMAC(name, bd))
	// the BVI *is* the irb unit — routes, neighbors, NAT and ACL resolve it
	// through this logical-interface coordinate
	r.IfIDs[config.LogicalIf{Device: config.IRBDevice, VLAN: unit}] = bvi
	fib := r.FibIDs[tableOr(sub.Table)]
	dp.BindInterfaceV4Fib(bvi, fib)
	dp.BindInterfaceV6Fib(bvi, fib)
	dp.SetInterfaceMTU(bvi, uint16(irbUnitMTU(cfg, sub))) // the unit's mtu is the BVI's egress MTU
	dp.SetInterfaceTCPMSS(bvi, dpTCPMSS(sub.TCPMSS))
	for _, a := range sub.Addrs {
		r.addAddr(dp, bvi, a)
	}
	dp.SetInterfaceLinkLocal6(bvi)
	r.bviAddrs[bvi] = append([]netip.Prefix(nil), sub.Addrs...)
}

// irbUnitMTU is an irb unit's effective MTU: its own, else the irb parent's,
// else 0 (the dataplane default).
func irbUnitMTU(cfg *config.Config, sub *config.Subinterface) int {
	parent := 0
	if irb := cfg.Interfaces[config.IRBDevice]; irb != nil {
		parent = irb.MTU
	}
	return effMTU(sub.MTU, parent)
}

// SetBridgeIRB reconciles a bridge domain's gateway live across all workers
// (KindIRB: the domain's l3-interface or its mac changed). Bind an irb unit as
// the gateway (create the BVI, program the unit's L3 config), move the gateway
// to another unit or another MAC, or unbind it, after which the domain is the
// plain switched domain a boot of the same config builds. Per-address edits on
// the irb unit itself arrive separately as address changes.
func (r *Runner) SetBridgeIRB(cfg *config.Config, name string) {
	bd := cfg.Bridges[name]
	unit, sub, bound := r.irbUnitOf(cfg, bd)
	var old uint16
	var hadBVI bool
	r.execWorker0(func(dp *dataplane.Dataplane) { old, hadBVI = dp.BVIFor(r.BdIDs[name]) })
	if hadBVI {
		// The virtual routers on the gateway leave first, while it is still
		// in the domain to say so from.
		r.vrrpQuit(old)
		// A leased address on the gateway comes off with the others: the
		// gateway may leave the domain, or go to another unit. The lease
		// itself is kept until the commit is decided, as for a table move
		// (dhcpForget): the SetDHCP that ends the commit gives it back, out
		// of the ports of the domain it came from (dhcpIntoLAN), or, if the
		// commit is undone, finds the gateway back and uses the lease again.
		r.dhcpMu.Lock()
		leased := r.dhcpForget(old)
		r.dhcpMu.Unlock()
		if leased.IsValid() {
			r.Exec(func(dp *dataplane.Dataplane) { r.delAddr(dp, old, leased, nil) })
		}
	}
	var applied []netip.Prefix
	if hadBVI { // no BVI yet: nothing was ever programmed on it
		r.mapMu.RLock()
		applied = append(applied, r.bviAddrs[old]...)
		r.mapMu.RUnlock()
	}

	r.Exec(func(dp *dataplane.Dataplane) {
		id := r.BdIDs[name]
		// detach leaves the domain without a gateway: the BVI answers for
		// nothing, owns no route, and is out of the domain's MAC table and
		// flood list. Stripping the addresses alone is not enough: the domain
		// would still route every frame sent to the old gateway MAC, and still
		// take a copy of every broadcast.
		detach := func() {
			bvi, ok := dp.BVIFor(id)
			if !ok {
				return
			}
			for _, a := range applied {
				r.delAddr(dp, bvi, a, nil)
			}
			dp.ClearInterfaceLinkLocal6(bvi)
			dp.DetachBVI(id)
		}
		if !bound {
			detach()
			return
		}
		mac := r.bviMAC(name, bd)
		stale := applied // what the BVI holds going into the bind below
		if cur, ok := dp.BVIMAC(id); ok && cur != mac {
			// The gateway's MAC changed. Everything that carries the old one
			// goes with the detach: the static MAC entry, the link-local
			// address derived from it, and (with the connected routes) the
			// neighbors whose rewrites have it as their source.
			detach()
			stale = nil
		}
		bvi := dp.AddBVI(id, mac) // idempotent; takes a detached BVI back
		fib := r.FibIDs[tableOr(sub.Table)]
		// A domain keeps ONE BVI, so pointing l3-interface at a different irb
		// unit re-uses this ifID: the previous unit's addresses have to go, or
		// the BVI answers for both forever (that change arrives as a single
		// KindIRB -- the units' own config did not change, so no address diff
		// follows to clean up after it). Before the rebind below, so they are
		// removed from the table they were installed in.
		want := make(map[netip.Prefix]bool, len(sub.Addrs))
		for _, a := range sub.Addrs {
			want[a] = true
		}
		for _, a := range stale {
			if !want[a] {
				r.delAddr(dp, bvi, a, sub.Addrs)
			}
		}
		// The BVI may already exist in another table: its link-local /128
		// leaves with it, as in Rebind, or the old table keeps answering ND
		// for an address it can no longer deliver.
		dp.ClearInterfaceLinkLocal6(bvi)
		dp.BindInterfaceV4Fib(bvi, fib)
		dp.BindInterfaceV6Fib(bvi, fib)
		dp.SetInterfaceMTU(bvi, uint16(irbUnitMTU(cfg, sub)))
		dp.SetInterfaceTCPMSS(bvi, dpTCPMSS(sub.TCPMSS))
		for _, a := range sub.Addrs { // idempotent add of the unit's addresses
			r.addAddr(dp, bvi, a)
		}
		dp.SetInterfaceLinkLocal6(bvi)
	})

	// The bind above may have created the BVI, and an unbind detached it.
	var bvi uint16
	var haveBVI bool
	r.execWorker0(func(dp *dataplane.Dataplane) { bvi, haveBVI = dp.BVIFor(r.BdIDs[name]) })
	// A unit that leaves this gateway may still be another domain's: a
	// commit changes one domain at a time, and an irb unit moved from bd to
	// cc is "add cc" and then "delete bd". One that fails between the two
	// undoes "add cc" alone, and the unit is bd's gateway as it was. Its
	// addresses are too: "add cc" put them on cc's gateway, which took their
	// routes over from bd's (one entry per prefix), and the detach above took
	// them out of the table.
	elsewhere := map[uint16]uint16{} // unit -> the gateway of the other domain cfg gives it
	if hadBVI {
		for n, o := range cfg.Bridges {
			if n == name || o == nil {
				continue
			}
			u, ok := config.IRBUnit(o.L3Interface)
			if !ok {
				continue
			}
			r.execWorker0(func(dp *dataplane.Dataplane) {
				if gw, on := dp.BVIFor(r.BdIDs[n]); on {
					elsewhere[u] = gw
				}
			})
		}
	}
	remapped := map[uint16]uint16{} // unit -> the gateway elsewhere it is mapped back to
	r.mapMu.Lock()
	// A domain keeps ONE BVI, so an irb unit that no longer names it must lose
	// its mapping: everything that reads back per-interface state keys off
	// IfIDs, and a stale entry made the OLD unit report the BVI's link-local
	// beside its own address that is no longer programmed anywhere. A cold
	// boot of the same config shows neither, which is the state to match.
	if hadBVI {
		for lif, id := range r.IfIDs {
			if lif.Device == config.IRBDevice && id == old && !(bound && lif.VLAN == unit) {
				delete(r.IfIDs, lif)
				if gw, ok := elsewhere[lif.VLAN]; ok {
					r.IfIDs[lif] = gw
					remapped[lif.VLAN] = gw
				}
			}
		}
		delete(r.bviAddrs, old)
	}
	if bound && haveBVI {
		r.bviAddrs[bvi] = append([]netip.Prefix(nil), sub.Addrs...)
		r.IfIDs[config.LogicalIf{Device: config.IRBDevice, VLAN: unit}] = bvi
	}
	// Only a gateway that still holds the unit's own addresses: in a swap
	// of two domains' units, the other domain's gateway holds its old unit's
	// until its own step, which reprograms it.
	back := map[uint16][]netip.Prefix{} // a gateway elsewhere whose unit was here: its addresses
	for u, gw := range remapped {
		if have := r.bviAddrs[gw]; samePrefixes(have, irbUnitAddrs(cfg, u)) {
			back[gw] = append([]netip.Prefix(nil), have...)
		}
	}
	r.mapMu.Unlock()
	if len(back) > 0 {
		r.Exec(func(dp *dataplane.Dataplane) {
			// Off and on again, as DHCPReassert: the gateway still lists them
			// as its own, and an add of an address it lists installs nothing.
			for gw, addrs := range back {
				for _, a := range addrs {
					r.delAddr(dp, gw, a, nil)
				}
				for _, a := range addrs {
					r.addAddr(dp, gw, a)
				}
			}
		})
	}
	// The virtual routers of the gateway as it is now. Also the ones of a
	// unit that had no domain until this commit, and so did not run.
	if cfg.HasVRRP() {
		r.SetVRRP(cfg)
	}
	// The DHCP client of the unit that is the gateway now starts with the
	// SetDHCP that ends the commit: not before it stands.
	// The filters of an irb unit are attached to the number of its gateway,
	// and that has just changed hands: a unit that moved to another domain
	// has another number, and a domain that got another unit keeps its own.
	// Without this the filter stayed where the unit had been, and the unit
	// went unfiltered.
	if irb := cfg.Interfaces[config.IRBDevice]; irb != nil {
		for _, sub := range irb.VLANs {
			if len(sub.IngressACL) > 0 || len(sub.EgressACL) > 0 {
				if err := r.SetACL(cfg); err != nil {
					slog.Error("filters not moved with the irb", "bridge-domain", name, "err", err)
				}
				break
			}
		}
	}
}

// SetBridgeVXLAN reconciles a bridge domain's VXLAN tunnel set live across all
// workers (KindVXLAN), declaratively: it records the domain's DESIRED vxlan
// config and reconciles the programmed members against it.
//
// It no longer diffs against what it last applied, because it is not the only
// writer: EVPN learns members too (internal/runner/evpn.go), and a diff against
// the applied state would read every learned member as "not in my config" and
// withdraw it on the next commit that touched anything.
func (r *Runner) SetBridgeVXLAN(cfg *config.Config, name string) {
	var want *config.VXLANConfig
	if bd := cfg.Bridges[name]; bd != nil {
		want = bd.VXLAN
	}
	r.vxlanMu.Lock()
	defer r.vxlanMu.Unlock()
	r.mapMu.Lock()
	r.setStaticVXLAN(name, want)
	r.mapMu.Unlock()
	r.reconcileVXLANLocked(name)
}

// staticNbrAt is one installed static neighbor: the interface and the MAC.
type staticNbrAt struct {
	ifID uint16
	mac  config.MAC
}

// staticNeighborsWanted is where the config's static neighbors belong now. One
// whose subnet has no interface is left out: an irb unit that no bridge domain
// names as its gateway has addresses in the config and nothing in the
// dataplane, and an entry for it used to land on interface 0.
func (r *Runner) staticNeighborsWanted(cfg *config.Config) map[netip.Addr]staticNbrAt {
	want := make(map[netip.Addr]staticNbrAt, len(cfg.Routing.Neighbors))
	for ip, mac := range cfg.Routing.Neighbors {
		lif, err := config.ResolveNextHop(cfg, "", ip)
		if err != nil {
			continue
		}
		if id, ok := r.IfID(lif); ok {
			want[ip] = staticNbrAt{id, mac}
		}
	}
	return want
}

// SyncStaticNeighbors puts every configured static neighbor on the interface
// that holds its subnet now, and takes it off the one that held it before. The
// engine calls it at the end of every commit: binding or unbinding a gateway,
// or removing its bridge domain, moves an entry no change in the commit names.
func (r *Runner) SyncStaticNeighbors(cfg *config.Config) {
	want := r.staticNeighborsWanted(cfg)
	r.nbrMu.Lock()
	defer r.nbrMu.Unlock()
	type entry struct {
		ip netip.Addr
		at staticNbrAt
	}
	var del, add []entry
	for ip, at := range r.staticNbr {
		if w, ok := want[ip]; !ok || w.ifID != at.ifID {
			del = append(del, entry{ip, at})
		}
	}
	for ip, w := range want {
		if at, ok := r.staticNbr[ip]; !ok || at != w {
			add = append(add, entry{ip, w})
		}
	}
	if len(del) == 0 && len(add) == 0 {
		return
	}
	r.Exec(func(dp *dataplane.Dataplane) {
		for _, e := range del {
			if e.ip.Is4() {
				dp.DeleteNeighborStatic(e.at.ifID, be32(e.ip))
			} else {
				dp.DeleteNeighbor6Static(e.at.ifID, dataplane.IP6(e.ip.As16()))
			}
		}
		for _, e := range add {
			if e.ip.Is4() {
				dp.AddNeighborStatic(e.at.ifID, be32(e.ip), e.at.mac)
			} else {
				dp.AddNeighbor6Static(e.at.ifID, dataplane.IP6(e.ip.As16()), e.at.mac)
			}
		}
	})
	r.staticNbr = want
}

func (r *Runner) applyNeighbor(dp *dataplane.Dataplane, cfg *config.Config, ip netip.Addr, mac config.MAC) error {
	lif, err := config.ResolveNextHop(cfg, "", ip)
	if err != nil {
		if lls := (config.LinkLocalScopedError{}); errors.As(err, &lls) {
			// Boot tolerates this one (ValidateBoot warned about it and
			// started), so programming must not turn it back into a fatal
			// error: that is a crash loop over one dead neighbor, on a config
			// an earlier release accepted. The entry is simply not installed,
			// which is what "as broken as it was" means here.
			return nil
		}
		return fmt.Errorf("neighbor %s: %w", ip, err)
	}
	ifID, ok := r.IfID(lif)
	if !ok {
		// The subnet's interface does not exist: an irb unit no bridge domain
		// is bound to. SyncStaticNeighbors installs the entry when it does.
		return nil
	}
	if ip.Is4() {
		dp.AddNeighborStatic(ifID, be32(ip), mac)
	} else {
		dp.AddNeighbor6Static(ifID, dataplane.IP6(ip.As16()), mac)
	}
	// Every worker is programmed with the same entries; the record is one.
	r.nbrMu.Lock()
	if r.staticNbr == nil {
		r.staticNbr = map[netip.Addr]staticNbrAt{}
	}
	r.staticNbr[ip] = staticNbrAt{ifID, mac}
	r.nbrMu.Unlock()
	return nil
}

// --- live mutation (the sequencer) ---------------------------------------

// ExecOne runs fn on a SINGLE worker and waits for it. For side effects that
// must happen once rather than once per worker — emitting a packet, say, where
// a fan-out would put N copies of it on the wire. Worker 0 is as good as any:
// every replica holds the same program.
//
// Returns false when there is no worker to run on (none configured, or all
// stopping), so a caller can tell "did not run" from "ran and did nothing".
func (r *Runner) ExecOne(fn Command) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, w := range r.Workers {
		// Same ordering rule as ExecEach: check stop FIRST, or a command can
		// be enqueued into a worker that has already exited and will never
		// drain it, orphaning the WaitGroup while r.mu is held.
		select {
		case <-w.stop:
			continue
		default:
		}
		var wg sync.WaitGroup
		wg.Add(1)
		w.post(func(dp *dataplane.Dataplane) {
			defer wg.Done()
			fn(dp)
		})
		wg.Wait()
		return true
	}
	return false
}

// Exec fans fn out to every worker's mailbox and waits until all have
// applied it — one mailbox round-trip, which is also the grace period.
// The mutex makes this the single sequencer: all workers see all commands
// in the same total order.
func (r *Runner) Exec(fn Command) {
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { fn(dp) })
}

// ExecEach is Exec with the worker index visible (state snapshots write
// into per-worker slots; each worker touches only its own slot, so the
// WaitGroup provides the needed happens-before edges).
func (r *Runner) ExecEach(fn func(i int, dp *dataplane.Dataplane)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var wg sync.WaitGroup
	wg.Add(len(r.Workers))
	for i, w := range r.Workers {
		i := i
		cmd := func(dp *dataplane.Dataplane) {
			// DEFERRED, always. The worker runs commands under a recover, so a
			// closure that panics is contained there and never returns here —
			// and a plain wg.Done() at the end of the body would simply not
			// run. wg.Wait() below holds r.mu, so one panicking stats snapshot
			// would block every future commit and stat for the life of the
			// process. The same reasoning as the stopped-worker case below.
			defer wg.Done()
			fn(i, dp)
		}
		// Stop() closes every w.stop while holding r.mu (see Stop), so a
		// worker's stopped-ness is stable for the whole of this fan-out: either
		// all workers are still running, or all have been told to stop. Check
		// stop FIRST — if we merely raced w.mbox<-cmd against a closed w.stop,
		// Go's random select could enqueue a command into a worker that has
		// already exited and will never drain it, orphaning wg and deadlocking
		// wg.Wait() (which holds r.mu — wedging every future commit and stat).
		select {
		case <-w.stop:
			wg.Done()
			continue
		default:
		}
		w.post(cmd) // room is guaranteed: a live worker drains between batches
	}
	wg.Wait()
}

// --- state snapshots (read via the same mailbox round-trip) ---------------

// WorkerStats is one worker's counters, copied between batches.
type WorkerStats struct {
	ID, Core        int
	Queues          []string // the hardware queues this worker owns ("eno2:q0"); nil when not a per-worker property
	Polls           bool     // never sleeps when idle (workeridle.go)
	RxPackets       uint64
	RxBytes         uint64
	TxPackets       uint64
	TxBytes         uint64
	TxPerIf         []uint64          // packets, by physical port
	RxPerIf         []uint64          // packets, by logical interface
	TxBytesPerIf    []uint64          // bytes, by physical port
	RxBytesPerIf    []uint64          // bytes, by logical interface
	TxPerIfLog      []uint64          // packets, by logical egress interface (per-subif TX)
	TxBytesPerIfLog []uint64          // bytes, by logical egress interface
	RxPerPort       []uint64          // packets, by physical ingress port (per-member bond RX)
	RxBytesPerPort  []uint64          // bytes, by physical ingress port
	Drops           map[string]uint64 // by reason, nonzero only
	Panics          uint64            // recovered panics on this worker (should be 0)
	GSO             dataplane.GSOStats
	TunnelGRO       dataplane.TunnelGROStats
	L2              dataplane.L2Stats
	Arp             dataplane.ArpStats
	Nd              dataplane.NdStats
	TimeExceeded    uint64 // ICMP/ICMPv6 Time Exceeded generated
	PacketTooBig    uint64 // ICMP Frag Needed / ICMPv6 Packet Too Big generated
	FragNoL4        uint64 // non-first fragments matched L3-only by an L4 ACL/NAT term
	TCPMSSClamped   uint64 // SYNs whose MSS option tcp-mss lowered (IPv4 + IPv6)
}

// Stats snapshots every worker's counters.
func (r *Runner) Stats() []WorkerStats {
	out := make([]WorkerStats, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		s := WorkerStats{ID: r.Workers[i].ID, Core: r.Workers[i].placedOn(),
			Queues:    append([]string(nil), r.Workers[i].queues...),
			Polls:     r.Workers[i].idlePolls(),
			RxPackets: dp.RxPackets, RxBytes: dp.RxBytes,
			TxPackets: dp.TxPackets, TxBytes: dp.TxBytes,
			TxPerIf:         append([]uint64(nil), dp.TxPerIf...),
			RxPerIf:         append([]uint64(nil), dp.RxPerIf...),
			TxBytesPerIf:    append([]uint64(nil), dp.TxBytesPerIf...),
			RxBytesPerIf:    append([]uint64(nil), dp.RxBytesPerIf...),
			TxPerIfLog:      append([]uint64(nil), dp.TxPerIfLog...),
			TxBytesPerIfLog: append([]uint64(nil), dp.TxBytesPerIfLog...),
			RxPerPort:       append([]uint64(nil), dp.RxPerPort...),
			RxBytesPerPort:  append([]uint64(nil), dp.RxBytesPerPort...),
			Panics:          dp.Panics,
			GSO:             dp.GSO,
			TunnelGRO:       dp.TunnelGRO,
			L2:              dp.L2,
			Arp:             dp.Arp,
			Nd:              dp.Nd,
			TimeExceeded:    dp.TimeExceeded,
			PacketTooBig:    dp.PacketTooBig,
			FragNoL4:        dp.FragNoL4,
			TCPMSSClamped:   dp.TCPMSSClamped4 + dp.TCPMSSClamped6,
			Drops:           map[string]uint64{}}
		for e, n := range dp.Drops {
			if n > 0 {
				s.Drops[dataplane.ErrorNames[e]] = n
			}
		}
		out[i] = s
	})
	return out
}

// Routes snapshots the FIB content of one table from worker 0 (all
// replicas hold identical config-derived routes; datapath-installed glean
// host routes may differ per worker and are reported from worker 0).
// WorkerRxPackets reports each worker's forwarded-packet count (index ==
// worker ID), read on the worker goroutines themselves so it is race-free.
// Observability: lets a test (or a debugging session) see whether multi-queue
// RSS is actually spreading load.
func (r *Runner) WorkerRxPackets() []uint64 {
	out := make([]uint64, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { out[i] = dp.RxPackets })
	return out
}

func (r *Runner) Routes(table string) []dataplane.RouteInfo {
	fib, _ := r.FibID(table) // RLocks mapMu: a concurrent commit may be adding a table
	var out []dataplane.RouteInfo
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if i != 0 {
			return
		}
		idx := dp.V4FibIndex(fib)
		dp.WalkRoutesV4(idx, func(ri dataplane.RouteInfo) { out = append(out, ri) })
		idx6 := dp.V6FibIndex(fib)
		dp.WalkRoutesV6(idx6, func(ri dataplane.RouteInfo) { out = append(out, ri) })
	})
	return out
}

// NeighborSnap is one neighbor entry across the fleet.
type NeighborSnap struct {
	V6    bool
	IP4   uint32
	IP6   dataplane.IP6
	IfID  uint16
	MAC   [6]byte
	State uint8
	// Expires is when a dynamic entry ages out; zero for static entries and
	// for entries that have never resolved. A consumer that depends on an
	// entry staying resolved (a forwarding-group member) uses it to refresh
	// BEFORE the entry lapses, rather than discovering the lapse afterwards.
	Expires time.Time
	Workers int // how many replicas hold it at all
	// Resolved is how many of those replicas have a MAC for it. Workers are
	// shared-nothing, so this can be less than Workers -- and when it is, the
	// replicas that lack it are blackholing traffic for that next hop while the
	// merged row looks healthy. That divergence was the whole subject of the
	// cross-worker ND fix and it used to be invisible here.
	Resolved int
}

// Neighbors aggregates neighbor tables across workers (learned entries
// can differ per worker under RSS; dedupe keeps the resolved one).
func (r *Runner) Neighbors() []NeighborSnap {
	per := make([][]NeighborSnap, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		for _, n := range dp.Neighbors() {
			per[i] = append(per[i], NeighborSnap{IP4: n.IP, IfID: n.IfID, MAC: n.MAC,
				State: n.State, Expires: n.Expires})
		}
		for _, n := range dp.Neighbors6() {
			per[i] = append(per[i], NeighborSnap{V6: true, IP6: n.IP, IfID: n.IfID, MAC: n.MAC,
				State: n.State, Expires: n.Expires})
		}
	})
	type key struct {
		v6  bool
		ip4 uint32
		ip6 dataplane.IP6
		ifi uint16
	}
	merged := map[key]*NeighborSnap{}
	var order []key
	for _, list := range per {
		for _, n := range list {
			k := key{n.V6, n.IP4, n.IP6, n.IfID}
			resolved := 0
			if n.MAC != ([6]byte{}) {
				resolved = 1
			}
			if m := merged[k]; m == nil {
				n := n
				n.Workers, n.Resolved = 1, resolved
				merged[k] = &n
				order = append(order, k)
			} else {
				m.Workers++
				m.Resolved += resolved
				if m.MAC == ([6]byte{}) && n.MAC != ([6]byte{}) {
					m.MAC, m.State, m.Expires = n.MAC, n.State, n.Expires
				}
			}
		}
	}
	out := make([]NeighborSnap, 0, len(order))
	for _, k := range order {
		out = append(out, *merged[k])
	}
	return out
}

// L2FibSnap is one merged MAC-table entry for display.
type L2FibSnap struct {
	BD      dataplane.BdID
	MAC     [6]byte
	IfID    uint16
	IfName  string
	Static  bool
	Age     uint32
	Workers int
}

// L2Fib aggregates the learned MAC address tables across workers. Shared-
// nothing: under RSS a station may be learned on only one worker, so entries
// are merged by (bridge-domain, MAC) and the freshest sighting wins.
func (r *Runner) L2Fib() []L2FibSnap {
	per := make([][]dataplane.L2FibEntry, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		per[i] = dp.L2FibEntries()
	})
	names := r.IfNames()
	type key struct {
		bd  dataplane.BdID
		mac [6]byte
	}
	merged := map[key]*L2FibSnap{}
	var order []key
	for _, list := range per {
		for _, e := range list {
			k := key{e.BD, e.MAC}
			if m := merged[k]; m == nil {
				s := L2FibSnap{BD: e.BD, MAC: e.MAC, IfID: e.IfID, IfName: names[e.IfID],
					Static: e.Static, Age: e.Age, Workers: 1}
				merged[k] = &s
				order = append(order, k)
			} else {
				m.Workers++
				if e.Age < m.Age { // keep the freshest sighting
					m.Age, m.IfID, m.IfName = e.Age, e.IfID, names[e.IfID]
				}
			}
		}
	}
	out := make([]L2FibSnap, 0, len(order))
	for _, k := range order {
		out = append(out, *merged[k])
	}
	return out
}

// ExplainLookup asks worker 0's dataplane what it would do with a packet
// to ip in the given table — the FIB layer of "show route lookup".
func (r *Runner) ExplainLookup(table string, ip netip.Addr) (dataplane.LookupExplain, bool) {
	fib, ok := r.FibID(table)
	if !ok {
		return dataplane.LookupExplain{}, false
	}
	var out dataplane.LookupExplain
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if i != 0 {
			return
		}
		if ip.Is4() {
			out = dp.ExplainLookup4(dp.V4FibIndex(fib), be32(ip))
		} else {
			out = dp.ExplainLookup6(dp.V6FibIndex(fib), dataplane.IP6(ip.As16()))
		}
	})
	return out, true
}

// --- router-originated ping (worker 0 owns the session) --------------------

func (r *Runner) execWorker0(fn func(dp *dataplane.Dataplane)) {
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if i == 0 {
			fn(dp)
		}
	})
}

// PingStart arms the ping session on every worker: the request leaves from
// worker 0 (PingSend), but its reply lands on whichever RX queue RSS hashes
// it to, so every worker must be listening for it.
func (r *Runner) PingStart(id uint16) {
	r.Exec(func(dp *dataplane.Dataplane) { dp.PingStart(id) })
}

func (r *Runner) PingStop() {
	r.Exec(func(dp *dataplane.Dataplane) { dp.PingStop() })
}

// SetLocalStack attaches (nil detaches) the userspace host stack on every
// worker — a packet addressed to the router can land on any RX queue, so every
// worker must know to punt it. InjectInbound is goroutine-safe.
func (r *Runner) SetLocalStack(s dataplane.LocalStack) {
	r.Exec(func(dp *dataplane.Dataplane) { dp.SetLocalStack(s) })
}

// SetPuntSink attaches (nil detaches) the Linux Control Plane punt sink on every
// worker — a control-plane packet on an lcp interface can land on any RX queue.
func (r *Runner) SetPuntSink(p dataplane.Punt) {
	r.Exec(func(dp *dataplane.Dataplane) { dp.SetPuntSink(p) })
}

// TxRawFrame transmits one Ethernet frame the Linux Control Plane read from a TAP
// straight out its paired physical port, funneling the TAP reader goroutine onto
// a worker goroutine through the command mailbox. The single-frame form: the
// pump uses TxRawFrames, this one remains for the tests.
//
// ExecOne, not execWorker0: TxRaw needs SOME worker, not worker 0. It touches
// only per-worker state (that worker's buffer pool and sink) and the egress port
// rides in the packet metadata, so every replica has an equivalent path — the
// only difference is which hardware TX queue the frame leaves on, and nothing
// depends on that.
//
// execWorker0 is ExecEach with an `i == 0` filter, so it posted to all N
// mailboxes and waited for ALL of them to answer before one frame could go out.
// With the inject pump serialised (engine/lcp.go) that made LCP throughput
// 1/(slowest worker's mailbox latency); on a 12-queue AF_XDP box that measured
// ~100ms p50 and capped control-plane egress near 20 frames/s.
func (r *Runner) TxRawFrame(port uint16, frame []byte) {
	r.ExecOne(func(dp *dataplane.Dataplane) { dp.TxRaw(port, frame) })
}

// TxRawFrames is TxRawFrame for a batch: one mailbox round trip for all of
// them. The frames are copied into pool buffers before it returns, so the
// caller may reuse the slices.
func (r *Runner) TxRawFrames(frames []dataplane.RawFrame) {
	if len(frames) == 0 {
		return
	}
	r.ExecOne(func(dp *dataplane.Dataplane) { dp.TxRawBatch(frames) })
}

// AddLCPNeighbor installs a static neighbor (from the Linux Control Plane netlink
// listener) on every worker — the daemon resolved this next-hop's MAC on the TAP,
// and the dataplane needs it to forward transit traffic to that next-hop.
func (r *Runner) AddLCPNeighbor(ifID uint16, ip netip.Addr, mac [6]byte) {
	if ip.Is4() {
		a := ip.As4()
		v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.AddNeighborLCP(ifID, v, mac) })
		return
	}
	a := ip.As16()
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.AddNeighbor6LCP(ifID, a, mac) })
}

// DelLCPNeighbor removes a Linux-Control-Plane-learned neighbor on every worker.
func (r *Runner) DelLCPNeighbor(ifID uint16, ip netip.Addr) {
	if ip.Is4() {
		a := ip.As4()
		v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.DeleteNeighborLCP(ifID, v) })
		return
	}
	a := ip.As16()
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.DeleteNeighbor6LCP(ifID, a) })
}

// TunnelIfIndex is the sentinel ifindex ResolveEgress* reports when the
// destination leaves through a userspace tunnel: there is no kernel netdev to
// send on, so the caller must inject the packet into the forwarding graph
// (Runner.InjectHostBatch) and let the graph encrypt it. The same answer is
// given for every other destination only the graph can reach: one behind an
// irb unit or a GRE tunnel, or a dpdk port with no kernel netdev.
const TunnelIfIndex = -1

// ResolveEgressInTable resolves the Ethernet header and kernel ifindex to reach
// dst within a specific routing table (VRF), for the host stack's GSO egress;
// both IP families. A BGP peer bound to a non-main table is only reachable via
// that table's FIB. A status other than dataplane.EgressOK says why no header
// could be built -- the caller counts and logs by reason, because a session
// that will never come up (EgressNoNetdev) and one waiting on ARP
// (EgressPending) need different operator responses. EgressStopped is a
// runner whose workers have exited: not an answer about dst, and not one to
// cache. Runs a worker-0 round-trip, so callers cache.
func (r *Runner) ResolveEgressInTable(dst netip.Addr, table string) (l2 []byte, ifIndex int, st dataplane.EgressStatus) {
	if table == "" {
		table = "main"
	}
	fib, has := r.FibID(table)
	if !has {
		return nil, 0, dataplane.EgressNoTable
	}
	var port uint16
	var graph bool
	// The closure may not run at all (ExecEach skips stopped workers, and
	// during a port restart a caller can still hold the stopped runner). The
	// zero EgressStatus is EgressOK, with port 0 and no header: the one
	// answer an unrun closure must never be read as.
	st = dataplane.EgressStopped
	if dst.Is4() {
		r.execWorker0(func(dp *dataplane.Dataplane) {
			l2, port, graph, st = dp.ResolveEgressL2(dp.V4FibIndex(fib), be32(dst))
		})
	} else {
		a16 := dst.As16()
		r.execWorker0(func(dp *dataplane.Dataplane) {
			l2, port, graph, st = dp.ResolveEgressL2v6(dp.V6FibIndex(fib), (*dataplane.IP6)(&a16))
		})
	}
	if st != dataplane.EgressOK {
		return nil, 0, st
	}
	if graph || r.tunnelPorts[port] || r.injectPorts[port] {
		// Reachable only through the graph: an irb unit (the bridge domain
		// picks the member port and its VLAN tag), a GRE tunnel, a userspace
		// tunnel, or a dpdk port this process owns outright with no kernel
		// netdev. The caller must inject rather than write to a socket;
		// report that plainly instead of handing back a kernel ifindex that
		// does not exist, or one that is another interface's.
		//
		// The graph looks the injected packet up again, and by default in
		// the table of the interface that owns its SOURCE address
		// (InjectLocalBatch), not in the table resolved here. They differ
		// when a neighbor in one table is addressed from an address of
		// another (a local-address): a caller that knows the neighbor's
		// table says so in its InjectHostBatch entry.
		return nil, TunnelIfIndex, dataplane.EgressOK
	}
	pif := r.portIfIndexes()
	if int(port) >= len(pif) || pif[port] == 0 {
		// No kernel ifindex for this port (memif/vhost-user, or a detached
		// ephemeral port): the VirtioTx socket has nothing to send on.
		return nil, 0, dataplane.EgressNoNetdev
	}
	return l2, pif[port], dataplane.EgressOK
}

// InjectLocalBatch transmits a burst of host-stack-originated packets in ONE
// worker-0 round-trip. The mailbox round-trip (and, on a blocking io backend, the
// wait for the RX poll to cycle) is amortized across the whole burst instead of
// paid per packet — critical for TX-heavy host-stack traffic. The pkts backing
// bytes are copied into dataplane buffers before this returns, so the caller may
// reuse the slice.
//
// It reports how many packets entered the graph, and errDataplaneStopped when
// no worker took the burst, as InjectLocalFromBatch does.
func (r *Runner) InjectLocalBatch(pkts [][]byte) (accepted int, err error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	ran := false
	r.execWorker0(func(dp *dataplane.Dataplane) {
		ran = true
		for _, p := range pkts {
			if dp.InjectLocal(p) {
				accepted++
			}
		}
	})
	if !ran {
		return 0, errDataplaneStopped
	}
	return accepted, nil
}

// HostInject is one packet of the host stack for the forwarding graph, and
// how its routing table is chosen. InTable false: the table of the interface
// that owns the packet's source address, as InjectLocalBatch does. InTable
// true: the table named by Table ("" is main), whatever address the packet is
// sent from, which is what a packet for a BGP neighbor configured in that
// table needs. Naming main is not the same as naming nothing: a packet
// sourced from an address of a VRF and named main is looked up in main.
type HostInject struct {
	IP      []byte
	Table   string
	InTable bool
}

// HostInjectResult accounts for every packet of one InjectHostBatch: the
// four counts add up to the number submitted.
type HostInjectResult struct {
	Accepted int // entered the graph
	Refused  int // dropped by the dataplane before lookup (no buffer, oversize), counted in its drops
	NoTable  int // named a table this runner does not have; not injected
	Stopped  int // no worker took the burst
}

// InjectHostBatch hands a burst of host-stack packets to the forwarding
// graph in ONE command on one worker, in the order given, each in the table
// its entry asks for. One round trip for the burst is the point: a command
// per packet costs ten times the packet, and the host stack's single egress
// queue backs up behind it.
//
// Only a table's identity goes to the worker. The names are resolved here,
// against this runner's tables, for each burst; the lookup is the graph's
// own, when it dispatches the packet, so a route or interface command queued
// behind this call changes the answer and cannot leave a packet holding a
// stale one. The bytes are copied into dataplane buffers before this
// returns, so the caller may reuse pkts.
//
// A runner whose workers have exited answers Stopped for the whole burst,
// the packets naming a table it lacks included: it says nothing about its
// tables that a caller should act on.
func (r *Runner) InjectHostBatch(pkts []HostInject) (res HostInjectResult) {
	if len(pkts) == 0 {
		return res
	}
	// The resolved tables are scratch kept across bursts. One burst at a
	// time uses it; the command below is sequenced one at a time anyway.
	r.hostInjMu.Lock()
	defer r.hostInjMu.Unlock()
	fibs := r.hostInjFibs[:0]
	r.mapMu.RLock()
	var last string
	var lastFib dataplane.FibID
	lastOK, haveLast := false, false
	for i := range pkts {
		fib := hostInjBySource
		if p := &pkts[i]; p.InTable {
			if !haveLast || p.Table != last {
				last, haveLast = p.Table, true
				lastFib, lastOK = r.FibIDs[tableOr(p.Table)]
			}
			fib = hostInjNoTable
			if lastOK {
				fib = int64(lastFib)
			}
		}
		fibs = append(fibs, fib)
	}
	r.mapMu.RUnlock()
	r.hostInjFibs = fibs

	accepted, missing := 0, 0
	ran := r.ExecOne(func(dp *dataplane.Dataplane) {
		for i := range pkts {
			var ok bool
			switch fib := fibs[i]; fib {
			case hostInjNoTable:
				missing++
				continue
			case hostInjBySource:
				ok = dp.InjectLocal(pkts[i].IP)
			default:
				ok = dp.InjectLocalInTable(pkts[i].IP, dataplane.FibID(fib))
			}
			if ok {
				accepted++
			}
		}
	})
	if !ran {
		return HostInjectResult{Stopped: len(pkts)}
	}
	return HostInjectResult{Accepted: accepted, NoTable: missing, Refused: len(pkts) - accepted - missing}
}

// What InjectHostBatch's scratch holds for a packet in place of a FibID.
const (
	hostInjBySource int64 = -1 // no table named: the source address's
	hostInjNoTable  int64 = -2 // a table named that this runner lacks
)

// LocalInject is one router-originated IP packet with the interface whose
// table it must route in. See dataplane.InjectLocalFrom.
type LocalInject struct {
	IP      []byte
	InputIf uint16
}

// InjectLocalFromBatch is InjectLocalBatch for packets that name their input
// interface. One worker-0 round-trip for the whole burst; the bytes are copied
// before it returns.
//
// It reports how many packets entered the graph: the rest were dropped
// before lookup (buffer pool exhausted, oversize) and are counted in the
// dataplane's drop counters. The error is errDataplaneStopped when no worker
// took the burst at all, which is what a burst posted after Stop gets: a
// caller that counts what it sent must count that as not sent, not as sent.
func (r *Runner) InjectLocalFromBatch(pkts []LocalInject) (accepted int, err error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	ran := false
	r.execWorker0(func(dp *dataplane.Dataplane) {
		ran = true
		for _, p := range pkts {
			if dp.InjectLocalFrom(p.IP, p.InputIf) {
				accepted++
			}
		}
	})
	if !ran {
		return 0, errDataplaneStopped
	}
	return accepted, nil
}

// errDataplaneStopped is a worker-0 request made after the workers exited
// (or on a runner that never had any): the dataplane can neither resolve nor
// transmit. Distinct from "no route", which is a FIB's answer, because a
// sender that takes it for one would fall back to a path that is wrong.
var errDataplaneStopped = errors.New("dataplane stopped")

// PingSend emits one echo request; "" = sent, else a human reason.
func (r *Runner) PingSend(table string, dst netip.Addr, seq uint16) string {
	fib, ok := r.FibID(table)
	if !ok {
		return "no such table"
	}
	note := "dataplane stopped" // what an unrun closure leaves: never "sent"
	r.execWorker0(func(dp *dataplane.Dataplane) {
		note = dp.PingSend(dp.V4FibIndex(fib), be32(dst), seq)
	})
	return note
}

// PingReceived pairs worker 0's send stamp with the reply stamp of whichever
// worker saw the reply.
func (r *Runner) PingReceived(seq uint16) (time.Duration, bool) {
	var sentAt, gotAt time.Time
	var sent, got bool
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if i == 0 {
			sentAt, sent = dp.PingSentAt(seq)
		}
		if t, ok := dp.PingMatchedAt(seq); ok && !got {
			gotAt, got = t, true
		}
	})
	if !sent || !got {
		return 0, false
	}
	return gotAt.Sub(sentAt), true
}

// ArmTrace arms packet tracing for the next n packets on every worker
// (shared-nothing, so each worker traces its own next n).
func (r *Runner) ArmTrace(n int) {
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.ArmTrace(n) })
}

// Traces collects the captured packet paths from every worker.
func (r *Runner) Traces() [][]string {
	per := make([][][]string, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i] = dp.CopyTraces() })
	var all [][]string
	for _, p := range per {
		all = append(all, p...)
	}
	return all
}

// ArmCapture begins a packet capture on every worker: up to budget packets each,
// matching f on the given targets (physical ports for an interface/bond, or a
// tunnel ifID for GRE inner packets). (Shared-nothing: a packet lands on one
// worker, so the caller sums a total across workers when draining.)
func (r *Runner) ArmCapture(t dataplane.CaptureTargets, f dataplane.CaptureFilter, budget int) {
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.ArmCapture(t, f, budget) })
}

// GRETunnelIfID returns the dataplane ifID of a configured GRE tunnel interface
// by name, so a capture can target its inner packets.
func (r *Runner) GRETunnelIfID(name string) (uint16, bool) {
	st, ok := r.greTuns[name]
	return st.ifID, ok
}

// DrainCapture collects and clears the frames captured on every worker so far.
func (r *Runner) DrainCapture() []dataplane.CapturedPacket {
	per := make([][]dataplane.CapturedPacket, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i] = dp.DrainCapture() })
	var all []dataplane.CapturedPacket
	for _, p := range per {
		all = append(all, p...)
	}
	return all
}

// DisarmCapture stops capture on every worker.
func (r *Runner) DisarmCapture() {
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.DisarmCapture() })
}

// Graph aggregates per-node counters across workers (summed by name).
func (r *Runner) Graph() []dataplane.NodeStats {
	per := make([][]dataplane.NodeStats, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i] = dp.GraphStats() })
	sum := map[string]*dataplane.NodeStats{}
	var order []string
	for _, list := range per {
		for _, n := range list {
			if s := sum[n.Name]; s == nil {
				n := n
				sum[n.Name] = &n
				order = append(order, n.Name)
			} else {
				s.Calls += n.Calls
				s.Vectors += n.Vectors
			}
		}
	}
	out := make([]dataplane.NodeStats, 0, len(order))
	for _, n := range order {
		out = append(out, *sum[n])
	}
	return out
}

// ApplyRoutes programs a RIB delta: the whole batch resolves to concrete
// dataplane identifiers on the control plane, then applies in ONE mailbox
// fan-out per worker (docs/DESIGN-RIB.md: coalescing — a 10k-route flap
// is one command, not 10k). An op for an unknown table is skipped.
//
// A route into a GRE tunnel the same commit has yet to create names an
// interface that is not mapped yet: route changes are applied before tunnel
// changes. The op is skipped, and the engine asks for the route again once
// SetGRE has made the tunnel (rib.InstalledVia).
//
// A next-hop path whose interface is not mapped should not reach here: the
// RIB resolves next hops only onto interfaces the dataplane has (the engine's
// mirrorsLocked). A link-local next hop on its own interface is the exception
// (rib.Entry.NextHopIf), when a commit removes that interface. Such a path is
// left out and counted in a warning; a route left with no path is taken out
// of the FIB rather than left on paths whose interface may have been removed,
// which frees its adjacencies.
func (r *Runner) ApplyRoutes(ops []rib.Op) {
	// The first call after Start is the engine installing the whole RIB
	// selection; until then the FIB holds nothing and would answer "no route"
	// for every destination with complete confidence. resolveLocalUDPEgress
	// refuses to answer before this, so a collector behind a dataplane port
	// does not get its first datagrams sent out the management interface by a
	// decision taken against an empty table.
	r.fibReady.Store(true)
	if len(ops) == 0 {
		return
	}
	type routeCmd struct {
		add, v6 bool
		fib     dataplane.FibID
		p4      uint32
		p6      dataplane.IP6
		plen    uint8
		// Per-path next hops + egress interfaces (parallel; len 1 = single-path,
		// >1 = ECMP). Resolved to dataplane identifiers here, on the control plane.
		nh4     []uint32
		nh6     []dataplane.IP6
		ifIDs   []uint16
		weights []uint16 // parallel to nh/ifIDs; non-nil only for weighted ECMP
		// stacks are per-path MPLS imposition labels (parallel; nil entries =
		// unlabelled paths). labelled gates the MPLS install variant.
		stacks   [][]uint32
		labelled bool
		// discard: the route drops what it matches (rib.KindDiscard). It has
		// no path, so none of the fields above the stacks are filled.
		discard bool
		// nextTable: the route continues the lookup in table tgt
		// (rib.KindNextTable). No path either.
		nextTable bool
		tgt       dataplane.FibID
		// tunnel: the route sends what it matches into the tunnel interface
		// tunIf (rib.KindTunnel). No path either.
		tunnel bool
		tunIf  uint16
		// yield: a delete made because an interface address took the prefix
		// (rib.Op.Yield). yieldIf is that interface.
		yield   bool
		yieldIf uint16
	}
	cmds := make([]routeCmd, 0, len(ops))
	unmapped := 0 // next-hop paths left out: their interface is not mapped
	for _, o := range ops {
		fib, ok := r.FibID(o.Table)
		if !ok {
			continue
		}
		c := routeCmd{add: o.Add, fib: fib, plen: uint8(o.Prefix.Bits()),
			v6: o.Prefix.Addr().Is6()}
		if c.v6 {
			c.p6 = mask128(dataplane.IP6(o.Prefix.Addr().As16()), o.Prefix.Bits())
		} else {
			c.p4 = be32(o.Prefix.Addr()) & mask32(o.Prefix.Bits())
		}
		if !o.Add && o.Yield {
			if ifID, ok := r.IfID(o.If); ok {
				c.yield, c.yieldIf = true, ifID
			}
		}
		if o.Add && o.Kind == rib.KindDiscard {
			// Before the path loop: a discard has no path, and the fallback
			// below would make one up from an invalid next hop and the zero
			// interface.
			c.discard = true
			cmds = append(cmds, c)
			continue
		}
		if o.Add && o.Kind == rib.KindNextTable {
			// No path, like a discard. The target is a table of the same
			// config, so it is mapped, and the config refuses an IPv6 leak
			// (the dataplane has none to install). A leak that cannot be
			// installed says so: the RIB believes it is.
			tgt, ok := r.FibID(o.NextTable)
			if !ok || c.v6 {
				slog.Warn("route: a next-table route was not installed",
					"table", o.Table, "prefix", o.Prefix, "next-table", o.NextTable, "ipv6", c.v6)
				continue
			}
			c.nextTable, c.tgt = true, tgt
			cmds = append(cmds, c)
			continue
		}
		if o.Add && o.Kind == rib.KindTunnel {
			// No path, like a discard: the route is "into this interface". A
			// GRE tunnel that this commit creates is not mapped yet (route
			// changes are applied before tunnel changes). The op is left out,
			// the slot keeps what it held, and the engine asks for the route
			// again once the tunnel exists (rib.InstalledVia).
			ifID, ok := r.IfID(config.LogicalIf{Device: o.Tunnel})
			if !ok {
				slog.Debug("route: a tunnel route waits for its interface",
					"table", o.Table, "prefix", o.Prefix, "tunnel", o.Tunnel)
				continue
			}
			c.tunnel, c.tunIf = true, ifID
			cmds = append(cmds, c)
			continue
		}
		if o.Add {
			paths := o.Paths
			if len(paths) == 0 { // defensive: single-path op with only NextHop/If
				paths = []rib.Path{{NextHop: o.NextHop, If: o.If}}
			}
			weighted := false
			for _, p := range paths {
				ifID, ok := r.IfID(p.If)
				if !ok {
					unmapped++ // left out: no interface to send it by
					continue
				}
				c.ifIDs = append(c.ifIDs, ifID)
				w := p.Weight
				if w == 0 {
					w = 1
				} else if p.Weight > 1 {
					weighted = true
				}
				c.weights = append(c.weights, w)
				c.stacks = append(c.stacks, p.Labels)
				if len(p.Labels) > 0 {
					c.labelled = true
				}
				if c.v6 {
					c.nh6 = append(c.nh6, dataplane.IP6(p.NextHop.As16()))
				} else {
					c.nh4 = append(c.nh4, be32(p.NextHop))
				}
			}
			if len(c.ifIDs) == 0 {
				// No usable path. The slot does not keep what it held: those
				// are the route's old paths, and the interface they leave by
				// may be one a commit removes, whose adjacencies
				// RemoveInterface frees on the understanding that no route
				// holds them. A plain delete, never a yield: the RIB does not
				// install over an address's own route.
				c.add = false
				cmds = append(cmds, c)
				continue
			}
			if !weighted {
				c.weights = nil // equal-cost: let the dataplane use the round-robin fast path
			}
		}
		cmds = append(cmds, c)
	}
	if len(cmds) == 0 {
		return
	}
	var refused atomic.Int64 // tunnel routes a worker would not install
	r.Exec(func(dp *dataplane.Dataplane) {
		for _, c := range cmds {
			switch {
			// A discard overwrites whatever the slot holds, as every add here
			// does; its delete is the plain delete below.
			case c.discard && c.v6:
				dp.AddRoute6Discard(c.fib, c.p6, c.plen)
			case c.discard:
				dp.AddRouteV4Discard(c.fib, c.p4, c.plen)
			// A leak overwrites the slot too. Pointing it at another table is
			// one replacing add, and its delete is the plain delete below.
			case c.nextTable:
				dp.AddRouteV4NextTable(c.fib, c.tgt, c.p4, c.plen)
			// A tunnel route overwrites the slot as well, in the op's table
			// (which need not be the tunnel's own), and its delete is the
			// plain delete below. A worker refuses when the interface is not a
			// tunnel there; that is counted, not dropped on the floor.
			case c.tunnel && c.v6:
				if !dp.AddRouteViaTunnelIn6(c.fib, c.p6, c.plen, c.tunIf) {
					refused.Add(1)
				}
			case c.tunnel:
				if !dp.AddRouteViaTunnelIn4(c.fib, c.p4, c.plen, c.tunIf) {
					refused.Add(1)
				}
			// Adds go into the op's table, as deletes always did: the egress
			// interface's binding can be mid-move (route_in_table.go).
			case c.add && c.labelled && c.v6: // MPLS imposition paths: full reinstall (replace)
				dp.AddRoute6MultiLabelsIn(c.fib, c.p6, c.plen, c.nh6, c.ifIDs, c.stacks, c.weights)
			case c.add && c.labelled:
				dp.AddRouteV4MultiLabelsIn(c.fib, c.p4, c.plen, c.nh4, c.ifIDs, c.stacks, c.weights)
			case c.add && c.v6:
				dp.UpdateRoute6MultiWIn(c.fib, c.p6, c.plen, c.nh6, c.ifIDs, c.weights) // in-place if it exists: keeps survivors pinned
			case c.add:
				dp.UpdateRouteV4MultiWIn(c.fib, c.p4, c.plen, c.nh4, c.ifIDs, c.weights)
			// A delete that yields to an interface address leaves the slot to
			// the address's own route, and puts that route back when the RIB's
			// had replaced it (dataplane.RestoreAddrRoute4).
			case c.v6:
				dp.DeleteRoute6ByFib(c.fib, c.p6, c.plen)
				if c.yield {
					dp.RestoreAddrRoute6(c.fib, c.p6, c.plen, c.yieldIf)
				}
			default:
				dp.DeleteRouteV4ByFib(c.fib, c.p4, c.plen)
				if c.yield {
					dp.RestoreAddrRoute4(c.fib, c.p4, c.plen, c.yieldIf)
				}
			}
		}
	})
	if n := refused.Load(); n != 0 {
		// The RIB believes these are installed. It should not happen: the
		// interface was mapped a moment ago, and tunnels are created and
		// removed under the same engine lock route changes are applied under.
		slog.Warn("route: a tunnel route was not installed: its interface is not a tunnel on a worker",
			"refusals", n)
	}
	if unmapped != 0 {
		// The RIB believes these paths are installed (see the doc above).
		slog.Warn("route: next-hop paths were left out: their interface is not in the dataplane",
			"paths", unmapped)
	}
}

// SetNeighbor / DeleteNeighbor are the live neighbor command
// constructors used by the engine's apply stage.

func (r *Runner) SetNeighbor(cfg *config.Config, ip netip.Addr, mac config.MAC) error {
	if _, err := config.ResolveNextHop(cfg, "", ip); err != nil {
		if lls := (config.LinkLocalScopedError{}); errors.As(err, &lls) {
			// A neighbor a commit would have been refused for, so this is
			// the rollback of a confirmed commit putting back one that a
			// boot started on (applyNeighbor): not installed there, and not
			// installed here.
			return nil
		}
		return err
	}
	r.Exec(func(dp *dataplane.Dataplane) { _ = r.applyNeighbor(dp, cfg, ip, mac) })
	return nil
}

// DeleteNeighbor removes a static neighbor from where it was installed. That
// is the recorded place and not what cfg resolves to: the interface that held
// the entry may have been unbound or removed earlier in the same commit.
func (r *Runner) DeleteNeighbor(cfg *config.Config, ip netip.Addr) {
	r.nbrMu.Lock()
	at, ok := r.staticNbr[ip]
	delete(r.staticNbr, ip)
	r.nbrMu.Unlock()
	if !ok {
		return // never installed: its subnet had no interface
	}
	r.Exec(func(dp *dataplane.Dataplane) {
		if ip.Is4() {
			dp.DeleteNeighborStatic(at.ifID, be32(ip))
		} else {
			dp.DeleteNeighbor6Static(at.ifID, dataplane.IP6(ip.As16()))
		}
	})
}

// --- live lifecycle (Phase 2): VLANs, addresses, bindings, bridges, tables

// CreateTable allocates a FIB instance for a new table name (create-only;
// a re-created name gets its old FibID back, so routes never mis-target).
func (r *Runner) CreateTable(name string) {
	r.mapMu.Lock()
	id, ok := r.FibIDs[name]
	if !ok {
		id = 0
		for _, v := range r.FibIDs {
			if v >= id {
				id = v + 1
			}
		}
		r.FibIDs[name] = id
	}
	r.mapMu.Unlock()
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.V4FibIndex(id)
		dp.V6FibIndex(id)
	})
}

// CreateBridge allocates a bridge-domain ID for a new name.
func (r *Runner) CreateBridge(name string) dataplane.BdID {
	r.mapMu.Lock()
	defer r.mapMu.Unlock()
	if id, ok := r.BdIDs[name]; ok {
		return id
	}
	id := dataplane.BdID(1)
	for _, v := range r.BdIDs {
		if v >= id {
			id = v + 1
		}
	}
	r.BdIDs[name] = id
	return id
}

// AddVLAN creates a subinterface live and programs its bindings,
// addresses, and bridge membership from cfg — one command, so a worker
// never sees a half-configured subinterface between batches.
func (r *Runner) AddVLAN(cfg *config.Config, dev string, vid uint16) {
	ifc := cfg.Interfaces[dev]
	if ifc == nil || ifc.VLANs[vid] == nil {
		return
	}
	sub := ifc.VLANs[vid]
	// A subinterface belongs to a physical port or to a bond. The device has
	// to be looked up as one or the other: r.Ports[dev] alone answers port 0
	// for every device that is not a port, and the "subinterface" of a
	// virtual device then lands on the first physical port, with the unit's
	// addresses and connected routes, taking that port's VLAN vid away from
	// whatever real subinterface had it.
	//
	// An irb unit is neither. It exists in the dataplane only as the BVI of
	// the bridge domain whose l3-interface names it (SetBridgeIRB, which the
	// same commit runs when the unit is bound), so a new unit that no domain
	// names programs nothing, as a boot with that configuration does.
	if dev == config.IRBDevice {
		return
	}
	r.mapMu.RLock()
	port, isPort := r.Ports[dev]
	bond, isBond := r.bonds[dev]
	r.mapMu.RUnlock()
	if !isPort && !isBond {
		return
	}
	if sub.Bridge != "" {
		r.CreateBridge(sub.Bridge)
	}
	var id0 uint16
	var made bool
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		var id uint16 // deterministic across replicas
		if isBond {
			// bond0.<vid>: tagged frames on every member are it, and it
			// shares the bundle (programBond does the same at boot).
			if id = dp.AddBondSubif(bond.ifID, vid); id == 0 {
				return // not a bond in this dataplane; 0 is a port, never a subinterface
			}
		} else {
			id = dp.AddInterface(port, vid)
		}
		if i == 0 {
			id0, made = id, true
		}
		r.programLogical(dp, id, logicalCfg{sub.Table, sub.Addrs, sub.Bridge, effMTU(sub.MTU, ifc.MTU), sub.TCPMSS})
	})
	if !made {
		return
	}
	r.mapMu.Lock()
	r.IfIDs[config.LogicalIf{Device: dev, VLAN: vid}] = id0
	r.mapMu.Unlock()
}

// RemoveVLAN tears a subinterface down live. oldCfg supplies the address
// prefixes (the dataplane stores bare IPs, not prefix lengths).
func (r *Runner) RemoveVLAN(oldCfg *config.Config, dev string, vid uint16) {
	if dev == config.IRBDevice {
		// Not a subinterface (see AddVLAN). A bound unit's name maps to its
		// domain's BVI, which the binding owns and SetBridgeIRB strips.
		return
	}
	lif := config.LogicalIf{Device: dev, VLAN: vid}
	ifID, ok := r.IfID(lif)
	if !ok {
		return
	}
	var addrs []netip.Prefix
	if ifc := oldCfg.Interfaces[dev]; ifc != nil && ifc.VLANs[vid] != nil {
		addrs = ifc.VLANs[vid].Addrs
	}
	r.Exec(func(dp *dataplane.Dataplane) {
		for _, a := range addrs {
			r.delAddr(dp, ifID, a, nil)
		}
		dp.RemoveInterface(ifID)
	})
	r.mapMu.Lock()
	delete(r.IfIDs, lif)
	r.mapMu.Unlock()
}

// AddAddress / RemoveAddress change one interface address live. rest is the
// interface's address list in the configuration the change moves to (see
// delAddr): it is how a changed prefix length keeps its address.
func (r *Runner) AddAddress(dev string, vid uint16, a netip.Prefix) {
	if ifID, ok := r.IfID(config.LogicalIf{Device: dev, VLAN: vid}); ok {
		r.Exec(func(dp *dataplane.Dataplane) { r.addAddr(dp, ifID, a) })
		if dev == config.IRBDevice {
			r.noteBVIAddr(ifID, a, true)
		}
	}
}

// Announce tells the link that the interface has these addresses: one
// gratuitous ARP or unsolicited neighbor advertisement each, from one worker.
// A host that had the address at another MAC (a virtual router's, another
// router's) would otherwise send there until its entry expired. The engine
// calls it once a commit has applied in full, so a commit that is undone
// announces nothing. Nothing for an interface without a link layer, or for
// an address a virtual router holds (the dataplane leaves that to VRRP).
func (r *Runner) Announce(dev string, vid uint16, addrs ...netip.Prefix) {
	ifID, ok := r.IfID(config.LogicalIf{Device: dev, VLAN: vid})
	if !ok || r.tunnelPorts[ifID] || len(addrs) == 0 {
		return
	}
	r.ExecOne(func(dp *dataplane.Dataplane) {
		for _, a := range addrs {
			if a.Addr().Is4() {
				dp.AnnounceAddr4(ifID, be32(a.Addr()))
			} else {
				dp.AnnounceAddr6(ifID, dataplane.IP6(a.Addr().As16()))
			}
		}
	})
}

func (r *Runner) RemoveAddress(dev string, vid uint16, a netip.Prefix, rest []netip.Prefix) {
	if ifID, ok := r.IfID(config.LogicalIf{Device: dev, VLAN: vid}); ok {
		r.Exec(func(dp *dataplane.Dataplane) { r.delAddr(dp, ifID, a, rest) })
		if dev == config.IRBDevice {
			r.noteBVIAddr(ifID, a, false)
		}
	}
}

// SettleAddrs is called at the end of a commit that changed the addresses of
// a logical interface with virtual routers: own is what the interface has
// itself from here on. See Dataplane.VRRPSettle for what went wrong without
// it. Putting an address back that is there changes nothing.
func (r *Runner) SettleAddrs(dev string, vid uint16, own []netip.Prefix) {
	ifID, ok := r.IfID(config.LogicalIf{Device: dev, VLAN: vid})
	if !ok {
		return
	}
	var own4 []uint32
	var own6 []dataplane.IP6
	for _, a := range own {
		if a.Addr().Is4() {
			own4 = append(own4, be32(a.Addr()))
		} else {
			own6 = append(own6, dataplane.IP6(a.Addr().As16()))
		}
	}
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.VRRPSettle(ifID, own4, own6)
		for _, a := range own {
			r.addAddr(dp, ifID, a)
		}
	})
}

// noteBVIAddr records an address change that reached a BVI through its irb
// unit (see bviAddrs). An irb unit no bridge domain names has no ifID, so its
// address changes never get here: the binding programs them when it comes.
func (r *Runner) noteBVIAddr(bvi uint16, a netip.Prefix, add bool) {
	r.mapMu.Lock()
	defer r.mapMu.Unlock()
	kept := make([]netip.Prefix, 0, len(r.bviAddrs[bvi])+1)
	for _, o := range r.bviAddrs[bvi] {
		if o != a {
			kept = append(kept, o)
		}
	}
	if add {
		kept = append(kept, a)
	}
	r.bviAddrs[bvi] = kept
}

// dpTCPMSS translates a config tcp-mss value for the dataplane.
func dpTCPMSS(v int) uint16 {
	if v == config.TCPMSSFromMTU {
		return dataplane.TCPMSSFromMTU
	}
	return uint16(v)
}

// SetTCPMSS updates a logical interface's TCP MSS clamp live (0 = off).
func (r *Runner) SetTCPMSS(dev string, vid uint16, v int) error {
	if ifID, ok := r.IfID(config.LogicalIf{Device: dev, VLAN: vid}); ok {
		r.Exec(func(dp *dataplane.Dataplane) { dp.SetInterfaceTCPMSS(ifID, dpTCPMSS(v)) })
	}
	return nil
}

// SetMTU updates a logical interface's egress MTU live (0 = default).
func (r *Runner) SetMTU(dev string, vid uint16, mtu int) error {
	if vid == 0 {
		// The kernel decides what comes off the wire (netdevmtu.go): a port
		// raised to 9000 live on a netdev left at 1500 would take nothing
		// larger than 1500 and count nothing for it. Same rule as at open,
		// and a driver that refuses fails the commit before the dataplane
		// moves. A bond owns its members' MTU (validate refuses one on a
		// member), so its raise goes to every member netdev, the way
		// portMaxMTU folds the bond's MTU into the member at open.
		for _, n := range r.netdevsOf(dev) {
			if err := r.ensureNetdevMTU(n, mtu); err != nil {
				return err
			}
		}
	}
	if ifID, ok := r.IfID(config.LogicalIf{Device: dev, VLAN: vid}); ok {
		r.Exec(func(dp *dataplane.Dataplane) { dp.SetInterfaceMTU(ifID, uint16(mtu)) })
	}
	return nil
}

// Rebind moves a logical interface to another table: connected/local
// routes move with it (remove from the old FIB, rebind, re-install into
// the new). addrs is the interface's current address set with prefix
// lengths (from the pre-change config). The addresses a tailnet assigned
// to a tailscale interface are not in any config and move with it too.
func (r *Runner) Rebind(dev string, vid uint16, table string, addrs []netip.Prefix) {
	ifID, ok := r.IfID(config.LogicalIf{Device: dev, VLAN: vid})
	if !ok {
		return
	}
	r.CreateTable(tableOr(table)) // ensure instance exists
	fib, _ := r.FibID(table)
	// The addresses a tailnet assigned to the interface are local routes of the
	// table it is bound to, and no configuration lists them: they are moved
	// here or they stay in the table the interface left. Left there, the new
	// table has the tailnet range and no local entry inside it, and a packet a
	// peer sends to the router itself is routed back into the tunnel.
	r.tsAddrMu.Lock()
	defer r.tsAddrMu.Unlock()
	r.mapMu.RLock()
	assigned := append([]netip.Prefix(nil), r.tsAddrs[ifID]...)
	r.mapMu.RUnlock()
	// A leased address leaves the old table too, and is not put back here:
	// whether it is used in the new one is the collision rule's to say
	// (runner/dhcp.go), and the SetDHCP at the end of the commit says it.
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	leased := r.dhcpForget(ifID)
	r.Exec(func(dp *dataplane.Dataplane) {
		// The virtual addresses this router is the Active Router for are in
		// the same position as the tailnet's: local routes no configured
		// address accounts for. Each worker takes its own off and puts them
		// back, so whatever the VRRP monitor wrote last is what returns.
		virtual := dp.VRRPGroups(ifID)
		if virtual != nil {
			dp.SetVRRP(ifID, nil)
		}
		for _, a := range addrs {
			r.delAddr(dp, ifID, a, nil)
		}
		if leased.IsValid() {
			r.delAddr(dp, ifID, leased, nil)
		}
		applyTailscaleAddrs(dp, ifID, assigned, nil)
		dp.ClearInterfaceLinkLocal6(ifID) // its /128 moves tables too
		dp.BindInterfaceV4Fib(ifID, fib)
		dp.BindInterfaceV6Fib(ifID, fib)
		for _, a := range addrs {
			r.addAddr(dp, ifID, a)
		}
		applyTailscaleAddrs(dp, ifID, nil, assigned)
		dp.SetInterfaceLinkLocal6(ifID)
		if virtual != nil {
			dp.SetVRRP(ifID, virtual)
		}
	})
}

// SetBridge flips a logical interface between routed and bridged.
func (r *Runner) SetBridge(dev string, vid uint16, bridge string) {
	if r.testBridgeHook != nil {
		r.testBridgeHook(dev, vid, bridge)
	}
	ifID, ok := r.IfID(config.LogicalIf{Device: dev, VLAN: vid})
	if !ok {
		return
	}
	if bridge == "" {
		r.Exec(func(dp *dataplane.Dataplane) {
			dp.SetInterfaceL3(ifID)
			dp.SetInterfaceLinkLocal6(ifID) // routed again: an IPv6 interface once more
		})
		return
	}
	bd := r.CreateBridge(bridge)
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.ClearInterfaceLinkLocal6(ifID) // an L2 member has no addresses
		dp.SetInterfaceL2Bridge(ifID, bd)
	})
}

// Stop halts all workers and closes backends. Idempotent: the engine
// stops a runner on port replace, and shutdown paths may Stop again.
func (r *Runner) Stop() {
	r.stopOnce.Do(func() {
		// Stop the neighbor publisher first so its ExecEach can't race worker
		// teardown (it takes r.mu like any other fan-out; joining it here means no
		// fan-out is in flight once we start closing workers).
		// The flow exporter drains what it has on the way out: a clean
		// shutdown should not discard records already taken off the table.
		// The sweeper fans out into workers (sweepDPI), so it joins here with
		// the other background tasks — before any worker is stopped.
		r.stopFlowSweep()
		r.stopSessionExpiry()
		r.stopPCP()
		r.flowExport.close()
		r.flowExport = nil
		if r.neighStop != nil {
			close(r.neighStop)
			r.neighWG.Wait()
		}
		if r.bondStop != nil {
			close(r.bondStop)
			r.bondWG.Wait()
		}
		r.stopLinkMonitor()
		// DHCP and VRRP say goodbye before LACP does: their frames need the
		// bundle to leave on. BFD stops silently (see bfdStop).
		r.dhcpStop()
		r.bfdStop()
		r.vrrpStopMonitor()
		r.vrrpLeave()
		r.lacpLeave() // after the monitor, before the workers: see lacpLeave
		// Close every w.stop under r.mu so an in-flight ExecEach sees a
		// consistent all-or-nothing snapshot of worker liveness (see ExecEach) —
		// this is what prevents a stat/route poll landing mid-stop (e.g. a
		// port-restart commit) from enqueueing into a dying worker and hanging.
		// The done-wait and close() run outside the lock so a post-stop ExecEach
		// returns promptly (empty) instead of blocking behind teardown.
		r.mu.Lock()
		for _, w := range r.Workers {
			w.requestStop()
		}
		r.mu.Unlock()
		for _, w := range r.Workers {
			<-w.done
		}
		// Only now: the attribution log is drained and closed, and its teardown
		// releases every live block. That release clears the in-use port bits of
		// the ranges it hands back, so running it while workers still forward
		// would let a new session be given a port inside a block another
		// subscriber is still using — the same live-store corruption the first
		// review caught on the config path, narrowed to the shutdown window.
		//
		// Nothing is lost by waiting. Records produced right up to the last
		// forwarded packet are sitting in the store's buffer, and the drain
		// inside stopNATLogging is what carries them out; a log whose final
		// records die with the process is exactly the gap an abuse desk finds
		// later.
		r.stopNATBlockSweep()
		r.stopNATLogging(true) // the daemon is going away with its blocks
		r.close()
	})
}

// close releases what Start built: background tasks first (they fan out into
// workers), then the classifiers, then the port backends. Every Start failure
// path and Stop funnel through here, so it stays idempotent.
func (r *Runner) close() {
	// Backstop for the Start failure paths, which return without a Stop.
	// stopFlowSweep is idempotent, so Stop having already joined it is fine.
	r.stopFlowSweep()
	r.stopSessionExpiry()
	// The NAT store is built early in Start, and with it its sweeper, its
	// logging pipeline and the PCP service are started. A Start that failed later
	// left all three running, and with them the store, however large: nothing
	// else stops them. Stop has stopped them before it comes here. The store goes
	// with the runner, so the logging is told that it is retiring.
	r.stopNATBlockSweep()
	r.endPCP(false)
	r.stopNATLogging(true)
	// nDPI detection modules are C memory the Go GC cannot reclaim: without
	// this, every port restart leaks one per worker.
	//
	// Close only -- the field is NOT nilled. DPI() reads it without a lock from
	// control-plane goroutines (a /metrics scrape holding a retired runner),
	// and nilling it here is a data race for no benefit: dpiSet.Close is
	// idempotent and every method on it is nil-safe.
	r.dpi.Close()
	// Ephemeral ports are not in closeAll -- only DetachPort closes one, and a
	// config-driven restart does not detach: the engine replays the pods onto
	// the NEW runner. Without this every commit taken with pods attached
	// leaked their sockets and ring memory, which a packetio device makes
	// expensive (tens of MiB each) on exactly the Kubernetes shape hot-plug
	// exists for.
	r.mapMu.Lock()
	eph := r.ephPorts
	r.ephPorts = nil
	r.mapMu.Unlock()
	for _, ep := range eph {
		if ep.pp != nil {
			logPktioPortStats(ep.pp)
			_ = ep.pp.Close()
		} else if ep.h != nil {
			_ = ep.h.Close()
		}
	}
	for i := len(r.closeAll) - 1; i >= 0; i-- {
		_ = r.closeAll[i]()
	}
	r.closeAll = nil
	// The workers are done, or a failed Start never ran them.
	for _, w := range r.Workers {
		w.closeWake()
	}
	r.releaseProcs()
}

// --- the worker loop ------------------------------------------------------

func newWorker(id int, dp *dataplane.Dataplane, io ioPort, core int) *Worker {
	w := &Worker{ID: id, dp: dp, io: io, core: core, idle: idlePollerOf(io),
		mbox: make(chan Command, 256),
		stop: make(chan struct{}), done: make(chan struct{})}
	w.wakefd.Store(-1)
	// Two ways a worker can be woken by a posted command, and every backend
	// needs one of them or the mailbox is only serviced when its park expires.
	//
	// waitPoller (vhost-user) parks in the worker's OWN idleSleep, so it just
	// needs the eventfd to put in that poll set.
	//
	// Everything else parks INSIDE its Read — afxdp's Port.Read sits in a
	// 100ms poll(2), afpacket and the multiports in theirs. Those backends
	// take the fd through AddWaitFD and fold it into the poll they already do.
	// Without this the kick was a no-op for them: w.wakefd stayed -1, and an
	// idle AF_XDP worker serviced its mailbox once per 100ms. ExecEach waits
	// on EVERY worker, so on a 12-queue box one LCP inject cost ~100ms (p50,
	// measured) and the inject path capped out near 20 frames/s.
	//
	// AddWaitFD is documented worker-goroutine-only; every newWorker call site
	// runs before `go w.run`, so registering here is safe.
	if _, ok := io.(waitPoller); ok && adaptivePoll.Load() {
		if fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC); err == nil {
			w.wakefd.Store(int32(fd))
		}
	} else if ps, ok := io.(interface{ AddWaitFD(fd int) }); ok {
		if fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC); err == nil {
			w.wakefd.Store(int32(fd))
			ps.AddWaitFD(fd)
		}
	}
	return w
}

// adaptivePoll gates the idle-sleep behavior for waitable backends only. It has
// never governed whether a command can WAKE a worker — non-waitable backends get
// that through AddWaitFD in newWorker regardless of this gate.
//
// DEFAULT ON for waitable backends
// (vhost-user): a validated pure win — idle workers cost ~0 cores instead of a
// full core each, and momentarily-idle multiqueue workers stop stealing guest
// vCPU cores under load. Set TERAPLANE_ADAPTIVE_POLL=0 to force the old
// busy-poll hot path (=1 also forces on). Only vhost-user Ports implement waitPoller, so this
// never affects memif/afxdp/afpacket, which keep busy-polling.
var adaptivePoll atomic.Bool

func init() {
	// TERAPLANE_ADAPTIVE_POLL=0 forces the old busy-poll path.
	adaptivePoll.Store(envknob.Get("ADAPTIVE_POLL") != "0")
}

// SetAdaptivePoll overrides the gate before workers are started (tests/config).
// It takes effect for workers created by a subsequent Start; returns the prior
// value. Not safe to change while workers are running.
func SetAdaptivePoll(on bool) (prev bool) { return adaptivePoll.Swap(on) }

// idleSleepTimeoutMs bounds every adaptive sleep so any arming edge case degrades
// to a bounded latency, never a permanent stall. Overridable for tests (which set
// it high, turning a lost wakeup into a visible hang instead of a 1ms mask).
var idleSleepTimeoutMs = 1

// place puts the calling thread on the worker's CPU. Without that CPU a worker still
// forwards, wherever the kernel runs it.
func (w *Worker) place() {
	if w.core < 0 {
		return
	}
	var set unix.CPUSet
	set.Set(w.core)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		w.unplaced.Store(true)
		slog.Warn("a worker is not on the CPU that `cores` gives it: this process may not use it, or there is none",
			"worker", w.ID, "cpu", w.core, "err", err)
	}
}

// onlyWorkerCore is the CPU for the one worker of all these interfaces, or -1: that of the
// first interface with a `cores` list. The others may have none, or another one.
func onlyWorkerCore(cfg *config.Config, ifNames []string) int {
	core, from := -1, ""
	for _, n := range ifNames {
		switch cores := cfg.Interfaces[n].Cores; {
		case len(cores) == 0:
		case core < 0:
			core, from = cores[0], n
		case cores[0] != core:
			slog.Warn("one worker serves all interfaces, and their `cores` do not agree: the first one counts",
				"interface", from, "cpu", core, "not_used", n, "its_cpu", cores[0])
		}
	}
	return core
}

// checkCores returns an error if the process cannot run on one of the CPUs. It tries them: the
// CPUs a thread has now are not all it may have, for example with isolcpus or under taskset.
func checkCores(cores []int) error {
	if len(cores) == 0 {
		return nil
	}
	bad := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // and no unlock, so that the thread ends here
		for _, c := range cores {
			var set unix.CPUSet
			set.Set(c)
			if err := unix.SchedSetaffinity(0, &set); err != nil {
				bad <- fmt.Errorf("cores: this process may not run on CPU %d, or there is none (%w)", c, err)
				return
			}
		}
		bad <- nil
	}()
	return <-bad
}

// placedOn is the CPU the worker is held on, or -1.
func (w *Worker) placedOn() int {
	if w.unplaced.Load() {
		return -1
	}
	return w.core
}

func (w *Worker) run(frameSize int) {
	defer close(w.done)
	runtime.LockOSThread()
	w.place()
	// Claim the owned queues' placement before the first sweep, so a
	// backend that places the first goroutine to touch a queue places
	// this one and not a worker that merely transmits there.
	if p, ok := w.io.(interface{ pin() }); ok {
		p.pin()
	}
	iter := 0
	idle := 0
	lastSweep := time.Now()
	wp, _ := w.io.(waitPoller)
	adaptive := wp != nil && w.wakefd.Load() >= 0
	// pollWake is the wake eventfd when the backend parks inside its own Read
	// (see newWorker). Those workers never call idleSleep, so this loop owns
	// draining it.
	pollWake := int32(-1)
	if wp == nil {
		pollWake = w.wakefd.Load()
	}
	for {
		if w.pend.Load() { // command or stop posted (see the pend ordering contract)
			w.pend.Store(false)   // clear BEFORE draining: never lose a concurrent wake
			if w.drainMailbox() { // stop requested
				return
			}
		}
		before := w.dp.RxPackets // worker-owned counter; only this goroutine writes it
		lastSweep = w.forwardOnce(frameSize, &iter, lastSweep)
		if pollWake >= 0 {
			// Drain on IDLE iterations only — an empty batch means Read just
			// came back from its poll, so any kick that unparked it has been
			// served by the pend check above and the counter must be cleared
			// or every later poll returns instantly and this spins.
			//
			// Deliberately NOT in the pend branch. post() is
			// [mbox<-cmd; pend=true; kick]; a worker can consume the command
			// between pend=true and the kick, which would leave the counter
			// readable with pend false and the mailbox empty — and nothing
			// would ever drain it again. Draining here cannot strand a
			// command: a kick is always preceded by pend=true, and every
			// drain is immediately followed by the top-of-loop pend check.
			//
			// A worker that polls when idle never parks, so nothing has to be
			// cleared for it, and a read here would be a system call on every
			// one of its millions of empty turns a second. pend alone tells it
			// about commands. Kicks gather in the counter meanwhile; once the
			// port it polls for is removed, the first idle turn drains them.
			if w.dp.RxPackets == before && !w.idlePolls() {
				drainEventFD(int(pollWake))
			}
			continue
		}
		if !adaptive {
			continue
		}
		if w.dp.RxPackets != before {
			idle = 0 // did work this batch: stay hot
			continue
		}
		// Idle: after a short spin (absorb bursty gaps without syscalls), sleep
		// until the guest kicks, a command/stop arrives, or the safety timeout.
		if idle++; idle >= idleSpinBatches {
			w.idleSleep(wp)
			idle = 0
		}
	}
}

// idleSpinBatches is how many consecutive empty batches to spin before sleeping —
// a small hysteresis so a momentary gap in a live flow doesn't pay arm+sleep+wake.
const idleSpinBatches = 64

// idleSleep arms wake-on-work and blocks until woken. The lost-wakeup discipline:
// pend is checked (post() sets pend BEFORE kicking wakefd, so if a command raced
// in we skip sleeping); wp.ArmWait() arms the guest kick and returns false if a
// packet is already pending (also skip). Only if BOTH say "nothing" do we poll —
// and the wakefd is always in the set, so a command/stop that arrives after the
// checks still wakes us. The timeout is the final backstop.
func (w *Worker) idleSleep(wp waitPoller) {
	if w.pend.Load() {
		return // control work pending: handled next loop
	}
	wfd := w.wakefd.Load()
	drainEventFD(int(wfd)) // clear stale control-plane kicks before arming
	if !wp.ArmWait() {
		return // packets already pending
	}
	if w.pend.Load() {
		return // command posted between the first check and ArmWait
	}
	w.pollfds = wp.WaitFDs(append(w.pollfds[:0], wfd))
	w.pollSet = w.pollSet[:0]
	for _, fd := range w.pollfds {
		w.pollSet = append(w.pollSet, unix.PollFd{Fd: fd, Events: unix.POLLIN})
	}
	_, _ = unix.Poll(w.pollSet, idleSleepTimeoutMs)
	drainEventFD(int(wfd)) // consume our own wake so it doesn't spuriously re-fire
}

// drainEventFD empties a nonblocking eventfd counter.
func drainEventFD(fd int) {
	if fd < 0 {
		return
	}
	var buf [8]byte
	_, _ = unix.Read(fd, buf[:])
}

// drainMailbox runs every queued live-config command, then returns. It returns
// true if a stop was signaled (the worker must exit). Between batches the
// worker is quiescent, so commands mutate its private state with zero
// synchronization. Each command is isolated by a recover backstop: a panicking
// handler (e.g. a future ordering bug that hands a command a stale index) is
// contained and counted, never crashing the daemon.
func (w *Worker) drainMailbox() (stop bool) {
	for {
		select {
		case fn := <-w.mbox:
			w.safeCommand(fn)
			continue
		case <-w.stop:
			return true
		default:
		}
		return false
	}
}

// safeCommand runs one command. A command is a batch of route changes: the
// gleans its inserts left disagreeing with the routes under them are
// reviewed once, at its end (dataplane.ReviewGleans), even when it panicked
// halfway.
func (w *Worker) safeCommand(fn Command) {
	defer w.recoverPanic()
	defer w.dp.ReviewGleans()
	fn(w.dp)
}

// forwardOnce runs one flush + forward batch under a recover backstop, so that
// a malformed frame that trips an unguarded parse degrades to a counted panic
// and a resumed loop rather than crashing the process. The root cause is still
// a bug to fix (fuzzing drives RunVector directly, with no recover, so panics
// surface as test failures) — this is defense in depth for production.
//
// RunPending flushes frames commands injected (ARP requests, pings, GARP):
// RunVector and RunReads only dispatch when packets arrive, and an idle port would
// otherwise park locally-generated traffic indefinitely.
func (w *Worker) forwardOnce(frameSize int, iter *int, lastSweep time.Time) time.Time {
	defer w.recoverPanic()
	w.dp.RunPending()
	// A read that may wait finds something as long as packets come steadily, be
	// they few. A turn that went on until one finds nothing could take seconds,
	// and all that is done between turns would wait for it.
	// A worker that polls has up to millions of turns a second. It looks at the
	// clock, and whether it still polls, in some of them only.
	*iter++
	if !w.polls || *iter&0x3ff == 0 {
		w.polls = w.idlePolls()
	}
	polls := w.polls
	if polls {
		w.dp.RunVector(w.io, frameSize, 16*frameSize)
	} else {
		w.dp.RunReads(w.io, frameSize, 16*frameSize, w.lastTurn, sleeperTurn)
	}
	w.dp.ReapGleans()
	if !polls || *iter&0x3ff == 0 {
		now := time.Now()
		every := idlePollTick
		if !polls {
			// The time these take is not the next turn's: it would ask for more again.
			if more := moreReaps(now.Sub(w.lastTurn)); more > 0 {
				for range more {
					w.dp.ReapGleans()
				}
				now = time.Now()
			}
			w.lastTurn, every = now, sleeperTick
		}
		if now.Sub(w.lastTick) >= every {
			w.lastTick = now
			w.dp.NeighborTick(now)
			w.dp.NeighborTick6(now)
		}
		if now.Sub(lastSweep) >= time.Minute {
			w.dp.BridgeTick()
			return now
		}
	}
	return lastSweep
}

// recoverPanic contains a panic on the worker goroutine, bumping the worker's
// Panics counter (surfaced in Stats) so the failure is observable. A panic mid
// batch may leak the frame's buffers, but that is bounded to one batch and far
// preferable to a dead router; the buffer pool self-heals as the leaked slot is
// simply never returned (checked by the churn harness's NumFree assertion,
// which will catch a systematic leak).
//
// The panic is also LOGGED, with its value and a stack. A counter alone says
// only that something went wrong: it names no node, no packet shape and no
// call path, so the first step in diagnosing one used to be building a patched
// daemon that printed what this function already had in its hand. The log is
// rate-limited per worker because the trigger is usually a packet shape, and a
// stream of them would otherwise bury everything else in the log.
func (w *Worker) recoverPanic() {
	r := recover()
	if ended, ok := r.(dataplane.StoreEnded); ok { // not a fault of the graph's
		slog.Error("dpdk: the packet memory that the ports share is given up; dpdk ports stop until the daemon is started again, other ports go on",
			"worker", w.ID, "err", ended.Err)
		w.dp.ResetAfterPanic()
		return
	}
	if r != nil {
		w.dp.Panics++
		if w.panicLogs < maxPanicLogs {
			w.panicLogs++
			// A stack on the FIRST one only. That is where the diagnosis
			// actually is, and the usual trigger is a packet shape, so the ones
			// after it would be the same stack over and over.
			if w.panicLogs == 1 {
				slog.Error("recovered dataplane panic", "worker", w.ID, "panic", r,
					"count", w.dp.Panics, "stack", string(debug.Stack()))
			} else {
				slog.Error("recovered dataplane panic", "worker", w.ID, "panic", r,
					"count", w.dp.Panics)
			}
			if w.panicLogs == maxPanicLogs {
				slog.Error("further panics on this worker will be counted but not logged",
					"worker", w.ID, "logged", maxPanicLogs)
			}
		}
		// the panic aborted a batch mid-pipeline; reclaim its buffers so a
		// steady trickle of malformed-packet panics can't exhaust the pool.
		w.dp.ResetAfterPanic()
	}
}

// maxPanicLogs bounds the per-worker panic log. Enough to show a fault is
// recurring rather than a one-off, few enough that a per-packet panic cannot
// flood the log. Only the first carries a stack.
const maxPanicLogs = 5

// --- helpers ---------------------------------------------------------------

// effMTU resolves a subinterface's effective MTU: its own when set, else the
// parent interface's (0 = default 1500). Mirrors config diff inheritance.
func effMTU(sub, parent int) int {
	if sub != 0 {
		return sub
	}
	return parent
}

func tableOr(t string) string {
	if t == "" {
		return "main"
	}
	return t
}

func be32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func mask32(bits int) uint32 {
	if bits == 0 {
		return 0
	}
	return ^uint32(0) << (32 - bits)
}

func mask128(p dataplane.IP6, bits int) dataplane.IP6 {
	var out dataplane.IP6
	full := bits / 8
	copy(out[:full], p[:full])
	if full < 16 && bits%8 != 0 {
		out[full] = p[full] & (0xff << (8 - bits%8))
	}
	return out
}

// ifaceMACIndex returns a netdev's MAC and kernel ifindex in one lookup: the
// two things a physical port needs before any socket is opened on it.
func ifaceMACIndex(name string) ([6]byte, int, error) {
	var mac [6]byte
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return mac, 0, fmt.Errorf("no such interface %s: %w", name, err)
	}
	if len(ifi.HardwareAddr) != 6 {
		return mac, 0, fmt.Errorf("no 6-byte MAC for %s (got %d bytes)", name, len(ifi.HardwareAddr))
	}
	copy(mac[:], ifi.HardwareAddr)
	return mac, ifi.Index, nil
}

// greTunState is a runner's applied view of one GRE tunnel. seq is the shared
// (across worker replicas) RFC 2890 sequence counter, non-nil iff sequencing is
// enabled — one pointer handed to every worker so the sequence stays monotonic.
type greTunState struct {
	ifID     uint16
	src, dst uint32 // outer IPv4 endpoints (!outerV6)
	seq      *uint32

	outerV6    bool          // IPv6 underlay: use src6/dst6
	src6, dst6 dataplane.IP6 // outer IPv6 endpoints (outerV6)

	keyOn  bool   // applied encap options, for change detection on live reconcile
	keyVal uint32 // GRE key value (valid when keyOn)
	seqOn  bool   // sequence numbers enabled
	table  string // the tunnel's table ("" = main): decap lookup + underlay resolution
}

// greTunOptsMatch reports whether the applied tunnel state still matches the
// desired config (endpoints + key + sequence + table). A false result means the
// tunnel's on-wire encap or its table changed and it must be rebuilt on a live
// reconcile.
func greTunOptsMatch(st greTunState, ifc *config.Interface) bool {
	tn := ifc.Tunnel
	if tableOr(ifc.Table) != tableOr(st.table) {
		return false
	}
	if tn.Source.Is6() != st.outerV6 {
		return false
	}
	if st.outerV6 {
		if st.src6 != dataplane.IP6(tn.Source.As16()) || st.dst6 != dataplane.IP6(tn.Destination.As16()) {
			return false
		}
	} else if st.src != be32(tn.Source) || st.dst != be32(tn.Destination) {
		return false
	}
	if (tn.Key != nil) != st.keyOn || (tn.Key != nil && *tn.Key != st.keyVal) {
		return false
	}
	return tn.Sequence == st.seqOn
}

// addGRETun builds a GRE tunnel by underlay family (IPv4 or IPv6 endpoints) and
// binds it to its table: decapsulated packets are looked up there, and so is the
// tunnel's own underlay endpoint (the outer re-lookup after encap). The config's
// tunnel mtu is the inner MTU.
func addGRETun(dp *dataplane.Dataplane, ifc *config.Interface, opt dataplane.GREOptions, fib dataplane.FibID) uint16 {
	tn := ifc.Tunnel
	var ifID uint16
	if tn.Source.Is6() {
		ifID = dp.AddGRETunnel6(dataplane.IP6(tn.Source.As16()), dataplane.IP6(tn.Destination.As16()), opt)
	} else {
		ifID = dp.AddGRETunnel(be32(tn.Source), be32(tn.Destination), opt)
	}
	dp.BindInterfaceV4Fib(ifID, fib)
	dp.BindInterfaceV6Fib(ifID, fib)
	if ifc.MTU != 0 {
		dp.SetInterfaceMTU(ifID, uint16(ifc.MTU))
	}
	dp.SetInterfaceTCPMSS(ifID, dpTCPMSS(ifc.TCPMSS))
	return ifID
}

// greTunStateFor records a tunnel's applied state (family-aware) for later removal.
func greTunStateFor(ifc *config.Interface, ifID uint16, seq *uint32) greTunState {
	tn := ifc.Tunnel
	st := greTunState{ifID: ifID, seq: seq, seqOn: tn.Sequence, table: ifc.Table}
	if tn.Key != nil {
		st.keyOn, st.keyVal = true, *tn.Key
	}
	if tn.Source.Is6() {
		st.outerV6 = true
		st.src6 = dataplane.IP6(tn.Source.As16())
		st.dst6 = dataplane.IP6(tn.Destination.As16())
	} else {
		st.src, st.dst = be32(tn.Source), be32(tn.Destination)
	}
	return st
}

// greOptsFor builds the dataplane options for a tunnel, reusing an existing
// shared sequence counter or allocating one the first time.
func greOptsFor(tn *config.TunnelConfig, seq *uint32) (dataplane.GREOptions, *uint32) {
	var opt dataplane.GREOptions
	if tn.Key != nil {
		opt.Key, opt.HasKey = *tn.Key, true
	}
	if tn.Sequence {
		if seq == nil {
			seq = new(uint32)
		}
		opt.Seq = seq
	}
	return opt, seq
}

// programGRE creates the config's GRE tunnels on dp (boot path, per worker).
// Idempotent: a tunnel already in greTuns keeps its ifID; ifIDs are consistent
// across workers because every worker programs interfaces in the same order.
// The control-plane maps (greTuns/IfIDs) are seeded once (same values each
// worker). The routes into the tunnels are not installed here: they are RIB
// routes (rib.KindTunnel) and come with the RIB's first push.
func (r *Runner) programGRE(dp *dataplane.Dataplane, cfg *config.Config) {
	for _, name := range sortedIfNames(cfg) {
		ifc := cfg.Interfaces[name]
		if ifc.Tunnel == nil {
			continue
		}
		opt, seq := greOptsFor(ifc.Tunnel, r.greTuns[name].seq)
		ifID := addGRETun(dp, ifc, opt, r.FibIDs[tableOr(ifc.Table)])
		r.greTuns[name] = greTunStateFor(ifc, ifID, seq)
		r.IfIDs[config.LogicalIf{Device: name}] = ifID
	}
	// stack each GRE-over-IPv6 tunnel on its (now-programmed) underlay adjacency so
	// encap skips the underlay re-lookup; a no-op for v4-underlay/unresolved tunnels.
	dp.RestackGRE6Tunnels()
}

// linkUp reports whether a kernel netdev is usable (administratively up with
// carrier): operstate "up". A member whose link/carrier is down is excluded
// from the bond's active set.
// LinkUp reports whether a kernel network device has carrier.
func LinkUp(ifname string) bool { return linkUp(ifname) }

// LinkDown reports whether the kernel says a network device cannot carry a
// frame now. It is false for a device whose state the kernel does not report
// ("unknown", as some drivers have it) and for one that cannot be read.
func LinkDown(ifname string) bool {
	b, err := os.ReadFile("/sys/class/net/" + ifname + "/operstate")
	if err != nil {
		return false
	}
	switch strings.TrimSpace(string(b)) {
	case "up", "unknown":
		return false
	}
	return true
}

func linkUp(ifname string) bool {
	b, err := os.ReadFile("/sys/class/net/" + ifname + "/operstate")
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "up"
}

func sameStrSlice(a, b []string) bool {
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

// SetGRE reconciles ALL GRE tunnels live across every worker (KindTunnel),
// declaratively against the applied state: create new tunnels, recreate the
// ones whose encap or table changed, and remove tunnels no longer present.
//
// It returns the names of the tunnels it created or recreated. Each of them
// has a new interface id and new adjacencies, and the routes into it are RIB
// routes (rib.KindTunnel) in which the RIB sees no change, so the caller
// applies them again (rib.InstalledVia). For a new tunnel that is the first
// install of a route whose op ran before the tunnel existed; for a recreated
// one it moves the routes off the adjacency of the tunnel torn down here.
func (r *Runner) SetGRE(cfg *config.Config) (changed []string) {
	// 1) new tunnels: create on all workers, capture the (consistent) ifID.
	for _, name := range sortedIfNames(cfg) {
		ifc := cfg.Interfaces[name]
		tn := ifc.Tunnel
		if tn == nil {
			continue
		}
		r.mapMu.RLock()
		prev, exists := r.greTuns[name]
		r.mapMu.RUnlock()
		if exists {
			if greTunOptsMatch(prev, ifc) {
				continue // unchanged
			}
			// The tunnel's encap (endpoints/key/sequence) or table changed: tear down
			// the old dataplane tunnel so it is rebuilt with the new options below.
			// Its routes still point at the old adjacency until the caller applies
			// them again.
			old := prev
			r.Exec(func(dp *dataplane.Dataplane) {
				if old.outerV6 {
					dp.RemoveGRETunnel6(old.src6, old.dst6)
				} else {
					dp.RemoveGRETunnel(old.src, old.dst)
				}
			})
			r.mapMu.Lock()
			delete(r.greTuns, name)
			delete(r.IfIDs, config.LogicalIf{Device: name})
			r.mapMu.Unlock()
		}
		opt, seq := greOptsFor(tn, nil) // one shared counter for all workers
		r.CreateTable(tableOr(ifc.Table))
		fib, _ := r.FibID(ifc.Table)
		var ifID uint16
		r.ExecEach(func(i int, dp *dataplane.Dataplane) {
			id := addGRETun(dp, ifc, opt, fib)
			if i == 0 {
				ifID = id
			}
		})
		r.mapMu.Lock()
		r.greTuns[name] = greTunStateFor(ifc, ifID, seq)
		r.IfIDs[config.LogicalIf{Device: name}] = ifID
		r.mapMu.Unlock()
		changed = append(changed, name)
	}

	// 2) removed tunnels: tombstone on all workers. The routes into them left
	// the RIB with the config that removed the tunnel.
	for name, st := range r.greTuns {
		if ti := cfg.Interfaces[name]; ti != nil && ti.Tunnel != nil {
			continue
		}
		st := st
		r.Exec(func(dp *dataplane.Dataplane) {
			if st.outerV6 {
				dp.RemoveGRETunnel6(st.src6, st.dst6)
			} else {
				dp.RemoveGRETunnel(st.src, st.dst)
			}
		})
		r.mapMu.Lock()
		delete(r.greTuns, name)
		delete(r.IfIDs, config.LogicalIf{Device: name})
		r.mapMu.Unlock()
	}
	return changed
}

func sortedIfNames(cfg *config.Config) []string {
	out := make([]string, 0, len(cfg.Interfaces))
	for n := range cfg.Interfaces {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// programLoopbacks creates the config's loopback interface pairs on dp and binds
// + addresses each end. A pair is created once, when the lexically-smaller name
// is visited; ifIDs are consistent across workers (same creation order).
func (r *Runner) programLoopbacks(dp *dataplane.Dataplane, cfg *config.Config) {
	for _, name := range sortedIfNames(cfg) {
		lb := cfg.Interfaces[name].Loopback
		if lb == nil || name >= lb.Peer { // create only from the smaller-named end
			continue
		}
		aName, bName := name, lb.Peer
		macA := loopMAC(aName)
		macB := loopMAC(bName)
		a, b := dp.AddLoopbackPair(macA, macB)
		r.IfIDs[config.LogicalIf{Device: aName}] = a
		r.IfIDs[config.LogicalIf{Device: bName}] = b
		r.programLogical(dp, a, logicalCfg{cfg.Interfaces[aName].Table, cfg.Interfaces[aName].Addrs, "", cfg.Interfaces[aName].MTU, cfg.Interfaces[aName].TCPMSS})
		r.programLogical(dp, b, logicalCfg{cfg.Interfaces[bName].Table, cfg.Interfaces[bName].Addrs, "", cfg.Interfaces[bName].MTU, cfg.Interfaces[bName].TCPMSS})
		// A loopback pair is point-to-point: each end's only reachable neighbor is
		// the other end. Resolve each peer's address(es) to the peer's MAC so a route
		// whose next-hop is the peer address forwards over the loopback (RewriteNextLoop)
		// instead of stalling on ARP for an interface that has no L2.
		r.resolveLoopPeer(dp, a, cfg.Interfaces[bName].Addrs, macB)
		r.resolveLoopPeer(dp, b, cfg.Interfaces[aName].Addrs, macA)
	}
}

// resolveLoopPeer installs static neighbors on a loopback end for each of the
// peer end's addresses, pointing at the peer's MAC.
func (r *Runner) resolveLoopPeer(dp *dataplane.Dataplane, ifID uint16, peerAddrs []netip.Prefix, peerMAC [6]byte) {
	for _, p := range peerAddrs {
		if p.Addr().Is4() {
			dp.AddNeighborStatic(ifID, be32(p.Addr()), peerMAC)
		} else {
			dp.AddNeighbor6Static(ifID, dataplane.IP6(p.Addr().As16()), peerMAC)
		}
	}
}

// loopMAC derives a stable MAC for a loopback interface from its name.
func loopMAC(name string) [6]byte {
	h := uint32(2166136261)
	for i := 0; i < len(name); i++ {
		h = (h ^ uint32(name[i])) * 16777619
	}
	return [6]byte{0x02, 0x10, byte(h >> 24), byte(h >> 16), byte(h >> 8), byte(h)}
}

// programBond creates each configured bond as a virtual load-balancing interface
// over its member physical ports (docs/DESIGN-BOND.md). The members are already-
// open physical interfaces (opened in the physical loop); the bond re-classifies
// their ingress as itself and hashes egress across them. The bond MAC is derived
// from its name and its first member's address (bondMAC), overridable by config.
func (r *Runner) programBond(dp *dataplane.Dataplane, cfg *config.Config) {
	for _, name := range sortedIfNames(cfg) {
		bc := cfg.Interfaces[name].Bond
		if bc == nil {
			continue
		}
		var first [6]byte
		if len(bc.Members) > 0 {
			first = r.PortMAC[bc.Members[0]]
		}
		mac := bondMACOverride(name, cfg.Interfaces[name].Mac, first)
		ports := make([]uint16, 0, len(bc.Members))
		for _, mn := range bc.Members {
			ports = append(ports, r.Ports[mn])
		}
		ifID := dp.AddBond(mac, ports)
		r.IfIDs[config.LogicalIf{Device: name}] = ifID
		ifc := cfg.Interfaces[name]
		// A bridged bond (bridge-domain set) is an L2 member: every member's
		// untagged ingress bridges as the bond, and bridge egress hashes to a
		// member (SetInterfaceL2Bridge is bond-aware). Otherwise it is routed.
		r.programLogical(dp, ifID, logicalCfg{ifc.Table, ifc.Addrs, ifc.Bridge, ifc.MTU, ifc.TCPMSS})
		if ifc.LinuxCP != nil { // Linux Control Plane: punt control traffic to the bond's TAP
			dp.SetInterfaceLCP(ifID, true)
		}
		// 802.1Q subinterfaces of the bond (bond0.<vid>): each is a routed logical
		// interface with the bond MAC, classified on every member and load-balanced
		// across them like the bond itself (docs/DESIGN-BOND.md).
		vids := make([]int, 0, len(ifc.VLANs))
		for v := range ifc.VLANs {
			vids = append(vids, int(v))
		}
		sort.Ints(vids)
		for _, v := range vids {
			sub := ifc.VLANs[uint16(v)]
			subID := dp.AddBondSubif(ifID, uint16(v))
			r.IfIDs[config.LogicalIf{Device: name, VLAN: uint16(v)}] = subID
			r.programLogical(dp, subID, logicalCfg{sub.Table, sub.Addrs, sub.Bridge, effMTU(sub.MTU, ifc.MTU), sub.TCPMSS})
			if sub.LinuxCP != nil { // per logical interface, as on a port's VLANs
				dp.SetInterfaceLCP(subID, true)
			}
		}
		// The members carry nothing until the monitor has looked: for an LACP
		// bond that is the protocol's answer, and it starts closed.
		if bc.LACP != "" {
			dp.SetBondLACP(ifID, true, nil)
			dp.SetBondActive(ifID, nil)
		}
		// Slow-protocol frames (LACP) from this worker's members. Attached for
		// a static bond too: a commit can turn LACP on without a restart.
		if r.slow == nil {
			r.slow = newSlowSink()
		}
		dp.SetSlowSink(r.slow)
		r.bonds[name] = appliedOf(ifID, mac, bc)
	}
}

// bondMACOverride returns a bond's derived MAC, replaced by a valid config
// `mac` override when present. first is the MAC of the bond's first member.
func bondMACOverride(name, override string, first [6]byte) [6]byte {
	mac := bondMAC(name, first)
	if override != "" {
		if hw, err := net.ParseMAC(override); err == nil && len(hw) == 6 {
			copy(mac[:], hw)
		}
	}
	return mac
}

// BondMACStr formats a bond's own MAC for display, or "" for a bond that is
// in the configuration but not running yet (a new bond starts with a restart).
func (r *Runner) BondMACStr(name string) string {
	r.mapMu.RLock()
	b, ok := r.bonds[name]
	r.mapMu.RUnlock()
	if !ok {
		return ""
	}
	m := b.mac
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// bondMAC derives a bond's MAC from its name and the MAC of its first member.
//
// The member's address is what makes it this router's: two routers that both
// call their bond "bond0" must not answer for the same MAC on one LAN, and
// the MAC is also the bond's LACP system ID, which names the router to its
// partner. It is the same in every worker and across restarts, for as long as
// the first member in the configuration is the same port. The bond keeps the
// MAC it started with when members are changed live.
func bondMAC(name string, first [6]byte) [6]byte {
	h := uint32(2166136261)
	for i := 0; i < len(name); i++ {
		h = (h ^ uint32(name[i])) * 16777619
	}
	for _, b := range first {
		h = (h ^ uint32(b)) * 16777619
	}
	return [6]byte{0x02, 0xbd, byte(h >> 24), byte(h >> 16), byte(h >> 8), byte(h)}
}

// irbUnitAddrs is the addresses cfg gives irb unit u.
func irbUnitAddrs(cfg *config.Config, u uint16) []netip.Prefix {
	if irb := cfg.Interfaces[config.IRBDevice]; irb != nil && irb.VLANs[u] != nil {
		return irb.VLANs[u].Addrs
	}
	return nil
}

// samePrefixes reports whether a and b hold the same prefixes, in any order.
func samePrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for _, p := range a {
		found := false
		for _, q := range b {
			found = found || p == q
		}
		if !found {
			return false
		}
	}
	return true
}
