// Package engine is the reconciliation engine — the single mutation path
// of docs/DESIGN-MGMT.md §5-6. Every writer (config file at boot, full
// candidate replace, imperative route API) flows through Commit():
//
//	candidate → validate → plan = diff(active, candidate) → apply → publish
//
// Transactions serialize on one mutex (the engine "goroutine" is a lock in
// Phase 1 — same semantics, less machinery). Active config publishes via
// atomic.Pointer so API reads never block a commit.
package engine

import (
	"errors"
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/bmp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dhcp"
	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/hoststack"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// DaemonName is how refusal messages name the daemon binary when they tell the
// operator to restart it. The installed binary is `teraplane`, the build tree's
// is `teraplane`; main sets it from os.Args[0].
var DaemonName = "teraplane"

// Active is the published, immutable view of the committed config.
type Active struct {
	Config     *config.Config // full tree incl. inactive objects; read-only
	Effective  *config.Config // inactive subtrees removed — the dataplane view
	Text       string         // canonical rendering
	Generation uint64
}

// Engine owns candidate + active and the apply path.
type Engine struct {
	mu        sync.Mutex // serializes transactions (the single sequencer)
	active    atomic.Pointer[Active]
	run       atomic.Pointer[runner.Runner] // swapped on port restart
	candidate *config.Config
	confPath  string // persisted on commit ("" = no persistence)
	stateDir  string // daemon state root ("" = none), for feature files like geoip

	// workloads is the daemon's runtime-workload capability, set once at boot
	// by whichever workload controller is running (-kubeconfig today;
	// config.Config.Workloads is json:"-", never in the config file). It keeps
	// the lb4/endpoint-policy nodes in the graph. Because a config-file
	// candidate parses with Workloads=false, every candidate is re-stamped
	// with this so a plain `config load`/commit can never silently drop
	// service forwarding or policy.
	workloads bool
	ring      ring
	events    *eventHub
	rib       *rib.RIB // engine-owned; all access under mu

	// operLinksOf takes one view of the attached runner's link eligibility
	// and loss stamps, which every interface of one sync is read from
	// (operLinksLocked). Nil means every present interface is eligible.
	// operLinks is the links last sampled and operFed the ones the RIB and
	// the workers were last given. They differ only inside a sync: from
	// operLinksLocked until feedConnectedLocked has given the RIB the links.
	// bfdSyncLocked reads both, so a BFD session answers for its next hop
	// only if both let routing use its interface. operDetached: both
	// attempts of a port restart failed and no runner is running; the links
	// stay as they were last sampled until a runner is attached again.
	// Under mu.
	operLinksOf  func() func(config.LogicalIf) runner.OperLink
	operLinks    rib.Links
	operFed      rib.Links
	operDetached bool
	// operRaw is every device the last sync that followed a runner read,
	// as the runner gave it, and operEVPN what EVPN had learned then: what
	// a detached sync reads instead (operLinksLocked).
	operRaw  map[string]runner.OperLink
	operEVPN evpnView
	// irbTrack is what the last sync that derived each irb unit saw of it
	// (operirb.go), dropped when a sync finds the unit absent. irbStamp is
	// each unit's loss stamp, by unit for the life of the engine (it only
	// grows), and irbSeq the engine's counter they are taken from. irbHold
	// says a commit's steps are being applied, and irbOwed is the units
	// whose attachment changed meanwhile, stamped once the steps are done.
	// Under mu. irbOper is the eligibilities of the last sync for readers
	// outside it (the API, the log). evpnLearned is what EVPN has learned of
	// the bridge domains (noteEVPNTunnels).
	irbTrack map[config.LogicalIf]irbTrack
	irbStamp map[config.LogicalIf]uint64
	irbSeq   uint64
	irbHold  bool
	irbOwed  map[config.LogicalIf]bool
	// irbDue rings the doorbell at irbDueAt, when a member's loss an irb
	// unit waits to stamp is due (irbDueLocked). Under mu.
	irbDue   *time.Timer
	irbDueAt time.Time
	// operPrimes is the interfaces the last sample found in an up hold, with
	// its stamp, and primeJobs the asking for their next hops (operprime.go).
	// Under mu.
	operPrimes map[config.LogicalIf]uint64
	primeJobs  map[config.LogicalIf]*primeJob
	primePace  primePacer // the ports' budgets for the asking (operprime.go)
	irbOper    atomic.Pointer[map[config.LogicalIf]IRBOper]
	// irbLinks is each irb unit as the last sync derived it, for the
	// asking in an irb unit's hold, which reads it without e.mu
	// (primeViewOf).
	irbLinks    atomic.Pointer[map[config.LogicalIf]runner.OperLink]
	evpnLearned atomic.Pointer[evpnView]
	// connSlots is the connected networks as the last sync of them left
	// them, and connChanged what that sync changed, for the route event of
	// whoever called it (operview.go). Under mu.
	connSlots   []rib.ConnectedSlot
	connChanged []string
	// connOwned is the connected networks of connSlots that have an owner,
	// for what `redistribute connected` announces (origin.go). Under mu.
	connOwned map[connKey]bool
	// operLogDue is the changes of eligibility the last sync found, logged
	// once e.mu is released (operLogFlush) by operLog, made once. Under mu;
	// operLog has its own lock.
	operLogDue  []operLogItem
	operLogOnce sync.Once
	operLog     *operLogger

	// host, when non-nil, is the userspace TCP/IP stack (hoststack / gVisor
	// netstack) terminating traffic to the router's own addresses. Boot-time
	// opt-in; owned here so Close can tear it down. hostLn is the spike's debug
	// echo listener bound on it.
	host     *hoststack.Stack
	hostLns  []net.Listener // demo listeners bound on the stack (echo, HTTP)
	hostDone chan struct{}  // closed to stop the egress pump, which owns the queue and the wire socket
	// hostPumped is closed by the egress pump when it has sent its last
	// packet and the graph consumer it started has injected its last.
	hostPumped chan struct{}
	// owed are the announcements of commits that a link has not had yet, or
	// not as often as it is to have them (announce_owed.go). owedPolling
	// says the goroutine that pays them runs. owedTune is a test's timing.
	// Under mu.
	owed        []owedAnnouncement
	owedPolling bool
	owedTune    *owedTiming
	// hostStackLog logs host-stack egress problems (unreachable destinations).
	// Set when the stack is enabled; hostLog() falls back to slog.Default().
	hostStackLog *slog.Logger

	// Host-stack policy: the stack is enabled automatically the moment the config
	// needs it (a bgp block) -- at boot and live on commit -- so no flag is needed.
	// hostStackAllowed is the only override (--no-host-stack forces it off, e.g. to
	// keep a pure-forwarding box from ever terminating TCP on its dataplane IPs).
	// hostStackDemo starts the demo echo/HTTP listeners; only the explicit
	// -host-stack flag sets it, never the auto path (those listeners are surface).
	hostStackAllowed bool // may auto-enable the host stack (default true)
	hostStackDemo    bool // start the :7777 echo + :80 HTTP demo listeners
	hostStackMTU     int  // link MTU for an auto-enabled stack

	// lcp is the Linux Control Plane subsystem (internal/lcp seam): per-interface
	// TAP mirrors + punt/inject. Non-nil when at least one interface is linux-cp.
	// degMu guards degraded: management-plane failures an operator must be
	// told about. Written from the commit path (which holds e.mu) and read by
	// API handlers on their own goroutines, so it takes its own lock.
	degMu    sync.Mutex
	degraded []api.DegradedNote
	// unsaved is set while the running configuration is not what the config
	// file holds because a write failed. The other notes are a log of things
	// that went wrong and stay; this one is a condition, and it ends the
	// moment a write succeeds. Guarded by degMu. See persistLocked.
	unsaved *api.DegradedNote

	lcp *lcpManager
	// lcpProblems are the Linux Control Plane failures from the most recent
	// (re)build: a TAP that would not open, an EVPN twin that could not be
	// created. They are collected rather than only logged because the LCP is
	// rebuilt inside a port restart, where a partial failure used to leave the
	// commit reporting success while the router's whole control plane was
	// down. Drained into the commit result by commitLocked. Under e.mu.
	lcpProblems []string
	// lcpLog is the logger StartLinuxCP was given, kept so a port restart can
	// rebuild the TAP mirrors with the same logging as boot.
	lcpLog *slog.Logger
	// kernelDrop is the netdevs this run put the kernel drop filter on
	// (lcp_kernelcopy.go); the value says the clsact qdisc is ours to remove.
	// Under e.mu.
	kernelDrop map[string]bool

	// ephPorts registers hot-plugged (ephemeral) ports for replay across
	// runner restarts (ephemeral_port.go). ephIfIndex is the kernel ifindex
	// each was attached on. Both are saved to the state directory so a daemon
	// restart brings the ports back (ephemeral_persist.go); ephPending holds
	// the records read at boot until RestoreEphemeralPorts consumes them, and
	// ephBootID is the machine boot they are valid for. Under mu.
	ephPorts   map[string]EphemeralPortSpec
	ephIfIndex map[string]int
	ephPending map[string]portRecord
	ephBootID  string

	// tsNodes holds one running tailscale node per `driver tailscale` interface
	// (tailscale.go): WireGuard terminated in the dataplane, no kernel TUN.
	// Empty = no tailscale interface configured. Under mu.
	tsNodes map[string]*tsNode
	// tsFailed records why a configured tailscale interface could NOT start
	// (bad auth-key permissions, missing interface), keyed by name; cleared on
	// a successful start or removal. Without it a failed node was simply
	// absent from `show tailscale`, which read as "not configured". Under mu.
	tsFailed map[string]string
	tsLog    *slog.Logger // captured at StartTailscale; used by commit-time reconcile. Under mu.
	// tsLearned is the subnets each tailscale interface's node learned from
	// its peers, by interface name: the run-time half of the `tailscale` RIB
	// source (tailscale_routes.go). Kept across a node restart and across a
	// runner restart; dropped when the interface stops being one. Under mu.
	tsLearned map[string][]netip.Prefix
	// tsAddrs is the tailnet addresses each tailscale interface was last
	// given, by interface name: what makes them local entries in the RIB
	// (mirrorsLocked). Kept and dropped as tsLearned is. Under mu.
	tsAddrs map[string][]netip.Prefix
	// vrrpAddrs is the virtual addresses the runner last said it holds as
	// Active Router, by interface: local entries in the RIB too (vrrp.go).
	// Under mu. vrrpPending is the runner's doorbell, rung without the lock;
	// vrrpClosed stops a reader that arrives after Close. Under mu.
	vrrpAddrs   map[config.LogicalIf][]netip.Prefix
	vrrpPending atomic.Bool
	vrrpClosed  bool
	// dhcpLeases is the leases the runner's DHCP clients last said they hold,
	// by interface: mirrors and the dhcp source's default routes (dhcp.go).
	// Under mu. dhcpPending is the runner's doorbell, rung without the lock;
	// a reader after Close stops at vrrpClosed.
	dhcpLeases  map[config.LogicalIf]dhcp.Lease
	dhcpPending atomic.Bool
	// The leases on the linux-cp twins (lcp_dhcp.go). All under mu, and all
	// given up when linux-cp stops (stopLinuxCPLocked).
	//
	// lcpLeased is what each twin holds because of a lease.
	lcpLeased map[config.LogicalIf]lcpLease
	// lcpLeaseErr is the last warning logged for each twin, and when: a
	// refused write, a failed read or a default route it cannot be given is
	// logged once a minute at most, and the same one once an hour.
	lcpLeaseErr map[config.LogicalIf]lcpLeaseWarned
	// lcpLeaseStale is what a twin still holds of a lease because the kernel
	// refused to remove it: an address or a default route per entry, never
	// both, removed by a later sync.
	lcpLeaseStale map[config.LogicalIf][]lcpLease
	// lcpLeaseMend is the twins an address of a lease was taken off whose
	// configured addresses are still to be checked: the kernel removes a
	// primary's secondaries with it.
	lcpLeaseMend map[config.LogicalIf]bool
	// lcpLeaseRetry is the timer that runs the sync again after the kernel
	// refused a write of a lease to a twin, or a read of the twins failed;
	// nil when none is set.
	lcpLeaseRetry lcpTimer
	// lcpLeaseRetryIn is the wait lcpLeaseRetry was last set with: the next
	// is twice as long, and it is zero again after a sync with nothing refused.
	lcpLeaseRetryIn time.Duration
	// bfdStatus is the sessions as last read, per peer and table, one per
	// session the config asks for (zero for one not running): what the
	// static routes with bfd follow (bfd.go). bfdClients names what asks for
	// each. Under mu. bfdPending is the runner's doorbell, rung without the
	// lock; a reader after Close stops at vrrpClosed.
	bfdStatus  map[bfdKey]runner.BFDStatus
	bfdClients map[bfdKey][]string
	bfdPending atomic.Bool
	// staticsFrom is the configuration the static source was last synced
	// with as a whole, and staticEdits the routes a commit's route steps gave
	// the RIB since, by table and prefix (the zero route for one deleted):
	// together, the configured routes the RIB's statics are built from now.
	// Inside a commit that is not the candidate (bfdGuardLocked). Under mu.
	staticsFrom *config.Config
	staticEdits map[routeKey]config.Route
	// operPending is the doorbell of the runner's link eligibility (oper.go),
	// rung without the lock; a reader after Close stops at vrrpClosed.
	operPending atomic.Bool
	// applying: applyAll is running its steps. What a step changes may
	// still be undone, so nothing that follows the connected networks ends a
	// BFD session then (bfdFollowLocked). Under mu.
	applying bool
	// originWatch/originPending/originated are what the BGP speakers
	// originate (origin.go): whether the config redistributes anything,
	// whether a check is waiting, and the routes each table's speaker was
	// last handed (under mu).
	originWatch   atomic.Bool
	originPending atomic.Bool
	originated    map[string][]bgp.Route
	// originStale: the tables whose speaker refused the last routes it was
	// handed, in part or whole, so has to be handed them again (under mu).
	originStale map[string]bool
	// originStaleAny: originStale is not empty, read without mu by
	// requestOriginCheck. originRetry/originBackoff are the one retry of the
	// stale tables and its current step (originRetryLocked; under mu).
	originStaleAny atomic.Bool
	originRetry    *time.Timer
	originBackoff  time.Duration
	// originTried is, per stale table, the routes the speaker last refused:
	// the same routes are not tried again before the retry (originCheckLocked).
	// Under mu.
	originTried map[string][]bgp.Route
	// operLost is the interfaces the last sample found not eligible for a
	// reason that says the link is down or in its up hold, with that reason
	// (runner.OperReason.Lost): what a link hold is decided from. Under mu.
	operLost map[config.LogicalIf]runner.OperReason
	// bgpHolds is each BGP neighbor that can be held, as last decided
	// (bgphold.go), under mu: those directly connected, and those whose
	// source address cannot be used. bgpHoldWait: a commit is being applied, and
	// decides once it stands or is undone. bgpHoldRetry is the timer after
	// a speaker refused, and bgpHoldRetryIn its wait. bgpHoldHook, when
	// set, is given the held neighbors by table as well, after the speakers
	// (tests, which run it with no speaker).
	bgpHolds map[peerKey]*bgpHold
	bgpSrcs  map[peerKey]netip.Addr // the source each neighbor was last decided with (bgpSourcesLocked)
	// bgpPlanned is the source a start would choose, for the neighbors that have
	// another one, and bgpNotes what the last decision said beside the sources
	// (bgpDecideLocked).
	bgpPlanned map[peerKey]netip.Addr
	bgpNotes   bgpSourceNotes
	// bgpOwner is the table that uses an address for BGP (bgpOwnersLocked).
	// bgpOwnerBack is set while the commit that was not confirmed is rolled
	// back: what it was before that commit.
	bgpOwner     map[netip.Addr]string
	bgpOwnerBack map[netip.Addr]string
	// bgpWorked is the source of each neighbor's last established session:
	// what its peer is known to accept. Written by the speakers when a session
	// is up (bgpNoteWorked) and by nothing else, for as long as the daemon runs;
	// not under mu.
	bgpWorked      sync.Map      // peerKey to netip.Addr
	bgpTurn        time.Duration // how long a source is tried when there is another; 0: bgpTurnDefault (tests set it)
	bgpTurnTimer   *time.Timer   // looks for the neighbors whose turn is over, while a neighbor has a next one (bgpTurnArmLocked)
	bgpHoldWait    bool
	bgpHoldRetry   *time.Timer
	bgpHoldRetryIn time.Duration
	bgpHoldRefused string // the refusal last logged, once per wait
	bgpHoldHook    func(held map[string]map[netip.Addr]string) error
	// bgpHoldPending: an enforcement of the holds is rung and has not run
	// yet (bgpHoldRing).
	bgpHoldPending atomic.Bool
	// bgpHoldRetryTrace, when set before a retry timer is, hears that
	// timer fire ("fired", before it takes the lock) and find itself
	// replaced ("replaced") (tests).
	bgpHoldRetryTrace func(what string)
	// bgpStartOpts is given to every speaker this engine starts, after its
	// own options (tests).
	bgpStartOpts []bgp.StartOption
	// originateHook, set by tests, receives what a table's speaker would be
	// handed instead of the speaker (originateLocked).
	originateHook func(table string, routes []bgp.Route) error
	// wgNodes/wgFailed/wgLog are the static-wireguard twins of the tailscale
	// trio above: one running node per `driver wireguard` interface, why a
	// configured one could not start, and the logger captured at
	// StartWireguard. All under mu.
	wgNodes  map[string]*wgNode
	wgFailed map[string]string
	wgLog    *slog.Logger

	// k8s is the Kubernetes pod-identity subsystem (k8s.go); nil unless started.
	k8s     *k8sManager
	k8sSvcs []runner.ServiceVIP // last-pushed service overlay, replayed after a runner restart

	// bgpMgrs holds one embedded GoBGP speaker (internal/bgp) per routing table
	// that has BGP neighbors -- each rides the shared host stack, sees only its
	// table's neighbors/listens, and syncs its best paths into that table of the
	// RIB (the "bgp"/"bgp-ibgp" ephemeral sources, table-scoped). Keyed by table
	// name ("main" for the default). Empty = BGP off. Requires host up. Under mu.
	bgpMgrs map[string]*bgp.Manager
	// bgpNotUp is why a table that has neighbors has no speaker. Under mu.
	bgpNotUp map[string]string

	// bgpEpoch is each table's speaker GENERATION, bumped whenever that table's
	// speaker is stopped (bgpStopSpeakerLocked). A speaker's push callback carries
	// the generation it was started with and is dropped if it no longer matches,
	// which is what stops a push that was already blocked on mu from writing a
	// stopped speaker's routes back into a table that was just cleared. Under mu.
	bgpEpoch map[string]uint64

	// eligPrimed records, per routing table, that the embedded speaker has
	// delivered at least one route -- i.e. that "nothing has been learned yet"
	// is no longer true. Kept out of the struct's mutex on purpose: it is read
	// and written from the speaker's watch goroutine, which a commit can drive
	// synchronously while holding e.mu. See pushEligibility.
	eligPrimed sync.Map
	bgpStarted bool         // StartBGP has run: a commit or an address that changes may start speakers. Under mu.
	bgpLog     *slog.Logger // captured at StartBGP; used by commit-time reconcile. Under mu.
	// bmpSrv is the BMP receiver (internal/bmp), at most one: a second feed for
	// the same table would be a second opinion about it. nil unless the config
	// carries a routing { bmp { } } block. Under mu.
	bmpSrv *bmp.Server
	// bmpErr is why the receiver is not running when the config asks for one --
	// almost always a listen address that does not exist yet or a port already
	// in use. Kept so that `show bmp` can say so: reporting "not configured" to
	// an operator who just configured it sends them to look in the wrong place,
	// while their gated groups sit in fallback.
	bmpErr string
	// bmpRetry is the config to retry the failed bind with. BGP rebinds for the
	// same reason (an address that is not up yet at boot); BMP had no
	// equivalent, so a bind that lost a race stayed dead until the next commit.
	bmpRetry     *config.Config
	bmpLastRetry time.Time
	bmpLog       *slog.Logger // captured at StartBMP. Under mu.
	// listenerHook reconciles the status-page and metrics listeners
	// (internal/server.Listeners.Reconcile) on every commit. Set by teraplane;
	// nil in tests and embedders, which then have no TCP listeners.
	listenerHook func(*config.Config) []string
	// hostAddrs is the addresses the engine gave the host stack: true for one
	// that is the router's, false for one that is not any more and has yet to
	// be taken off (hostaddrs.go). Under mu.
	hostAddrs map[netip.Addr]bool
	// hostRefused is the router's addresses the host stack did not take at the
	// last try, with its error. Under mu.
	hostRefused map[netip.Addr]error
	// hostAddrTest, when set, is called before the stack is given or loses an
	// address, and its error is the stack's (tests).
	hostAddrTest func(netip.Addr) error
	// peerTable maps a BGP peer's address (v4 or v6) to its routing table, so the
	// host-stack egress resolves each session in the right VRF. Read lock-free on
	// the egress hot path; swapped whole under mu. "" = main.
	peerTable atomic.Pointer[map[netip.Addr]string]

	// ephemeral sources (ephemeral.go)
	eph       map[string]*ephemeralSource
	leaseStop chan struct{}

	// load-balancer health agents (lb_backends.go): memory-only per-agent backend
	// sets with TTL leases, merged and pushed to the runner. Under mu.
	lbAgents map[string]*lbAgent

	// Intent-Based Forwarding runtime state (forwarding.go): the operator's
	// administrative state per member, and the poller that measures health.
	// Memory-only and merged with measured health on every push, so config
	// never carries a claim about whether a path is up. Under mu.
	fwdAdmin map[runner.FwdMemberRef]fwdAdminEntry
	fwdMon   *fwdMonitor
	// fwdProbedAt rate-limits the ARP/ND the health monitor emits for member
	// next-hops (fwdProbesDue). Guarded by e.mu, like everything else here.
	fwdProbedAt map[fwdNeighKey]time.Time
	// fwdLastRT is the runtime state the workers are currently running: what
	// the LAST push installed, whoever made it. The monitor compares against
	// it to skip pushing an unchanged state, so it must record every push,
	// including the ones commits make (fwdSetLocked).
	fwdLastRT map[runner.FwdMemberRef]runner.FwdMemberRuntime

	// commit-confirmed: unless confirmed before the deadline, the engine
	// re-commits prev (the configuration that was running before any commit
	// still waiting to be confirmed) automatically.
	confirm struct {
		timer    *time.Timer
		prev     *config.Config
		owners   map[netip.Addr]string // bgpOwner as it was under prev
		deadline time.Time
		// generation of the commit that armed this timer, so a confirmation
		// can name what it is confirming. Without it, a confirmation arriving
		// after someone else committed cancels THEIR auto-rollback.
		generation uint64
	}
}

// New creates an engine with the given committed boot config. The runner
// must already be programmed with exactly this config's Effective() view.
// stateDir hosts the rollback ring ("" disables it).
func New(boot *config.Config, run *runner.Runner, confPath, stateDir string) *Engine {
	e := &Engine{confPath: confPath, stateDir: stateDir, candidate: boot.Clone(),
		events: newEventHub(), rib: rib.New(),
		hostStackAllowed: true, hostStackMTU: 1500,
		workloads: boot.Workloads}
	if stateDir != "" {
		e.ring = ring{dir: filepath.Join(stateDir, "commits")}
		e.ephBootID = readBootID()
		e.ephPending = loadPortRecords(e.portsPath(), e.ephBootID)
	}
	if v := envknob.Get("RIB_VERIFY"); v != "" {
		e.rib.SetVerify(ribVerifier(v))
	}
	e.rib.RegisterSource(sourceTailscale, distanceTailscale) // no candidates yet: no ops
	e.rib.RegisterSource(sourceDHCP, distanceDHCP)
	e.run.Store(run)
	a := &Active{Config: boot, Effective: boot.Effective(),
		Text: config.Print(boot), Generation: 1}
	e.active.Store(a)
	// The commit path logs these for a config that arrives with nobody at a
	// terminal; the file the daemon boots from is the commonest such config.
	for _, w := range warningsFor(a.Effective) {
		slog.Warn("configuration warning", "generation", a.Generation, "detail", w)
	}
	// And, this once, the ones about filters, which a commit only repeats when
	// they are new.
	for _, w := range config.FilterWarnings(a.Effective) {
		slog.Warn("configuration warning", "generation", a.Generation, "detail", w)
	}
	if note := config.EstablishedOnlyNote(a.Effective); note != "" {
		slog.Info("configuration note", "generation", a.Generation, "detail", note)
	}
	// boot FIB programming: mirrors, statics and the tailnet ranges of
	// tailscale interfaces into the RIB, selection output to the workers (the
	// runner no longer programs routes itself)
	//
	// Under the lock from here: the runner's virtual routers are already
	// running, and one that takes over rings for a reader that syncs the RIB.
	e.mu.Lock()
	e.vrrpAttachLocked(run)
	e.dhcpAttachLocked(run)
	e.bfdAttachLocked(run, a.Effective)
	e.operAttachLocked(run) // before the routes: they are selected with the links as they are
	run.ApplyRoutes(e.syncRoutesFromConfig(a.Effective))
	e.mu.Unlock()
	// Temp files of a daemon that was killed between creating one and
	// renaming it. Each is a whole configuration.
	e.ring.removeStaleTemp()
	removeStaleTemp(confPath)
	// A boot is recorded when it brings up something the ring does not have
	// on top: a first boot, a file edited by hand, a restart that dropped an
	// unconfirmed or unsaved commit. A restart on the configuration the last
	// commit left is not a change. Recording it made `rollback 1` after a
	// restart load what was already running, and let a supervisor's restart
	// loop push every real commit out of the ring.
	if top, ok := e.ring.newest(); !ok || top.Text != a.Text {
		if err := e.ring.record(CommitRecord{Generation: 1, Time: time.Now(),
			Comment: "boot", Text: a.Text}); err != nil {
			e.BootProblem(fmt.Sprintf("the rollback ring in %s cannot be written, "+
				"so a commit made now cannot be rolled back to: %v", e.ring.dir, err))
		}
	}
	// Intent-Based Forwarding: a router that boots with a policy needs its
	// members' health measured from the start, not from the first commit.
	if !a.Effective.Forwarding.Empty() {
		e.startForwardingMonitor()
	}
	return e
}

// SetHostStackPolicy configures automatic host-stack enablement. allowed=false
// (--no-host-stack) hard-disables it; demo=true starts the demo echo/HTTP
// listeners (the explicit -host-stack flag only). Call once at boot, before
// EnableHostStack/StartBGP. mtu<=0 keeps the default.
func (e *Engine) SetHostStackPolicy(allowed, demo bool, mtu int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hostStackAllowed = allowed
	e.hostStackDemo = demo
	if mtu > 0 {
		e.hostStackMTU = mtu
	}
}

// ActiveConfig returns the published active view (lock-free).
func (e *Engine) ActiveConfig() *Active { return e.active.Load() }

// SetListenerHook registers the function that keeps the TCP listeners in
// line with the config. Called once by teraplane before the first commit.
func (e *Engine) SetListenerHook(h func(*config.Config) []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.listenerHook = h
}

// reconcileListenersLocked runs the hook on every commit and returns its
// problems only when this commit touched a listener block; otherwise the
// retry is silent and the state carries the error.
func (e *Engine) reconcileListenersLocked(old, new *config.Config) []string {
	if e.listenerHook == nil {
		return nil
	}
	problems := e.listenerHook(new)
	changed := old == nil || !reflect.DeepEqual(old.System.Web, new.System.Web) ||
		!reflect.DeepEqual(old.System.Metrics, new.System.Metrics)
	if !changed {
		return nil
	}
	return problems
}

// StateDir is the daemon state root, "" when persistence is disabled. Feature
// files an operator does not name a path for (a downloaded geo database) live
// under it.
func (e *Engine) StateDir() string { return e.stateDir }

// ReloadGeo recompiles the geo table from the active config and swaps it into
// every worker, taking the transaction lock so it cannot interleave with a
// commit that is also touching the table. The download handler calls this
// after fetching a new database file into a configured path; a plain
// Runner().SetGeo from the handler goroutine would race the commit path's own
// SetGeo on the shared geo pointer.
func (e *Engine) ReloadGeo() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	run := e.run.Load()
	if run == nil {
		return nil
	}
	return run.SetGeo(e.active.Load().Effective)
}

// Runner exposes the current runner for state endpoints (lock-free; a
// commit that restarts ports swaps it atomically).
func (e *Engine) Runner() *runner.Runner { return e.run.Load() }

// Candidate returns a snapshot of the candidate (rendered) and its diff
// base generation.
func (e *Engine) Candidate() (text string, baseGen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return config.Print(e.candidate), e.active.Load().Generation
}

// CandidateConfig returns a deep copy of the candidate tree (JSON views).
func (e *Engine) CandidateConfig() *config.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.candidate.Clone()
}

// SetCandidate replaces the whole candidate (PUT /v1/config/candidate —
// the "commit replace" declarative path). Text is parsed; parse errors
// reject without touching the stored candidate.
func (e *Engine) SetCandidate(text string) error { return e.SetCandidateIf(nil, text) }

// SetCandidateIf is SetCandidate under an optimistic-concurrency guard.
func (e *Engine) SetCandidateIf(expect *Precondition, text string) error {
	cfg, err := config.Parse("candidate", text)
	if err != nil {
		return err
	}
	cfg.Workloads = e.workloads // daemon capability survives a config-file replace
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkGenLocked(expect); err != nil {
		return err
	}
	e.candidate = cfg
	return nil
}

// EditCandidate applies fn to a clone of the candidate and swaps it in if
// fn succeeds — the imperative-API mutation primitive.
func (e *Engine) EditCandidate(fn func(*config.Config) error) error {
	return e.EditCandidateIf(nil, fn)
}

// EditCandidateIf is EditCandidate under an optimistic-concurrency guard.
func (e *Engine) EditCandidateIf(expect *Precondition, fn func(*config.Config) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkGenLocked(expect); err != nil {
		return err
	}
	c := e.candidate.Clone()
	if err := fn(c); err != nil {
		return err
	}
	e.candidate = c
	return nil
}

// Precondition is an optimistic-concurrency guard: apply this change only if
// the active generation is still the one the caller last saw.
//
// It lives here, rather than in the caller, because it is only worth anything
// when it is evaluated under the same lock as the change it guards. Checked in
// an HTTP handler and acted on afterwards, two clients holding the same
// generation both pass the check and both commit, which is precisely the lost
// update the header exists to prevent.
type Precondition struct{ Generation uint64 }

// PreconditionError reports a guard that did not hold. Want is what the caller
// asserted; Got is what the generation actually was at the moment of the change.
type PreconditionError struct{ Want, Got uint64 }

func (e *PreconditionError) Error() string {
	return fmt.Sprintf("generation is %d, If-Match was %d", e.Got, e.Want)
}

// checkGenLocked must be called with e.mu held, by every entry point that
// accepts a Precondition.
func (e *Engine) checkGenLocked(p *Precondition) error {
	if p == nil {
		return nil
	}
	if got := e.active.Load().Generation; got != p.Generation {
		return &PreconditionError{Want: p.Generation, Got: got}
	}
	return nil
}

// ErrEditRejected wraps an error the CALLER's edit function returned, so a
// caller can tell "the request was bad" from "the commit failed" without
// matching on message text.
var ErrEditRejected = errors.New("edit rejected")

// CommitIsolated applies edit to a private copy of the ACTIVE config and
// commits that, leaving the shared candidate alone.
//
// docs/DESIGN-MGMT.md 5 specifies the imperative endpoints (POST /v1/routes and
// friends) as "transactions of one: they edit a copy of the candidate,
// validate, commit". They did not — they edited the shared candidate in place,
// so a route add would sweep an operator's half-finished staged work into the
// commit under its own comment, and a FAILED route add called Discard() and
// destroyed that work outright.
//
// edit runs EXACTLY ONCE, and only against the isolated copy. An earlier
// version replayed it onto the operator's staged candidate as well, which put
// the caller's closure somewhere it was never written to run: routeDelete's
// closure sets a `found` flag, so a second call reported success for a route
// that was never in the active config AND deleted it from the operator's
// staged work; a batch with replace:true wiped their staged routes outright.
// That is the same destroyed-work failure this function exists to prevent.
//
// carry is how a change still reaches a dirty candidate. It must be a MINIMAL,
// idempotent mutation with no captured state and no error — set this prefix,
// delete that one — because it is applied to a config the caller never saw.
// Pass nil when the change cannot be meaningfully merged into someone else's
// staged work; the operator is warned instead.
func (e *Engine) CommitIsolated(edit func(*config.Config) error, carry func(*config.Config), opts CommitOpts) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// Before the edit runs, not just before the commit: an edit closure that
	// reads the isolated config would otherwise base its decisions on a
	// generation the caller has already been told it may not build on.
	if err := e.checkGenLocked(opts.Expect); err != nil {
		return Result{}, err
	}

	prev := e.active.Load()
	staged := e.candidate
	// Whether anyone has staged edits, decided against the PRE-commit active.
	dirty := config.Print(staged) != prev.Text

	iso := prev.Config.Clone()
	if err := edit(iso); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrEditRejected, err)
	}
	e.candidate = iso
	res, err := e.commitLocked(opts, api.EventCommit)
	// Whether the commit went live is now stated by the result rather than
	// inferred from a non-nil change list. It used to matter because a commit
	// could return an error AFTER going live ("committed but not persisted");
	// that case is no longer an error at all, but restoring the operator's
	// candidate over a live change would still be wrong, so the question is
	// asked explicitly.
	if err != nil && !res.Committed {
		e.candidate = staged // untouched: the operator keeps their work
		return Result{}, err
	}
	if dirty {
		// commitLocked reset the candidate to the new active, which would have
		// silently dropped the staged edits. Put them back, and carry this
		// change into them, or the operator's eventual commit withdraws a route
		// the routing daemon just installed.
		if carry != nil {
			carry(staged)
		} else {
			slog.Warn("an imperative change was not carried into the staged candidate; "+
				"committing that candidate later may undo it",
				"comment", opts.Comment)
		}
		e.candidate = staged
	}
	return res, err
}

// Discard resets the candidate to the active config (Junos rollback 0).
func (e *Engine) Discard() { _ = e.DiscardIf(nil) }

// DiscardIf is Discard under an optimistic-concurrency guard. Discard throws
// away whatever is staged, so a caller working from a generation that has
// since moved is destroying work it never saw.
func (e *Engine) DiscardIf(expect *Precondition) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkGenLocked(expect); err != nil {
		return err
	}
	e.candidate = e.active.Load().Config.Clone()
	return nil
}

// Validate runs commit-check: full validation of the candidate plus the
// plan, with zero side effects.
// CandidateWarnings reports non-fatal notes about the CANDIDATE configuration,
// so a `config check` says what the commit would, and of its filters everything,
// also what the running configuration has already (newFilterWarnings).
func (e *Engine) CandidateWarnings() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	eff := e.candidate.Effective()
	return append(warningsFor(eff), config.FilterWarnings(eff)...)
}

// newFilterWarnings is the filter warnings of cfg that prev did not have. One
// that was repaired and comes back is new.
func newFilterWarnings(prev, cfg *config.Config) []string {
	now := config.FilterWarnings(cfg)
	if len(now) == 0 {
		return nil
	}
	had := map[string]bool{}
	for _, w := range config.FilterWarnings(prev) {
		had[w] = true
	}
	return slices.DeleteFunc(now, func(w string) bool { return had[w] })
}

func (e *Engine) Validate() ([]config.Change, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.validateLocked()
}

func (e *Engine) validateLocked() ([]config.Change, error) {
	changes, _, err := e.planLocked(false)
	return changes, err
}

// planLocked validates the candidate and plans the changes that lead to it.
//
// restore is false for every candidate somebody wrote: an edit, a loaded
// file, a `rollback n`, an API call. Those get config.Validate, all of it.
//
// It is true for one candidate nobody wrote: the configuration that was
// running when a confirmed commit was made, which the engine kept and now
// puts back because the commit was not confirmed. A router can be running a
// configuration that Validate refuses: a boot starts on problems that are
// confined to one object each (config.ValidateBoot) and programs those
// objects as they are written. Validate would refuse to put such a
// configuration back, on exactly the router whose operator is repairing the
// problem from far away, so it is checked the way the boot that started it
// checked it, and tolerated is what that check warns about. The rollback
// gives those objects what a boot of the configuration gives them, which is
// not always nothing: a masquerade over the cap translates every range, a
// BGP neighbor that cannot be dialled is in the speaker. Nothing else
// differs: the plan, its refusals (preflightLocked) and the apply are the
// commit's.
func (e *Engine) planLocked(restore bool) (changes []config.Change, tolerated []string, err error) {
	eff := e.candidate.Effective()
	if restore {
		tolerated, err = config.ValidateBoot(eff)
	} else {
		err = config.Validate(eff)
	}
	if err != nil {
		return nil, nil, err
	}
	changes, err = e.preflightLocked(config.Diff(e.active.Load().Effective, eff), eff)
	return changes, tolerated, err
}

// preflightLocked refuses a plan the running dataplane cannot take, before
// anything is applied, and writes what a port restart costs into it. eff is the
// configuration the changes lead to.
func (e *Engine) preflightLocked(changes []config.Change, eff *config.Config) ([]config.Change, error) {
	// DPDK's EAL is configured once per process, by the first dpdk port that
	// opens. After that a `system dpdk` change has no way to take effect --
	// a port restart reopens the ports against the EAL that already exists
	// -- so the commit is refused with the fix, rather than reported as
	// applied while the daemon runs on the old settings.
	run := e.run.Load()
	portRestart := restartsPorts(changes)
	// Say what the restart costs on this router, next to the reason the diff
	// gave: the plan is the only place an operator sees it before committing.
	if portRestart && run != nil {
		cost := run.RestartCost()
		for i := range changes {
			if changes[i].PortRestart {
				changes[i].RestartCost = cost
			}
		}
	}
	// A port restart closes and reopens every port. A dpdk device whose PMD
	// cannot be probed twice in one process (net_ena) would fail the reopen
	// AND the restore of the previous config, leaving the daemon with no
	// dataplane at all -- refused here, naming the change that asked for it.
	if portRestart && run != nil {
		if why := run.PortRestartBlocker(); why != "" {
			for _, c := range changes {
				if c.PortRestart {
					return nil, fmt.Errorf("%s: this change restarts the ports, and %s; "+
						"put the change in the config file and restart %s", c.Path, why, DaemonName)
				}
			}
		}
	}
	// Every vlan unit or pair added takes an interface id in the dataplane, and
	// the id of a removed one is not given again: a container of many pairs
	// switched off and on, or a run of commits that expire, uses them up, and the
	// id after the last would be a port's. Refused here, before anything is
	// applied, as a best effort: Runner.AddVLAN refuses on its own what this does
	// not see (tunnels, irb units, bonds take ids as they did, and are not counted).
	if !portRestart && run != nil {
		if need, first := newUnits(changes); need > 0 {
			if free := run.FreeIfIDs(); need > free {
				return nil, fmt.Errorf("%s: %d interfaces to create, and only %d interface ids are left in the dataplane "+
					"(the ids of removed interfaces are not given again until the ports restart); "+
					"restart %s to have them back, or add fewer", first, need, free, DaemonName)
			}
		}
	}
	for _, c := range changes {
		if c.Kind == config.KindDPDK && dpdkEALStarted() {
			return nil, fmt.Errorf("%s: DPDK's environment (EAL) is configured once per process "+
				"and this daemon has already started it; stop %s, change the config file, and start it again", c.Path, DaemonName)
		}
		// The workers' packet buffers are sized from the config at Start
		// (config.PoolBufSize) and fixed for the runner's life, and a port's
		// backend frame (a dpdk PMD, an AF_XDP UMEM chunk) is fixed when the
		// port opens. An mtu above either would be accepted by the dataplane
		// and dropped on the wire, so it is refused here, where the operator
		// sees it. A commit that restarts the ports rebuilds both from the
		// new config, so it needs no refusal.
		if c.If != nil && run != nil && !portRestart && c.If.VID.IsStacked() &&
			(c.Kind == config.KindMTU || c.Kind == config.KindVLAN && c.Verb == config.Add) {
			// A frame behind two tags carries 4 bytes more than the pool's
			// buffers were sized for when no unit had them (config.PoolBufSize).
			mtu := c.If.MTU
			if c.Kind == config.KindVLAN {
				mtu = mtuAt(eff, c.If.Device, c.If.VID)
			}
			if mtu <= 0 {
				mtu = 1500
			}
			if cap := run.PoolMTUCeiling() - 4; mtu > cap {
				return nil, fmt.Errorf("%s: %d is above the %d the running dataplane's %d-byte packet "+
					"buffers carry behind two tags; the buffers are sized from the config at start, so put "+
					"the larger mtu in the config file and restart %s", c.Path, mtu, cap, run.PoolBufSize(), DaemonName)
			}
		}
		if c.Kind == config.KindMTU && c.If != nil && run != nil && !portRestart {
			mtu := c.If.MTU
			if mtu <= 0 {
				mtu = 1500
			}
			if cap := run.PoolMTUCeiling(); mtu > cap {
				return nil, fmt.Errorf("%s: %d is above the %d the running dataplane's %d-byte packet "+
					"buffers carry; the buffers are sized from the config at start, so put the larger mtu "+
					"in the config file and restart %s", c.Path, mtu, cap, run.PoolBufSize(), DaemonName)
			}
			if cap, ok := run.PortMTUCeiling(c.If.Device); ok && mtu > cap {
				return nil, fmt.Errorf("%s: %d is above the %d this port was opened at (its backend takes "+
					"no larger frame); the size is fixed while the port is open, so put the larger mtu in the "+
					"config file and restart %s", c.Path, mtu, cap, DaemonName)
			}
		}
	}
	return changes, nil
}

// CommitOpts modify a commit.
type CommitOpts struct {
	Comment string
	// ConfirmSeconds arms the auto-rollback timer: unless a confirming
	// commit (or Confirm) arrives before it expires, the last configuration
	// that was not waiting to be confirmed is re-applied automatically (Junos
	// "commit confirmed").
	ConfirmSeconds int
	// Expect, when set, refuses the commit unless the active generation is
	// still the one named. Nil for the daemon's own commits, which are not
	// racing an operator for a generation they read earlier.
	Expect *Precondition
	// restore is set by the engine alone, for the one commit that puts back
	// the configuration a confirmed commit replaced (autoRollback). That
	// configuration was running, so it is checked as a boot checks it
	// (config.ValidateBoot): see planLocked.
	restore bool
}

// Result is what a commit did, assembled while the engine lock is still held.
//
// It exists because the caller cannot assemble it afterwards. A handler that
// committed and then read ActiveConfig() to fill in the generation could be
// overtaken by another commit in between, and would report its own changes
// against somebody else's generation -- which is the number a client feeds
// back as its next If-Match.
type Result struct {
	// Committed is false when there was nothing to do. The generation is
	// still the current one, so a caller can report it either way.
	Committed bool
	// Changes, Generation and Warnings all describe the SAME moment.
	Changes    []config.Change
	Generation uint64
	Warnings   []string
	// Persisted is false when the commit applied but the config file could
	// not be written. That is not a failed commit -- it is running, published
	// and in the rollback ring -- so it is reported rather than returned as an
	// error, and recorded as a degraded note. Telling the caller it failed
	// invites a retry of a change that already took effect.
	Persisted  bool
	PersistErr error
	// Resaved is true when this call wrote a running configuration that an
	// earlier commit could not write. See the no-change path of commitLocked.
	Resaved bool
}

// Commit validates, plans, applies, publishes, persists. Returns the
// applied change-set. Change-sets touching port attributes apply by
// restarting the ports (close + reopen + reprogram from the candidate);
// everything else applies live through the worker mailboxes.
func (e *Engine) Commit(opts CommitOpts) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.commitLocked(opts, api.EventCommit)
}

func (e *Engine) commitLocked(opts CommitOpts, evType api.EventType) (Result, error) {
	// The guard goes here, under the caller's lock and before anything is
	// validated or applied, so that "still generation N?" and "commit" cannot
	// be separated by another client's commit.
	if err := e.checkGenLocked(opts.Expect); err != nil {
		return Result{}, err
	}
	// prepare: validate everything before mutating anything
	changes, tolerated, err := e.planLocked(opts.restore)
	if err != nil {
		return Result{}, err
	}
	// Nothing to apply AND nothing to record: return without bumping the
	// generation or writing a rollback-ring entry. Imperative endpoints commit
	// on every call, so without this a routing daemon withdrawing a route it
	// never had evicts real commits from the ring within seconds, and every
	// no-op moves the generation an If-Match holder is waiting on. The text
	// comparison is what makes it safe: a candidate that differs only in
	// comments or an `inactive` marking produces no Change but must still be
	// published, so it does not take this path.
	text := config.Print(e.candidate)
	if len(changes) == 0 && text == e.active.Load().Text {
		a := e.active.Load()
		res := Result{Generation: a.Generation, Persisted: true}
		// Nothing to apply, and possibly something to save: an earlier commit
		// that is running and could not be written. `commit` again is what an
		// operator does after fixing the disk, and it used to answer "No
		// changes." with the file still behind and the restart still going to
		// lose it. Not while a confirmation is pending: that commit is kept
		// out of the file on purpose.
		if e.confirm.timer == nil && e.isUnsaved() {
			if err := e.writeConfLocked(a); err != nil {
				// Still not saved. The note is already in the degraded list;
				// imperative endpoints come through here on every call, so a
				// second one per attempt would bury everything else.
				res.Persisted, res.PersistErr = false, err
			} else {
				res.Resaved = true
				slog.Info("configuration saved", "generation", a.Generation, "path", e.confPath)
			}
		}
		// Likewise an address or a listener that an earlier commit could not
		// give the BGP speakers (hostAddrsFollowLocked): a comparison when none
		// is owed.
		res.Warnings = e.hostAddrsFollowLocked(a.Effective)
		return res, nil
	}
	// Still before anything is applied: the text this commit will write to the
	// config file must read back as this configuration, or the daemon runs on
	// a config it cannot boot from. It costs one parse and one print, and a
	// commit that changes nothing has already returned.
	if err := config.ReadsBack(text); err != nil {
		return Result{}, err
	}

	// eff is the post-commit world, one copy: the checks below and every
	// step of the apply read it, and nothing re-reads a candidate that
	// should not be moving underneath. (planLocked validated a copy of its
	// own.) Effective() deep-copies the whole tree, so it is not taken per
	// change.
	eff := e.candidate.Effective()
	prev := e.active.Load()
	old := prev.Effective

	// A commit that is waiting to be confirmed has a rollback owed to it,
	// and this commit, whatever its kind, must not leave that rollback
	// impossible if it fails (pendingRollbackBlockerLocked).
	if err := e.pendingRollbackBlockerLocked(eff, changes); err != nil {
		return Result{}, err
	}

	// What the timer of this commit would restore (rollbackTargetLocked),
	// read before the commit is published. The timer puts it back as a boot
	// would start it (planLocked), so a boot warning in it does not stop the
	// rollback; what would stop it is refused here, before anything is
	// applied and before a timer is promised.
	back, backOwners := e.rollbackTargetLocked(), e.bgpOwner
	if e.confirm.timer != nil {
		backOwners = e.confirm.owners
	}
	if opts.ConfirmSeconds > 0 {
		if err := e.rollbackBlockerLocked(back.Effective(), eff, changes); err != nil {
			return Result{}, err
		}
	}

	// The link holds of the BGP neighbors are decided once, when the commit
	// stands (reconcileBGPLocked) or has been undone, and not at each sync
	// of its steps (bgphold.go). However this function is left before the
	// commit stands (an error, a panic), the wait ends with it, and the
	// holds are decided against the configuration that is still active.
	e.bgpHoldWait = true
	defer func() {
		if e.bgpHoldWait {
			e.bgpHoldWait = false
			back := e.active.Load().Effective
			// The addresses of the host stack were not touched, but the
			// leases may be others than before: a port restart that failed
			// starts the clients again.
			for _, p := range e.hostAddrsFollowLocked(back) {
				slog.Warn("after a commit that was undone: " + p)
			}
			e.bgpHoldSyncLocked(back)
		}
	}()
	var lcpFailed []string
	if restartsPorts(changes) {
		if err := e.restartRunner(old); err != nil {
			return Result{}, err
		}
		// The Linux Control Plane is rebuilt inside that restart, and a partial
		// failure there (a TAP that would not reopen, an EVPN twin that could
		// not be built) does not fail the restart -- it leaves the router
		// forwarding with no control plane. Carried out to the commit result
		// below rather than left as two WARN lines nobody is watching.
		lcpFailed = e.takeLCPProblemsLocked()
		// The live branch announces what the commit added at the end of
		// applyAll. Here the ports were closed and opened again, and a NIC's
		// link can be dark for seconds after that.
		e.announce(announcements(changes, eff, old), eff, true)
	} else {
		// The connected and local routes follow the post-commit world in the
		// middle of applyAll (syncMirrorsLocked): after the steps that add
		// ports, tables and subinterfaces, before every other step. The
		// mirrors are those of interfaces the dataplane has (mirrorsLocked),
		// so a route moves onto a subinterface the commit created in one
		// step, and off one it removes before its adjacencies are freed
		// (deletes run last).
		// It also means a FIB slot can change hands in the middle of a
		// commit: the RIB already believes an address gone (or back) that a
		// later step has yet to remove (or add). Each side deletes only what
		// it wrote, and a RIB delete that gives a prefix back to an address
		// says so (rib.Op.Yield); docs/DESIGN-RIB.md, "Who may delete a FIB
		// slot".
		if err := e.applyAll(changes, eff, old); err != nil {
			return Result{}, err
		}
		// And once more after the whole commit, for what the later steps
		// made present or took away (an irb unit a bridge domain now names,
		// or no longer does). With nothing changed it is a walk of the RIB
		// that finds no delta.
		e.syncMirrorsLocked(eff)
		// The routes into tailscale interfaces follow from the config too:
		// the table an interface is bound to is where they are. After the
		// apply, which is what creates a table this commit added. (A change
		// inside a `tailscale` block, accept-routes included, restarts the
		// ports and takes the branch above, which rebuilds every source.)
		e.run.Load().ApplyRoutes(e.syncTailscaleRoutesLocked(eff))
		// And the default routes of the leases: the table an interface is
		// bound to, and no-default-route, change them with the lease kept.
		e.run.Load().ApplyRoutes(e.syncDHCPRoutesLocked(eff))
	}
	// The BFD sessions and the routes that follow them, on every commit: a
	// client's own change (a next-hop, a table, an address that resolves a
	// peer) is not a KindBFD.
	e.bfdSyncLocked(eff)

	// Reconcile the addresses of the host stack and the embedded BGP speaker
	// (add/remove/change neighbors, or enable/disable the block). Runs
	// unconditionally after the port/apply branch: a BGP change coinciding
	// with a port restart must not be dropped.
	// Non-fatal by design (logs warnings; never aborts a commit).
	e.bgpHoldWait = false
	bgpProblems := e.reconcileBGPLocked(old, eff)
	// What the speakers originate, against the RIB the commit left and the
	// configuration it applies (not yet published): a table the reconcile
	// above did not originate is originated again if what it redistributes
	// moved (origin.go).
	e.originCheckLocked(eff)
	// And the next hops an interface in its up hold asks for: the commit
	// may have configured new ones on it (operprime.go).
	e.primeRefreshLocked(eff)

	// And the BMP receiver, which must run AFTER the forwarding apply above:
	// what it needs to know is which peers this commit bound to forwarding
	// members, and that is decided by the forwarding reconcile.
	e.reconcileBMPLocked(old, eff)

	// Same for tailnet nodes: a `driver tailscale` interface added, removed,
	// or changed by this commit starts/stops/restarts its node here (before
	// this existed, a runtime-added tailscale interface was programmed in the
	// dataplane but its node never started until a daemon restart).
	// Error intentionally not fatal to the commit: a node that cannot start is
	// logged and retried on the next commit. Note this starts tailnet nodes
	// even if the owner never called StartTailscale (teraplane always does; an
	// embedder that does not will see nodes start silently on first commit).
	// "Not fatal to the commit" is right -- the rest of the configuration is
	// applied and working -- but it was also not reported anywhere: the commit
	// returned success, /v1/status showed a healthy router, and the tunnel was
	// down. Collected here and folded into the result below, so the operator
	// hears it on the commit that caused it.
	var problems []string
	problems = append(problems, lcpFailed...)
	// A BGP speaker whose filters did not install is denying every route on
	// that session (or, in the one bad case, filtering nothing). Either way the
	// commit that caused it is where an operator should hear about it.
	problems = append(problems, bgpProblems...)
	// The status page and metrics listeners follow `system web` and
	// `system metrics` live. A bind that fails is reported on the commit that
	// asked for it; a listener still failing later is visible in `show web`
	// and retried on every commit rather than repeated in every result.
	problems = append(problems, e.reconcileListenersLocked(old, eff)...)

	// EVPN twins: a commit that opts a bridge domain in or out builds or
	// removes its Linux devices here, LIVE. This used to ride a port restart,
	// which rebuilt every TAP and dropped every routing session on the box --
	// a change to one bridge domain taking out the whole control plane. The
	// twins are standalone netdevices and need none of that.
	if e.lcp != nil {
		// MTU and address changes apply live (no port restart), so the twins
		// built at the last restart would otherwise keep the old values.
		e.syncLinuxCPAttrsLocked(e.lcp, old, eff)
		e.reconcileEVPNTwinsLocked(e.lcp, eff)
		problems = append(problems, e.takeLCPProblemsLocked()...)
		// The FDB the new twin will hold is empty until zebra fills it, and the
		// one a removed twin held must stop being programmed now.
		go e.lcpEVPNSync(e.lcp)
	}
	if err := e.reconcileTailscaleLocked(eff); err != nil {
		problems = append(problems, tunnelStartProblem("tailscale", err))
	}

	// And the static wireguard nodes: same central-reconcile contract.
	if err := e.reconcileWireguardLocked(eff); err != nil {
		problems = append(problems, tunnelStartProblem("wireguard", err))
	}

	// Intent-Based Forwarding: start the health monitor the first time a
	// policy exists, and re-push runtime state so an operator drain set before
	// this commit still applies to the program the commit just built. Without
	// the push, a commit that adds or re-targets a member leaves it running
	// with the config's own view until the monitor's next tick.
	if !eff.Forwarding.Empty() {
		e.startForwardingMonitor()
		// A commit may have started a speaker, or changed which members are
		// bound; either way the speakers need the current target map.
		e.syncEligTargetsLocked()
	}

	// publish + persist + record
	newActive := &Active{
		Config:     e.candidate.Clone(),
		Effective:  eff,
		Text:       text,
		Generation: prev.Generation + 1,
	}
	e.active.Store(newActive)
	e.candidate = newActive.Config.Clone()
	// The statics installed now are eff's: the route steps' edits are part of
	// it, and keeping them would grow the history with every commit.
	e.staticsFrom, e.staticEdits = eff, nil
	// The commit stands: NAT sessions the new rules no longer cover end now,
	// not in the NAT step, which a later step's failure would have undone.
	e.Runner().EndUncoveredNAT(prev.Effective)
	// Now that the new config is the active one, recompute forwarding runtime
	// state against it: the members a commit just added have no measured health
	// yet, and an operator drain set before the commit must still apply.
	if !newActive.Effective.Forwarding.Empty() {
		_ = e.fwdPushLocked()
	}
	if err := e.ring.record(CommitRecord{Generation: newActive.Generation,
		Time: time.Now(), Comment: opts.Comment, Text: newActive.Text}); err != nil {
		// The change is live; what is missing is the undo. `rollback` will not
		// offer this generation, which is worth knowing BEFORE the operator
		// needs it.
		problems = append(problems, fmt.Sprintf(
			"this commit is not in the rollback ring, so it cannot be rolled back to: %v", err))
	}

	// Any successful commit disarms a pending confirm; a new ConfirmSeconds
	// arms the timer against back (rollbackTargetLocked, read above): this
	// commit's predecessor, or, when that one was itself waiting to be
	// confirmed, the configuration it would have gone back to, the last one
	// nobody has to confirm.
	e.disarmConfirmLocked()
	if opts.ConfirmSeconds > 0 {
		e.confirm.owners = backOwners
		e.armConfirmLocked(back, newActive.Generation,
			time.Duration(opts.ConfirmSeconds)*time.Second)
	}

	e.events.publish(evType, api.CommitEvent{
		Generation: newActive.Generation, Comment: opts.Comment,
		Changes: apiChanges(changes), Confirm: opts.ConfirmSeconds > 0})

	// Also to the daemon log, not only the commit response. A configuration
	// committed through the API, restored from a file at boot, or applied by
	// automation has no operator watching a terminal, and a capacity ceiling
	// discovered months later is exactly the thing worth having a timestamp for.
	warnings := append(warningsFor(newActive.Effective), newFilterWarnings(prev.Effective, newActive.Effective)...)
	for _, w := range warnings {
		slog.Warn("configuration warning", "generation", newActive.Generation, "detail", w)
	}

	// The rollback of a confirmed commit brought these back with the
	// configuration they are in. Said in the log, as the boot that started
	// on them said it (cmd/teraplane) and at the same level; nobody is
	// waiting for this commit's result.
	for _, w := range tolerated {
		slog.Error("configuration problem: the rollback restored it as a boot of this configuration "+
			"starts it, and the next commit will refuse it", "generation", newActive.Generation, "detail", w)
	}

	res := Result{Committed: true, Changes: changes, Generation: newActive.Generation,
		Warnings: warnings, Persisted: true}
	// Things that failed AFTER the commit went live. The commit stands; these
	// say what about it does not work, in the result and in the degraded list.
	for _, p := range problems {
		res.Warnings = append(res.Warnings, p)
		e.markDegraded(fmt.Sprintf("generation %d: %s", res.Generation, p))
	}

	// A commit that is waiting to be confirmed is not what the router should
	// come back with: see persistLocked. It is written when it is confirmed.
	if opts.ConfirmSeconds == 0 {
		if err := e.persistLocked(newActive); err != nil {
			// NOT an error: this commit is applied, published and in the
			// rollback ring. Returning a failure invites a retry of a change
			// that already took effect, and the old code did exactly that --
			// the API answered 400 for a running commit. The operator hears
			// about it through the degraded list instead, which is the
			// mechanism for "the management plane could not finish something
			// and you must know".
			res.Persisted = false
			res.PersistErr = err
		}
	}
	return res, nil
}

// persistLocked writes a as the configuration the daemon boots from, and
// records a failure in the degraded list.
//
// Every commit calls it but one: a commit with a confirm timer running. That
// commit exists to be undone if the operator cannot reach the router to
// confirm it, and a restart inside the window is one of the ways they cannot.
// When the file was written at commit time, a crash, a power cut or a
// supervisor restart before the deadline brought the router back on the
// unconfirmed configuration with no timer armed: the one case the safety net
// is for, made permanent. So the file keeps the last configuration that needed
// no confirmation until ConfirmIf writes this one; a restart in between boots
// what the timer would have restored.
func (e *Engine) persistLocked(a *Active) error {
	err := e.writeConfLocked(a)
	if err != nil {
		e.noteUnsaved(fmt.Sprintf(
			"generation %d is running but could not be written to %s: %v; "+
				"it will not survive a restart until this is fixed",
			a.Generation, e.confPath, err))
	}
	return err
}

// writeConfLocked writes a to the config file. A write that succeeds ends the
// unsaved condition, whichever commit started it.
func (e *Engine) writeConfLocked(a *Active) error {
	if e.confPath == "" {
		return nil
	}
	// An inherited mode is right for an ordinary config and wrong the moment
	// one carries a key: a file that was 0644 before an inline private-key
	// was added would stay 0644 with the key in it. The mode is decided
	// before the write, so the secret is never on disk world-readable.
	private := a.Effective.BearsSecrets()
	if fi, err := os.Stat(e.confPath); private && err == nil && fi.Mode().Perm()&0o077 != 0 {
		slog.Warn("config file carries key material; writing it private",
			"path", e.confPath, "was", fi.Mode().Perm().String(), "now", "0600")
	}
	err := atomicWrite(e.confPath, []byte(a.Text), private)
	if err == nil {
		e.degMu.Lock()
		e.unsaved = nil
		e.degMu.Unlock()
	}
	return err
}

// noteUnsaved records that the running configuration is not in the config
// file. One note, replaced by each further failure, so it names the
// generation that is running now and ten failed commits are one line in
// `status`, not ten.
func (e *Engine) noteUnsaved(detail string) {
	n := api.DegradedNote{Time: time.Now().Format(time.RFC3339), Detail: detail}
	e.degMu.Lock()
	e.unsaved = &n
	e.degMu.Unlock()
	e.events.publish(api.EventDegraded, n)
}

func (e *Engine) isUnsaved() bool {
	e.degMu.Lock()
	defer e.degMu.Unlock()
	return e.unsaved != nil
}

func apiChanges(cs []config.Change) []api.Change {
	out := make([]api.Change, len(cs))
	for i, c := range cs {
		out[i] = api.Change{Kind: string(c.Kind), Verb: string(c.Verb), Path: c.Path,
			Old: c.Old, New: c.New, PortRestart: c.PortRestart,
			RestartWhy: c.RestartWhy, RestartCost: c.RestartCost}
	}
	return out
}

// --- commit-confirmed -------------------------------------------------------

// rollbackTargetLocked is the configuration the timer of a confirmed commit
// made now would restore: the running one, unless a confirmed commit is
// waiting, whose own way back stays (a second confirmed commit must not make
// the first permanent).
func (e *Engine) rollbackTargetLocked() *config.Config {
	if e.confirm.timer != nil {
		return e.confirm.prev
	}
	return e.active.Load().Config
}

// rollbackNameLocked names the rollback of the commit about to be made, for
// a refusal: where it goes back to differs when a confirmed commit is
// waiting.
func (e *Engine) rollbackNameLocked() string {
	if e.confirm.timer == nil {
		return "the rollback of this commit"
	}
	return fmt.Sprintf("the rollback of this commit (to the configuration before generation %d, "+
		"which is waiting to be confirmed)", e.confirm.generation)
}

// rollbackBlockerLocked says why the rollback of the confirmed commit about
// to be applied could not put target back, or nil. target is what the timer
// would restore (rollbackTargetLocked), cand is what the commit applies, and
// forward is the commit's plan.
//
// The rollback is a commit from cand to target (back, below), checked as a
// boot checks target. What would refuse it before it applies anything is
// refused here, before this commit applies anything and before a timer is
// promised. Each check below stands on its own.
//
// The dataplane's own refusals (preflightLocked) are asked of the dataplane
// the rollback will meet, which is the one running now only if this commit
// does not restart the ports:
//
//   - forward keeps the ports, back keeps them: the runner, its packet
//     buffers and its ports are the ones running now, and back is held to
//     them. An irb mtu above what the buffers carry, which a boot programs
//     as written and a live change refuses, is found here.
//   - forward keeps the ports, back restarts them: the same runner, so what
//     stops a restart (a dpdk device that opens once) is known now. The
//     restart builds buffers and ports from target: no mtu limit applies.
//   - forward restarts the ports, back keeps them: the rollback meets a
//     runner built from cand, with packet buffers sized from cand
//     (config.PoolBufSize). The mtus back raises are held to that size and
//     not to the buffers running now, which may be larger or smaller. What a
//     port of that runner takes below the buffer size (PortMTUCeiling) is
//     fixed when its backend opens and is not known.
//   - forward restarts the ports, back restarts them: the rollback builds
//     buffers and ports again from target, as the boot of target did.
//
// Not known here, in the last two: whether a dpdk device the commit opens
// for the first time can be opened twice in one process, which decides
// whether a back that restarts the ports can run. That is the device's
// driver, read from the device once it has been probed
// (Runner.PortRestartBlocker). Such a rollback, and any other the dataplane
// refuses for a reason seen only then, is refused when the timer fires and
// reported as a failed rollback (autoRollback).
func (e *Engine) rollbackBlockerLocked(target, cand *config.Config, forward []config.Change) error {
	const lead = "cannot arm confirmed commit: "
	rollback := e.rollbackNameLocked()
	back := config.Diff(cand, target)

	// target passes what a boot checks. A configuration that was running
	// always does (a boot or a commit took it), so nothing reaches this
	// today; it stays so that a saved configuration a later release's boot
	// would refuse is found when the timer is asked for, not when it fires.
	if _, err := config.ValidateBoot(target); err != nil {
		return fmt.Errorf(lead+"the configuration %s restores does not pass the checks a boot makes "+
			"(%w), so that rollback cannot be promised; commit without -confirm", rollback, err)
	}

	// DPDK's environment, when this commit starts it (dpdkStartBlocks).
	if dpdkStartBlocks(forward, cand, dpdkEALStarted(), back) {
		return fmt.Errorf(lead+"it opens this daemon's first dpdk port, which starts DPDK's environment "+
			"(EAL), and the environment is configured once per process: %s would have to change the "+
			"`system dpdk` settings and could not. Commit the `system dpdk` settings on their own "+
			"first, and when that commit stands make the port change under -confirm", rollback)
	}

	// The runner stays: back against the buffers and ports that are running.
	if !restartsPorts(forward) {
		if run := e.run.Load(); run != nil && !restartsPorts(back) {
			portCeiling := func(dev string) (int, bool) { return run.PortMTUCeiling(dev) }
			if c, mtu, ceiling, ok := mtuAbove(back, target, run.PoolMTUCeiling(), portCeiling); ok {
				return fmt.Errorf(lead+"%s would have to put %s back at %d, and the running dataplane "+
					"carries at most %d there, so this change cannot be made under -confirm; commit "+
					"it without -confirm", rollback, c.Path, mtu, ceiling)
			}
		}
		if _, err := e.preflightLocked(back, target); err != nil {
			return fmt.Errorf(lead+"%s would be refused, so this change cannot be made under "+
				"-confirm: %w", rollback, err)
		}
		// Each way fits the ids left, and the two together must: the rollback
		// adds back what this commit removes after this commit has added its own.
		if run := e.run.Load(); run != nil {
			fwd, _ := newUnits(forward)
			bk, _ := newUnits(back)
			if free := run.FreeIfIDs(); fwd+bk > free {
				return fmt.Errorf(lead+"this change creates %d interfaces and %s would create %d more, and only %d "+
					"interface ids are left in the dataplane (the ids of removed interfaces are not given again until "+
					"the ports restart); commit it without -confirm, or restart %s", fwd, rollback, bk, free, DaemonName)
			}
		}
	}

	// The runner is replaced and back keeps the new one: back's mtus against
	// the buffers cand is given.
	if restartsPorts(forward) && !restartsPorts(back) {
		ceiling := config.PoolMTUCeiling(config.PoolBufSize(cand))
		if c, mtu, ceiling, ok := mtuAbove(back, target, ceiling, nil); ok {
			advice := ""
			want := mtu // a pair's buffers also carry its second tag
			if c.If.VID.IsStacked() {
				want += 4
			}
			if keep, ok := smallestMTUCarrying(want); ok {
				advice = fmt.Sprintf("Keep an interface mtu of %d or more in this commit, make", keep)
			} else {
				advice = "Make"
			}
			return fmt.Errorf(lead+"%s would have to put %s back at %d, and after this commit's port "+
				"restart the packet buffers would carry at most %d: they are sized from the largest "+
				"mtu in the configuration, and a rollback that changes only an mtu does not restart "+
				"the ports. %s the mtu change in a separate commit, or commit without -confirm",
				rollback, c.Path, mtu, ceiling, advice)
		}
	}
	return nil
}

// mtuAbove finds the first mtu a plan sets above what the dataplane carries:
// poolCeiling for every interface (4 less for a unit behind two tags, whose
// frame is 4 bytes longer), and what portCeiling gives for a port whose backend
// takes less (nil: not known). cfg is the configuration the plan leads to: a
// pair the plan adds is read there for its mtu. It is preflightLocked's rule
// for a plan that keeps the ports.
func mtuAbove(plan []config.Change, cfg *config.Config, poolCeiling int, portCeiling func(dev string) (int, bool)) (c config.Change, mtu, ceiling int, found bool) {
	for _, c := range plan {
		if c.If == nil {
			continue
		}
		pair := c.If.VID.IsStacked()
		var mtu int
		switch {
		case c.Kind == config.KindMTU:
			mtu = c.If.MTU
		case c.Kind == config.KindVLAN && c.Verb == config.Add && pair:
			mtu = mtuAt(cfg, c.If.Device, c.If.VID)
		default:
			continue
		}
		if mtu <= 0 {
			mtu = 1500
		}
		pool := poolCeiling
		if pair {
			pool -= 4
		}
		if mtu > pool {
			return c, mtu, pool, true
		}
		if portCeiling != nil && c.Kind == config.KindMTU {
			if cap, ok := portCeiling(c.If.Device); ok && mtu > cap {
				return c, mtu, cap, true
			}
		}
	}
	return config.Change{}, 0, 0, false
}

// smallestMTUCarrying is the smallest interface mtu that gives a
// configuration packet buffers carrying mtu, from the buffer sizes
// themselves (config.PoolBufSizeFor); false when no size carries it.
func smallestMTUCarrying(mtu int) (int, bool) {
	size := config.PoolBufSizeFor(mtu)
	if config.PoolMTUCeiling(size) < mtu {
		return 0, false
	}
	keep := mtu
	for keep > 1 && config.PoolBufSizeFor(keep-1) == size {
		keep--
	}
	return keep, true
}

// restartsPorts reports whether a plan closes and reopens the ports.
func restartsPorts(changes []config.Change) bool {
	return slices.ContainsFunc(changes, func(c config.Change) bool { return c.PortRestart })
}

// newUnits counts the vlan units and pairs a plan creates, each of which takes
// an interface id in the dataplane, and names the first. An irb unit takes none
// (it exists as the bridge domain's BVI, which a binding makes).
func newUnits(changes []config.Change) (n int, first string) {
	for _, c := range changes {
		if c.Kind == config.KindVLAN && c.Verb == config.Add && c.If != nil && c.If.Device != config.IRBDevice {
			if n == 0 {
				first = c.Path
			}
			n++
		}
	}
	return n, first
}

// changesDPDK reports whether a plan changes `system dpdk`.
func changesDPDK(changes []config.Change) bool {
	return slices.ContainsFunc(changes, func(c config.Change) bool { return c.Kind == config.KindDPDK })
}

// hasDPDKPort reports whether a configuration has a dpdk port to open.
func hasDPDKPort(c *config.Config) bool {
	for _, ifc := range c.Interfaces {
		if ifc != nil && ifc.Driver == "dpdk" {
			return true
		}
	}
	return false
}

// dpdkEALStarted is runner.DPDKEALStarted; a variable so that a test can say
// the environment is running without a dpdk port.
var dpdkEALStarted = runner.DPDKEALStarted

// dpdkStartBlocks reports whether a commit would start DPDK's environment
// under a rollback that has to change `system dpdk`. forward is the commit's
// plan, cand the configuration it applies, started whether the environment
// is running, and owed the plan of the rollback in question: the commit's
// own (rollbackBlockerLocked) or that of a confirmed commit that is waiting
// (pendingRollbackBlockerLocked).
//
// The environment is configured by the first dpdk port this process tries to
// open, whether or not the port opens, and `system dpdk` cannot change after
// (preflightLocked refuses it from then on). So: the environment is not
// running, the commit restarts the ports with a dpdk port in cand, and owed
// changes `system dpdk`. With the environment running, a rollback that
// changes `system dpdk` is refused by preflightLocked and this is not asked.
func dpdkStartBlocks(forward []config.Change, cand *config.Config, started bool, owed []config.Change) bool {
	return !started && restartsPorts(forward) && hasDPDKPort(cand) && changesDPDK(owed)
}

// pendingRollbackBlockerLocked says why the commit about to be applied (cand,
// by the plan forward) would leave the confirmed commit that is waiting
// without its rollback, or nil. It is asked of every commit, ordinary ones
// too: a commit that fails leaves the earlier one waiting, timer and all,
// whatever kind of commit it was. (One that succeeds confirms it, or takes
// its way back over: rollbackBlockerLocked.)
//
// owed is the waiting commit's rollback as things stand, from the running
// configuration to what the timer restores: what a failure of this commit
// leaves to be done. Each check below stands on its own.
func (e *Engine) pendingRollbackBlockerLocked(cand *config.Config, forward []config.Change) error {
	if e.confirm.timer == nil {
		return nil // no rollback is owed
	}
	owed := config.Diff(e.active.Load().Effective, e.rollbackTargetLocked().Effective())

	// DPDK's environment (dpdkStartBlocks). rollbackBlockerLocked asks the
	// same of the rollback from cand, which differs: a commit that takes the
	// `system dpdk` change out again and whose first dpdk port does not open
	// leaves the running configuration, the environment started, and owed.
	if dpdkStartBlocks(forward, cand, dpdkEALStarted(), owed) {
		return fmt.Errorf("cannot commit: a commit is waiting to be confirmed (generation %d) and its "+
			"rollback changes the `system dpdk` settings; this commit opens the daemon's first dpdk "+
			"port, which starts DPDK's environment (EAL) for the life of the process even if the port "+
			"does not open, and that rollback could then not run. Confirm the waiting commit and "+
			"commit this again, or let it expire and make the change again (the rollback replaces "+
			"the candidate)", e.confirm.generation)
	}
	return nil
}

func (e *Engine) armConfirmLocked(prev *config.Config, gen uint64, d time.Duration) {
	e.confirm.prev = prev
	e.confirm.generation = gen
	e.confirm.deadline = time.Now().Add(d)
	deadline := e.confirm.deadline
	e.confirm.timer = time.AfterFunc(d, func() { e.autoRollback(deadline) })
}

func (e *Engine) disarmConfirmLocked() {
	if e.confirm.timer != nil {
		e.confirm.timer.Stop()
		e.confirm.timer = nil
		e.confirm.prev, e.confirm.owners = nil, nil
	}
}

// Confirm makes a confirmed commit permanent.
func (e *Engine) Confirm() bool { ok, _, _ := e.ConfirmIf(nil); return ok }

// ConfirmIf makes a confirmed commit permanent, optionally naming which commit
// the caller means.
//
// Naming it matters because confirming is not idempotent across operators: any
// commit disarms the pending confirm and re-arms against itself, so with two
// people working the armed timer belongs to whoever committed last. An
// unqualified confirm cancelled whatever was armed, which meant a confirmation
// delayed past somebody else's commit silently removed THEIR auto-rollback --
// leaving a change nobody was watching, in the one situation where an operator
// had explicitly asked to be watched.
//
// Returns false with a nil error when nothing is pending: that is the caller
// being wrong about state, not a lost race, and the two deserve different
// answers. A guard that names a different generation is a *PreconditionError.
//
// generation is the commit this call actually made permanent, read under the
// same lock that disarmed it. Reading it separately beforehand was wrong for an
// UNQUALIFIED confirm: another confirmed commit can land in between, so the
// caller was told it had confirmed one generation while it had confirmed
// another -- the same "assembled outside the lock" mistake the commit response
// had.
func (e *Engine) ConfirmIf(expect *Precondition) (ok bool, generation uint64, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.confirm.timer == nil {
		return false, 0, nil
	}
	gen := e.confirm.generation
	if expect != nil && expect.Generation != gen {
		return false, gen, &PreconditionError{Want: expect.Generation, Got: gen}
	}
	e.disarmConfirmLocked()
	// Confirmed: from here on this is what the router boots (persistLocked).
	// A failed write is in the degraded list; the confirmation stands.
	_ = e.persistLocked(e.active.Load())
	e.events.publish(api.EventConfirm, struct{}{})
	return true, gen, nil
}

// PendingConfirm reports the auto-rollback deadline, if armed.
func (e *Engine) PendingConfirm() (time.Time, bool) {
	d, _, armed := e.PendingConfirmDetail()
	return d, armed
}

// PendingConfirmDetail also reports WHICH commit is waiting to be confirmed,
// so a client can name it and an operator can see whether it is their own.
func (e *Engine) PendingConfirmDetail() (deadline time.Time, generation uint64, armed bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.confirm.timer == nil {
		return time.Time{}, 0, false
	}
	return e.confirm.deadline, e.confirm.generation, true
}

// autoRollback fires when a confirmed commit's timer expires: the last
// configuration that was not waiting to be confirmed re-commits through the
// ordinary path, checked as the boot that started it would check it
// (CommitOpts.restore).
func (e *Engine) autoRollback(deadline time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.confirm.timer == nil || !e.confirm.deadline.Equal(deadline) {
		return // confirmed or superseded while the timer fired
	}
	prev, owners := e.confirm.prev, e.confirm.owners
	e.disarmConfirmLocked()
	e.candidate = prev.Clone()
	e.bgpOwnerBack = owners // the table that had an address for BGP has it again
	defer func() { e.bgpOwnerBack = nil }()
	if _, err := e.commitLocked(CommitOpts{Comment: "auto-rollback: confirm timeout", restore: true},
		api.EventAutoRollback); err != nil {
		// The timer is already disarmed, so PendingConfirm now reports nothing
		// pending and a status poll cannot tell this apart from a rollback that
		// worked. That silence is the whole problem: commit-confirmed exists so
		// an operator who breaks their own reachability gets it back, and the
		// failure this hides is the one that matters most — restartRunner
		// reporting the dataplane down. Say it loudly and record it.
		slog.Error("auto-rollback failed: the box is still running the unconfirmed config",
			"err", err)
		e.markDegraded(fmt.Sprintf("auto-rollback after confirm timeout failed: %v; "+
			"the running config is the UNCONFIRMED one", err))
	}
}

// Rollback loads the n-th previous commit into the candidate (0 = current
// active). Junos semantics: rollback edits the candidate; commit applies.
func (e *Engine) Rollback(n int) (CommitRecord, error) { return e.RollbackIf(nil, n) }

// RollbackIf is Rollback under an optimistic-concurrency guard. Like Discard,
// it replaces the shared candidate wholesale.
func (e *Engine) RollbackIf(expect *Precondition, n int) (CommitRecord, error) {
	rec, err := e.ring.nth(n)
	if err != nil {
		return rec, err
	}
	cfg, err := config.Parse(fmt.Sprintf("rollback-%d", n), rec.Text)
	if err != nil {
		return rec, fmt.Errorf("stored commit %d does not parse: %w", n, err)
	}
	cfg.Workloads = e.workloads // daemon capability survives a rollback to stored text
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.checkGenLocked(expect); err != nil {
		return rec, err
	}
	e.candidate = cfg
	rec.Text = ""
	return rec, nil
}

// Commits lists the rollback ring, newest first.
func (e *Engine) Commits() ([]CommitRecord, error) { return e.ring.list() }

// CommitAt returns the n-th newest ring entry including its config text.
func (e *Engine) CommitAt(n int) (CommitRecord, error) { return e.ring.nth(n) }

// --- apply -------------------------------------------------------------------

// restartRunner is the forces-replace path: stop the world, reopen ports,
// reprogram from the candidate. On failure, best-effort restore of the old
// config's runner.
func (e *Engine) restartRunner(old *config.Config) error {
	cur := e.run.Load()
	fs := cur.FrameSize()
	pool := cur.PoolBufSize() // the buffer size the recovery below keeps
	// The new runner's BFD sessions start over: the peers must hear AdminDown
	// first, not a Down they would act on. A daemon exit (Stop alone) is silent.
	cur.BFDAdminDown()
	// One snapshot of the config the NEW runner is built from, so every replay
	// below is handed the config its runner actually ran. Re-reading the
	// candidate per call is how the linux-cp replay ended up comparing the
	// failed candidate against a runner restored from `old`.
	want := e.candidate.Effective()
	// The DHCP clients the new config still has go to the new runner with
	// their leases: a port restart is no reason to give an address back and
	// ask for another. Before Stop, which releases whatever is left. The
	// ports' link state goes with them, so link events carry on across the
	// restart.
	leases := cur.DHCPHandOver()
	cur.Stop()
	next, err := runner.StartCarrying(want, fs, leases)
	if err != nil {
		// The runner that puts `old` back keeps the buffer size of the one
		// that was stopped (runner.StartRecovering): a commit waiting to be
		// confirmed may have lowered an mtu on it live, and its rollback
		// raises the mtu again on buffers that have to carry it. If the
		// recovery does not start on those, a runner on the buffers the
		// configuration asks for is better than none.
		//
		// Each attempt starts on a copy of `old` of its own. A start writes
		// the queue counts it resolves into the configuration it is given;
		// `old` is the active configuration's, which nothing may write
		// into, and a second attempt handed what the first left would read
		// a count the hardware gave as one the operator wrote. ran is the
		// copy the runner that started was given, for the replays below.
		ran := old.Clone()
		back, err2 := runner.StartRecovering(ran, fs, leases, pool)
		if err2 != nil && pool > config.PoolBufSize(old) {
			slog.Warn("port restart recovery: the previous configuration did not start on the packet "+
				"buffers it was running with; starting it on the size it asks for, so an mtu above "+
				"that now needs a restart", "buffers", pool, "configured", config.PoolBufSize(old), "err", err2)
			ran = old.Clone()
			back, err2 = runner.StartCarrying(ran, fs, leases)
		}
		if err2 == nil {
			e.run.Store(back)
			e.vrrpAttachLocked(back) // before the routes: the mirrors follow this runner now
			e.dhcpAttachLocked(back)
			e.bfdAttachLocked(back, ran)
			e.operAttachLocked(back)
			e.replayEphemeralPorts(back)
			if len(e.k8sSvcs) > 0 {
				back.SetLBServices(e.k8sSvcs)
			}
			e.reinstallRoutes(back, ran)
			// The restored runner holds no virtual address yet, and no BGP
			// reconcile follows this return: the speakers stop announcing
			// what the stopped one held (the origin check, once e.mu is
			// released).
			e.requestOriginCheck()
			e.replayTailscale(back)    // running tailnet nodes are runtime state too
			e.replayWireguard(back)    // and wireguard nodes
			e.replayLinuxCP(back, ran) // the restored runner ran `old` (its copy, ran), not the candidate
			e.replayHostStack(back)
			if np := e.netpolLocked(); np != nil {
				np.Invalidate() // restored runner is fresh too
			}
			return fmt.Errorf("port restart failed (previous config restored): %w", err)
		}
		cur.KeepLinkNotes(leases) // no runner took them, and the sampler drains this one
		// The stopped runner stays the current one, and a bell it rang while
		// this restart held the lock is still to be read: nothing follows its
		// links from here until a runner is attached again.
		e.operDetachLocked()
		slog.Error("port restart failed and the previous config could not be restored: "+
			"the dataplane is down, restart "+DaemonName, "restart", err, "restore", err2)
		return fmt.Errorf("port restart failed AND restore failed, dataplane down: %w", err)
	}
	e.run.Store(next)
	e.vrrpAttachLocked(next) // before the routes: the mirrors follow this runner now
	e.dhcpAttachLocked(next)
	e.bfdAttachLocked(next, want)
	e.operAttachLocked(next)
	e.replayEphemeralPorts(next) // hot-plugged ports first: routes may point at them
	if len(e.k8sSvcs) > 0 {
		next.SetLBServices(e.k8sSvcs) // K8s service overlay is runtime state, replay it
	}
	e.reinstallRoutes(next, want)
	// Running tailnet nodes are runtime state too: re-register their devices
	// on the fresh runner's splitters/sources and re-push learned addresses
	// and tunnel routes (the nodes themselves keep running untouched).
	e.replayTailscale(next)
	e.replayWireguard(next)
	e.replayLinuxCP(next, want) // punt sink + netlink MPLS mirror
	e.replayHostStack(next)     // local delivery: native BGP, PCP, the demo listeners
	// NetworkPolicy sets + programs are runtime state too: the fresh workers
	// know nothing, so the reconciler must forget its pushed view and re-push
	// (lock-free flag + kick; the reconcile itself runs after this commit).
	if np := e.netpolLocked(); np != nil {
		np.Invalidate()
	}
	return nil
}

// replayHostStack re-attaches a running userspace host stack to a fresh
// runner. The stack itself survives a port restart (its sessions, listeners
// and egress pump keep running; egress already reads e.run per packet), but
// the attachment lives in each worker's Dataplane, and a new runner's workers
// start with none. Without this every port-restart commit left the stack
// detached: frames for router addresses counted as drop local-delivery, and a
// native BGP session went to hold-timer expiry and never came back until the
// daemon was restarted.
func (e *Engine) replayHostStack(r *runner.Runner) {
	if e.host != nil {
		r.SetLocalStack(e.host)
	}
}

// reinstallRoutes programs a fresh runner's FIB: align the RIB with the
// given effective config (deltas discarded — the workers are empty), then
// install the full current selection (statics AND surviving ephemeral
// routes).
func (e *Engine) reinstallRoutes(run *runner.Runner, eff *config.Config) {
	_ = e.syncRoutesFromConfig(eff)
	run.ApplyRoutes(e.rib.ReinstallOps())
	e.requestOriginCheck() // a fresh runner, the same RIB: re-checked all the same
	// re-push API-driven LB backends to the fresh runner (its program() set only
	// the config seeds); e.run already points at `run`, so the recompute targets it.
	if len(e.lbAgents) > 0 {
		e.lbRecomputeLocked()
	}
	// Re-push forwarding runtime state: program() gave the fresh runner the
	// config's own view, which knows nothing about an operator drain or a
	// member that is currently down.
	_ = e.fwdPushLocked()
}

// applyAll executes the change-set live via the sequencer, reverting what
// was applied on mid-set failure.
func (e *Engine) applyAll(changes []config.Change, cfg, old *config.Config) error {
	e.applying, e.irbHold = true, true
	defer func() { e.applying, e.irbHold = false, false }()
	// A bond that comes up while the commit is applied waits with its
	// announcement until the commit stands or has been undone.
	var bonds []string
	release := func() {}
	if run := e.run.Load(); run != nil {
		run.HoldBondAnnounce()
		held := true
		release = func() {
			if held {
				held = false
				bonds = run.ReleaseBondAnnounce()
			}
		}
	}
	defer release()
	// The routes follow the connected subnets once the commit's ports,
	// tables and subinterfaces exist, before any other step
	// (syncMirrorsLocked). The diff orders the adds of those three kinds
	// first (config.Diff: adds by rank, then deletes), which is what makes
	// "the first step that is not one of them" the right moment.
	//
	// Known limit: an interface that a later step makes present or takes
	// away (an irb unit a bridge domain starts or stops naming) changes only
	// at the final sync in commitLocked. A subnet the commit moves onto such
	// a unit has no interface between the two syncs, and routes through it
	// resolve over a covering route (the default gateway) for those steps;
	// routes through a unit the commit unbinds keep its detached gateway
	// until then. The end state is right.
	// Holding the subnet on the interface it leaves was tried, and each
	// version broke a neighboring case (dynamic addresses, tables, removed
	// sources): the fix is a handover that switches each route from its old
	// path to its new one, a change of its own.
	synced := false
	for i := 0; i < len(changes); {
		c := changes[i]
		if !synced && !createsInterface(c) {
			e.syncMirrorsLocked(cfg)
			synced = true
		}
		if c.Kind == config.KindRoute {
			// The diff sorts by kind, so a commit's route changes arrive as
			// runs. A run is applied as one batch.
			j := i + 1
			for j < len(changes) && changes[j].Kind == config.KindRoute {
				j++
			}
			if err := e.applyRouteChanges(changes[i:j], cfg, old); err != nil {
				e.revert(changes[:j], cfg, old)
				return fmt.Errorf("apply %w", err)
			}
			i = j
			continue
		}
		if err := e.applyOne(c, cfg, old); err != nil {
			e.revert(changes[:i], cfg, old)
			return fmt.Errorf("apply %s: %w", c.Path, err)
		}
		i++
	}
	if !synced {
		e.syncMirrorsLocked(cfg)
	}
	settleVRRPAddrs(e.run.Load(), changes, cfg, old)
	// Every step stood, so the addresses this commit added are the router's
	// from here on: tell the link. Not sooner, or a commit that is undone
	// would have moved the hosts to an address the router does not keep.
	// A bond the commit brought up has announced all it has by then. What a
	// link that is down does not carry now is owed to it (announce_owed.go).
	release()
	var anns []announcement
	for _, a := range announcements(changes, cfg, old) {
		if !slices.Contains(bonds, a.lif.Device) {
			anns = append(anns, a)
		}
	}
	e.announce(anns, cfg, false)
	// A static neighbor belongs to the interface that holds its subnet, and a
	// gateway bound, unbound or removed above moved that without a neighbor
	// change in the commit.
	if run := e.run.Load(); run != nil {
		run.SyncStaticNeighbors(cfg)
		// Whether each lease is used depends on the addresses and tables the
		// commit left (runner/dhcp.go): an address added, removed or moved to
		// another table can bring a lease into use or take it out.
		run.SetDHCP(cfg)
		e.dhcpSyncLocked(cfg)
	}
	return nil
}

// settleVRRPAddrs ends a commit (or its undoing) for every logical interface
// whose addresses it changed and that has virtual routers before or after:
// the address steps and the VRRP step both write the addresses and connected
// routes of such an interface, and an address that changes hands between the
// two comes out wrong in either order (Dataplane.VRRPSettle). to is the
// configuration arrived at, from the one left.
func settleVRRPAddrs(run *runner.Runner, changes []config.Change, to, from *config.Config) {
	if run == nil {
		return
	}
	seen := map[config.LogicalIf]bool{}
	for _, c := range changes {
		if c.Kind != config.KindAddress || c.If == nil {
			continue
		}
		lif := config.LogicalIf{Device: c.If.Device, VLAN: c.If.VID}
		if seen[lif] {
			continue
		}
		seen[lif] = true
		if len(vrrpAt(to, lif.Device, lif.VLAN)) == 0 && len(vrrpAt(from, lif.Device, lif.VLAN)) == 0 {
			continue
		}
		run.SettleAddrs(lif.Device, lif.VLAN, addrsOf(to, lif.Device, lif.VLAN))
	}
}

// applyRouteChanges applies a run of static-route changes: one RIB batch and
// one FIB push. Every kind of configured route goes that way: next-hop routes,
// discards, next-table leaks and routes into a tunnel interface.
//
// It was one of each PER ROUTE, and a RIB edit costs the whole RIB (settle
// recomputes every table), so a commit of N routes cost N squared: 4,000
// routes took 19 s and 16,000 took five and a half minutes, with the engine
// lock held throughout.
//
// What each route becomes is read from the new config, never from the change:
// the change carries a verb and one next hop, and the three things that go
// wrong when it is trusted are a multipath route collapsed to one path, a
// tunnel route entered into the RIB as a static with no next hop, and a route
// that turns from a next hop into a discard entered as a next-hop route with
// no next hop (unresolved, so the prefix falls through to a covering route).
func (e *Engine) applyRouteChanges(batch []config.Change, cfg, old *config.Config) error {
	run := e.run.Load()
	edits := make([]rib.Change, 0, len(batch))
	for _, c := range batch {
		table, pfx := c.Route.Table, c.Route.Prefix
		rt, have := routeIn(cfg, table, pfx)
		switch {
		case have:
			if en, ok := staticEntry(table, pfx, rt, e.bfdUsable); ok {
				edits = append(edits, rib.Change{Entry: en})
			} else { // bfd, and no next-hop usable yet: not in the RIB
				edits = append(edits, rib.Change{Delete: true,
					Entry: rib.Entry{Table: table, Prefix: pfx, Source: rib.SourceStatic}})
			}
		case !have && c.Verb != config.Delete:
			// Not reachable from a diff of two configs; kept so a next-hop
			// change applied by hand still means what it says. A RouteChange
			// cannot express a discard: one applied by hand without the
			// config behind it is refused by the RIB (no next hop).
			edits = append(edits, rib.Change{Entry: rib.Entry{Table: table, Prefix: pfx,
				Source: rib.SourceStatic, NextHop: c.Route.NextHop}})
		default: // deleted: the RIB lets go of it
			edits = append(edits, rib.Change{Delete: true,
				Entry: rib.Entry{Table: table, Prefix: pfx, Source: rib.SourceStatic}})
		}
	}
	ops, errs := e.rib.Apply(edits)
	run.ApplyRoutes(ops)
	if e.staticEdits == nil {
		e.staticEdits = map[routeKey]config.Route{}
	}
	for _, c := range batch {
		rt, _ := routeIn(cfg, c.Route.Table, c.Route.Prefix)
		e.staticEdits[routeKey{c.Route.Table, c.Route.Prefix}] = rt
	}
	for i, err := range errs {
		if err != nil {
			return fmt.Errorf("%s: %w", batch[i].Path, err)
		}
	}
	return nil
}

func (e *Engine) applyOne(c config.Change, cfg, old *config.Config) error {
	run := e.run.Load()
	switch c.Kind {
	case config.KindTable:
		if c.Verb == config.Add {
			run.CreateTable(c.Table)
		} // delete: instance stays, name keeps its FibID (design §11)
	case config.KindVLAN:
		if c.Verb == config.Delete {
			run.RemoveVLAN(old, c.If.Device, c.If.VID)
			// A virtual router on an irb that waited for this port to
			// leave its bridge domain starts now.
			if cfg.HasVRRP() {
				run.SetVRRP(cfg)
				e.vrrpSyncLocked(cfg)
			}
		} else {
			if err := run.AddVLAN(cfg, c.If.Device, c.If.VID); err != nil {
				return err
			}
			// The ACL program is keyed by logical ifID and holds the
			// track-everything set; a subinterface that did not exist when it
			// was compiled would forward untracked until the next ACL edit.
			if cfg.System.Flows.Tracking() {
				if err := run.SetACL(cfg); err != nil {
					return err
				}
			}
		}
	case config.KindBinding:
		run.Rebind(c.If.Device, c.If.VID, c.If.Table, addrsOf(old, c.If.Device, c.If.VID))
	case config.KindBridge:
		run.SetBridge(c.If.Device, c.If.VID, c.If.Bridge)
		// A virtual router on an IRB follows the ports of its domain.
		if cfg.HasVRRP() {
			run.SetVRRP(cfg)
		}
	case config.KindIRB:
		// The runner restarts the virtual routers on the gateway; which
		// addresses that moves is read here, as for a VRRP change.
		run.SetBridgeIRB(cfg, c.IRB.Bridge)
		e.vrrpSyncLocked(cfg)
		e.dhcpSyncLocked(cfg) // a move gave the lease back
	case config.KindVXLAN:
		run.SetBridgeVXLAN(cfg, c.VXLAN.Bridge)
	case config.KindTunnel:
		// A tunnel created or recreated here has a new interface id. The
		// routes into it are RIB routes the RIB sees no change in, and the
		// ones written in this same commit were applied before the tunnel
		// existed (routes rank before tunnels), so they are applied now.
		made := run.SetGRE(cfg)
		run.ApplyRoutes(e.rib.InstalledVia(made))
		if len(made) > 0 {
			return e.rebindInterfacePrograms(run, cfg)
		}
	case config.KindBond:
		return run.SetBond(cfg)
	case config.KindVRRP:
		// Declarative, like a bond: the runner keeps the virtual routers the
		// commit left alone and replaces the rest. Which addresses that moves
		// is read straight away, not when the bell's reader gets the lock.
		run.SetVRRP(cfg)
		e.vrrpSyncLocked(cfg)
	case config.KindDHCP:
		// Declarative too: a client the commit left alone keeps its lease, and
		// one that goes is taken off its interface (rank 16: before the
		// deletes of its address or VLAN) but keeps its lease: a later step
		// may fail, and the configuration put back then wants it. The
		// SetDHCP that ends applyAll gives the lease back. Its address and
		// route are out of the RIB at once.
		run.StageDHCP(cfg)
		e.dhcpSyncLocked(cfg)
	case config.KindBFD:
		// Nothing here: commitLocked syncs the sessions at its end, as any
		// change to a client or to the connected networks needs.
	case config.KindAddress:
		if c.Verb == config.Delete {
			run.RemoveAddress(c.If.Device, c.If.VID, *c.If.Prefix, addrsOf(cfg, c.If.Device, c.If.VID))
		} else {
			run.AddAddress(c.If.Device, c.If.VID, *c.If.Prefix)
		}
	case config.KindMTU:
		return run.SetMTU(c.If.Device, c.If.VID, c.If.MTU)
	case config.KindTCPMSS:
		return run.SetTCPMSS(c.If.Device, c.If.VID, c.If.TCPMSS)
	case config.KindLinkFollow:
		// Nothing of its own: the sync of the connected routes in applyAll
		// reads the setting with the links (operLinksLocked).
	case config.KindNeighbor:
		if c.Verb == config.Delete {
			run.DeleteNeighbor(old, c.Neigh.IP)
		} else {
			return run.SetNeighbor(cfg, c.Neigh.IP, c.Neigh.MAC)
		}
	case config.KindRoute:
		// applyAll hands routes to applyRouteChanges in runs; a lone one is a
		// run of one.
		return e.applyRouteChanges([]config.Change{c}, cfg, old)
	case config.KindNAT:
		// Live, all of it: re-push the whole NAT program to the workers, with
		// its session store, and put nat44 on the input arc with the first
		// rule or take it off with the last.
		run.SetNAT(cfg)
	case config.KindACL:
		// Live, all of it: re-push the whole ACL program, put the filter
		// nodes on their arcs or take them off (the first and the last filter
		// of a direction), and build the flow table for the first term that
		// matches on flow state or take it away with the last. SetACL can
		// refuse — an application name the classifier does not know — and
		// the refusal happens before any worker is touched, so the revert
		// path has nothing to undo here.
		if err := run.SetACL(cfg); err != nil {
			return err
		}
	case config.KindLB:
		// Live, all of it: the runner rebuilds the VIP program, the workers
		// swap to it, and the balancer nodes of a family go on the input arc
		// with its first VIP and come off with its last.
		run.SetLB(cfg)
	case config.KindSessionLimits:
		// Live, always: the runner keeps the limits and hands them to the
		// session tables that exist. It is its own change, so it reaches a
		// table whether or not the load balancer program or any policy
		// changed in the same commit.
		run.SetSessionLimits(cfg)
	case config.KindWorkerIdle:
		run.SetWorkerIdle(cfg) // live, always
	case config.KindBGP:
		// BGP is reconciled centrally in commitLocked (reconcileBGPLocked), which
		// runs even on the port-restart path; nothing to do per-change here.
	case config.KindBMP:
		// The BMP receiver is reconciled centrally in commitLocked
		// (reconcileBMPLocked), like BGP; nothing to do per-change here.
	case config.KindWeb, config.KindMetrics:
		// The status and metrics listeners are reconciled centrally in
		// commitLocked (reconcileListenersLocked), like BMP.
	case config.KindSystem:
		// The hostname is in every NAT log record's header. SetNAT rebuilds the
		// logging pipeline only when the plan or the name differs from the one
		// running, and is the live NAT path, so sessions are untouched.
		if _, ok := cfg.LogPlanOf(); ok {
			run.SetNAT(cfg)
		}
	case config.KindWireguard:
		// Wireguard soft state (peers, wg tunnel routes) is reconciled centrally
		// in commitLocked, like BGP; nothing to do per-change here.
	case config.KindFlows:
		// Resizing a table that is in use, attaching or detaching export,
		// and anything about classification restart the ports (diffFlows),
		// and the restart has done the work by the time applyOne runs. The
		// rest — flow tracking on and off, timeouts, collectors, active
		// timeout, the interface list — the runner takes live.
		if !c.PortRestart {
			return run.SetFlows(cfg)
		}
	case config.KindDPDK:
		// EAL settings are read by runner.Start when the first dpdk port
		// opens: always PortRestart, and refused in validateLocked when the
		// process has already started its EAL.
	case config.KindGeo:
		// Live: recompile the geo table and swap it into every worker. A build
		// failure (a database path that no longer opens) refuses the commit
		// before any worker is touched, so the revert path has nothing to undo.
		if err := run.SetGeo(cfg); err != nil {
			return err
		}
	case config.KindMPLS:
		// One declarative reconcile covers interface enablement, static label
		// routes, and labelled IP routes (runner mpls.go).
		run.SetMPLS(cfg)
	case config.KindForwarding:
		// Live: rebuild the forwarding groups, members and policies and swap
		// them in. Member ids are stable across this (runner forwarding.go), so
		// a weight or membership edit moves no established flow. The first
		// policy puts the classify node on its arc and brings the flow table
		// up if nothing else had, and the last takes both away, in the same
		// push.
		if err := run.SetForwarding(cfg); err != nil {
			return err
		}
		// The member bindings may have changed, so the target-to-bit map may
		// have too. Hand it to the speakers and have them re-push, or a member
		// whose bit just moved stays ineligible until the next route change.
		e.syncEligTargetsLocked()
	default:
		return fmt.Errorf("unhandled change kind %s", c.Kind)
	}
	return nil
}

// maxDegradedNotes caps the ring: enough to see a bad commit's whole fallout,
// small enough that a pathological loop cannot grow without bound.
const maxDegradedNotes = 32

// markDegraded records a management-plane action that could not be completed,
// logs it, and publishes it. docs/DESIGN-MGMT.md 6 promises "atomic
// validation; best-effort apply atomicity; never a wedged engine" — the price
// of best-effort is that failures must be visible rather than swallowed.
func (e *Engine) markDegraded(detail string) {
	n := api.DegradedNote{Time: time.Now().Format(time.RFC3339), Detail: detail}
	e.degMu.Lock()
	e.degraded = append(e.degraded, n)
	if len(e.degraded) > maxDegradedNotes {
		e.degraded = e.degraded[len(e.degraded)-maxDegradedNotes:]
	}
	e.degMu.Unlock()
	e.events.publish(api.EventDegraded, n)
}

// BootProblem records something that did not come up when the daemon
// started. A commit reports what failed after it went live in its result and
// in the degraded list. A boot has no result to carry it, and what failed
// went to the log only: `status` showed a healthy router whose tunnel was
// down, and the same failure caused by a commit showed a degraded one.
func (e *Engine) BootProblem(detail string) {
	e.markDegraded("boot: " + detail)
}

// tunnelStartProblem is how a tunnel node that did not start is reported, by
// the commit that asked for it and by the boot that found it configured.
func tunnelStartProblem(kind string, err error) string {
	return fmt.Sprintf("a %s node did not start; its tunnel is down and will be retried "+
		"on the next commit: %v", kind, err)
}

// Degraded returns the recorded management-plane failures, newest last, and
// after them the unsaved condition while it holds: it is the one line that
// says what the next restart will do.
func (e *Engine) Degraded() []api.DegradedNote {
	e.degMu.Lock()
	defer e.degMu.Unlock()
	out := append([]api.DegradedNote(nil), e.degraded...)
	if e.unsaved != nil {
		out = append(out, *e.unsaved)
	}
	return out
}

// revertFailed reports an inverse that did not apply. The commit is already
// failing; what matters now is that the operator learns the box did not make
// it all the way back to the pre-commit state.
func (e *Engine) revertFailed(c config.Change, err error) {
	slog.Error("commit revert failed", "change", c.Path, "kind", c.Kind, "err", err)
	e.markDegraded(fmt.Sprintf("revert %s (%s): %v", c.Path, c.Kind, err))
}

// revert undoes applied changes in reverse order using the old config as
// the source of truth (best-effort: docs/DESIGN-MGMT.md §6 contract).
func (e *Engine) revert(applied []config.Change, cfg, old *config.Config) {
	if e.applying {
		// An irb unit the candidate attaches otherwise than old may have
		// learned through the candidate's members while the steps ran, and
		// undoing them moves the members again: it is stamped once they
		// are back, even if it ends as it began.
		e.irbOweChanged(cfg, old)
	}
	run := e.run.Load()
	var remade []string // GRE tunnels the revert created or recreated
	vrrpMoved := false  // a step that was applied gave the runner the candidate's virtual routers
	synced := false     // routes are off the candidate's interfaces (syncMirrorsLocked)
	for i := len(applied) - 1; i >= 0; i-- {
		c := applied[i]
		// Before the first interface the candidate created goes: routes the
		// sync in applyAll moved onto it go back first, as they left the
		// interfaces the candidate removed (which are back by now: the undo
		// runs in reverse, deletes first). Defensive in part: a failure after
		// the sync is also put right by the resync below; this one keeps
		// routes off a subinterface while RemoveVLAN frees its adjacencies.
		if !synced && createsInterface(c) {
			e.syncMirrorsLocked(old)
			synced = true
		}
		switch c.Kind {
		case config.KindVLAN:
			if c.Verb == config.Delete {
				if err := run.AddVLAN(old, c.If.Device, c.If.VID); err != nil {
					slog.Warn("undo: re-adding the unit failed", "interface", c.If.Device, "vlan", c.If.VID.String(), "err", err)
				}
			} else {
				run.RemoveVLAN(cfg, c.If.Device, c.If.VID)
			}
		case config.KindBinding:
			run.Rebind(c.If.Device, c.If.VID, tableAt(old, c.If.Device, c.If.VID),
				addrsOf(old, c.If.Device, c.If.VID))
		case config.KindBridge:
			run.SetBridge(c.If.Device, c.If.VID, bridgeAt(old, c.If.Device, c.If.VID))
			vrrpMoved = true // applyOne follows it with SetVRRP(cfg)
		case config.KindIRB:
			run.SetBridgeIRB(old, c.IRB.Bridge) // re-push the old BVI binding
			e.dhcpSyncLocked(old)
			vrrpMoved = true
		case config.KindAddress:
			if c.Verb == config.Delete {
				run.AddAddress(c.If.Device, c.If.VID, *c.If.Prefix)
			} else {
				run.RemoveAddress(c.If.Device, c.If.VID, *c.If.Prefix, addrsOf(old, c.If.Device, c.If.VID))
			}
		case config.KindRoute:
			// handled declaratively below: resync the whole route world
		case config.KindMPLS:
			// handled declaratively below too: SetMPLS(old) resyncs interface
			// enablement and the whole label world in one call
		case config.KindNeighbor:
			if mac, ok := old.Routing.Neighbors[c.Neigh.IP]; ok {
				_ = run.SetNeighbor(old, c.Neigh.IP, mac)
			} else {
				run.DeleteNeighbor(old, c.Neigh.IP)
			}
		case config.KindTable:
			// No inverse by design: a created FIB instance keeps its FibID even
			// when the name goes away (docs/DESIGN-MGMT.md §11), which is also
			// why applyOne's delete is a no-op. Destroying it here would break
			// that identity for anything still holding the id.
		case config.KindMTU:
			_ = run.SetMTU(c.If.Device, c.If.VID, mtuAt(old, c.If.Device, c.If.VID)) // shrinking back never touches the netdev
		case config.KindTCPMSS:
			_ = run.SetTCPMSS(c.If.Device, c.If.VID, tcpMSSAt(old, c.If.Device, c.If.VID))
		case config.KindLinkFollow:
			// The resync of the routes below reads old's setting with the links.
		case config.KindVXLAN:
			run.SetBridgeVXLAN(old, c.VXLAN.Bridge) // declarative, like the apply
		case config.KindTunnel:
			// declarative reconcile against the old config
			remade = append(remade, run.SetGRE(old)...)
		case config.KindNAT:
			run.SetNAT(old) // re-push the old NAT program, and its node
		case config.KindACL:
			// The old program compiled before, so re-resolving it should not
			// fail short of the classifier itself vanishing mid-commit. If it
			// does, the revert has no better recourse than keeping the current
			// program — but the operator has to be told the box is not back
			// where it started.
			if err := run.SetACL(old); err != nil {
				e.revertFailed(c, err)
			}
		case config.KindLB:
			run.SetLB(old) // re-push the old LB program, and its nodes
		case config.KindSessionLimits:
			run.SetSessionLimits(old) // the old limits; sessions admitted meanwhile stay
		case config.KindWorkerIdle:
			run.SetWorkerIdle(old)
		case config.KindGeo:
			if err := run.SetGeo(old); err != nil { // re-push the old geo table
				e.revertFailed(c, err)
			}
		case config.KindForwarding:
			// The old program resolved before, so re-resolving it should not
			// meaningfully fail; a revert has no better recourse anyway. Report
			// it if it does.
			if err := run.SetForwarding(old); err != nil {
				e.revertFailed(c, err)
			}
		case config.KindBond:
			if err := run.SetBond(old); err != nil { // re-push the old member set (declarative)
				e.revertFailed(c, err)
			}
		case config.KindVRRP:
			vrrpMoved = true // put back below, once the interfaces are
		case config.KindDHCP:
			// A client the commit took away goes on with the lease it had
			// (StageDHCP parked it); one it added goes. Nothing is given
			// back before the SetDHCP below, when the interfaces are all
			// as old has them. The routes resync below.
			run.StageDHCP(old)
			e.dhcpSyncLocked(old)
		case config.KindFlows:
			if !c.PortRestart {
				if err := run.SetFlows(old); err != nil { // re-push the old export plan
					e.revertFailed(c, err)
				}
			}
		case config.KindSystem:
			if _, ok := old.LogPlanOf(); ok {
				run.SetNAT(old)
			}
		case config.KindBGP, config.KindBMP, config.KindWeb, config.KindMetrics,
			config.KindWireguard, config.KindDPDK, config.KindBFD:
			// No inverse: applyOne is a no-op for these. BGP, BMP, the
			// listeners and wireguard are reconciled centrally in commitLocked
			// (after applyAll, so they are never mid-set).
		default:
			// applyOne rejects an unhandled kind; revert used to skip one in
			// silence, which is how MTU, VXLAN and tunnel changes ended up with
			// no undo at all. Say so loudly instead — a change we cannot undo is
			// exactly the state the operator must be told about.
			e.revertFailed(c, fmt.Errorf("no inverse defined for change kind %s", c.Kind))
		}
	}
	if vrrpMoved {
		// A virtual router the commit took away comes back as a new one. One
		// that runs the protocol starts as Backup; one that follows another
		// is Active at once if that one is. And the speakers were given what
		// the rejected configuration originates. A bridge or IRB step gave
		// the runner the candidate's virtual routers as well as a VRRP step
		// does, and a commit that failed before its VRRP step has none in
		// what was applied: undoing only that kind left them as the rejected
		// configuration has them.
		run.SetVRRP(old)
		e.vrrpResyncLocked(old)
	}
	settleVRRPAddrs(run, applied, old, cfg)
	run.SetDHCP(old) // as at the end of applyAll: the leases against old's addresses
	run.DHCPReassert()
	e.dhcpSyncLocked(old)
	// The twins, which the commit's steps left alone (dhcp.go): as old has them.
	e.lcpLeasesLocked(e.lcp, old)
	// routes + mirrors revert declaratively: resync the RIB to the old
	// config and apply the delta (self-inverting, no per-op bookkeeping).
	// Every step is undone by now: the irb units take what they are owed.
	e.irbHold = false
	ops := e.syncRoutesFromConfig(old)
	// The routes into a tunnel the revert remade go onto its new interface.
	// The RIB has no delta for the ones the failed config left alone, and
	// asking again for one the delta already holds installs it twice, which
	// is one install.
	ops = append(ops, e.rib.InstalledVia(remade)...)
	// And the slots the candidate's addresses took: an interface it created
	// or bound programmed its connected and local routes over routes the
	// RIB never stopped selecting (the sync had not run yet, or the unit was
	// not present when it did), and undoing it left those slots empty. The
	// RIB's winners there go back. The candidate's whole address list, not
	// what the dataplane has: the interfaces it created are gone by now.
	// Defensive for a failure before applyAll's sync; after it, the resync
	// above already has these in its delta.
	ops = append(ops, e.rib.InstalledAt(addressPrefixes(cfg))...)
	run.ApplyRoutes(ops)
	e.requestOriginCheck() // what the speakers originate, as the undo left the RIB
	// And the BFD sessions: a DHCP step may have handed the runner the
	// rejected configuration's (dhcpSyncLocked).
	e.bfdSyncLocked(old)
	run.SetMPLS(old) // MPLS state reverts declaratively too
	run.SyncStaticNeighbors(old)
	if len(remade) > 0 {
		// The filter, NAT role and group membership on a remade tunnel follow
		// its new interface id (MPLS just did).
		if err := e.rebindInterfacePrograms(run, old); err != nil {
			e.revertFailed(config.Change{Kind: config.KindTunnel, Path: "gre"}, err)
		}
	}
}

// rebindInterfacePrograms pushes again the programs that hold an interface by
// its id, after a commit gave a configured interface a new one. A GRE tunnel
// that SetGRE created or rebuilt is that case: the config still says
// `ingress-acl guard; nat inside;` on it, so the diff has no ACL or NAT change
// to apply, and the programs the workers hold still name the id of the tunnel
// that was removed. Without this the rebuilt tunnel forwards with no filter
// and its traffic leaves untranslated. Each push is the ordinary live one a
// change of that kind makes; sessions and flows are not touched.
func (e *Engine) rebindInterfacePrograms(run *runner.Runner, cfg *config.Config) error {
	run.SetNAT(cfg)
	if err := run.SetACL(cfg); err != nil {
		return err
	}
	run.SetMPLS(cfg)
	if err := run.SetForwarding(cfg); err != nil {
		return err
	}
	e.syncEligTargetsLocked()
	return nil
}

// announcement is the addresses of one interface a commit gives the link
// news of.
type announcement struct {
	lif   config.LogicalIf
	addrs []netip.Prefix
}

// announcements lists what a commit that stood tells the links: each address
// that is the router's own on an interface now and was not before, once. That
// is an address the commit added, every address of a unit it created or of a
// port it opened, and an
// address a virtual router held and the interface keeps as its own (the
// hosts have it at the virtual MAC). Ordered as the commit and then the
// configuration have them.
func announcements(changes []config.Change, cfg, old *config.Config) []announcement {
	var out []announcement
	seen := map[config.LogicalIf]map[netip.Addr]bool{}
	add := func(lif config.LogicalIf, addrs ...netip.Prefix) {
		var fresh []netip.Prefix
		for _, a := range addrs {
			if seen[lif] == nil {
				seen[lif] = map[netip.Addr]bool{}
			}
			if !seen[lif][a.Addr()] {
				seen[lif][a.Addr()] = true
				fresh = append(fresh, a)
			}
		}
		if len(fresh) > 0 {
			out = append(out, announcement{lif, fresh})
		}
	}
	vrrp := false
	for _, c := range changes {
		switch {
		case c.Kind == config.KindVRRP:
			vrrp = true
		case c.If == nil || c.Verb == config.Delete:
		case c.Kind == config.KindPort:
			// A new port, or one opened again with other attributes: the
			// diff has no address or VLAN change for it, whatever the commit
			// did to those. All it has is announced; its MAC may be new too.
			ifc := cfg.Interfaces[c.If.Device]
			if ifc == nil {
				break
			}
			vids := []wire.VLAN{0}
			for vid := range ifc.VLANs {
				if vid != 0 {
					vids = append(vids, vid)
				}
			}
			slices.SortFunc(vids, wire.VLAN.Compare)
			for _, vid := range vids {
				add(config.LogicalIf{Device: c.If.Device, VLAN: vid}, addrsOf(cfg, c.If.Device, vid)...)
			}
		case c.Kind == config.KindAddress && c.If.Prefix != nil:
			add(config.LogicalIf{Device: c.If.Device, VLAN: c.If.VID}, *c.If.Prefix)
		case c.Kind == config.KindVLAN && c.Verb == config.Add:
			add(config.LogicalIf{Device: c.If.Device, VLAN: c.If.VID}, addrsOf(cfg, c.If.Device, c.If.VID)...)
		}
	}
	// A link an IRB unit did not have: a member that joined its bridge
	// domain, one that is in it another way, a bond with other members. The
	// hosts behind it may have the unit's addresses at another MAC, from
	// before the unit's last change: nothing told them, they were not there.
	if irb := cfg.Interfaces[config.IRBDevice]; irb != nil && old != nil {
		units := make([]wire.VLAN, 0, len(irb.VLANs))
		for unit := range irb.VLANs {
			units = append(units, unit)
		}
		slices.SortFunc(units, wire.VLAN.Compare)
		for _, unit := range units {
			lif := config.LogicalIf{Device: config.IRBDevice, VLAN: unit}
			had := linksOf(old, lif)
			if slices.ContainsFunc(linksOf(cfg, lif), func(l linkRef) bool { return !slices.Contains(had, l) }) {
				add(lif, addrsOf(cfg, config.IRBDevice, unit)...)
			}
		}
	}
	if !vrrp {
		return out
	}
	names := make([]string, 0, len(old.Interfaces))
	for name := range old.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		vids := []wire.VLAN{0}
		for vid := range old.Interfaces[name].VLANs {
			if vid != 0 {
				vids = append(vids, vid)
			}
		}
		slices.SortFunc(vids, wire.VLAN.Compare)
		for _, vid := range vids {
			held := map[netip.Addr]bool{}
			for _, g := range vrrpAt(old, name, vid) {
				for _, a := range g.Addrs {
					held[a] = true
				}
			}
			for _, g := range vrrpAt(cfg, name, vid) {
				for _, a := range g.Addrs {
					delete(held, a)
				}
			}
			for _, a := range addrsOf(cfg, name, vid) {
				if held[a.Addr()] {
					add(config.LogicalIf{Device: name, VLAN: vid}, a)
				}
			}
		}
	}
	return out
}

// addrsOf / tableAt / bridgeAt read a logical interface's fields from a
// config snapshot (revert and rebind need pre-change values).
// addrsOf is the addresses of a logical interface in c: of the unit when the
// interface has that unit (irb.0 is a unit like irb.1, so the number alone
// does not say), of the interface itself otherwise.
func addrsOf(c *config.Config, dev string, vid wire.VLAN) []netip.Prefix {
	if ifc := c.Interfaces[dev]; ifc != nil {
		if sub := ifc.VLANs[vid]; sub != nil {
			return sub.Addrs
		}
		if vid == 0 {
			return ifc.Addrs
		}
	}
	return nil
}

func tableAt(c *config.Config, dev string, vid wire.VLAN) string {
	if ifc := c.Interfaces[dev]; ifc != nil {
		if sub := ifc.VLANs[vid]; sub != nil {
			return sub.Table
		}
		if vid == 0 {
			return ifc.Table
		}
	}
	return "main"
}

// vrrpAt is the virtual routers of a logical interface in c.
func vrrpAt(c *config.Config, dev string, vid wire.VLAN) map[uint8]*config.VRRPGroup {
	if ifc := c.Interfaces[dev]; ifc != nil && !ifc.Inactive {
		if sub := ifc.VLANs[vid]; sub != nil {
			if ifc.UnitInactive(vid) {
				return nil
			}
			return sub.VRRP
		}
		if vid == 0 {
			return ifc.VRRP
		}
	}
	return nil
}

// mtuAt reports a logical interface's EFFECTIVE MTU in c: its own when set,
// else the parent's, matching the inheritance the diff uses (diff.go
// logicalOfSub). The revert needs the pre-change effective value, and the
// change itself only carries the new one.
func mtuAt(c *config.Config, dev string, vid wire.VLAN) int {
	ifc := c.Interfaces[dev]
	if ifc == nil {
		return 0
	}
	if sub := ifc.VLANs[vid]; sub != nil { // irb.0 is a unit too
		return ifc.UnitMTU(vid)
	}
	if vid == 0 {
		return ifc.MTU
	}
	return 0
}

// tcpMSSAt is the tcp-mss a logical interface has in c; a VLAN unit does not
// inherit its parent's.
func tcpMSSAt(c *config.Config, dev string, vid wire.VLAN) int {
	ifc := c.Interfaces[dev]
	if ifc == nil {
		return 0
	}
	if sub := ifc.VLANs[vid]; sub != nil {
		return sub.TCPMSS
	}
	if vid == 0 {
		return ifc.TCPMSS
	}
	return 0
}

func bridgeAt(c *config.Config, dev string, vid wire.VLAN) string {
	if ifc := c.Interfaces[dev]; ifc != nil {
		if sub := ifc.VLANs[vid]; sub != nil {
			return sub.Bridge
		}
		if vid == 0 {
			return ifc.Bridge
		}
	}
	return ""
}

func oldRoute(c *config.Config, table string, pfx netip.Prefix) (config.Route, bool) {
	if t := c.Routing.Tables[table]; t != nil {
		r, ok := t.Routes[pfx]
		return r, ok
	}
	return config.Route{}, false
}

// atomicWrite persists via temp file + fsync + rename + directory fsync —
// a crash at any point leaves either the old or the new file, never a torn
// one (docs/DESIGN-MGMT.md §12 persistence hardening).
// atomicWrite writes data to path via a temp file and a rename. When private
// is true the file is forced to 0600 -- the temp file is created that way, so
// the bytes are never on disk under a wider mode even briefly.
func atomicWrite(path string, data []byte, private bool) error {
	// The mode the final file must have. A committed config and the rollback
	// ring records both carry secret-bearing text verbatim — an inline
	// WireGuard private-key, a memif secret — so a NEW file is created 0600
	// (root only), never 0644. An EXISTING file keeps its own mode: an operator
	// who set the config group-readable on purpose keeps that, but the write
	// must never DOWNGRADE a 0600 file to 0644, which is what creating the temp
	// at 0644 and renaming over the top used to do on every commit.
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	// Key material overrides an inherited mode. Tightening AFTER the rename
	// would leave the secret readable for the window in between, so the
	// decision has to be made here, before the temp file is created -- and it
	// is an error, not a warning, because a config that cannot be written
	// privately must not be reported as persisted.
	if private {
		mode &^= 0o077
	}

	// A random temp name in the same directory (not path+".tmp"): CreateTemp is
	// O_EXCL, so a pre-planted symlink at a predictable path cannot redirect the
	// write, and the same-directory placement keeps the rename atomic.
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // harmless once the rename has moved it away
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	// fchmod the open descriptor rather than chmod the path, so the mode change
	// cannot follow a symlink swapped in under the temp name.
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		dir.Close()
	}
	return nil
}

// removeStaleTemp deletes what atomicWrite leaves next to path when the
// process dies between creating its temp file and renaming it. Regular files
// only, and only names atomicWrite makes for this path.
func removeStaleTemp(path string) {
	if path == "" {
		return
	}
	dir, prefix := filepath.Dir(path), filepath.Base(path)+".tmp-"
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range ents {
		if !ent.Type().IsRegular() || !strings.HasPrefix(ent.Name(), prefix) {
			continue
		}
		name := filepath.Join(dir, ent.Name())
		if os.Remove(name) == nil {
			slog.Info("removed a temp file an interrupted write left behind", "path", name)
		}
	}
}

// ribVerifier is the report function behind TERAPLANE_RIB_VERIFY: every
// incremental RIB settle is run again in full and the two compared (the full
// result is the one used, so the switch costs time, never correctness). A
// mismatch is logged as an error. When the value is a file path, one line per
// checked settle is appended there as well, so a test run that starts and
// kills many daemons leaves a record it can count afterwards.
func ribVerifier(dest string) func(prefixes int, mismatch string) {
	var f *os.File
	if strings.ContainsRune(dest, '/') {
		var err error
		if f, err = os.OpenFile(dest, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
			slog.Error("rib verify: cannot open the record file; mismatches go to the log only", "path", dest, "err", err)
			f = nil
		}
	}
	slog.Warn("rib verify is on: every incremental settle is recomputed in full", "record", dest)
	pid := os.Getpid()
	return func(prefixes int, mismatch string) {
		if mismatch != "" {
			slog.Error("rib verify: the incremental settle disagreed with the full one", "prefixes", prefixes, "detail", mismatch)
		}
		if f == nil {
			return
		}
		if mismatch != "" {
			fmt.Fprintf(f, "MISMATCH pid=%d n=%d %s\n", pid, prefixes, strings.ReplaceAll(mismatch, "\n", " | "))
			return
		}
		fmt.Fprintf(f, "ok pid=%d n=%d\n", pid, prefixes)
	}
}

// createsInterface says whether c is one of the steps applyAll runs before
// routes move: an add of a port, table or subinterface. (A port change always
// restarts the ports and never reaches applyAll; tables and subinterfaces are
// only ever added or deleted.)
func createsInterface(c config.Change) bool {
	if c.Verb == config.Delete {
		return false
	}
	switch c.Kind {
	case config.KindPort, config.KindTable, config.KindVLAN:
		return true
	}
	return false
}

// syncMirrorsLocked aligns the RIB's connected and local entries with eff's,
// for the interfaces the dataplane has, and programs the delta. Caller holds
// e.mu.
func (e *Engine) syncMirrorsLocked(eff *config.Config) {
	e.run.Load().ApplyRoutes(e.syncConnectedLocked(eff))
}

// addressPrefixes is every connected and local prefix eff's interface
// addresses give, each once, whether the dataplane has the interface or not.
func addressPrefixes(eff *config.Config) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, m := range mirrorsOf(eff) {
		if !seen[m.Prefix] {
			seen[m.Prefix] = true
			out = append(out, m.Prefix)
		}
	}
	return out
}
