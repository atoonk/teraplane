package bgp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	gobgpsrv "github.com/osrg/gobgp/v3/pkg/server"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/hoststack"
)

// Manager runs an embedded GoBGP speaker whose sessions ride the host stack, and
// pushes its full best-path table to onBest (level-triggered) on every change —
// the caller syncs that into the RIB.
type Manager struct {
	s       *gobgpsrv.BgpServer
	log     *slog.Logger
	onBest  func([]Route)
	ctx     context.Context
	cancel  context.CancelFunc
	listens []netip.Prefix // listen addresses WITH their interface subnet, so a
	// session can be sourced from the router's address on the peer's own link
	// listenOwed says the speaker could not open or close one of them
	// (SetListens). Under the engine's lock, as listens is.
	listenOwed bool

	mu            sync.RWMutex          // guards neighborTable + neighborIBGP
	neighborTable map[netip.Addr]string // peer IP -> its configured routing table ("" = main)
	neighborIBGP  map[netip.Addr]bool   // peer IP -> is iBGP (peer-as == local-as)
	clusterID     netip.Addr            // the CLUSTER_LIST entry of routes we reflect; set once
	// peer IP -> the filter names attached, for `show bgp neighbor <ip>`.
	neighborImport map[netip.Addr][]string
	neighborExport map[netip.Addr][]string
	neighborRPKI   []netip.Addr // those whose import filters ask for the rpki state
	// neighbors is the configured neighbors (Start, Reconcile), and
	// peerSource the address each one in the speaker was added with. held
	// and limitOut are the configured neighbors kept out of the speaker
	// (hold.go).
	//
	// neighbors is written by Reconcile under mu and read without it by
	// the calls the engine serializes under its own lock with Reconcile
	// (SetHeld, ClearPeer): mu is for the readers that are not (the views).
	neighbors  map[netip.Addr]*config.BGPNeighbor
	peerSource map[netip.Addr]netip.Addr
	// downSince is when each one in the speaker was added, or when its last
	// session ended (Trying), and clearedFrom that of one a clear deleted, until
	// it is added again. Under mu.
	downSince     map[netip.Addr]time.Time
	clearedFrom   map[netip.Addr]tried
	held          map[netip.Addr]Hold
	limitOut      map[netip.Addr]bool
	onEstablished func(peer, src netip.Addr) // WithEstablished
	onLost        func()                     // WithLost
	// sources is the address each neighbor is to be added with, when the
	// engine has said (SetSources). Under the engine's lock.
	sources map[netip.Addr]netip.Addr
	// owed says the speaker may not hold the neighbors it should: an add
	// or a delete failed, or the held ones were planned and not enforced
	// yet (hold.go). Under the engine's lock, like every call that sets it.
	owed bool
	// notDone is what the last level could not do, by neighbor, and the
	// adds Start and Reconcile were refused since, for the views
	// (NeighborState.NotStarted). Under mu.
	notDone map[netip.Addr]error
	// addPeerTest, when set, is called with every neighbor the speaker is
	// about to be given, and its error refuses the neighbor
	// (WithTestAddPeer; tests).
	addPeerTest func(netip.Addr) error
	// delPeerTest, when set, is called with every neighbor the speaker is
	// about to delete (WithTestDeletePeer; tests).
	delPeerTest func(netip.Addr)
	upTest      func(netip.Addr) bool
	// prefixLimits is each peer's configured limit, and prefixLimitWarned how far
	// it has been reported -- latched so a peer over its limit is one log line
	// per crossing rather than one per push.
	prefixLimits      map[netip.Addr]prefixLimit
	prefixLimitWarned map[netip.Addr]limitLevel
	// multipath installs every equal-best path for a prefix rather than one
	// (`routing { bgp { multipath; } }`). Read-only after Start.
	multipath bool
	// maxPaths limits how many of them; 0 = all. Under mu.
	maxPaths int

	// Filter generations. `assigned` is the one the speaker is enforcing;
	// `retired` holds generations whose cleanup did not fully succeed, retried
	// on every later sync. polGen numbers the next one to build. Touched only
	// from Start/Reconcile (serialized by the engine commit lock), never from
	// the watch goroutine.
	polGen   uint64
	assigned *generation
	retired  []*generation
	// originated maps a redistributed prefix to the path this speaker injected for
	// it, so SetOriginated can withdraw the ones that leave the set -- and rebuild
	// the exact path to withdraw when the uuid is no longer good enough. Same
	// serialization as above.
	originated map[netip.Prefix]originatedPath

	// pushes coalesces best-path pushes (coalesce.go). The watch goroutine
	// signals it; it owns the calls to pushBest, one at a time.
	pushes *coalescer

	// peerUp is whether each peer's session was last reported ESTABLISHED,
	// so the watch can tell a lost session from a new peer (onWatchEvent).
	// peerGone holds removed peers whose old events may still be queued on
	// the watch (forgetPeer); they are ignored until the peer is added again
	// and its own first IDLE arrives.
	peerMu   sync.Mutex
	peerUp   map[string]bool
	peerGone map[string]peerTomb

	// policyHealth is what the installed filters are actually doing (guarded by
	// mu, like the neighbor maps). Written on every policy sync, read by the
	// engine for `show bgp` and the metrics.
	policyHealth PolicyHealth
	// policyUnfiltered latches the one unsafe state: the deny-all fallback
	// itself failed, so routes are flowing unfiltered. Latched rather than
	// recomputed because it must not be forgotten by a later partial success.
	policyUnfiltered bool

	// eligBits maps a forwarding-eligibility target address to its bit. Replaced
	// whole by SetEligTargets on a config change and read on the push path, so
	// an atomic pointer rather than a lock: the map is never edited in place.
	eligBits atomic.Pointer[map[netip.Addr]uint32]
}

// SetEligTargets installs the target-to-bit map used to compute Route.EligMask.
// The forwarding config owns which addresses are targets and which bit each
// gets; the speaker owns the paths. A nil or empty map turns the computation off,
// and every Route then carries EligMask 0.
func (m *Manager) SetEligTargets(bits map[netip.Addr]uint32) {
	if len(bits) == 0 {
		m.eligBits.Store(nil)
		return
	}
	cp := make(map[netip.Addr]uint32, len(bits))
	for k, v := range bits {
		cp[k] = v
	}
	m.eligBits.Store(&cp)
}

// Resync asks for a fresh push. Used when something OTHER than a route change
// invalidates what was pushed last — a new eligibility target map, whose bits
// the previous table knows nothing about.
func (m *Manager) Resync() {
	if m.pushes != nil {
		m.pushes.signal()
	}
}

// eligBitsFor returns the targets one accepted path satisfies: its NEXT_HOP (the
// inferred binding, which covers directly-connected eBGP and route servers
// alike) and the peer that sent it (the explicit bgp-neighbor binding, for when
// the two genuinely differ).
func (m *Manager) eligBitsFor(nh netip.Addr, from netip.Addr) uint32 {
	bits := m.eligBits.Load()
	if bits == nil {
		return 0
	}
	return (*bits)[nh] | (*bits)[from]
}

const (
	// PolicyEnforced: the running policy is the one the last commit asked for.
	PolicyEnforced PolicyState = "enforced"
	// PolicyDenyAll: the filters could not be installed and the direction is
	// denying everything rather than running open. Safe, and very much broken.
	PolicyDenyAll PolicyState = "deny-all"
	// PolicyStale: the new filters could not be built or assigned, so the
	// speaker is still enforcing the previously committed ones. Safe -- a
	// complete filter is running -- but it is not the one the config asks for.
	PolicyStale PolicyState = "stale-previous-generation"
	// PolicyUnfiltered: the deny-all fallback ALSO failed. Routes are flowing
	// unfiltered. This is the one state that is not safe, and it exists so the
	// router can say so instead of pretending.
	PolicyUnfiltered PolicyState = "UNFILTERED"
	// PolicyWasUnfiltered: filters are enforcing again, but this speaker ran
	// UNFILTERED at some point in its life. Reported until the speaker is
	// rebuilt, because "we leaked for a while and then recovered" is not the
	// same fact as "everything is fine", and only one of them is worth an
	// operator's attention after the fact.
	PolicyWasUnfiltered PolicyState = "recovered-from-unfiltered"
)

// prefixLimit is a neighbor's configured ceiling on prefixes received.
type prefixLimit struct {
	max       uint32
	threshold uint8
	warnOnly  bool
}

// limitLevel is how far a peer's prefix count has been reported.
type limitLevel int

const (
	limitNormal limitLevel = iota // under everything
	limitNear                     // past the warning threshold
	limitOver                     // past the limit itself
)

// prefixLimitsOf builds the peer-IP -> limit map.
func prefixLimitsOf(neighbors map[netip.Addr]*config.BGPNeighbor) map[netip.Addr]prefixLimit {
	out := make(map[netip.Addr]prefixLimit, len(neighbors))
	for ip, n := range neighbors {
		if n.MaxPrefix > 0 {
			out[ip] = prefixLimit{max: n.MaxPrefix, threshold: n.MaxPrefixThreshold,
				warnOnly: n.MaxPrefixWarnOnly}
		}
	}
	return out
}

// Global policy names. Per-neighbor filtering rides ONE global import/export
// policy each (gobgp per-peer policy needs route-server mode); each rule becomes
// a statement conditioned on a neighbor-set so it only affects that peer.
//
// Every object carries a GENERATION number. Filters are rebuilt by building the
// next generation alongside the one that is running and then swapping the
// assignment to it, so two complete generations exist at once and their names
// must not collide -- gobgp's statement namespace is global and AddPolicy
// refuses a duplicate. The generation is also what makes a failed cleanup
// harmless: a leaked object's name is never used again, so it cannot merge with
// anything live (gobgp's AddDefinedSet APPENDS to a same-named set).
const (
	bgpImportPolicy = "teraplane-import"
	bgpExportPolicy = "teraplane-export"
)

// Start brings up GoBGP from cfg, peering over the host stack; onBest receives
// the full best-path set on every change. listenNets are the effective source
// addresses (auto-derived connected sources plus any per-neighbor local-address)
// paired with their interface subnet, so the speaker can source each session --
// and thus advertise next-hop-self -- from the router's address on the peer's link.
func Start(cfg *config.BGPConfig, listenNets []netip.Prefix, stack *hoststack.Stack, log *slog.Logger, onBest func([]Route), opts ...StartOption) (*Manager, error) {
	UseHostStack(stack)
	listenStrs := make([]string, len(listenNets))
	for i, l := range listenNets {
		listenStrs[i] = l.Addr().String()
	}
	// The listeners first, and no server when one of them does not open: a
	// server leaves a goroutine behind whether or not it starts (gobgp's Serve
	// does not return), and a start that fails is tried again and again.
	done, err := openListeners(listenStrs, 179)
	if err != nil {
		return nil, fmt.Errorf("bgp: start: %w", err)
	}
	s := gobgpsrv.NewBgpServer()
	go s.Serve()
	ctx, cancel := context.WithCancel(context.Background())
	global := &api.Global{
		Asn:             cfg.LocalAS,
		RouterId:        cfg.RouterID.String(),
		ListenPort:      179,
		ListenAddresses: listenStrs,
		// gobgp needs this to keep equal-best paths in its own table at all;
		// which of them we install is decided in pushBest.
		UseMultiplePaths: cfg.Multipath,
	}
	if cf := cfg.Confederation; cf != nil {
		global.Confederation = &api.Confederation{Enabled: true,
			Identifier: cf.Identifier, MemberAsList: cf.Members}
	}
	err = s.StartBgp(ctx, &api.StartBgpRequest{Global: global})
	done()
	if err != nil {
		cancel()
		s.Stop()
		return nil, fmt.Errorf("bgp: start: %w", err)
	}
	impF, expF := neighborFiltersOf(cfg.Neighbors)
	m := &Manager{
		s: s, log: log, onBest: onBest, ctx: ctx, cancel: cancel,
		listens:           listenNets,
		neighborTable:     neighborTableOf(cfg.Neighbors),
		neighborIBGP:      neighborIBGPOf(cfg),
		neighborImport:    impF,
		neighborExport:    expF,
		neighbors:         cfg.Neighbors,
		peerSource:        map[netip.Addr]netip.Addr{},
		downSince:         map[netip.Addr]time.Time{},
		clearedFrom:       map[netip.Addr]tried{},
		prefixLimits:      prefixLimitsOf(cfg.Neighbors),
		prefixLimitWarned: map[netip.Addr]limitLevel{},
		multipath:         cfg.Multipath,
		maxPaths:          int(cfg.MaxPaths),
		neighborRPKI:      rpkiPeersOf(cfg),
		clusterID:         cfg.RouterID,
	}
	if cfg.ClusterID.IsValid() {
		m.clusterID = cfg.ClusterID
	}
	m.peerUp = map[string]bool{}
	m.peerGone = map[string]peerTomb{}
	for _, o := range opts {
		o(m) // before any neighbor is added
	}
	m.pushes = newCoalescer(bgpQuietWindow, bgpMaxPushDelay, m.pushBest)
	m.pushes.rest = bgpPushRest
	// POLICIES FIRST, then peers. gobgp boots with no policy and a default of
	// accept-all, so a peer added before its filters exist is unfiltered in both
	// directions for as long as it takes to install them -- and a session that
	// establishes fast enough leaks in that window. Statements for a peer that
	// does not exist yet are inert, so this ordering costs nothing.
	if err := m.syncPolicies(nil, cfg); err != nil {
		// Not fatal to Start: the speaker is up and, in every case but one,
		// denying rather than leaking. The operator hears it through
		// PolicyHealth (set inside syncPolicies) in `show bgp` and the commit
		// result.
		m.log.Error("bgp: speaker started with filters that could not be installed",
			"err", err)
	}
	// The one case that is not safe: the filters did not install AND the
	// fallback deny failed too, so this speaker would accept and advertise
	// everything. Bringing sessions up into that is worse than having no
	// sessions -- the same judgement Reconcile makes when it refuses to add a
	// peer the running filters do not cover. The next commit retries.
	if m.PolicyHealth().State == PolicyUnfiltered {
		m.log.Error("bgp: not adding any neighbors: this speaker is UNFILTERED and a " +
			"session on it would accept and advertise everything")
	} else {
		for _, ip := range sortedNeighborIPs(cfg.Neighbors) {
			if m.out(ip) {
				continue // held: it starts when the hold ends (SetHeld)
			}
			if err := m.addPeer(ip, cfg.Neighbors[ip]); err != nil {
				log.Warn("bgp: add peer", "peer", ip, "err", err)
				m.owed = true // made again by the next SetHeld
				m.noteNotDone(ip, fmt.Errorf("add %s: %w", ip, err))
			}
		}
	}
	if err := m.syncServers(nil, cfg); err != nil {
		log.Warn("bgp: caches and stations", "err", err)
	}
	go m.watchROAs(roaPollInterval)
	go m.pushes.run(ctx)
	// SYNCHRONOUS, and with an initial dump. WatchEvent registers the watcher
	// and returns, leaving its own goroutine to deliver — so starting it with
	// `go` left a window between Start returning and the watcher existing, and
	// a best-path change inside that window was delivered to nobody and never
	// re-sent. Nothing would push it until some later, unrelated update
	// happened to fire. Init asks for the table as it stands once registered,
	// which closes the same window from the other side and costs one coalesced
	// push.
	if err := m.watch(); err != nil {
		// A speaker without its watch never pushes anything: sessions
		// establish, routes are accepted, and the RIB never hears about any of
		// it. That is not a degraded speaker, it is a dead one wearing an
		// ESTABLISHED session -- so it does not get to start.
		cancel()
		s.Stop()
		return nil, fmt.Errorf("bgp: register best-path watch: %w", err)
	}
	return m, nil
}

// addPeer adds one neighbor to the running speaker. The session is sourced from the
// neighbor's explicit local-address, or -- for a directly-connected peer -- the
// router's address on its own link. The negotiated address family follows the
// neighbor address (IPv4 or IPv6 unicast).
func (m *Manager) addPeer(ip netip.Addr, n *config.BGPNeighbor) error {
	if err := peerAddFault(ip); err != nil {
		return err
	}
	if m.addPeerTest != nil {
		if err := m.addPeerTest(ip); err != nil {
			return err
		}
	}
	m.readdPeer(ip.String()) // before AddPeer: its IDLE may reach the watch first
	src := m.sourceFor(ip, n)
	peer := &api.Peer{
		Conf: &api.PeerConf{
			NeighborAddress: ip.String(),
			PeerAsn:         n.PeerAS,
			LocalAsn:        n.LocalAS,                        // 0 = the speaker's
			RemovePrivate:   removePrivate(n.RemovePrivateAS), // eBGP export only (gobgp guards it)
			AllowOwnAsn:     uint32(n.AllowOwnAS),
			ReplacePeerAsn:  n.ASOverride,
			AdminDown:       n.Shutdown,
		},
		Timers: &api.Timers{Config: &api.TimersConfig{ // 0 = the speaker's defaults
			HoldTime: uint64(n.HoldTime), ConnectRetry: uint64(n.ConnectRetry)}},
		Transport: &api.Transport{LocalAddress: src, PassiveMode: n.Passive},
		AfiSafis:  afiSafisFor(ip, n),
	}
	if n.RouteReflectorClient {
		peer.RouteReflector = &api.RouteReflector{RouteReflectorClient: true,
			RouteReflectorClusterId: m.clusterID.String()}
	}
	if n.GracefulRestart {
		// The helper's half only. No family is announced as one whose
		// forwarding we keep over a restart of our own (MpGracefulRestart is
		// left off), so the peer drops our routes when we go away. Not gobgp's
		// HelperOnly, which leaves out the long-lived families as well: those
		// tell the peer that its routes are kept.
		peer.GracefulRestart = &api.GracefulRestart{Enabled: true, LonglivedEnabled: n.LongLivedGR}
	}
	err := m.s.AddPeer(m.ctx, &api.AddPeerRequest{Peer: peer})
	if err == nil {
		a, _ := netip.ParseAddr(src) // "" (no listen of its family) is no address
		m.mu.Lock()
		m.peerSource[ip] = a
		m.startClockLocked(ip, a)
		m.mu.Unlock()
	}
	return err
}

// sourceFor is the address a session to ip is sourced from when it is added
// now: the one the engine gave for it (SetSources), else the neighbor's
// explicit local-address, else the connected source (listenFor).
func (m *Manager) sourceFor(ip netip.Addr, n *config.BGPNeighbor) string {
	if src := m.sources[ip]; src.IsValid() {
		return src.String() // as the engine decided (SetSources)
	}
	if n.LocalAddress.IsValid() {
		return n.LocalAddress.String()
	}
	return m.listenFor(ip)
}

// afiSafisFor builds the peer's address families: the one of its address, unless
// `family` says otherwise.
func afiSafisFor(ip netip.Addr, n *config.BGPNeighbor) []*api.AfiSafi {
	var out []*api.AfiSafi
	v4, v6 := n.Families(ip)
	if v4 {
		out = append(out, afiSafiFor(netip.IPv4Unspecified(), n))
	}
	if v6 {
		out = append(out, afiSafiFor(netip.IPv6Unspecified(), n))
	}
	return out
}

// afiSafiFor builds one address family of a peer, that of ip, carrying its
// prefix limit: with two families, each may have that many.
//
// The LIMIT is handed to gobgp, which counts the peer's adj-rib-in and, when it
// is exceeded, sends a Cease NOTIFICATION with "maximum number of prefixes
// reached" and drops the session -- the behaviour every other implementation
// has, and the reason the count is pre-policy: what a leak costs this router is
// receiving and holding the routes, whether or not a filter would drop them.
//
// WARN-ONLY is deliberately not handed over, because gobgp has no such mode:
// giving it the limit would tear the session down. The speaker checks that one
// itself, on the push it already runs (see checkPrefixLimits).
func afiSafiFor(ip netip.Addr, n *config.BGPNeighbor) *api.AfiSafi {
	as := &api.AfiSafi{Config: &api.AfiSafiConfig{Family: familyOf(ip), Enabled: true}}
	if n.MaxPrefix > 0 && !n.MaxPrefixWarnOnly {
		as.PrefixLimits = &api.PrefixLimit{
			Family:               familyOf(ip),
			MaxPrefixes:          n.MaxPrefix,
			ShutdownThresholdPct: uint32(n.MaxPrefixThreshold),
		}
	}
	if n.AddPathReceive || n.AddPathSend > 0 {
		as.AddPaths = &api.AddPaths{Config: &api.AddPathsConfig{
			Receive: n.AddPathReceive, SendMax: uint32(n.AddPathSend)}}
	}
	if n.LongLivedGR {
		// Restart time 0: we ask nobody to keep our routes; the peer's own time
		// is what its routes are kept for.
		as.LongLivedGracefulRestart = &api.LongLivedGracefulRestart{
			Config: &api.LongLivedGracefulRestartConfig{Enabled: true}}
	}
	return as
}

// removePrivate maps our config's remove-private-as mode to gobgp's enum. gobgp
// applies it only when advertising to an eBGP peer (internal/pkg/table/path.go),
// so setting it on an iBGP neighbor is a harmless no-op.
func removePrivate(mode string) api.RemovePrivate {
	switch mode {
	case "all":
		return api.RemovePrivate_REMOVE_ALL
	case "replace":
		return api.RemovePrivate_REPLACE
	default:
		return api.RemovePrivate_REMOVE_NONE
	}
}

// listenFor returns the local/source address for a peer's session: the router's
// listen address on the peer's OWN link -- the same-family listen whose subnet
// contains the peer. This is also the address gobgp advertises as next-hop-self
// for eBGP, so it MUST be reachable by the peer; sourcing from a listen on some
// other subnet makes the peer reject every re-advertised route (unresolvable
// next-hop). For a peer on none of our subnets (e.g. multihop) we fall back to
// the same-family listen sharing the longest prefix with it.
func (m *Manager) listenFor(ip netip.Addr) string {
	for _, l := range m.listens {
		if l.Addr().Is4() == ip.Is4() && l.Contains(ip) {
			return l.Addr().String()
		}
	}
	best := ""
	bestLen := -1
	for _, l := range m.listens {
		a := l.Addr()
		if a.Is4() != ip.Is4() {
			continue
		}
		if n := commonPrefixLen(a, ip); n > bestLen {
			bestLen, best = n, a.String()
		}
	}
	return best
}

// commonPrefixLen returns the number of leading bits two same-family addresses
// share (the multihop fallback for picking a local address).
func commonPrefixLen(a, b netip.Addr) int {
	if a.Is4() != b.Is4() {
		return -1
	}
	ab, bb := a.AsSlice(), b.AsSlice()
	bits := 0
	for i := range ab {
		x := ab[i] ^ bb[i]
		if x == 0 {
			bits += 8
			continue
		}
		for mask := byte(0x80); mask != 0 && x&mask == 0; mask >>= 1 {
			bits++
		}
		break
	}
	return bits
}

// familyOf returns the AFI/SAFI (IPv4 or IPv6 unicast) for an address.
func familyOf(ip netip.Addr) *api.Family {
	afi := api.Family_AFI_IP
	if ip.Is6() {
		afi = api.Family_AFI_IP6
	}
	return &api.Family{Afi: afi, Safi: api.Family_SAFI_UNICAST}
}

// bgpFamilies is the set of address families read through gobgp's API (a
// peer's received and advertised routes). The best-path table is read
// natively, over bestFamilies.
var bgpFamilies = []*api.Family{
	{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
	{Afi: api.Family_AFI_IP6, Safi: api.Family_SAFI_UNICAST},
}

// neighborTableOf builds the peer-IP -> table map from a neighbor set.
func neighborTableOf(neighbors map[netip.Addr]*config.BGPNeighbor) map[netip.Addr]string {
	t := make(map[netip.Addr]string, len(neighbors))
	for ip, n := range neighbors {
		t[ip] = n.Table
	}
	return t
}

// neighborFiltersOf builds the peer-IP -> filter-name maps.
func neighborFiltersOf(neighbors map[netip.Addr]*config.BGPNeighbor) (imp, exp map[netip.Addr][]string) {
	imp = make(map[netip.Addr][]string, len(neighbors))
	exp = make(map[netip.Addr][]string, len(neighbors))
	for ip, n := range neighbors {
		imp[ip], exp[ip] = n.Import, n.Export
	}
	return imp, exp
}

// setShutdown closes the session of a neighbor the speaker has, or lets it open
// again.
func (m *Manager) setShutdown(ip netip.Addr, n *config.BGPNeighbor) error {
	if n.Shutdown {
		return m.s.DisablePeer(m.ctx, &api.DisablePeerRequest{
			Address: ip.String(), Communication: n.ShutdownMessage})
	}
	return m.s.EnablePeer(m.ctx, &api.EnablePeerRequest{Address: ip.String()})
}

// neighborIBGPOf builds the peer-IP -> iBGP map: a peer is iBGP when its AS equals
// the one our side of the session has, so its routes take the higher iBGP distance.
func neighborIBGPOf(cfg *config.BGPConfig) map[netip.Addr]bool {
	m := make(map[netip.Addr]bool, len(cfg.Neighbors))
	for ip, n := range cfg.Neighbors {
		m[ip] = cfg.IsIBGP(n)
	}
	return m
}

// NeedsRestart reports whether a config change requires tearing down and
// restarting the speaker (as opposed to a live neighbor-set reconcile). Only the
// global parameters local-as and router-id cannot change on a running server; the
// set of source addresses is derived per-neighbor and reconciles live (see
// SetListens), so adding/removing a neighbor never restarts the speaker.
func NeedsRestart(old, new *config.BGPConfig) bool {
	// Multipath is a gobgp GLOBAL setting (UseMultiplePaths): it decides
	// whether the speaker keeps equal-best paths in its own table at all, so
	// turning it on without a restart leaves a speaker that looks configured
	// for multipath and installs one path.
	//
	// The test lives in the config package so the commit plan can state the
	// cost with the same condition this function acts on.
	return config.BGPSpeakerRestart(old, new)
}

// SetListens refreshes the speaker's set of local source addresses (each entry is
// a router-owned address with its interface subnet) and the addresses it accepts
// connections on. The engine calls this before a live Reconcile so a neighbor
// added on a newly-connected subnet is auto-sourced correctly. Serialized with
// addPeer by the engine's commit lock.
//
// The listeners used to be bound once, at Start: a neighbor added live was
// never accepted (its session came up only because this side dialled out, so a
// passive peer, or one that won a collision, never established), and a removed
// source address went on accepting. `show bgp` listed the config, not the
// sockets, so it looked right either way.
func (m *Manager) SetListens(nets []netip.Prefix) (err error) {
	m.listens = nets
	defer func() { m.listenOwed = err != nil }()
	addrs := make([]string, len(nets))
	for i, l := range nets {
		addrs[i] = l.Addr().String()
	}
	return m.s.SetListenAddresses(m.ctx, addrs)
}

// Listens is the addresses the speaker was last told to accept connections on.
func (m *Manager) Listens() []netip.Prefix { return m.listens }

// ListensInSync reports whether the speaker accepts connections on exactly
// nets (sorted, as SetListens was given them): not when it was asked to and
// could not open or close one of them.
func (m *Manager) ListensInSync(nets []netip.Prefix) bool {
	return !m.listenOwed && slices.Equal(m.listens, nets)
}

// Reconcile brings the running speaker in line with the new BGP config without a
// restart: adds/removes/AS-changes neighbors, then rebuilds import/export filters
// (named filters + references). Non-fatal: returns joined warnings. Also refreshes
// the neighbor->table map used to tag learned routes. Global params (local-as etc.)
// are handled by the caller via NeedsRestart.
func (m *Manager) Reconcile(old, new *config.BGPConfig) error {
	var errs []error
	// Adds are diffed against the speaker's ACTUAL peer set, not against the old
	// config. The two disagree exactly when a previous reconcile half-failed --
	// a re-add whose delete succeeded and add did not -- and the config diff
	// then says "unchanged" forever, so the session stays lost until an operator
	// happens to touch that neighbor. What the speaker really has is the only
	// honest baseline.
	actual := m.configuredPeers()
	// The neighbors kept out of the speaker on purpose (hold.go) are not
	// missing from it: none is added below.
	m.reconcileOut(old, new)

	// ORDER MATTERS, and it is: remove peers, install filters, add peers.
	//
	// A peer must never exist while the assigned filters have no statements for
	// it -- every statement is scoped to a neighbor-set, so a peer the running
	// generation does not cover matches nothing and falls through to the global
	// accept-all default. Removals go first (a departing peer must not outlive
	// its statements), the new generation lands second, and only then do new
	// peers appear, into filters that already cover them.
	var toAdd []netip.Addr
	for ip, n := range new.Neighbors {
		o, existed := old.Neighbors[ip]
		switch {
		case !existed || !actual[ip]:
			toAdd = append(toAdd, ip)
		case config.BGPNeighborResets(o, n):
			// PeerConf/Transport/AfiSafi changes (AS, remove-private-as, source
			// address, prefix limit) can't be done in place; drop and re-add.
			//
			// The prefix limit belongs in this list for a reason worth stating:
			// the peer whose limit an operator is editing is very often the one
			// that just tripped it and is sitting IDLE, so a limit change that
			// did not re-add the peer would leave the session down AND the new
			// limit uninstalled -- an operator raising a limit to recover from
			// an incident would watch nothing happen.
			if err := m.deletePeer(ip); err != nil {
				errs = append(errs, fmt.Errorf("readd(del) %s: %w", ip, err))
			}
			toAdd = append(toAdd, ip)
		case o.Shutdown != n.Shutdown:
			// In place, so that the peer is sent the message.
			if err := m.setShutdown(ip, n); err != nil {
				errs = append(errs, fmt.Errorf("shutdown of %s: %w", ip, err))
			}
		}
	}
	for ip := range old.Neighbors {
		// One the speaker does not have (it was held) needs no delete.
		if _, still := new.Neighbors[ip]; !still && actual[ip] {
			if err := m.deletePeer(ip); err != nil {
				errs = append(errs, fmt.Errorf("del %s: %w", ip, err))
			}
		}
	}
	m.mu.Lock()
	m.neighbors = new.Neighbors
	m.neighborTable = neighborTableOf(new.Neighbors)
	m.neighborIBGP = neighborIBGPOf(new)
	m.neighborImport, m.neighborExport = neighborFiltersOf(new.Neighbors)
	m.neighborRPKI = rpkiPeersOf(new)
	repush := m.maxPaths != int(new.MaxPaths)
	m.maxPaths = int(new.MaxPaths)
	m.prefixLimits = prefixLimitsOf(new.Neighbors)
	// The latch follows the limits. A neighbor that is removed and re-added is a
	// new peer as far as reporting goes, and one that inherited a stale
	// limitOver would have its first genuine crossing swallowed -- the failure
	// direction here is "the router said nothing", which is the wrong one.
	for ip := range m.prefixLimitWarned {
		if _, still := m.prefixLimits[ip]; !still {
			delete(m.prefixLimitWarned, ip)
		}
	}
	m.mu.Unlock()

	if repush {
		m.Resync() // the routes are the same, the next hops they get are not
	}
	if err := m.syncServers(old, new); err != nil {
		errs = append(errs, err)
	}
	policyErr := m.syncPolicies(old, new) // the new generation, swapped in atomically
	if policyErr != nil {
		errs = append(errs, policyErr)
	}
	sort.Slice(toAdd, func(i, j int) bool { return toAdd[i].Less(toAdd[j]) })
	for _, ip := range toAdd {
		// Not one that is kept out (held, or out for its prefix limit:
		// SetHeld adds it, as it is configured then), and only into
		// filters that cover it. If the generation carrying its statements
		// could not be installed, the running one predates the peer and
		// would let it through unfiltered -- so the session waits for the
		// next commit instead, which PeersInSync guarantees will come.
		err := m.admit(ip, new.Neighbors[ip])
		if err != nil {
			errs = append(errs, err)
		}
		m.noteNotDone(ip, err) // listed as not started from now, not from the next SetHeld
	}
	if len(errs) > 0 {
		m.owed = true // what could not be added or deleted: the next SetHeld
		return fmt.Errorf("reconcile: %w", errors.Join(errs...))
	}
	return nil
}

// noteNotDone records why ip's add was refused, for the views, or with nil
// that it was not: what level records for every neighbor, said here by
// Start and Reconcile for the ones they add themselves.
func (m *Manager) noteNotDone(ip netip.Addr, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err == nil {
		delete(m.notDone, ip)
		return
	}
	if m.notDone == nil {
		m.notDone = map[netip.Addr]error{}
	}
	m.notDone[ip] = err
}

// sortedNeighborIPs gives a deterministic neighbor order (stable policy output).
func sortedNeighborIPs(m map[netip.Addr]*config.BGPNeighbor) []netip.Addr {
	out := make([]netip.Addr, 0, len(m))
	for ip := range m {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func (m *Manager) deletePeer(ip netip.Addr) error {
	if m.delPeerTest != nil {
		m.delPeerTest(ip)
	}
	if err := m.s.DeletePeer(m.ctx, &api.DeletePeerRequest{Address: ip.String()}); err != nil {
		return err
	}
	// gobgp drops the peer's paths inside DeletePeer but reports no state
	// change for it: the routes leave the RIB as urgently as a lost session's.
	m.forgetPeer(ip.String())
	m.mu.Lock()
	delete(m.peerSource, ip)
	delete(m.downSince, ip)
	delete(m.clearedFrom, ip)
	m.mu.Unlock()
	if m.pushes != nil {
		m.pushes.urgent()
	}
	return nil
}

// configuredPeers is the set of peers the speaker actually holds (configured,
// whatever their session state) -- the baseline Reconcile diffs adds against.
func (m *Manager) configuredPeers() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	_ = m.s.ListPeer(m.ctx, &api.ListPeerRequest{}, func(p *api.Peer) {
		if p.Conf == nil {
			return
		}
		if ip, err := netip.ParseAddr(p.Conf.NeighborAddress); err == nil {
			out[ip] = true
		}
	})
	return out
}

// PeersInSync reports whether the speaker holds exactly the configured neighbor
// set, less the neighbors kept out of it on purpose (hold.go). The engine
// checks it each commit so a peer lost to a half-failed reconcile is re-added
// on the next commit rather than staying lost until that neighbor's config
// happens to change.
//
// A neighbor that is to be kept out and is still there (planned, and not
// deleted yet) is no reason for a reconcile, which would build the filters
// anew for a configuration that did not change: SetHeld deletes it.
func (m *Manager) PeersInSync(cfg *config.BGPConfig) bool {
	actual := m.configuredPeers()
	want := 0
	for ip := range cfg.Neighbors {
		switch {
		case m.out(ip) && !actual[ip]:
		case !actual[ip]:
			return false
		default:
			want++
		}
	}
	return len(actual) == want
}

// tableForNeighbor returns the routing table a peer's routes belong in ("" =
// main). Unknown/self-originated paths (empty peer) map to main.
func (m *Manager) tableForNeighbor(ip netip.Addr) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.neighborTable[ip]
}

// filtersFor returns the filter names configured on a neighbor, for `show bgp
// neighbor <ip>`. Empty means default-deny with nothing permitted.
func (m *Manager) filtersFor(ip netip.Addr) (imp, exp []string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.neighborImport[ip], m.neighborExport[ip]
}

// isIBGP reports whether a peer is an internal (iBGP) neighbor.
func (m *Manager) isIBGP(ip netip.Addr) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.neighborIBGP[ip]
}

// Stop tears down the speaker.
func (m *Manager) Stop() {
	m.stopServers()
	m.cancel()
	m.s.Stop()
}

// AddedSource is the address the speaker was given neighbor peer with; false
// for a neighbor it does not have.
func (m *Manager) AddedSource(peer netip.Addr) (netip.Addr, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.peerSource[peer]
	return a, ok
}
