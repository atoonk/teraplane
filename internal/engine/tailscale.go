package engine

// The Tailscale subsystem (docs/DESIGN-TAILSCALE.md): each `driver tailscale`
// interface becomes a node on a tailnet whose WireGuard is terminated in our
// dataplane, with no kernel TUN.
//
// We embed tsnet.Server, the supported way to run a Tailscale node in-process,
// and give it the ONE packet-plane seam Tailscale exposes: a custom tun.Device
// (internal/tundev) backed by the forwarding graph. Tailscale keeps everything
// above the packets (registration, netmap, peer/route approval, DERP, key
// rotation, MagicDNS, state persistence); we own the packets:
//
//	tailnet peer -> DERP/UDP -> magicsock decrypt -> tundev.Write
//	             -> ip4-input (InputIf = the interface) -> our FIB/ACL/NAT -> wire
//	wire -> our graph -> tx -> splitter -> tundev queue -> magicsock encrypt -> peer
//
// Because tsnet gets a non-nil Tun it stops processing subnets itself, so
// subnet-router traffic reaches our graph instead of terminating in its netstack
// (tsnet.go: CheckLocalTransportEndpoints). Its Router stays the no-op
// router.NewFake, so nothing touches kernel netfilter or netlink: the SNAT and
// forwarding a subnet router needs are OUR nat44 and FIB.
//
// Lifecycle follows the other engine subsystems (StartBGP, EnableHostStack):
// nilable field under e.mu, idempotent start, goroutines owned here, torn down
// in Close.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/secretfile"
	"github.com/atoonk/teraplane/internal/tsconn"
	"github.com/atoonk/teraplane/internal/tundev"

	"github.com/tailscale/wireguard-go/device"

	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tsnet"
	"tailscale.com/types/views"
)

// tsNode is one running tailscale interface.
type tsNode struct {
	name   string // interface name (ts0)
	ifID   uint16
	srv    *tsnet.Server
	dev    *tundev.Device
	tsl    *tsconn.Listener // non-nil when the outer transport is on the dataplane
	ctx    context.Context  // the node's lifetime; cancel ends it
	cancel context.CancelFunc
	done   chan struct{}

	// addrGen orders tsBindLearnedAddrs goroutines: each address change bumps
	// it, and a bind that lost the race to a newer change must do nothing
	// (re-adding superseded addresses re-restarted BGP, the exact flap the
	// batched rebind exists to prevent).
	addrGen atomic.Uint64
	// routeGen does the same for tsInstallLearned: a set of peer subnets that
	// lost the race to a newer one must not replace it.
	routeGen atomic.Uint64

	// cfg is the interface's tailscale block. Atomic because a commit can
	// swap it (soft changes are applied in place, see
	// reconcileTailscaleLocked) while the status poll and the state readers
	// are running.
	cfg atomic.Pointer[config.TailscaleConfig]

	mu         sync.Mutex
	lastRoutes string         // fingerprint of the peer subnets last handed to the engine (tsSyncRoutes)
	addrs      []netip.Prefix // the tailnet addresses control assigned (learned)
	self       string         // this node's tailnet name
	online     bool
	lastErr    string
	peers      []TailscalePeer
}

// TailscalePeer is one peer as seen from a tailscale interface.
type TailscalePeer struct {
	Name   string       `json:"name"`
	Addrs  []netip.Addr `json:"addresses,omitempty"`
	Routes []string     `json:"routes,omitempty"` // subnets this peer advertises
	Online bool         `json:"online"`
	// ExitNodeOption: the peer offers itself as an exit node (upstream
	// ipnstate's name for the same thing).
	ExitNodeOption bool `json:"exitNodeOption,omitempty"`
}

// TailscaleState is the operational state of one tailscale interface, for
// `show tailscale` and the REST state endpoint.
type TailscaleState struct {
	Interface         string          `json:"interface"`
	Hostname          string          `json:"hostname,omitempty"`
	Self              string          `json:"self,omitempty"`
	Addresses         []netip.Prefix  `json:"addresses,omitempty"` // learned from the tailnet
	Online            bool            `json:"online"`
	AdvertiseRoutes   []netip.Prefix  `json:"advertiseRoutes,omitempty"`
	AdvertiseExitNode bool            `json:"advertiseExitNode,omitempty"`
	Ephemeral         bool            `json:"ephemeral,omitempty"`
	StateDir          string          `json:"stateDir,omitempty"`
	Peers             []TailscalePeer `json:"peers,omitempty"`
	LastError         string          `json:"lastError,omitempty"`
	// counters from the device seam
	RxPackets       uint64 `json:"rxPackets"`
	RxBytes         uint64 `json:"rxBytes"`
	TxPackets       uint64 `json:"txPackets"`
	TxBytes         uint64 `json:"txBytes"`
	TxDrops         uint64 `json:"txDrops"`
	TxUndeliverable uint64 `json:"txUndeliverable"`
	RxDrops         uint64 `json:"rxDrops"`
	Transport       string `json:"transport,omitempty"` // kernel | dataplane
	// Outer-transport counters (encrypted traffic), when on the dataplane.
	OuterRx      uint64 `json:"outerRx,omitempty"`
	OuterRxDrops uint64 `json:"outerRxDrops,omitempty"`
	OuterTx      uint64 `json:"outerTx,omitempty"`
	OuterTxErrs  uint64 `json:"outerTxErrs,omitempty"`
	// Every way a packet can be encrypted and still never reach OuterTx.
	// Refusals this transport makes before the dataplane is asked.
	OuterTxRefClosed uint64 `json:"outerTxRefClosed,omitempty"`
	OuterTxRefGeneve uint64 `json:"outerTxRefGeneve,omitempty"`
	OuterTxRefFamily uint64 `json:"outerTxRefFamily,omitempty"`
	// OuterRxShards is how many receive queues (and wireguard receive
	// goroutines) the transport is drained by. 1 is the old single-reader
	// behaviour; more than 1 means the fan-out is active.
	OuterRxShards int `json:"outerRxShards,omitempty"`
	// Inline-decrypt experiment (TERAPLANE_WG_FASTPATH). FastPathDecrypted
	// staying 0 while FastPathPunted climbs means the fast path is NOT
	// engaging -- the silent-failure mode worth alerting on.
	FastPathDecrypted uint64 `json:"fastPathDecrypted,omitempty"`
	FastPathPunted    uint64 `json:"fastPathPunted,omitempty"`
	FastPathFailed    uint64 `json:"fastPathFailed,omitempty"`    // AEAD rejects: forged or corrupted ciphertext
	FastPathReplayed  uint64 `json:"fastPathReplayed,omitempty"`  // replay-window rejects: duplicated or reordered delivery
	FastPathUnallowed uint64 `json:"fastPathUnallowed,omitempty"` // dropped by cryptokey routing: inner source not permitted for that peer
	// Inline-ENCRYPT experiment (TERAPLANE_WG_TX_FASTPATH), the send-side twin.
	// Same silent-failure shape: TxEncrypted flat while TxPunted climbs means it
	// is not engaging, and the three specific reasons say why.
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

// StartTailscale brings up every configured tailscale interface. No-op when
// none is configured. Boot-time and idempotent, like StartBGP.
func (e *Engine) StartTailscale(log *slog.Logger) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.tsLog = log
	if e.tsNodes == nil {
		e.tsNodes = map[string]*tsNode{}
	}
	err := e.reconcileTailscaleLocked(e.active.Load().Effective)
	if err != nil {
		e.BootProblem(tunnelStartProblem("tailscale", err))
	}
	return err
}

// startTailscaleNodeLocked starts one node from ifc, the interface as the
// config being applied has it (not as e.active has it: during a commit that
// is still the old config, where a new interface does not exist and its
// `mtu` was silently replaced by the default). Caller holds e.mu.
func (e *Engine) startTailscaleNodeLocked(name string, ifc *config.Interface, log *slog.Logger) error {
	tc := ifc.Tailscale
	run := e.run.Load()
	if run == nil {
		return fmt.Errorf("tailscale %s: no runner", name)
	}
	ifID, ok := run.IfID(config.LogicalIf{Device: name})
	if !ok {
		return fmt.Errorf("tailscale %s: interface not programmed in the dataplane", name)
	}

	// The device: decrypted packets enter the graph on this interface, and
	// packets the graph routes here go back to wireguard for encryption.
	devMTU := ifc.MTU // 0 = tundev.DefaultMTU (1280)
	// InboundShards must match the runner's forwarding-shard count: worker i
	// drains shard i, so the device needs exactly that many shards.
	dev, err := tundev.New(tundev.Config{Name: name, MTU: devMTU, InboundShards: run.TunnelShards()})
	if err != nil {
		return fmt.Errorf("tailscale %s: device: %w", name, err)
	}
	started := false
	defer func() { // one unwind for every error path below
		if !started {
			dev.Close()
		}
	}()

	srv := &tsnet.Server{
		Hostname: tsHostname(name, tc),
		Tun:      dev, // <- the no-TUN seam: our dataplane IS the tun
		Logf:     tsLogf(log, name, false),
		UserLogf: tsLogf(log, name, true),
	}
	if tc.LoginServer != "" {
		srv.ControlURL = tc.LoginServer
	}
	if tc.Port != 0 {
		srv.Port = tc.Port // stable endpoint: peers keep a direct path across restarts
	}
	// The OUTER transport. By default the encrypted traffic rides a kernel UDP
	// socket; with `transport dataplane` it rides THIS dataplane, so the
	// ciphertext never enters the kernel network stack and the whole datapath,
	// outer and inner, is ours (docs/DESIGN-TAILSCALE.md).
	var tsl *tsconn.Listener
	if tc.Transport == "dataplane" {
		run.SetOuterNoChecksum(tc.NoTransportChecksum)
		shards := tunnelRxShards()
		tsl = &tsconn.Listener{
			DP: run, Addr: tc.TransportAddress, Addr6: tc.TransportAddress6,
			RxShards: shards,
		}
		srv.PacketListener = tsl
		if log != nil {
			log.Info("tailscale: outer transport on the dataplane",
				"interface", name, "address", tc.TransportAddress, "port", tc.Port,
				"rx-shards", shards)
		}
	}
	if tc.Ephemeral {
		srv.Ephemeral = true
		srv.Store = new(mem.Store) // identity dies with the process, by design
	} else {
		dir, err := e.tsStateDirLocked(name, tc)
		if err != nil {
			return err
		}
		srv.Dir = dir
	}
	// The auth key is read from a FILE, never from the config text, so a commit
	// (which rewrites the config file) can never persist a secret. It is used
	// only on first registration; afterwards identity comes from the state dir.
	if tc.AuthKeyFile != "" {
		key, err := readAuthKeyFile(tc.AuthKeyFile)
		if err != nil {
			return fmt.Errorf("tailscale %s: %w", name, err)
		}
		srv.AuthKey = key
	}

	ctx, cancel := context.WithCancel(context.Background())
	n := &tsNode{
		name: name, ifID: ifID, srv: srv, dev: dev, tsl: tsl,
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	n.cfg.Store(tc)
	// Egress: the runner's splitter now hands this interface's traffic to the
	// device instead of the wire.
	run.SetTunnelSink(ifID, dev.Sink())
	run.SetTunnelIngress(ifID, dev) // the worker drains decrypted packets itself
	e.tsNodes[name] = n

	started = true
	if log != nil {
		log.Info("tailscale: node starting", "interface", name, "hostname", srv.Hostname)
	}
	go e.tsRun(ctx, n, log)
	return nil
}

// tsAdvertiseTransportEndpoint publishes the dataplane transport address as a
// static endpoint, so peers can reach this node directly instead of by relay.
// No-op unless the outer transport is on the dataplane.
func (e *Engine) tsAdvertiseTransportEndpoint(n *tsNode, log *slog.Logger) {
	cfg := n.conf()
	if n.tsl == nil || !cfg.TransportAddress.IsValid() || cfg.Port == 0 {
		return
	}
	ms, ok := n.srv.Sys().MagicSock.GetOK()
	if !ok {
		n.setErr("transport endpoint: magicsock unavailable")
		return
	}
	eps := []netip.AddrPort{netip.AddrPortFrom(cfg.TransportAddress, cfg.Port)}
	if cfg.TransportAddress6.IsValid() {
		eps = append(eps, netip.AddrPortFrom(cfg.TransportAddress6, cfg.Port))
	}
	ms.SetStaticEndpoints(views.SliceOf(eps))
	if log != nil {
		log.Info("tailscale: advertising dataplane endpoints",
			"interface", n.name, "endpoints", eps)
	}
}

// tsRun brings the node up and then keeps its operational state fresh. Runs on
// its own goroutine; never holds e.mu while blocking.
func (e *Engine) tsRun(ctx context.Context, n *tsNode, log *slog.Logger) {
	defer close(n.done)

	// Up blocks until the node is registered and has an address (or the auth
	// key is rejected / the context is cancelled).
	st, err := n.srv.Up(ctx)
	if err != nil {
		n.setErr(fmt.Sprintf("bring-up failed: %v", err))
		if log != nil {
			log.Error("tailscale: bring-up", "interface", n.name, "err", err)
		}
		return
	}
	if log != nil {
		log.Info("tailscale: node up", "interface", n.name,
			"self", st.Self.HostName, "addresses", st.TailscaleIPs)
	}
	// The wireguard device exists only once the node is up, so the inline-decrypt
	// experiment is wired here rather than at construction. Handshakes that
	// complete later are picked up by the keypair observer.
	if wgFastPathEnabled() {
		enableWGFastPath(n.srv, n.tsl, n.dev, log, n.name)
	}
	// Record the datapath switches this node actually came up with. A knob that
	// silently fails to take effect produces a beautifully flat result that
	// looks exactly like a genuine null.
	log.Info("tailscale: datapath switches",
		"interface", n.name,
		"wg_fastpath", wgFastPathEnabled(),
		"fastpath_oncore", os.Getenv("TERAPLANE_FASTPATH_ONCORE") != "0",
		"fp_direct", os.Getenv("TERAPLANE_FP_DIRECT") != "0",
		"ts_rx_shards", tunnelRxShards(),
		"tunnel_shards", n.dev.InboundShards(),
		"wg_tx_fastpath", wgTxFastPathEnabled(),
		"afxdp_need_wakeup", os.Getenv("TERAPLANE_AFXDP_NEED_WAKEUP") != "0")
	e.tsApplyStatus(n, st, log)

	// Tell peers where to actually find us. Tailscale discovers its own
	// candidate endpoints from KERNEL interface addresses, and with the
	// transport on the dataplane the address peers must reach is not one of
	// them: the kernel has never heard of it. Left alone, peers try a kernel
	// address with nothing listening behind it and settle for a relay, so
	// advertise the real endpoint explicitly.
	e.tsAdvertiseTransportEndpoint(n, log)

	// Advertise subnet routes / exit-node once we are up (the subnet-router and
	// exit-node use cases). Approval still happens in the tailnet admin.
	if err := e.tsAdvertise(ctx, n); err != nil {
		n.setErr(fmt.Sprintf("advertise-routes: %v", err))
		if log != nil {
			log.Error("tailscale: advertise routes", "interface", n.name, "err", err)
		}
	}

	// The subnets peers advertise: routes into this interface while
	// accept-routes is set. The tailnet ranges themselves are routes from the
	// moment the interface is configured (tailscale_routes.go).
	e.tsSyncRoutes(n, log)

	e.tsPollStatus(ctx, n)
}

// The steady-state timers: how often operational state is refreshed, and how
// long one status / prefs call may take before it is abandoned.
const (
	tsStatusInterval = 5 * time.Second
	tsStatusTimeout  = 3 * time.Second
	tsPrefsTimeout   = 10 * time.Second
)

// tsPollStatus is the steady-state loop: refresh peers/addresses periodically
// for `show tailscale` and keep the tunnel routes in sync. Cheap (a local
// status call); returns when the node's context is cancelled.
func (e *Engine) tsPollStatus(ctx context.Context, n *tsNode) {
	lc, err := n.srv.LocalClient()
	if err != nil {
		return // no local client, nothing to poll
	}
	t := time.NewTicker(tsStatusInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sctx, cancel := context.WithTimeout(ctx, tsStatusTimeout)
			st, err := lc.Status(sctx)
			cancel()
			if err == nil {
				e.tsApplyStatus(n, st, nil)
				e.tsSyncRoutes(n, nil)
			}
		}
	}
}

// tsAdvertise pushes AdvertiseRoutes (plus the default routes when
// advertise-exit-node is set) into the node's prefs, and opts into peer subnet
// routes when configured.
func (e *Engine) tsAdvertise(ctx context.Context, n *tsNode) error {
	cfg := n.conf()
	routes := append([]netip.Prefix(nil), cfg.AdvertiseRoutes...)
	if cfg.AdvertiseExitNode {
		routes = append(routes,
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"))
	}
	if len(routes) == 0 && !cfg.AcceptRoutes {
		return nil
	}
	lc, err := n.srv.LocalClient()
	if err != nil {
		return err
	}
	mp := &ipn.MaskedPrefs{
		Prefs:              ipn.Prefs{AdvertiseRoutes: routes, RouteAll: cfg.AcceptRoutes},
		AdvertiseRoutesSet: true,
		RouteAllSet:        true,
	}
	cctx, cancel := context.WithTimeout(ctx, tsPrefsTimeout)
	defer cancel()
	_, err = lc.EditPrefs(cctx, mp)
	return err
}

// TailscaleStates returns the operational state of every tailscale interface,
// sorted by interface name (for `show tailscale` and the state API).
func (e *Engine) TailscaleStates() []TailscaleState {
	e.mu.Lock()
	nodes := make([]*tsNode, 0, len(e.tsNodes))
	for _, n := range e.tsNodes {
		nodes = append(nodes, n)
	}
	// Interfaces that failed to start still appear, carrying the reason:
	// an operator asking "why is my node missing" must get the answer here,
	// not only in a log scrolled past at boot.
	var failed []TailscaleState
	full := e.active.Load().Effective
	for name, why := range e.tsFailed {
		st := TailscaleState{Interface: name, LastError: why}
		// Carry the configured intent, so the operator sees WHAT failed to
		// start, not a bare name.
		if ifc, ok := full.Interfaces[name]; ok && ifc.Tailscale != nil {
			st.Hostname = tsHostname(name, ifc.Tailscale)
			st.AdvertiseRoutes = ifc.Tailscale.AdvertiseRoutes
			st.Ephemeral = ifc.Tailscale.Ephemeral
		}
		failed = append(failed, st)
	}
	e.mu.Unlock()

	out := make([]TailscaleState, 0, len(nodes))
	for _, n := range nodes {
		cfg := n.conf()
		n.mu.Lock()
		s := TailscaleState{
			Interface:         n.name,
			Hostname:          tsHostname(n.name, cfg),
			Self:              n.self,
			Addresses:         append([]netip.Prefix(nil), n.addrs...),
			Online:            n.online,
			AdvertiseRoutes:   append([]netip.Prefix(nil), cfg.AdvertiseRoutes...),
			AdvertiseExitNode: cfg.AdvertiseExitNode,
			Ephemeral:         cfg.Ephemeral,
			StateDir:          n.srv.Dir,
			Peers:             append([]TailscalePeer(nil), n.peers...),
			LastError:         n.lastErr,
		}
		n.mu.Unlock()
		if n.tsl != nil {
			s.Transport = "dataplane"
			s.OuterRx, s.OuterRxDrops, s.OuterTx, s.OuterTxErrs = n.tsl.Stats()
			s.OuterRxShards = n.tsl.RxShardCount()
			ref := n.tsl.TxRefusals()
			s.OuterTxRefClosed, s.OuterTxRefGeneve, s.OuterTxRefFamily = ref.Closed, ref.Geneve, ref.Family
			s.FastPathDecrypted, s.FastPathPunted, s.FastPathFailed, s.FastPathReplayed, s.FastPathUnallowed = n.tsl.FastPathStats()
			s.TxFastPathEncrypted, s.TxFastPathPunted, s.TxFastPathNoRoute,
				s.TxFastPathNoSession, s.TxFastPathNonceExhausted, s.TxFastPathSendErr,
				s.TxFastPathNoDevice = n.tsl.TxFastPathStats()
		} else {
			s.Transport = "kernel"
		}
		st := n.dev.Stats()
		s.RxPackets, s.RxBytes = st.RxPackets, st.RxBytes
		s.TxPackets, s.TxBytes = st.TxPackets, st.TxBytes
		s.TxDrops, s.TxUndeliverable, s.TxQueued = st.TxDrops, st.TxUndeliverable, st.TxQueued
		s.RxDrops, s.RxQueued = st.RxDrops, st.RxQueued
		out = append(out, s)
	}
	out = append(out, failed...)
	sortTailscaleStates(out)
	return out
}

// stopTailscaleLocked tears down every node. Caller holds e.mu.
func (e *Engine) stopTailscaleLocked() {
	for name, n := range e.tsNodes {
		e.stopTailscaleNodeLocked(name, n)
	}
}

// stopTailscaleNodeLocked tears down one node and waits (bounded) for its
// goroutine to exit, so a commit that replaces a node never has two instances
// of the same interface alive at once. Caller holds e.mu.
func (e *Engine) stopTailscaleNodeLocked(name string, n *tsNode) {
	if e.tsLog != nil {
		e.tsLog.Info("tailscale: node stopping", "interface", name)
	}
	n.cancel()
	n.mu.Lock()
	ifID := n.ifID
	n.mu.Unlock()
	if run := e.run.Load(); run != nil {
		run.SetTunnelSink(ifID, nil) // stop steering egress at a dying queue
		run.SetTunnelIngress(ifID, nil)
	}
	if n.srv != nil {
		n.srv.Close()
	}
	n.dev.Close() // unblocks the wireguard read goroutine
	select {
	case <-n.done:
	case <-time.After(5 * time.Second): // never wedge a commit on a stuck teardown
	}
	delete(e.tsNodes, name)
}

// tsSoftChange reports whether the only differences between two tailscale
// blocks are ones that can be applied to a RUNNING node by re-pushing prefs:
// what it advertises and whether it accepts peer subnets. Everything else
// (identity, control plane, transport, port) needs a restart.
//
// This distinction matters operationally: "advertise one more prefix" is a
// routine change, and restarting the node for it re-registers with control,
// makes peers rediscover the endpoint, and blackholes the tunnel meanwhile.
func tsSoftChange(a, b *config.TailscaleConfig) bool {
	x, y := *a, *b // compare with the soft fields normalized away
	x.AdvertiseRoutes, y.AdvertiseRoutes = nil, nil
	x.AdvertiseExitNode, y.AdvertiseExitNode = false, false
	x.AcceptRoutes, y.AcceptRoutes = false, false
	return reflect.DeepEqual(x, y)
}

// reconcileTailscaleLocked brings the set of running tailnet nodes in line
// with a just-committed config: apply advertisement changes in place, stop
// nodes whose interface lost its tailscale block (or went inactive), restart
// nodes whose identity or transport changed, and start nodes for newly-added
// interfaces. Same shape and same non-fatal contract as reconcileBGPLocked;
// caller holds e.mu.
func (e *Engine) reconcileTailscaleLocked(new *config.Config) error {
	if e.tsNodes == nil {
		e.tsNodes = map[string]*tsNode{}
	}
	var firstErr error
	for name, n := range e.tsNodes {
		ifc, ok := new.Interfaces[name]
		if ok && ifc.Tailscale != nil && !ifc.Inactive {
			cur := n.conf()
			if reflect.DeepEqual(cur, ifc.Tailscale) {
				continue // unchanged: keep running
			}
			if tsSoftChange(cur, ifc.Tailscale) {
				// Advertisements only: swap the config and re-push prefs on a
				// goroutine (a LocalClient round-trip must not run under e.mu,
				// which the whole commit path holds). The routes that follow
				// from accept-routes are not the node's to change: the commit
				// built them from the new config already.
				n.cfg.Store(ifc.Tailscale)
				node, log := n, e.tsLog
				go func() {
					// Derived from the node's own context, so a node stopped
					// moments later takes this pref push down with it.
					ctx, cancel := context.WithTimeout(node.ctx, tsPrefsTimeout)
					defer cancel()
					if err := e.tsAdvertise(ctx, node); err != nil {
						node.setErr(fmt.Sprintf("advertise-routes: %v", err))
						if log != nil {
							log.Error("tailscale: re-advertise after commit",
								"interface", node.name, "err", err)
						}
					}
				}()
				continue
			}
		}
		e.stopTailscaleNodeLocked(name, n)
	}
	for name, ifc := range new.Interfaces {
		if ifc.Tailscale == nil || ifc.Inactive {
			continue
		}
		if _, running := e.tsNodes[name]; running {
			continue
		}
		if err := e.startTailscaleNodeLocked(name, ifc, e.tsLog); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if e.tsFailed == nil {
				e.tsFailed = map[string]string{}
			}
			e.tsFailed[name] = err.Error()
			if e.tsLog != nil {
				e.tsLog.Error("tailscale: start interface", "interface", name, "err", err)
			}
		} else {
			delete(e.tsFailed, name)
		}
	}
	// A failed interface that is no longer configured must not haunt the
	// state output. (A running one cannot be in tsFailed: a successful start
	// deletes its entry, and the start loop skips already-running names — so
	// tsNodes and tsFailed are disjoint, which is also what keeps
	// TailscaleStates' output free of duplicate interface names.)
	for name := range e.tsFailed {
		if ifc, ok := new.Interfaces[name]; !ok || ifc.Tailscale == nil || ifc.Inactive {
			delete(e.tsFailed, name)
		}
	}
	e.forgetTailscaleLearnedLocked(new)
	return firstErr
}

// replayTailscale re-registers every running tailnet node on a fresh runner
// after a port-restart commit: the new runner's splitters and sources know
// nothing about them, and ifIDs may have shifted. The learned addresses are
// re-pushed; the tsnet node itself keeps running untouched. The routes into
// the interface are not replayed here: they are RIB routes, and the restart
// reinstalled the RIB's selection on the fresh runner before this ran. Caller
// holds e.mu and has already stored run as e.run.
func (e *Engine) replayTailscale(run *runner.Runner) {
	for _, n := range e.tsNodes {
		ifID, ok := run.IfID(config.LogicalIf{Device: n.name})
		if !ok {
			continue // interface removed; the commit reconcile stops the node
		}
		n.mu.Lock()
		n.ifID = ifID
		addrs := append([]netip.Prefix(nil), n.addrs...)
		n.mu.Unlock()
		run.SetTunnelSink(ifID, n.dev.Sink())
		run.SetTunnelIngress(ifID, n.dev)
		if len(addrs) > 0 {
			run.SetTailscaleAddrs(ifID, addrs)
		}
		// The outer transport, when on the dataplane, captured the OLD runner:
		// re-point it and re-claim its UDP ports on the new workers, and
		// re-apply the per-runner checksum policy. Missing any of these
		// blackholed the tunnel after a port-restart commit.
		if n.tsl != nil {
			n.tsl.Rebind(run)
			run.SetOuterNoChecksum(n.conf().NoTransportChecksum) // conf() is never nil
		}
	}
}

// --- helpers ---------------------------------------------------------------

func (n *tsNode) setErr(s string) {
	n.mu.Lock()
	n.lastErr = s
	n.online = false
	n.mu.Unlock()
}

// tsHostname is the node name presented to the tailnet.
func tsHostname(iface string, tc *config.TailscaleConfig) string {
	if tc != nil && tc.Hostname != "" {
		return tc.Hostname
	}
	return iface
}

// tsStateDirLocked resolves (and creates) the directory holding this node's
// identity. Defaults to <daemon state dir>/tailscale/<interface> so a restart on
// the same machine resumes the same node with no re-auth.
func (e *Engine) tsStateDirLocked(name string, tc *config.TailscaleConfig) (string, error) {
	dir := tc.StateDir
	if dir == "" {
		base := e.ring.dir // <stateDir>/commits
		if base == "" {
			return "", fmt.Errorf("tailscale %s: no state-dir configured and the daemon has no state directory", name)
		}
		dir = filepath.Join(filepath.Dir(base), "tailscale", name)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("tailscale %s: state-dir %s: %w", name, dir, err)
	}
	return dir, nil
}

// readAuthKeyFile reads a one-line auth key from disk. The file must not be
// world-readable (it is a credential), and that is ENFORCED here rather than
// merely documented.
func readAuthKeyFile(path string) (string, error) {
	// The old Stat-then-ReadFile passed a FIFO straight through: mkfifo -m 0600
	// satisfies the permission gate and then blocks the read forever.
	return secretfile.Read("auth-key-file", path, secretfile.Options{RequirePrivate: true})
}

// tsLogf adapts Tailscale's logf to our logger. Tailscale is chatty at Logf;
// that goes to Debug, while UserLogf (auth URLs, status) goes to Info.
func tsLogf(log *slog.Logger, iface string, user bool) func(string, ...any) {
	if log == nil {
		return func(string, ...any) {}
	}
	return func(format string, args ...any) {
		msg := strings.TrimSpace(fmt.Sprintf(format, args...))
		if msg == "" {
			return
		}
		if user {
			log.Info("tailscale: "+msg, "interface", iface)
			return
		}
		log.Debug("tailscale: "+msg, "interface", iface)
	}
}

// tsApplyStatus copies the parts of a Tailscale status we surface: the learned
// tailnet addresses (the interface's address, assigned by control) and the peer
// list. It also programs the learned addresses onto the dataplane interface, so
// the node's own address is reachable through the graph.
func (e *Engine) tsApplyStatus(n *tsNode, st *ipnstate.Status, log *slog.Logger) {
	if st == nil {
		return
	}
	var addrs []netip.Prefix
	if st.Self != nil {
		for _, a := range st.Self.TailscaleIPs {
			bits := 32
			if a.Is6() {
				bits = 128
			}
			addrs = append(addrs, netip.PrefixFrom(a, bits))
		}
	}
	peers := make([]TailscalePeer, 0, len(st.Peer))
	for _, p := range st.Peer {
		if p == nil {
			continue
		}
		tp := TailscalePeer{
			Name:           p.HostName,
			Addrs:          append([]netip.Addr(nil), p.TailscaleIPs...),
			Online:         p.Online,
			ExitNodeOption: p.ExitNodeOption,
		}
		if pr := p.PrimaryRoutes; pr != nil {
			for i := range pr.Len() {
				tp.Routes = append(tp.Routes, pr.At(i).String())
			}
		}
		peers = append(peers, tp)
	}
	sortTailscalePeers(peers)

	n.mu.Lock()
	// No address in a status says one of two things. The node is up, or is
	// waiting for a login: it has none any more. In any other state, or with
	// nothing about the node itself, the status does not know, and the
	// addresses stay as they were.
	lost := st.Self != nil && (st.BackendState == "Running" || st.BackendState == "NeedsLogin")
	// The first status that knows counts as a change even with none: a node
	// started in the place of another is still taken to have that one's.
	first := lost && n.addrGen.Load() == 0
	changed := (len(addrs) > 0 || lost) && !samePrefixes(n.addrs, addrs) || first
	if changed {
		n.addrs = addrs
	}
	ifID := n.ifID
	if st.Self != nil {
		n.self = st.Self.HostName
	}
	n.online = st.BackendState == "Running"
	n.peers = peers
	if n.online {
		n.lastErr = ""
	}
	n.mu.Unlock()

	// Program the node's own tailnet address on the interface the first time we
	// learn it (or when control changes it, or takes it back), so the graph
	// treats it as local.
	if changed {
		// The host-stack/BGP side needs e.mu, and this function runs on the
		// node's own goroutine — the one stopTailscaleNodeLocked waits for
		// WHILE HOLDING e.mu. Taking the lock here directly deadlocks that
		// wait (a commit touching the node stalled its full 5 s bound, then
		// this code ran against the freshly torn-down node). Hand the work to
		// its own goroutine instead: it blocks on e.mu harmlessly, and
		// re-checks that the node is still current once it has the lock.
		go e.tsBindLearnedAddrs(n, n.addrGen.Add(1), addrs, log)
		if run := e.run.Load(); run != nil {
			run.SetTailscaleAddrs(ifID, addrs)
			if log != nil {
				if len(addrs) == 0 {
					log.Info("tailscale: the tailnet took the addresses back", "interface", n.name)
				} else {
					log.Info("tailscale: address learned", "interface", n.name, "addresses", addrs)
				}
			}
		}
	}
}

// tsBindLearnedAddrs makes a node's learned tailnet addresses, all of them,
// the router's: in the RIB, on the host stack, and for the BGP speakers. A
// tailnet address is assigned by control and never in the config; without this
// the stack drops everything sent to it, so a service reachable over the
// tunnel (the built-in BGP speaker peering on tailnet addresses, for instance)
// never comes up and nothing reports why.
func (e *Engine) tsBindLearnedAddrs(n *tsNode, gen uint64, addrs []netip.Prefix, log *slog.Logger) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tsNodes[n.name] != n {
		return // the node was stopped or replaced while we waited for the lock
	}
	if n.addrGen.Load() != gen {
		return // a newer address set superseded this one while we waited
	}
	e.tsMirrorAddrsLocked(n.name, addrs)
	for _, p := range e.hostAddrsFollowLocked(e.active.Load().Effective) {
		if log != nil {
			// About the host stack or BGP, not about the tailnet.
			log.Warn("after a tailnet address change: "+p, "interface", n.name)
		}
	}
}

func sortTailscaleStates(s []TailscaleState) {
	sort.Slice(s, func(i, j int) bool { return s[i].Interface < s[j].Interface })
}

func sortTailscalePeers(p []TailscalePeer) {
	sort.Slice(p, func(i, j int) bool { return p[i].Name < p[j].Name })
}

// conf returns the node's current tailscale block. Safe from any goroutine:
// a commit may swap it in place (reconcileTailscaleLocked).
func (n *tsNode) conf() *config.TailscaleConfig { return n.cfg.Load() }

// tunnelRxShards is how many receive queues (and wireguard receive goroutines)
// a dataplane transport gets. wireguard-go runs one goroutine per ReceiveFunc,
// and magicsock supplied one per address family, so every peer's inbound
// ciphertext funnelled through a single goroutine: on a 100-peer 100G subnet
// router that dropped 58.8% of everything the dataplane delivered, with most
// cores idle. Sharding by source address gives one reader per shard while
// keeping each peer's packets in order.
//
// TERAPLANE_TS_RX_SHARDS overrides; the value is rounded down to a power of two
// and capped inside package tsconn. The default is deliberately modest: past a
// few readers the decrypt workers, not the readers, are the constraint.
func tunnelRxShards() int {
	if v := envknob.Get("TS_RX_SHARDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return defaultTunnelRxShards
}

const defaultTunnelRxShards = 4

// wgFastPathEnabled gates the inline WireGuard transport-decrypt experiment
// (internal/tsconn/fastpath.go, docs/DESIGN-INLINE-WG-CRYPTO.md): the forwarding
// worker that receives a ciphertext datagram decrypts it itself and injects the
// plaintext straight into the graph, instead of round-tripping the packet
// through wireguard-go's goroutines. Off by default; the slow path is untouched
// and every uncertain packet still takes it.
// wgFastPathEnabled: the inline WireGuard decrypt fast path is ON by default
// (round 57: ~37% less router CPU per packet, engages on 99.99% of packets,
// e2e-gated). Set TERAPLANE_WG_FASTPATH=0 to fall back to the wireguard-go
// goroutine pipeline.
func wgFastPathEnabled() bool { return envknob.Get("WG_FASTPATH") != "0" }

// wgTxFastPathEnabled gates the inline WireGuard transport-ENCRYPT path
// (internal/tsconn/fastpath_tx.go). ON by default since the send side is what
// decides whether a gateway is usable at all: measured 0.44 Mpps without it
// against 14.5 Mpps with it, in 60-second windows on the 100G rig
// (docs/RESULTS-TAILSCALE-TX-DEFAULT.md). Without it the slow path is not
// merely slower, it drops 55% of a 1 Mpps offer at 9% CPU, because bulk
// re-enters magicsock's per-peer staged queue.
//
// It stayed opt-in while one question was open: whether skipping wireguard-go's
// send pipeline would cost peers their direct path, since disco and the 3s
// heartbeat live on the other side of it. That is settled. This path hands
// every datagram to peer.SendBuffers, which reaches magicsock's bind and
// endpoint.send exactly as the slow path does, so the heartbeat is armed and
// path selection, roaming and DERP fallback are untouched; only wireguard-go's
// goroutine pipeline and its staged queue are skipped. The trust lapses that
// were once blamed on this path were disco pings dying in the receive shard
// queue behind bulk, fixed independently by disco-aware admission
// (internal/tsconn/tsconn.go, round 109) and unaffected by which send path runs.
//
// Set TERAPLANE_WG_TX_FASTPATH=0 to fall back to the wireguard-go pipeline.
// This is the single enablement decision; tsconn constructs the node
// unconditionally when asked (see EnableTxFastPath).
func wgTxFastPathEnabled() bool { return envknob.Get("WG_TX_FASTPATH") != "0" }

// enableWGFastPath registers the keypair observer on the node's wireguard
// device so the fast path learns the negotiated transport keys, and points it at
// the tunnel device for plaintext injection. Must run after the tsnet server is
// up (the device exists only then). Returns false when it could not be wired,
// in which case the node runs entirely on the slow path.
func enableWGFastPath(srv *tsnet.Server, tsl *tsconn.Listener, dev *tundev.Device, log *slog.Logger, name string) bool {
	if tsl == nil || dev == nil {
		return false // needs `transport dataplane` (the ciphertext must reach us)
	}
	fp := tsl.EnableFastPath(dev)
	if fp == nil {
		return false
	}
	// The ENCRYPT side rides the same observer registration: it needs the
	// *device.Device (for the peer lookup), and the observer's first argument is
	// the only place we are handed one. It stays nil-safe until the first
	// handshake completes, which is also the first moment there is anything to
	// encrypt for.
	var fpTx *fastPathTxHook
	if wgTxFastPathEnabled() {
		if tx := tsl.EnableTxFastPath(tunMTU(dev)); tx != nil {
			fpTx = &fastPathTxHook{tx: tx}
			dev.SetOutboundFastPath(tx.TryEncryptBatch)
		}
	}
	type keypairSetter interface {
		SetWGKeypairFunc(func(*device.Device, *device.Keypair, device.KeypairEvent))
	}
	eng, ok := srv.Sys().Engine.GetOK()
	if !ok {
		return false
	}
	ks, ok := eng.(keypairSetter)
	if !ok {
		// The fork's SetWGKeypairFunc is missing: without it the fast path never
		// learns a key and would silently punt every packet. Say so loudly
		// rather than reporting a fast path that does nothing.
		if log != nil {
			log.Warn("tailscale: wg fastpath unavailable (engine lacks SetWGKeypairFunc)",
				"interface", name)
		}
		return false
	}
	if fpTx != nil {
		ks.SetWGKeypairFunc(func(d *device.Device, kp *device.Keypair, ev device.KeypairEvent) {
			fpTx.tx.SetDevice(d) // idempotent; the device never changes
			fp.OnKeypair(d, kp, ev)
		})
	} else {
		ks.SetWGKeypairFunc(fp.OnKeypair)
	}
	if log != nil {
		log.Info("tailscale: wg inline-decrypt fastpath ENABLED (experiment)",
			"interface", name)
		if fpTx != nil {
			log.Info("tailscale: wg inline-ENCRYPT fastpath ENABLED (experiment)",
				"interface", name)
		}
	}
	return true
}

// fastPathTxHook keeps the encrypt node alive for the observer closure and for
// the tundev hook; both outlive enableWGFastPath's stack frame.
type fastPathTxHook struct{ tx tsconn.TxFastPath }

// tunMTU is the tunnel's inner MTU, used for the encrypt path's padding so it
// matches what the slow path would have produced.
func tunMTU(dev *tundev.Device) int {
	if dev == nil {
		return 0
	}
	mtu, err := dev.MTU()
	if err != nil {
		return 0
	}
	return mtu
}
