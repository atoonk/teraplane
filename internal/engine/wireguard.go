package engine

// The static WireGuard subsystem: each `driver wireguard` interface becomes a
// standard WireGuard endpoint terminated in the dataplane — wireguard-go for
// the protocol (handshakes, cryptokey routing, timers, endpoint roaming), our
// tundev for the inner packets and a wgconn.BindZX for the outer ciphertext, so
// no kernel netdev, TUN, or UDP socket exists anywhere on the path.
//
// The wireguard-go here is upstream zx2c4 plus the four packetio fast-path
// patches (github.com/atoonk/packetio-wireguard), pinned in go.mod. The
// Tailscale driver runs on a different fork; nothing here is shared with it
// except the fork-agnostic transport core.
//
// There is deliberately NO control plane (contrast tailscale.go): keys and
// peers are static config, applied with device.IpcSet exactly as `wg set`
// would. That is the whole point of the feature — standard WireGuard interop
// with nothing to operate but the config.
//
//	peer -> NIC -> graph -> ip4-local -> claimed UDP port -> wgconn shard
//	     -> wireguard-go decrypt -> tundev.Write -> ip4-input (InputIf = wg0)
//	     -> our FIB/ACL/NAT -> wire
//	wire -> graph -> route { tunnel wg0 } -> splitter -> tundev queue
//	     -> wireguard-go encrypt -> BindZX.Send -> graph FIB/ARP -> NIC
//
// Lifecycle follows the other engine subsystems: nilable map under e.mu,
// idempotent start, torn down in Close, reconciled on every commit, replayed
// onto fresh runners after a port-restart commit.

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/secretfile"
	"github.com/atoonk/teraplane/internal/tundev"
	"github.com/atoonk/teraplane/internal/wgconn"

	zxdevice "golang.zx2c4.com/wireguard/device"
)

// wgNode is one running wireguard interface.
type wgNode struct {
	name string // interface name (wg0)
	ifID uint16
	dev  *tundev.Device
	wg   *zxdevice.Device
	bind *wgconn.BindZX
	fp   *wgconn.FastPathZX   // inline decrypt; nil when off
	fpTx *wgconn.FastPathTxZX // inline encrypt; nil when off

	// cfg is the interface's wireguard block. Atomic because a commit can
	// swap it (soft changes are applied in place) while state readers run.
	cfg atomic.Pointer[config.WireguardConfig]

	// pubHex is OUR public key (hex, wireguard-go's identifier form),
	// derived from the private key at start.
	pubHex string
	// mtu is the inner MTU the device and encrypt padding were built with; a
	// commit that changes it restarts the node (construction-time geometry).
	mtu int

	mu      sync.Mutex
	lastErr string
}

func (n *wgNode) conf() *config.WireguardConfig { return n.cfg.Load() }

func (n *wgNode) setErr(s string) {
	n.mu.Lock()
	n.lastErr = s
	n.mu.Unlock()
}

// WireguardPeerState is one peer as `show wireguard` and the state API see
// it. Everything here is safe to render: peers are identified by public key
// (the same identifier `wg show` prints); no key material.
type WireguardPeerState struct {
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"` // base64, as configured
	// Endpoint is the peer's endpoint as the device holds it: the configured
	// one until the peer's authenticated packets arrive from somewhere else,
	// then that address (WireGuard endpoint roaming).
	Endpoint netip.AddrPort `json:"endpoint,omitempty"`
	// LastHandshake is the time of the last completed handshake; zero =
	// never (the peer has not been reached, or its key is wrong).
	LastHandshake       time.Time      `json:"lastHandshake,omitempty"`
	RxBytes             uint64         `json:"rxBytes"`
	TxBytes             uint64         `json:"txBytes"`
	AllowedIPs          []netip.Prefix `json:"allowedIps,omitempty"`
	PersistentKeepalive int            `json:"persistentKeepalive,omitempty"`
}

// WireguardState is the operational state of one wireguard interface.
type WireguardState struct {
	Interface string `json:"interface"`
	// PublicKey is THIS node's public key (derived from the private key):
	// what the far side must configure as its peer.
	PublicKey      string               `json:"publicKey,omitempty"`
	ListenPort     uint16               `json:"listenPort,omitempty"`
	ListenAddress  netip.Addr           `json:"listenAddress,omitempty"`
	ListenAddress6 netip.Addr           `json:"listenAddress6,omitempty"`
	Peers          []WireguardPeerState `json:"peers,omitempty"`
	LastError      string               `json:"lastError,omitempty"`
	// MTU is the inner MTU the running device was built with.
	MTU int `json:"mtu,omitempty"`
	// Inner-seam counters (tundev), same meaning as TailscaleState's.
	RxPackets       uint64 `json:"rxPackets"`
	RxBytes         uint64 `json:"rxBytes"`
	TxPackets       uint64 `json:"txPackets"`
	TxBytes         uint64 `json:"txBytes"`
	TxDrops         uint64 `json:"txDrops"`
	TxUndeliverable uint64 `json:"txUndeliverable"`
	RxDrops         uint64 `json:"rxDrops"`
	TxQueued        int    `json:"txQueued"`
	RxQueued        int    `json:"rxQueued"`
	// Outer-transport counters (the encrypted UDP on the dataplane).
	OuterRx       uint64 `json:"outerRx,omitempty"`
	OuterRxDrops  uint64 `json:"outerRxDrops,omitempty"`
	OuterTx       uint64 `json:"outerTx,omitempty"`
	OuterTxErrs   uint64 `json:"outerTxErrs,omitempty"`
	OuterRxShards int    `json:"outerRxShards,omitempty"`
	// OuterRxEvicted counts datagrams dropped from a full receive queue to
	// make room for a handshake. Normally zero; a climbing count means real
	// congestion or handshake-shaped traffic aimed at the listen port.
	OuterRxEvicted uint64 `json:"outerRxEvicted,omitempty"`
	// Inline-crypto fast paths (TERAPLANE_WG_FASTPATH / _WG_TX_FASTPATH,
	// default on). Same silent-failure shape as the tailscale twins:
	// Decrypted/Encrypted staying flat while Punted climbs means the fast
	// path is not engaging, which is the condition worth alerting on.
	FastPathDecrypted        uint64 `json:"fastPathDecrypted,omitempty"`
	FastPathPunted           uint64 `json:"fastPathPunted,omitempty"`
	FastPathFailed           uint64 `json:"fastPathFailed,omitempty"`    // AEAD rejects: forged or corrupted ciphertext
	FastPathReplayed         uint64 `json:"fastPathReplayed,omitempty"`  // replay-window rejects
	FastPathUnallowed        uint64 `json:"fastPathUnallowed,omitempty"` // cryptokey routing drops: inner source not allowed for that peer
	TxFastPathEncrypted      uint64 `json:"txFastPathEncrypted,omitempty"`
	TxFastPathPunted         uint64 `json:"txFastPathPunted,omitempty"`
	TxFastPathNoRoute        uint64 `json:"txFastPathNoRoute,omitempty"`
	TxFastPathNoSession      uint64 `json:"txFastPathNoSession,omitempty"`
	TxFastPathNonceExhausted uint64 `json:"txFastPathNonceExhausted,omitempty"`
	TxFastPathSendErr        uint64 `json:"txFastPathSendErr,omitempty"`
	TxFastPathNoDevice       uint64 `json:"txFastPathNoDevice,omitempty"`
}

// StartWireguard brings up every configured wireguard interface. No-op when
// none is configured. Boot-time and idempotent, like StartTailscale.
func (e *Engine) StartWireguard(log *slog.Logger) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.wgLog = log
	if e.wgNodes == nil {
		e.wgNodes = map[string]*wgNode{}
	}
	err := e.reconcileWireguardLocked(e.active.Load().Effective)
	if err != nil {
		e.BootProblem(tunnelStartProblem("wireguard", err))
	}
	return err
}

// startWireguardNodeLocked starts one node from ifc, the interface as the
// config being applied has it. Caller holds e.mu. (The MTU used to be read
// from e.active, which during a commit is still the config being replaced:
// an `mtu` commit restarted the node with the old value, and the next commit,
// whatever it changed, saw the mismatch and restarted it again.)
func (e *Engine) startWireguardNodeLocked(name string, ifc *config.Interface, log *slog.Logger) error {
	wc := ifc.Wireguard
	run := e.run.Load()
	if run == nil {
		return fmt.Errorf("wireguard %s: no runner", name)
	}
	ifID, ok := run.IfID(config.LogicalIf{Device: name})
	if !ok {
		return fmt.Errorf("wireguard %s: interface not programmed in the dataplane", name)
	}
	// The runtime backstop behind config validation's port-exclusivity rule:
	// ClaimUDPPort is last-writer-wins, and letting a second transport claim
	// a live port would silently blackhole the first.
	if run.UDPPortBusy(wc.ListenPort) {
		return fmt.Errorf("wireguard %s: UDP port %d already claimed by another dataplane transport", name, wc.ListenPort)
	}

	privHex, pubHex, err := wgLoadPrivateKey(wc)
	if err != nil {
		return fmt.Errorf("wireguard %s: %w", name, err)
	}
	uapi, err := wgBuildUAPI(privHex, wc)
	if err != nil {
		return fmt.Errorf("wireguard %s: %w", name, err)
	}

	devMTU := wgEffectiveMTU(ifc)
	dev, err := tundev.New(tundev.Config{Name: name, MTU: devMTU, InboundShards: run.TunnelShards()})
	if err != nil {
		return fmt.Errorf("wireguard %s: device: %w", name, err)
	}

	bind := &wgconn.BindZX{
		DP:       run,
		Addr4:    wc.ListenAddress,
		Addr6:    wc.ListenAddress6,
		RxShards: tunnelRxShards(),
	}
	wgdev := zxdevice.NewDevice(tundev.NewZX(dev), bind, wgLogger(log, name))
	started := false
	defer func() { // one unwind for every error path below
		if !started {
			wgdev.Close()
			dev.Close()
		}
	}()
	// The inline crypto fast paths (wgconn/fastpath*_zx.go): decrypt and
	// encrypt on the forwarding workers, borrowing only the negotiated
	// transport keys from wireguard-go. Wired BEFORE IpcSet — the fork's
	// keypair observer does not replay existing state, and IpcSet is what
	// creates the peers.
	var fp *wgconn.FastPathZX
	var fpTx *wgconn.FastPathTxZX
	if wgFastPathEnabled() {
		fp = wgconn.NewFastPathZX(dev) // tundev is the plaintext sink
		fp.SetDevice(wgdev)
		bind.SetFastPath(fp)
		if wgTxFastPathEnabled() {
			tx, err := wgconn.NewFastPathTxZX(devMTU)
			if err != nil {
				log.Warn("wireguard: inline TX encrypt disabled", "interface", name, "err", err)
			} else {
				fpTx = tx
				fpTx.SetDevice(wgdev)
				dev.SetOutboundFastPath(fpTx.TryEncryptBatch)
			}
		}
		wgdev.SetKeypairObserver(fp.OnKeypair)
	}
	if err := wgdev.IpcSet(uapi); err != nil {
		// IpcSet errors never echo key values (verified against the fork's
		// uapi.go), so this error is safe to propagate into state/logs.
		return fmt.Errorf("wireguard %s: configure device: %w", name, err)
	}
	if err := wgdev.Up(); err != nil {
		return fmt.Errorf("wireguard %s: bring up: %w", name, err)
	}

	n := &wgNode{name: name, ifID: ifID, dev: dev, wg: wgdev, bind: bind,
		fp: fp, fpTx: fpTx, pubHex: pubHex, mtu: devMTU}
	n.cfg.Store(wc)
	// Egress: the runner's splitter now hands this interface's traffic to the
	// device; ingress: the workers drain decrypted packets themselves.
	run.SetTunnelSink(ifID, dev.Sink())
	run.SetTunnelIngress(ifID, dev)
	e.wgNodes[name] = n
	started = true
	if log != nil {
		log.Info("wireguard: node up", "interface", name,
			"listen-port", wc.ListenPort, "peers", len(wc.Peers),
			"mtu", devMTU, "rx-shards", tunnelRxShards(),
			"wg_fastpath", fp != nil, "wg_tx_fastpath", fpTx != nil,
			"tunnel_shards", dev.InboundShards())
	}
	return nil
}

// stopWireguardLocked tears down every node. Caller holds e.mu.
func (e *Engine) stopWireguardLocked() {
	for name, n := range e.wgNodes {
		e.stopWireguardNodeLocked(name, n)
	}
}

// stopWireguardNodeLocked tears down one node. Caller holds e.mu. Ordering
// mirrors stopTailscaleNodeLocked: detach the dataplane first (stop steering
// egress at a dying queue), close the wireguard device (which closes the bind
// and releases the port claims, so every ReceiveFunc exits with ErrClosed),
// then the tundev (unblocks wireguard's read goroutine).
func (e *Engine) stopWireguardNodeLocked(name string, n *wgNode) {
	if e.wgLog != nil {
		e.wgLog.Info("wireguard: node stopping", "interface", name)
	}
	if run := e.run.Load(); run != nil {
		// The routes into the interface stay: they are RIB routes
		// (rib.KindTunnel) and are there for as long as they are configured.
		// With no device behind it the interface drops what they send it
		// (tunnel-down); withdrawing them instead would hand the traffic to
		// a covering route, which is to say send it somewhere in the clear.
		run.SetTunnelSink(n.ifID, nil)
		run.SetTunnelIngress(n.ifID, nil)
	}
	n.wg.Close()
	n.dev.Close()
	delete(e.wgNodes, name)
}

// reconcileWireguardLocked brings the running node set in line with a
// just-committed config: stop nodes whose interface lost its wireguard block
// (or went inactive), apply PEER-ONLY changes live on the running device (an
// IpcSet delta — sessions survive), restart nodes whose hard attrs (identity, listen port/address)
// or MTU changed, and start nodes for newly-added interfaces. The routes into
// a wireguard interface are not this reconcile's: they are RIB routes. Same
// non-fatal contract as reconcileTailscaleLocked; caller holds e.mu.
func (e *Engine) reconcileWireguardLocked(new *config.Config) error {
	if e.wgNodes == nil {
		e.wgNodes = map[string]*wgNode{}
	}
	var firstErr error
	for name, n := range e.wgNodes {
		ifc, ok := new.Interfaces[name]
		if ok && ifc.Wireguard != nil && !ifc.Inactive {
			cur := n.conf()
			switch {
			case wgConfigEqual(cur, ifc.Wireguard) && n.mtu == wgEffectiveMTU(ifc):
				continue
			case !wgHardChange(cur, ifc.Wireguard) && n.mtu == wgEffectiveMTU(ifc):
				// Peers only: apply the delta to the RUNNING device, exactly
				// as `wg set` would. On failure fall through to a restart —
				// a device whose peer table drifted from config is worse
				// than one re-handshake.
				if err := n.applyPeerDelta(cur, ifc.Wireguard); err != nil {
					if e.wgLog != nil {
						e.wgLog.Error("wireguard: live peer reconcile failed; restarting node",
							"interface", name, "err", err)
					}
					e.stopWireguardNodeLocked(name, n)
					continue
				}
				n.cfg.Store(ifc.Wireguard)
				if e.wgLog != nil {
					e.wgLog.Info("wireguard: peers reconciled live",
						"interface", name, "peers", len(ifc.Wireguard.Peers))
				}
				continue
			}
			// Hard change (key, listen port/addresses) or MTU: the transport
			// or padding geometry is construction-time state, so the node is
			// stopped here and started below. The ports stay open (the diff
			// plans these as a wireguard change, not a port replace); the
			// peers handshake again.
		}
		e.stopWireguardNodeLocked(name, n)
	}
	for name, ifc := range new.Interfaces {
		if ifc.Wireguard == nil || ifc.Inactive {
			continue
		}
		if _, running := e.wgNodes[name]; running {
			continue
		}
		if err := e.startWireguardNodeLocked(name, ifc, e.wgLog); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if e.wgFailed == nil {
				e.wgFailed = map[string]string{}
			}
			e.wgFailed[name] = err.Error()
			if e.wgLog != nil {
				e.wgLog.Error("wireguard: start interface", "interface", name, "err", err)
			}
		} else {
			delete(e.wgFailed, name)
		}
	}
	for name := range e.wgFailed {
		if ifc, ok := new.Interfaces[name]; !ok || ifc.Wireguard == nil || ifc.Inactive {
			delete(e.wgFailed, name)
		}
	}
	return firstErr
}

// wgHardChange reports whether the differences between two wireguard blocks
// include HARD attrs — the local identity or where the transport listens —
// which are construction-time state of the device and bind. Peer-set
// differences alone are soft (applyPeerDelta).
func wgHardChange(a, b *config.WireguardConfig) bool {
	return a.PrivateKey != b.PrivateKey || a.PrivateKeyFile != b.PrivateKeyFile ||
		a.ListenPort != b.ListenPort || a.ListenAddress != b.ListenAddress ||
		a.ListenAddress6 != b.ListenAddress6
}

// wgEffectiveMTU resolves an interface's inner MTU (config wins, else the
// wireguard convention). Tracked per node because tundev and the encrypt
// padding are built with it.
func wgEffectiveMTU(ifc *config.Interface) int {
	if ifc != nil && ifc.MTU != 0 {
		return ifc.MTU
	}
	return tundev.WireguardDefaultMTU
}

// applyPeerDelta reconciles the RUNNING device's peer set from old to new
// config with one IpcSet document, the same operations `wg set` issues:
// removed peers get remove=true, new and changed peers are (re)written.
// Never replace_peers — untouched peers keep their sessions untouched.
func (n *wgNode) applyPeerDelta(old, new *config.WireguardConfig) error {
	var b strings.Builder
	// Peers keyed by PUBLIC KEY on the device: a config peer whose key
	// changed is a remove of the old key plus an add of the new one.
	oldByKey := map[string]*config.WireguardPeer{}
	for _, p := range old.Peers {
		oldByKey[p.PublicKey] = p
	}
	newByKey := map[string]bool{}
	for _, p := range new.Peers {
		newByKey[p.PublicKey] = true
	}
	for _, p := range old.Peers {
		if !newByKey[p.PublicKey] {
			pub, err := base64.StdEncoding.DecodeString(p.PublicKey)
			if err != nil || len(pub) != 32 {
				continue // was never programmed
			}
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", hex.EncodeToString(pub))
		}
	}
	for _, pname := range sortedPeerNames(new.Peers) {
		p := new.Peers[pname]
		prev := oldByKey[p.PublicKey]
		if prev != nil && wgPeerEqual(prev, p) {
			continue // untouched: not even mentioned, session undisturbed
		}
		pub, err := base64.StdEncoding.DecodeString(p.PublicKey)
		if err != nil || len(pub) != 32 {
			return fmt.Errorf("peer %s: public key is not base64 of 32 bytes", pname)
		}
		if prev != nil && prev.Endpoint.IsValid() && !p.Endpoint.IsValid() {
			// The endpoint is gone from the configuration. No commit asks
			// for that (config.Validate refuses a peer without one); it is
			// the rollback of a confirmed commit putting back a peer that a
			// boot started without one (config.ValidateBoot). The device
			// cannot be told to forget an endpoint, so the peer is removed
			// and added as a new one: what the boot made of it.
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", hex.EncodeToString(pub))
			prev = nil
		}
		fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(pub))
		fmt.Fprintf(&b, "replace_allowed_ips=true\n")
		for _, ap := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ap)
		}
		// The endpoint is pushed only when the CONFIGURED endpoint changed
		// (or the peer is new). A peer that has roamed keeps the address it
		// roamed to across an unrelated commit: re-pushing the configured one
		// every time would yank it back and cost a re-handshake. An unchanged
		// peer is not even mentioned, so its session carries through
		// untouched.
		if p.Endpoint.IsValid() && (prev == nil || prev.Endpoint != p.Endpoint) {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		if p.PresharedKeyFile != "" && (prev == nil || prev.PresharedKeyFile != p.PresharedKeyFile) {
			pskB64, err := readSecretFile(fmt.Sprintf("peer %s preshared-key-file", pname), p.PresharedKeyFile)
			if err != nil {
				return err
			}
			psk, err := base64.StdEncoding.DecodeString(pskB64)
			if err != nil || len(psk) != 32 {
				return fmt.Errorf("peer %s: preshared key is not base64 of 32 bytes", pname)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(psk))
		}
		if prev != nil && prev.PresharedKeyFile != "" && p.PresharedKeyFile == "" {
			// Clearing a PSK: all-zero means "none" in the uapi.
			fmt.Fprintf(&b, "preshared_key=%s\n", strings.Repeat("0", 64))
		}
	}
	if b.Len() == 0 {
		return nil
	}
	return n.wg.IpcSet(b.String())
}

// wgPeerEqual compares one peer's config across a commit.
func wgPeerEqual(a, b *config.WireguardPeer) bool {
	if a.PublicKey != b.PublicKey || a.Endpoint != b.Endpoint ||
		a.PersistentKeepalive != b.PersistentKeepalive ||
		a.PresharedKeyFile != b.PresharedKeyFile ||
		len(a.AllowedIPs) != len(b.AllowedIPs) {
		return false
	}
	for i := range a.AllowedIPs {
		if a.AllowedIPs[i] != b.AllowedIPs[i] {
			return false
		}
	}
	return true
}

// wgConfigEqual compares two wireguard blocks for the restart decision.
func wgConfigEqual(a, b *config.WireguardConfig) bool {
	// The config package's canonical soft summary covers peers; compare hard
	// attrs directly. Building tiny configs to reuse wgSummary would be more
	// machinery than a field-by-field compare.
	if a.PrivateKey != b.PrivateKey || a.PrivateKeyFile != b.PrivateKeyFile ||
		a.ListenPort != b.ListenPort || a.ListenAddress != b.ListenAddress ||
		a.ListenAddress6 != b.ListenAddress6 || len(a.Peers) != len(b.Peers) {
		return false
	}
	for name, pa := range a.Peers {
		pb, ok := b.Peers[name]
		if !ok || pa.PublicKey != pb.PublicKey || pa.Endpoint != pb.Endpoint ||
			pa.PersistentKeepalive != pb.PersistentKeepalive ||
			pa.PresharedKeyFile != pb.PresharedKeyFile ||
			len(pa.AllowedIPs) != len(pb.AllowedIPs) {
			return false
		}
		for i := range pa.AllowedIPs {
			if pa.AllowedIPs[i] != pb.AllowedIPs[i] {
				return false
			}
		}
	}
	return true
}

// candidateOrActiveEffective reads the freshest effective config available to
// a reconcile: during a commit the candidate (already validated), otherwise
// the active. Caller holds e.mu.
func (e *Engine) candidateOrActiveEffective() *config.Config {
	if e.candidate != nil {
		return e.candidate.Effective()
	}
	return e.active.Load().Effective
}

// replayWireguard re-registers every running wireguard node on a fresh runner
// after a port-restart commit: re-attach the device to the new splitters and
// sources, and move the transport's port claims. The routes into the interface
// come back with the rest of the RIB (reinstallRoutes).
// The wireguard device itself keeps running untouched — sessions survive.
// Caller holds e.mu and has already stored run as e.run.
func (e *Engine) replayWireguard(run *runner.Runner) {
	for _, n := range e.wgNodes {
		ifID, ok := run.IfID(config.LogicalIf{Device: n.name})
		if !ok {
			continue // interface removed; the commit reconcile stops the node
		}
		n.mu.Lock()
		n.ifID = ifID
		n.mu.Unlock()
		run.SetTunnelSink(ifID, n.dev.Sink())
		run.SetTunnelIngress(ifID, n.dev)
		n.bind.Rebind(run)
	}
}

// WireguardStates returns the operational state of every wireguard interface,
// sorted by name. Peer stats come from the device on demand (IpcGet — the
// same source `wg show` reads); there is no poll loop because, unlike
// tailscale, nothing needs programming from status.
func (e *Engine) WireguardStates() []WireguardState {
	e.mu.Lock()
	nodes := make([]*wgNode, 0, len(e.wgNodes))
	for _, n := range e.wgNodes {
		nodes = append(nodes, n)
	}
	var failed []WireguardState
	full := e.active.Load().Effective
	for name, why := range e.wgFailed {
		st := WireguardState{Interface: name, LastError: why}
		if ifc, ok := full.Interfaces[name]; ok && ifc.Wireguard != nil {
			st.ListenPort = ifc.Wireguard.ListenPort
			st.ListenAddress = ifc.Wireguard.ListenAddress
			st.ListenAddress6 = ifc.Wireguard.ListenAddress6
		}
		failed = append(failed, st)
	}
	e.mu.Unlock()

	out := make([]WireguardState, 0, len(nodes))
	for _, n := range nodes {
		cfg := n.conf()
		n.mu.Lock()
		s := WireguardState{
			Interface:      n.name,
			MTU:            n.mtu,
			PublicKey:      wgHexToBase64(n.pubHex),
			ListenPort:     cfg.ListenPort,
			ListenAddress:  cfg.ListenAddress,
			ListenAddress6: cfg.ListenAddress6,
			LastError:      n.lastErr,
		}
		n.mu.Unlock()
		if ipc, err := n.wg.IpcGet(); err == nil {
			s.Peers = wgParsePeers(ipc, cfg)
		} else {
			s.LastError = fmt.Sprintf("ipc get: %v", err)
		}
		st := n.dev.Stats()
		s.RxPackets, s.RxBytes = st.RxPackets, st.RxBytes
		s.TxPackets, s.TxBytes = st.TxPackets, st.TxBytes
		s.TxDrops, s.TxUndeliverable, s.TxQueued = st.TxDrops, st.TxUndeliverable, st.TxQueued
		s.RxDrops, s.RxQueued = st.RxDrops, st.RxQueued
		s.OuterRx, s.OuterRxDrops, s.OuterTx, s.OuterTxErrs = n.bind.Stats()
		s.OuterRxShards = n.bind.RxShardCount()
		s.OuterRxEvicted = n.bind.EvictCount()
		s.FastPathDecrypted, s.FastPathPunted, s.FastPathFailed,
			s.FastPathReplayed, s.FastPathUnallowed = n.fp.Stats()
		s.TxFastPathEncrypted, s.TxFastPathPunted, s.TxFastPathNoRoute,
			s.TxFastPathNoSession, s.TxFastPathNonceExhausted,
			s.TxFastPathSendErr, s.TxFastPathNoDevice = n.fpTx.Stats()
		out = append(out, s)
	}
	out = append(out, failed...)
	sort.Slice(out, func(i, j int) bool { return out[i].Interface < out[j].Interface })
	return out
}

// --- helpers ----------------------------------------------------------------

// wgLoadPrivateKey resolves the node's private key from the config (inline or
// file) and returns it hex-encoded for IpcSet, along with the derived public
// key (hex).
func wgLoadPrivateKey(wc *config.WireguardConfig) (privHex, pubHex string, err error) {
	keyB64 := wc.PrivateKey
	if wc.PrivateKeyFile != "" {
		b, err := readSecretFile("private-key-file", wc.PrivateKeyFile)
		if err != nil {
			return "", "", err
		}
		keyB64 = b
	}
	raw, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(raw) != 32 {
		// Never echo the material: length and the decode failure are enough.
		return "", "", fmt.Errorf("private key is not base64 of 32 bytes")
	}
	pub, err := curve25519.X25519(raw, curve25519.Basepoint)
	if err != nil {
		return "", "", fmt.Errorf("derive public key: %w", err)
	}
	return hex.EncodeToString(raw), hex.EncodeToString(pub), nil
}

// readSecretFile reads a one-line credential. File permissions are the
// operator's business (keep key files 0600); the daemon does not enforce them.
// The TYPE and size of the target are the daemon's business, though: this runs
// on the commit path inside the engine lock, so a FIFO here would wedge the
// config engine outright (internal/secretfile).
func readSecretFile(what, path string) (string, error) {
	return secretfile.Read(what, path, secretfile.Options{})
}

// wgBuildUAPI renders the device.IpcSet document for a full (re)configure:
// identity, listen port, and the complete peer set. Built in memory and
// handed straight to the device — never logged, never persisted.
func wgBuildUAPI(privHex string, wc *config.WireguardConfig) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	fmt.Fprintf(&b, "listen_port=%d\n", wc.ListenPort)
	b.WriteString("replace_peers=true\n")
	for _, pname := range sortedPeerNames(wc.Peers) {
		p := wc.Peers[pname]
		pub, err := base64.StdEncoding.DecodeString(p.PublicKey)
		if err != nil || len(pub) != 32 {
			return "", fmt.Errorf("peer %s: public key is not base64 of 32 bytes", pname)
		}
		fmt.Fprintf(&b, "public_key=%s\n", hex.EncodeToString(pub))
		b.WriteString("replace_allowed_ips=true\n")
		for _, ap := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ap)
		}
		if p.Endpoint.IsValid() {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		if p.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.PersistentKeepalive)
		}
		if p.PresharedKeyFile != "" {
			pskB64, err := readSecretFile(fmt.Sprintf("peer %s preshared-key-file", pname), p.PresharedKeyFile)
			if err != nil {
				return "", err
			}
			psk, err := base64.StdEncoding.DecodeString(pskB64)
			if err != nil || len(psk) != 32 {
				return "", fmt.Errorf("peer %s: preshared key is not base64 of 32 bytes", pname)
			}
			fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(psk))
		}
	}
	return b.String(), nil
}

func sortedPeerNames(m map[string]*config.WireguardPeer) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// wgLogger adapts wireguard-go's logger to ours. wireguard-go identifies
// peers by truncated public key in its messages, never key material, so
// passing them through is safe; its chatter goes to Debug.
func wgLogger(log *slog.Logger, iface string) *zxdevice.Logger {
	if log == nil {
		return &zxdevice.Logger{Verbosef: zxdevice.DiscardLogf, Errorf: zxdevice.DiscardLogf}
	}
	return &zxdevice.Logger{
		Verbosef: func(format string, args ...any) {
			log.Debug("wireguard: "+fmt.Sprintf(format, args...), "interface", iface)
		},
		Errorf: func(format string, args ...any) {
			log.Error("wireguard: "+fmt.Sprintf(format, args...), "interface", iface)
		},
	}
}

// wgHexToBase64 converts wireguard-go's hex key rendering to the base64 form
// operators know from `wg`.
func wgHexToBase64(h string) string {
	raw, err := hex.DecodeString(h)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// wgParsePeers extracts per-peer state from an IpcGet document, joining it
// with the config's peer names by public key. Unknown keys (a peer removed
// from config but still in a draining device) render with an empty name.
func wgParsePeers(ipc string, wc *config.WireguardConfig) []WireguardPeerState {
	// Map configured public keys (hex) to names for the join.
	names := map[string]string{}
	for _, pname := range sortedPeerNames(wc.Peers) {
		if raw, err := base64.StdEncoding.DecodeString(wc.Peers[pname].PublicKey); err == nil {
			names[hex.EncodeToString(raw)] = pname
		}
	}
	var out []WireguardPeerState
	var cur *WireguardPeerState
	var handshakeSec, handshakeNsec int64
	flush := func() {
		if cur == nil {
			return
		}
		if handshakeSec != 0 || handshakeNsec != 0 {
			cur.LastHandshake = time.Unix(handshakeSec, handshakeNsec)
		}
		out = append(out, *cur)
		cur, handshakeSec, handshakeNsec = nil, 0, 0
	}
	for _, line := range strings.Split(ipc, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			cur = &WireguardPeerState{Name: names[v], PublicKey: wgHexToBase64(v)}
		case "endpoint":
			if cur != nil {
				if ap, err := netip.ParseAddrPort(v); err == nil {
					cur.Endpoint = ap
				}
			}
		case "last_handshake_time_sec":
			handshakeSec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			handshakeNsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "persistent_keepalive_interval":
			if cur != nil {
				cur.PersistentKeepalive, _ = strconv.Atoi(v)
			}
		case "allowed_ip":
			if cur != nil {
				if pfx, err := netip.ParsePrefix(v); err == nil {
					cur.AllowedIPs = append(cur.AllowedIPs, pfx)
				}
			}
		}
	}
	flush()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
