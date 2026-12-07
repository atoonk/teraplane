package xdpudp

import (
	"fmt"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	xdp "github.com/atoonk/go-afxdp"
	"github.com/vishvananda/netlink"
)

// Config describes one AF_XDP-backed UDP endpoint fleet.
type Config struct {
	// Iface is the PARENT device (e.g. eno2), NEVER the VLAN netdev: VLAN
	// netdevs have no native XDP. The 802.1Q tag is inserted on TX and tolerated
	// (present or stripped) on RX.
	Iface string
	// VLAN is the 802.1Q VID inserted on every TX frame; 0 = untagged.
	VLAN uint16
	// SrcIP is this box's IPv4 address on the VLAN, the source of TX frames and
	// the address peers reach the clients on.
	SrcIP netip.Addr
	// Ports are the exact UDP destination ports to steal to the XSK; everything
	// else (ARP, ICMP, control-plane TCP, SSH) passes to the kernel. For the
	// generator these are the clients' outer ports; for the sink, the sink ports.
	Ports []uint16
	// Queues is the number of NIC RX queues to bind; 0 = all.
	Queues int
	// TxFrames sizes the per-socket TX pool; 0 keeps the library default.
	TxFrames int
	// ZeroCopy requires native zero-copy (Open fails without it).
	ZeroCopy bool
	// ReceiveHeavy biases the frame pool toward RX; set it on the sink, never on
	// a socket that also transmits.
	ReceiveHeavy bool
	// TXOnly attaches with a pass-everything filter (MatchNone) and starts no RX
	// loops: pure transmit, nothing stolen from the kernel. Ports is ignored.
	// (Passing an empty Ports list instead would be a trap: WithUDPPorts() with
	// zero ports steals ALL IPv4/UDP RX.)
	TXOnly bool
	// NextHop, when valid, is the L3 gateway whose MAC is stamped on TX frames
	// instead of the destination's. Required when dst is off-link (e.g. blasting
	// plain UDP to a sink BEHIND the router): the kernel neighbour table only
	// ever holds on-link entries, so resolving the dst itself would spin forever.
	NextHop netip.Addr
	// NextHopMAC pins the next hop's MAC instead of resolving it. Worth using on
	// a rig: the XDP attach blips the link (flushing the neighbour table) and a
	// router whose NIC is owned by AF_XDP may not answer ARP at all, so dynamic
	// resolution is the least reliable part of the path. When set it is used
	// verbatim and no resolver runs.
	NextHopMAC [6]byte
	Logf       func(format string, a ...any)
}

// Plane implements tsconn.Dataplane over one AF_XDP fleet. One Plane is shared
// by every tsnet client on the box; each client claims its own UDP port.
type Plane struct {
	cfg    Config
	fleet  *xdp.Fleet
	srcMAC [6]byte
	macs   *macResolver

	// handlers dispatches inbound datagrams by destination port. Atomic pointers
	// so RX loops read without locking while tsnet bring-up goroutines claim.
	handlers [1 << 16]atomic.Pointer[portHandler]

	// tx has one entry per fleet socket; the mutex serializes transmit on that
	// socket, satisfying go-afxdp's one-TX-goroutine-per-socket contract by
	// mutual exclusion. A client's source port pins it to one socket, so a
	// peer's packets keep their order (WireGuard replay window).
	tx []*txq

	stop chan struct{}
	wg   sync.WaitGroup

	// Fleet-wide counters. tsconn.Listener.Stats() only covers its last conn, so
	// aggregate accounting lives here.
	RxPkts, RxBad, RxNoPort               atomic.Uint64
	TxPkts, TxStalls, TxNoMAC, TxOversize atomic.Uint64
	TxClosed                              atomic.Uint64 // payloads dropped because the AF_XDP socket is closed
	portCollisions                        atomic.Uint64

	// Disco (magicsock ping/pong) accounting, added for the round-87 hunt:
	// under TX load the router's peers stopped answering its pings. DiscoRx
	// counts pings/pongs the fleet RECEIVES (the router's pings land here);
	// DiscoTx counts what the fleet SENDS (its own pings + the pongs it owes
	// the router). If DiscoRx stays healthy under load but DiscoTx carries no
	// pong replies, the clients receive-but-don't-answer; if DiscoRx itself
	// collapses, inbound disco is starved in the shared rxLoop. lastDiscoRxNS
	// is the freshness of the newest received disco. Read via StatsLine or
	// /debug/xdpudp-disco.
	DiscoRx, DiscoTx atomic.Uint64
	lastDiscoRxNS    atomic.Int64
}

// discoMagic is disco.Magic ("TS💬" = 0x54 53 f0 9f 92 ac).
const discoMagic = "TS\xf0\x9f\x92\xac"

func isDisco(b []byte) bool { return len(b) >= 6 && string(b[:6]) == discoMagic }

// DiscoStats returns the fleet's disco receive/send totals and the age (ms) of
// the newest received disco, -1 if none. For the round-87 client-side hunt; a
// caller (tsswarm) publishes it on its debug mux.
func (p *Plane) DiscoStats() (rx, tx uint64, ageMs int64) {
	ageMs = -1
	if ns := p.lastDiscoRxNS.Load(); ns > 0 {
		ageMs = (time.Now().UnixNano() - ns) / 1e6
	}
	return p.DiscoRx.Load(), p.DiscoTx.Load(), ageMs
}

type portHandler struct {
	deliver func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)
}

type txq struct {
	mu   sync.Mutex
	sock *xdp.Socket
}

const (
	txStallAfter   = time.Millisecond
	txStallBackoff = 250 * time.Microsecond
)

// Open attaches AF_XDP to cfg.Iface, stealing cfg.Ports, and starts one RX
// goroutine per socket. The attach briefly bounces the link (up to ~10s in
// zero-copy mode), so callers should Open before any traffic-bearing setup.
func Open(cfg Config) (*Plane, error) {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	// SrcIP is the TX source; a receive-only plane (the sink) never builds a
	// frame, so it need not carry one.
	if !cfg.ReceiveHeavy && !cfg.SrcIP.Is4() {
		return nil, fmt.Errorf("xdpudp: SrcIP must be IPv4, got %v", cfg.SrcIP)
	}
	link, err := netlink.LinkByName(cfg.Iface)
	if err != nil {
		return nil, fmt.Errorf("xdpudp: interface %s: %w", cfg.Iface, err)
	}
	hw := link.Attrs().HardwareAddr
	if len(hw) != 6 {
		return nil, fmt.Errorf("xdpudp: %s has no 6-byte MAC", cfg.Iface)
	}

	opts := []xdp.Option{
		xdp.WithQueues(cfg.Queues),
		xdp.WithNeedWakeup(),
	}
	if cfg.TXOnly {
		opts = append(opts, xdp.WithFilter(xdp.MatchNone()))
	} else {
		opts = append(opts, xdp.WithUDPPorts(cfg.Ports...))
	}
	if cfg.TxFrames > 0 {
		opts = append(opts, xdp.WithTxFrames(cfg.TxFrames))
	}
	if cfg.ReceiveHeavy {
		opts = append(opts, xdp.WithReceiveHeavy())
	}
	if cfg.ZeroCopy {
		opts = append(opts, xdp.WithZeroCopy())
	}
	cfg.Logf("xdpudp: attaching AF_XDP to %s (%d ports, vlan %d); the link will blip",
		cfg.Iface, len(cfg.Ports), cfg.VLAN)
	fleet, err := xdp.Open(cfg.Iface, opts...)
	if err != nil {
		return nil, fmt.Errorf("xdpudp: open %s: %w (if another tsswarm owns it, stop it; escape hatch: ip link set dev %s xdp off)",
			cfg.Iface, err, cfg.Iface)
	}
	if !fleet.WaitLinkUp(20_000_000_000) { // 20s
		fleet.Close()
		return nil, fmt.Errorf("xdpudp: %s did not come up after XDP attach", cfg.Iface)
	}

	p := &Plane{cfg: cfg, fleet: fleet, stop: make(chan struct{})}
	copy(p.srcMAC[:], hw)
	p.macs = newMACResolver(p.stop, cfg.Logf)
	for _, s := range fleet.Sockets() {
		p.tx = append(p.tx, &txq{sock: s})
	}
	if !cfg.TXOnly {
		for qi, s := range fleet.Sockets() {
			p.wg.Add(1)
			// The queue index becomes the deliver worker id: the RX fastpath
			// keys its per-worker decrypt scratch and keypair ownership on it,
			// so it must be DISTINCT per concurrent rxLoop (a shared 0 would
			// race the scratch) and STABLE per flow (RSS pins a tuple to one
			// queue, so a client's keypair owner never flaps).
			go p.rxLoop(s, qi)
		}
	}
	// Report the mode the driver actually granted (read from XDP_OPTIONS, the
	// authoritative source), so a silent fall-back to copy mode is visible rather
	// than assumed. ZeroCopy=false here means the ixgbe zero-copy path was NOT
	// taken — worth knowing, since copy mode roughly halves the achievable rate.
	if info, ierr := fleet.Info(); ierr == nil {
		zc := "COPY"
		if info.ZeroCopy {
			zc = "zero-copy"
		}
		cfg.Logf("xdpudp: %s up, %d queues, mode=%s (%s), srcMAC %02x:%02x:%02x:%02x:%02x:%02x",
			cfg.Iface, fleet.NumQueues(), zc, info.XDPMode, hw[0], hw[1], hw[2], hw[3], hw[4], hw[5])
	} else {
		cfg.Logf("xdpudp: %s up, %d queues, srcMAC %02x:%02x:%02x:%02x:%02x:%02x (mode unknown: %v)",
			cfg.Iface, fleet.NumQueues(), hw[0], hw[1], hw[2], hw[3], hw[4], hw[5], ierr)
	}
	return p, nil
}

// Close stops the RX loops (fleet.Close wakes any blocked Poll with
// net.ErrClosed) and detaches the XDP program.
func (p *Plane) Close() error {
	close(p.stop)
	err := p.fleet.Close() // wakes Poll-blocked rx loops
	p.wg.Wait()
	return err
}

func (p *Plane) rxLoop(s *xdp.Socket, queue int) {
	defer p.wg.Done()
	for {
		select {
		case <-p.stop:
			return
		default:
		}
		s.Fill(s.NumFreeFillSlots())
		n, err := s.Poll(200_000_000) // 200ms; Close wakes with net.ErrClosed
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		descs := s.Receive(n)
		for i := range descs {
			dstIP, dstPort, srcIP, srcPort, payload, ok := ParseUDPFrame(s.GetFrame(descs[i]))
			if !ok {
				p.RxBad.Add(1)
				continue
			}
			h := p.handlers[dstPort].Load()
			if h == nil {
				p.RxNoPort.Add(1)
				continue
			}
			if isDisco(payload) {
				p.DiscoRx.Add(1)
				p.lastDiscoRxNS.Store(time.Now().UnixNano())
			}
			// deliver copies synchronously (tsconn.Conn.enqueue), so it is safe
			// to recycle the descriptor immediately after this loop.
			h.deliver(payload, srcIP, srcPort, dstIP, queue)
			p.RxPkts.Add(1)
		}
		s.Recycle(descs)
	}
}

// --- tsconn.Dataplane -------------------------------------------------------

// ClaimUDPPort routes IPv4 datagrams for port to deliver; a nil deliver
// releases the port. A second non-nil claim on a live port is a configuration
// error (two clients on one port) — it is applied but counted and logged,
// because the tsconn interface cannot return an error here.
func (p *Plane) ClaimUDPPort(port uint16, deliver func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)) {
	if deliver == nil {
		p.handlers[port].Store(nil)
		return
	}
	h := &portHandler{deliver: deliver}
	if old := p.handlers[port].Swap(h); old != nil {
		p.portCollisions.Add(1)
		p.cfg.Logf("xdpudp: WARNING port %d claimed twice: two clients on one port, RX is ambiguous", port)
	}
}

// ClaimUDPPort6 is a no-op: this plane is IPv4-only, and callers leave the
// tsconn Listener's IPv6 address unset so magicsock keeps a kernel v6 socket and
// never routes v6 through here.
func (p *Plane) ClaimUDPPort6(port uint16, deliver func(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int)) {
}

// QueueUDP transmits one datagram.
func (p *Plane) QueueUDP(src, dst netip.AddrPort, payload []byte) error {
	return p.QueueUDPBatch(src, dst, [][]byte{payload})
}

// QueueUDPBatch transmits a burst from one client (src) to the router (dst).
//
// Full-ring policy is BACKPRESSURE, not drop: on a full TX ring the call yields
// through transient pressure and enters a cancellable timer backoff if the
// stall persists, until the ring drains or the plane closes. TxStalls counts
// zero-send retries. A silent drop here would recreate the "sent is a lie"
// problem this transport exists to remove — a stalled magicsock send goroutine
// propagates real backpressure up into the pacer instead. The only genuine drop
// is TxNoMAC, when the next hop is not yet resolved (transient at startup).
func (p *Plane) QueueUDPBatch(src, dst netip.AddrPort, payloads [][]byte) error {
	if !src.Addr().Is4() || !dst.Addr().Is4() {
		return fmt.Errorf("xdpudp: IPv4 only (src %v dst %v)", src, dst)
	}
	for _, pl := range payloads {
		if isDisco(pl) {
			p.DiscoTx.Add(1)
		}
	}
	// The frame's Ethernet dst is the L3 next hop: the destination itself when
	// on-link (the tunnel arm's router endpoint), or the configured gateway when
	// dst is behind it (the plain-blast arm).
	hop := dst.Addr()
	if p.cfg.NextHop.IsValid() {
		hop = p.cfg.NextHop
	}
	mac := p.cfg.NextHopMAC
	if mac == ([6]byte{}) {
		var ok bool
		mac, ok = p.macs.lookup(hop)
		if !ok {
			p.TxNoMAC.Add(uint64(len(payloads)))
			return nil // WireGuard retries; the resolve is in flight
		}
	}
	q := p.tx[int(src.Port())%len(p.tx)]
	q.mu.Lock()
	defer q.mu.Unlock()

	off := 0
	var txStallSince time.Time
	for off < len(payloads) {
		select {
		case <-p.stop:
			return nil
		default:
		}
		n, err := q.sock.SendFunc(len(payloads)-off, func(i int, frame []byte) int {
			w := buildUDPFrame(frame, p.srcMAC, mac, p.cfg.VLAN, src, dst, payloads[off+i])
			if w == 0 {
				p.TxOversize.Add(1) // payload bigger than a UMEM frame; skip it
			}
			return w
		})
		if err != nil {
			// The socket is closed. Count what we could not deliver and stop:
			// returning the error would travel up through magicsock into
			// wireguard-go's per-batch Errorf, which logs once per batch for as
			// long as the sender keeps trying.
			p.TxClosed.Add(uint64(len(payloads) - off))
			break
		}
		off += n
		if n == 0 {
			// Ring full (SendFunc already kicked). Yield through transient
			// pressure, then use cancellable timer backoff if the stall persists.
			p.TxStalls.Add(1)
			if txStallSince.IsZero() {
				txStallSince = time.Now()
				runtime.Gosched()
				continue
			}
			if time.Since(txStallSince) < txStallAfter {
				runtime.Gosched()
				continue
			}
			timer := time.NewTimer(txStallBackoff)
			select {
			case <-p.stop:
				if !timer.Stop() {
					<-timer.C
				}
				return nil
			case <-timer.C:
			}
			continue
		}
		txStallSince = time.Time{}
	}
	p.TxPkts.Add(uint64(off))
	return nil
}

// WaitNextHop blocks until the TX next hop (or dst, when no NextHop is set) has
// a resolved MAC, or the timeout expires. A blaster must call this before it
// starts: otherwise its first million packets are counted as TxNoMAC drops while
// the kernel is still ARPing, which looks exactly like packet loss.
func (p *Plane) WaitNextHop(hop netip.Addr, timeout time.Duration) bool {
	if p.cfg.NextHopMAC != ([6]byte{}) {
		return true // pinned; nothing to resolve
	}
	deadline := time.Now().Add(timeout)
	for {
		if _, ok := p.macs.lookup(hop); ok {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-p.stop:
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TxPacketsQueued is the number of packets actually handed to the TX ring. Use
// this, never a caller-side batch count: a batch dropped for an unresolved next
// hop must not be reported as sent.
func (p *Plane) TxPacketsQueued() uint64 { return p.TxPkts.Load() }

// StatsLine renders one human-readable line of the plane's own counters plus the
// kernel-side fleet drops, for printing next to tsswarm's "sent" totals.
func (p *Plane) StatsLine() string {
	// The fleet is nil until Open() succeeds. Reporting stats on a
	// half-constructed plane should say so, not panic.
	var fs xdp.FleetStats
	if p.fleet != nil {
		fs, _ = p.fleet.Stats()
	}
	discoAge := int64(-1)
	if ns := p.lastDiscoRxNS.Load(); ns > 0 {
		discoAge = (time.Now().UnixNano() - ns) / 1e6
	}
	return fmt.Sprintf("xdpudp: tx %d (stalls %d, no-mac %d, oversize %d, closed %d)  rx %d (bad %d, no-port %d)  disco[rx %d tx %d rx-age-ms %d]  kernel[rx-drop %d rx-fill-empty %d tx-invalid %d]  port-collisions %d",
		p.TxPkts.Load(), p.TxStalls.Load(), p.TxNoMAC.Load(), p.TxOversize.Load(), p.TxClosed.Load(),
		p.RxPkts.Load(), p.RxBad.Load(), p.RxNoPort.Load(),
		p.DiscoRx.Load(), p.DiscoTx.Load(), discoAge,
		fs.RxDropped, fs.RxFillRingEmpty, fs.TxInvalidDescs, p.portCollisions.Load())
}
