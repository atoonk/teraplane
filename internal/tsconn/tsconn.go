// Package tsconn carries Tailscale's OUTER transport (the encrypted UDP to and
// from peers) on the Teraplane dataplane instead of a kernel UDP socket. It is
// a Tailscale-coupled package by design: Conn implements tailscale.com's
// nettype.PacketConn and net/batching.Conn contracts (the latter is why the
// x/net and tailscale.com imports below exist). The transport core itself --
// shard queues, port claims, the inline crypto fast paths -- lives in
// package wgconn, shared with the static WireGuard interface; this package is
// the magicsock-shaped adapter over it.
//
// It is the second half of the no-TUN work. Terminating the tunnel with a
// custom tun.Device (package tundev) puts the DECRYPTED packets on our dataplane,
// but by default magicsock still sends and receives the CIPHERTEXT through a
// kernel socket, so every packet crosses the kernel stack twice and, on a netdev
// the dataplane also taps, the ciphertext comes back as foreign traffic we have
// to read and discard. With this, the kernel is not in the datapath at all:
//
//	peer -> NIC -> dataplane graph -> ip4-local -> claimed UDP port -> magicsock
//	magicsock -> WriteToUDPAddrPort -> IP/UDP built here -> graph FIB/ARP -> NIC
//
// It implements tailscale.com/types/nettype.PacketConn, which is the interface
// magicsock's listenPacket returns.
package tsconn

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv6"
	"tailscale.com/net/packet"

	"github.com/atoonk/teraplane/internal/percpu"
	"github.com/atoonk/teraplane/internal/wgconn"
)

// Dataplane is the forwarding-plane seam the transport runs over. It is
// wgconn's interface; the alias keeps this package's consumers (and the
// alternative planes that implement it, e.g. internal/xdpudp) source-stable.
type Dataplane = wgconn.Dataplane

// TxFastPath is the inline transport-encrypt node as the engine holds it.
type TxFastPath = wgconn.TxFastPath

// PlaintextSink receives decrypted inner IP packets (implemented by
// *tundev.Device).
type PlaintextSink = wgconn.PlaintextSink

const maxDatagram = wgconn.MaxDatagram

// discoAdmit gates the queue-full disco eviction (TERAPLANE_DISCO_ADMIT,
// default on). It is an operational kill-switch: set 0 to restore pure
// drop-newest if the eviction is ever suspected of misbehaving on a queue that
// mutates under load.
var discoAdmit = sync.OnceValue(func() bool {
	return os.Getenv("TERAPLANE_DISCO_ADMIT") != "0"
})

// Conn is a nettype.PacketConn served by the dataplane: a wgconn.Core with the
// magicsock-facing surface (batching.Conn, *net.UDPAddr caching, Geneve and
// family refusals) on top.
type Conn struct {
	core  *wgconn.Core
	local netip.AddrPort

	// lastFrom caches the sender's *net.UDPAddr (magicsock asserts that
	// concrete type), one slot per shard: each shard has a single reader
	// goroutine, so a per-shard slot is race-free where one conn-wide cache
	// was a write race on the hot path.
	lastFrom     []*net.UDPAddr
	lastFromAddr []netip.AddrPort

	once sync.Once

	// Per-slot percpu TX counters, indexed by the DESTINATION'S OUTER PORT
	// rather than a worker id: the writers here are wireguard-go's per-peer
	// send goroutines, which carry no worker identity, and every client sits
	// on its own outer port. Same-peer writes are sequential in wireguard-go,
	// so a per-peer slot is exactly the line each goroutine can own. (RX's
	// version of this shared-line curve halved per-worker throughput at every
	// doubling; TX increments per BATCH, so the effect is bounded but the
	// shape is identical.)
	txPackets, txErrs percpu.Counter

	// Refusals that happen BEFORE the dataplane is asked, counted by reason.
	// These returns were once invisible (they sit above the txErrs increment),
	// which is what made a 20% TX gap unnameable. They are failure-path and
	// Geneve/Family are config-stable, so a plain atomic per reason is enough
	// -- no per-peer slotting needed.
	txRefClosed, txRefGeneve, txRefFamily atomic.Uint64

	rdDeadline atomic.Pointer[time.Time]
}

var _ net.PacketConn = (*Conn)(nil)

// batching.Conn / nettype.PacketConn conformance is asserted where tsnet
// consumes the Listener (a direct import here would be circular in tests);
// the ReadBatch/WriteBatchTo signatures below are those interfaces' contract.

// listen claims the UDP port on the dataplane, in local's address family, and
// returns the conn magicsock will use as its transport.
func listen(dp Dataplane, local netip.AddrPort, shards int) *Conn {
	core := wgconn.NewCore(wgconn.CoreConfig{
		DP:     dp,
		Shards: shards,
		// Disco survives full queues: round 109 measured Tailscale's trust
		// lapses to be disco pings dying in drop-newest behind bulk.
		Admit: func(p []byte) bool {
			return discoAdmit() && len(p) >= 6 && string(p[:6]) == discoMagic
		},
		Note: noteInboundDisco, // /debug/rxqueue: freshness of inbound disco
	})
	c := &Conn{
		core:         core,
		local:        local,
		lastFrom:     make([]*net.UDPAddr, core.NumShards()),
		lastFromAddr: make([]netip.AddrPort, core.NumShards()),
	}
	if local.Addr().Is4() {
		core.ClaimV4(local.Port())
	} else {
		core.ClaimV6(local.Port())
	}
	registerRxDebug(c) // /debug/rxqueue shard depths
	return c
}

// RxShards reports how many independently drainable receive queues this conn
// has, which is how many reader goroutines its consumer should run. It is the
// tailscale.com/net/batching ShardedConn contract.
func (c *Conn) RxShards() int { return c.core.NumShards() }

// rebind moves the conn to a fresh dataplane: sends go through it, and its
// workers deliver the port's ciphertext here. The old dataplane is assumed
// dead (a port-restart commit replaced it), so nothing is released there.
func (c *Conn) rebind(dp Dataplane) { c.core.Rebind(dp) }

func (c *Conn) dataplane() Dataplane { return c.core.DP() }

// ReadFromUDPAddrPort implements nettype.PacketConn.
func (c *Conn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	var timer <-chan time.Time
	if dl := c.rdDeadline.Load(); dl != nil && !dl.IsZero() {
		t := time.NewTimer(time.Until(*dl))
		defer t.Stop()
		timer = t.C
	}
	sh, d, err := c.core.RecvAny(timer)
	if err != nil {
		return 0, netip.AddrPort{}, err
	}
	n := copy(b, d.Buf[:d.N])
	from := d.From
	c.core.Recycle(sh, d)
	return n, from, nil
}

// WriteToUDPAddrPort implements nettype.PacketConn: hand the datagram to the
// graph, which does the FIB lookup, neighbour resolution and transmit.
func (c *Conn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	slot := int(addr.Port()) // per-peer counter slot; see txPackets
	select {
	case <-c.core.Closed():
		c.txRefClosed.Add(1)
		return 0, net.ErrClosed
	default:
	}
	if addr.Addr().Is4() != c.local.Addr().Is4() {
		c.txRefFamily.Add(1)
		return 0, errFamilyMismatch // magicsock keeps one conn per family
	}
	if err := c.dataplane().QueueUDP(c.local, addr, b); err != nil {
		c.txErrs.Inc(slot)
		return 0, err
	}
	c.txPackets.Inc(slot)
	return len(b), nil
}

// LocalAddr implements net.PacketConn.
func (c *Conn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IP(c.local.Addr().AsSlice()), Port: int(c.local.Port())}
}

// SetDeadline implements net.PacketConn. Only the read side has a deadline to
// set; see SetWriteDeadline.
func (c *Conn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

// SetWriteDeadline implements net.PacketConn as a no-op: writes hand the
// datagram to a queue and never block, so there is nothing for a write
// deadline to interrupt.
func (c *Conn) SetWriteDeadline(t time.Time) error { return nil }

// SetReadDeadline implements net.PacketConn.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.rdDeadline.Store(&t)
	return nil
}

// Close releases the dataplane port claim and unblocks any reader with
// net.ErrClosed. Idempotent.
func (c *Conn) Close() error {
	c.once.Do(func() {
		c.core.Close()
		unregisterRxDebug(c)
	})
	return nil
}

// stats reports the transport counters.
func (c *Conn) stats() (rx, rxDrops, tx, txErrs uint64) {
	rx, rxDrops = c.core.Stats()
	return rx, rxDrops, c.txPackets.Load(), c.txErrs.Load()
}

// TxRefusals breaks down datagrams the transport refused before the dataplane
// was asked. Kept separate from txErrs, which means "the dataplane said no".
type TxRefusals struct {
	Closed, Geneve, Family uint64
}

func (c *Conn) txRefusals() TxRefusals {
	return TxRefusals{
		Closed: c.txRefClosed.Load(),
		Geneve: c.txRefGeneve.Load(),
		Family: c.txRefFamily.Load(),
	}
}

// The refusal sentinels. Each names the actual reason: a caller (or its log
// line) must be able to tell a family fallback from a malformed address.
var (
	errNoV6Address       = errors.New("tsconn: no transport-address6 configured (IPv6 stays on the kernel socket)")
	errFamilyMismatch    = errors.New("tsconn: destination family does not match this conn's family")
	errGeneveUnsupported = errors.New("tsconn: geneve (peer relay) is not served by the dataplane (kernel fallback)")
	errBadAddr           = errors.New("tsconn: destination is not a UDP address")
	errBadNetwork        = errors.New("tsconn: network must be udp4 or udp6")
	errBadPort           = errors.New("tsconn: bad port")
	errEphemeralPort     = errors.New("tsconn: a dataplane transport needs a fixed port (set tailscale { port N; })")
)

// errBadShard keeps the historic name for the per-shard range error.
var errBadShard = wgconn.ErrBadShard

// --- net.PacketConn ---------------------------------------------------------
//
// Tailscale's packetListenerAdapter type-asserts the net.PacketConn it gets
// back to nettype.PacketConn, so a transport must satisfy BOTH.

// ReadFrom implements net.PacketConn on top of ReadFromUDPAddrPort.
func (c *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, ap, err := c.ReadFromUDPAddrPort(b)
	if err != nil {
		return n, nil, err
	}
	return n, &net.UDPAddr{IP: net.IP(ap.Addr().AsSlice()), Port: int(ap.Port())}, nil
}

// WriteTo implements net.PacketConn; addr must be a *net.UDPAddr.
func (c *Conn) WriteTo(b []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errBadAddr
	}
	ip, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return 0, errBadAddr
	}
	return c.WriteToUDPAddrPort(b, netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port)))
}

// Listener hands magicsock a dataplane-backed transport. It implements
// tailscale.com/types/nettype.PacketListener.
type Listener struct {
	DP Dataplane
	// Addr is the router IPv4 address the transport is sourced from and bound
	// to: the address peers reach this node on.
	Addr netip.Addr
	// Addr6, when valid, additionally serves the IPv6 transport from that
	// router address. When it is not set, magicsock's "udp6" request falls
	// back to a kernel socket.
	Addr6 netip.Addr
	// RxShards is how many receive queues (and therefore how many wireguard
	// receive goroutines) each conn gets. 0 or 1 keeps the single-queue
	// behaviour. Rounded down to a power of two, capped at wgconn.MaxRxShards.
	RxShards int
	mu       sync.Mutex
	fp       *wgconn.FastPath   // inline-decrypt node; nil when off
	fpTx     *wgconn.FastPathTx // inline-encrypt node; nil when off
	last4    *Conn
	last6    *Conn
}

// ListenPacket implements nettype.PacketListener. network is "udp4"/"udp6";
// each family is served from its configured address, and a family without an
// address falls back to the caller's kernel listener by returning an error.
func (l *Listener) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	var bind netip.Addr
	switch network {
	case "udp4":
		bind = l.Addr
	case "udp6":
		if !l.Addr6.IsValid() {
			return nil, errNoV6Address
		}
		bind = l.Addr6
	default:
		return nil, errBadNetwork
	}
	_, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, errBadPort
	}
	if port == 0 {
		// magicsock asked for any port. A tunnel transport wants a STABLE port
		// (peers cache the endpoint), so refuse rather than pick one silently:
		// the caller configures it.
		return nil, errEphemeralPort
	}
	// Under l.mu from the DP read through the store: Rebind mutates DP and
	// walks last4/last6, so a conn built from an unlocked read could bind the
	// dataplane a concurrent Rebind just retired and then be missed by that
	// Rebind's repair walk — permanently claimed on a dead runner.
	l.mu.Lock()
	defer l.mu.Unlock()
	c := listen(l.DP, netip.AddrPortFrom(bind, uint16(port)), l.RxShards)
	if l.fp != nil {
		c.core.SetFastPath(l.fp)
	}
	if network == "udp4" {
		l.last4 = c
	} else {
		l.last6 = c
	}
	return c, nil
}

// EnableFastPath turns on inline transport decrypt for every conn this listener
// serves, delivering plaintext to sink. Call before the node registers, then
// hand the returned observer to device.SetKeypairFunc so the fast path learns
// the negotiated keys.
//
// Returns nil when sink is nil (nothing to inject into).
func (l *Listener) EnableFastPath(sink PlaintextSink) *wgconn.FastPath {
	fp := wgconn.NewFastPath(sink)
	if fp == nil {
		return nil
	}
	l.mu.Lock()
	l.fp = fp
	for _, c := range []*Conn{l.last4, l.last6} {
		if c != nil {
			c.core.SetFastPath(fp)
		}
	}
	l.mu.Unlock()
	return fp
}

// FastPathStats reports the inline-decrypt counters (see wgconn.FastPath.Stats).
// All zero when the experiment is off.
func (l *Listener) FastPathStats() (decrypted, punted, failed, replayed, unallowed uint64) {
	l.mu.Lock()
	fp := l.fp
	l.mu.Unlock()
	return fp.Stats()
}

// FastPathOwnerPunts reports packets punted by the keypair owner CAS -- the
// direct measure of whether delivery-worker affinity is stable (it should be
// ~0 when each peer's traffic always arrives on one queue/worker).
func (l *Listener) FastPathOwnerPunts() uint64 {
	l.mu.Lock()
	fp := l.fp
	l.mu.Unlock()
	return fp.OwnerPunts()
}

// EnableTxFastPath installs the inline transport-encrypt node and returns it so
// the caller can publish the device once tsnet is up. The engine gates the
// experiment (TERAPLANE_WG_TX_FASTPATH) and only calls this when it is on, so
// there is a single enablement decision, made there.
//
// The batch is sized inside wgconn for the worker ceiling, so it stays inside
// the peer's replay window even after the runner is replaced by one with more
// workers. Returns nil (and logs) if it cannot be built, which the caller
// treats as "no TX fast path" rather than failing the node.
func (l *Listener) EnableTxFastPath(mtu int) TxFastPath {
	f, err := wgconn.NewFastPathTx(mtu)
	if err != nil {
		log.Printf("tsconn: inline TX encrypt disabled: %v", err)
		return nil
	}
	l.mu.Lock()
	l.fpTx = f
	l.mu.Unlock()
	return f
}

// TxFastPathStats reports the inline-encrypt counters (see
// wgconn.FastPathTx.Stats). All zero when the experiment is off.
func (l *Listener) TxFastPathStats() (encrypted, punted, noRoute, noSession, nonceExhausted, sendErr, noDevice uint64) {
	l.mu.Lock()
	f := l.fpTx
	l.mu.Unlock()
	return f.Stats()
}

// Stats sums the transport counters over the live conns (both families).
func (l *Listener) Stats() (rx, rxDrops, tx, txErrs uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range []*Conn{l.last4, l.last6} {
		if c == nil {
			continue
		}
		a, b, cc, d := c.stats()
		rx, rxDrops, tx, txErrs = rx+a, rxDrops+b, tx+cc, txErrs+d
	}
	return
}

// TxRefusals sums the pre-dataplane refusals over the live conns.
func (l *Listener) TxRefusals() (r TxRefusals) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range []*Conn{l.last4, l.last6} {
		if c == nil {
			continue
		}
		x := c.txRefusals()
		r.Closed += x.Closed
		r.Geneve += x.Geneve
		r.Family += x.Family
	}
	return
}

// RxShardCount reports how many receive shards the live conns use, which is
// what the configured RxShards was rounded to. 0 when no conn is up yet.
func (l *Listener) RxShardCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range []*Conn{l.last4, l.last6} {
		if c != nil {
			return c.RxShards()
		}
	}
	return 0
}

// Rebind moves the transport to a fresh dataplane after a port-restart commit
// replaced the old one: future listens and sends use it, and every live conn
// re-claims its port there so inbound ciphertext reaches the tunnel again.
// Without this the conns kept queueing into the stopped runner and the tunnel
// silently went dark until the daemon restarted.
func (l *Listener) Rebind(dp Dataplane) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.DP = dp
	for _, c := range []*Conn{l.last4, l.last6} {
		if c == nil {
			continue
		}
		select {
		case <-c.core.Closed():
			continue // never resurrect a dead conn's claim on the fresh runner
		default:
		}
		c.rebind(dp)
	}
}

// --- batching.Conn -----------------------------------------------------------
//
// Tailscale's magicsock upgrades a transport to batched i/o when it implements
// tailscale.com/net/batching.Conn (via a small patch to TryUpgradeToConn that
// honors an already-batching conn). This removes the per-datagram cost on both
// directions: wireguard-go hands sends in batches of up to 128, which become
// ONE queue lock and ONE worker wakeup here, and reads drain the inbound queue
// into a whole message batch per call instead of one channel op per packet.
// The per-packet path was 5.5% of router CPU in magicsock bookkeeping alone,
// and every eliminated allocation lowers GC pressure, which showed up as
// fill-ring starvation tails on the AF_XDP rings.

// ReadBatch implements batching.Conn: block for the first datagram, then drain
// without blocking. msgs[i].Addr is a *net.UDPAddr (magicsock asserts that
// concrete type); OOB is left empty (no GRO coalescing here).
// ReadBatch drains the WHOLE conn: every shard, in one call. A consumer that
// runs one goroutine per shard must call ReadBatchShard instead -- mixing the
// two would have two goroutines drain the same shard and lose the per-peer
// ordering sharding exists to keep.
func (c *Conn) ReadBatch(msgs []ipv6.Message, flags int) (int, error) {
	if c.core.NumShards() == 1 {
		return c.ReadBatchShard(0, msgs, flags)
	}
	if len(msgs) == 0 {
		return 0, nil
	}
	timer, stop := c.readTimer()
	defer stop()
	sh, d, err := c.core.RecvAny(timer)
	if err != nil {
		return 0, err
	}
	c.fill(&msgs[0], sh, d)
	// Round-robin the rest so one busy shard cannot starve the others.
	n := 1
	for progress := true; progress && n < len(msgs); {
		progress = false
		for si := 0; si < c.core.NumShards(); si++ {
			if n == len(msgs) {
				break
			}
			if d := c.core.TryRecvShard(si); d != nil {
				c.fill(&msgs[n], si, d)
				n++
				progress = true
			}
		}
	}
	return n, nil
}

// ReadBatchShard drains one shard: block for the first datagram, then take what
// is already queued without blocking. msgs[i].Addr is a *net.UDPAddr (magicsock
// asserts that concrete type); OOB is left empty (no GRO coalescing here).
//
// It is the tailscale.com/net/batching ShardedConn contract. Exactly one
// goroutine may be in ReadBatchShard for a given shard at a time, which is what
// the caller running one goroutine per shard guarantees.
func (c *Conn) ReadBatchShard(shard int, msgs []ipv6.Message, flags int) (int, error) {
	if shard < 0 || shard >= c.core.NumShards() {
		return 0, errBadShard
	}
	if len(msgs) == 0 {
		return 0, nil
	}
	timer, stop := c.readTimer()
	defer stop()
	d, err := c.core.RecvShard(shard, timer)
	if err != nil {
		return 0, err
	}
	c.fill(&msgs[0], shard, d)
	n := 1
	for n < len(msgs) {
		d := c.core.TryRecvShard(shard)
		if d == nil {
			return n, nil
		}
		c.fill(&msgs[n], shard, d)
		n++
	}
	return n, nil
}

// readTimer returns this read's deadline channel (nil when none) and the stop
// func to defer.
func (c *Conn) readTimer() (<-chan time.Time, func()) {
	dl := c.rdDeadline.Load()
	if dl == nil || dl.IsZero() {
		return nil, func() {}
	}
	t := time.NewTimer(time.Until(*dl))
	return t.C, func() { t.Stop() }
}

// fill copies one datagram into a message and recycles the buffer.
func (c *Conn) fill(m *ipv6.Message, shard int, d *wgconn.Dgram) {
	m.N = copy(m.Buffers[0], d.Buf[:d.N])
	m.NN = 0
	m.Addr = c.udpAddr(shard, d.From)
	c.core.Recycle(shard, d)
}

// udpAddr returns the sender address as the *net.UDPAddr magicsock expects,
// reusing the previous value when the sender has not changed. Sharding by
// source means a shard sees few distinct senders, so this hits far more often
// than it did as one conn-wide cache.
func (c *Conn) udpAddr(shard int, from netip.AddrPort) *net.UDPAddr {
	if c.lastFrom[shard] != nil && from == c.lastFromAddr[shard] {
		return c.lastFrom[shard]
	}
	a := &net.UDPAddr{IP: net.IP(from.Addr().AsSlice()), Port: int(from.Port())}
	c.lastFrom[shard], c.lastFromAddr[shard] = a, from
	return a
}

// payloadsPool recycles the slice-header array WriteBatchTo hands down. Headers
// only: the buffers they point at belong to the caller.
var payloadsPool = sync.Pool{New: func() any { s := make([][]byte, 0, 256); return &s }}

// WriteBatchTo implements batching.Conn: the whole batch is built and handed
// to the forwarding worker under one queue lock with one wakeup.
// Geneve encapsulation (peer relay) is not carried by this transport.
func (c *Conn) WriteBatchTo(buffs [][]byte, addr netip.AddrPort, geneve packet.GeneveHeader, offset int) error {
	slot := int(addr.Port()) // per-peer counter slot; see txPackets
	select {
	case <-c.core.Closed():
		c.txRefClosed.Add(uint64(len(buffs)))
		return net.ErrClosed
	default:
	}
	if geneve.VNI.IsSet() {
		c.txRefGeneve.Add(uint64(len(buffs)))
		return errGeneveUnsupported // peer-relay Geneve stays on the kernel fallback
	}
	if addr.Addr().Is4() != c.local.Addr().Is4() {
		c.txRefFamily.Add(uint64(len(buffs)))
		return errFamilyMismatch
	}
	// Pooled: this array only carries slice headers into QueueUDPBatch, which
	// has copied what it needs by the time it returns. One allocation per
	// batch on the hottest path is worth removing (makeslice here plus the
	// twin in QueueUDPBatch was ~1.9% of the box at 2.5M pps).
	pp := payloadsPool.Get().(*[][]byte)
	payloads := (*pp)[:0]
	for _, b := range buffs {
		payloads = append(payloads, b[offset:])
	}
	err := c.dataplane().QueueUDPBatch(c.local, addr, payloads)
	*pp = payloads[:0]
	payloadsPool.Put(pp)
	if err != nil {
		c.txErrs.Add(slot, uint64(len(buffs)))
		return err
	}
	c.txPackets.Add(slot, uint64(len(buffs)))
	return nil
}
