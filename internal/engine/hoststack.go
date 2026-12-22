package engine

// Boot-time wiring of the userspace host TCP/IP stack (package hoststack, gVisor
// netstack). Off unless EnableHostStack is called (a daemon flag). The stack is
// bound to the router's own addresses; its egress is funneled to the dataplane
// via runner.InjectLocal, and the dataplane punts inbound router-addressed
// traffic to it (runner.SetLocalStack). This is the Phase-0 spike: it also
// starts a debug TCP echo listener so an e2e can prove userspace TCP termination
// on a dataplane IP. Real applications (a BGP speaker) bind the stack later.
//
// See docs/DESIGN-HOST-STACK.md.

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/hoststack"
	"github.com/atoonk/teraplane/internal/runner"
)

// HostStackDebugPort is the TCP port the spike's echo listener binds on every
// router address, so an e2e can connect and confirm the datapath terminates TCP.
const HostStackDebugPort = 7777

// EnableHostStack builds the host stack over the router's current addresses,
// attaches it to the dataplane, and starts the debug echo listener. Boot-time,
// idempotent-ish (a second call is a no-op). mtu is the stack's link MTU.
func (e *Engine) EnableHostStack(mtu int, log *slog.Logger) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.enableHostStackLocked(routerAddrs(e.active.Load().Effective), mtu, log, e.hostStackDemo)
}

// enableHostStackLocked is the core of EnableHostStack; the caller holds e.mu and
// supplies the router addresses to bind (the boot path reads them from the active
// config; the commit path passes the config being committed). demo starts the
// spike echo/HTTP listeners -- only the explicit -host-stack flag asks for those;
// the automatic path leaves them off so an auto-enabled stack exposes no services.
func (e *Engine) enableHostStackLocked(addrs []netip.Prefix, mtu int, log *slog.Logger, demo bool) error {
	if e.host != nil {
		return nil
	}
	run := e.run.Load()

	// GSO egress socket: PACKET_VNET_HDR so netstack super-segments go to the wire
	// whole and the kernel/veth segments them (the kernel's own trick).
	gtx, err := afpacket.OpenVirtioTx()
	if err != nil {
		return fmt.Errorf("host stack: %w", err)
	}

	// Outbound decoupling: onOut runs synchronously inside netstack processing on
	// a worker goroutine (InjectInbound is synchronous). It copies + queues; a
	// dedicated pump goroutine (single-threaded, so ordered and lock-free) does the
	// wire egress. Same shape as wireguard-go's tun/netstack drain loop.
	// The pump and the callback below get this enable's own queue, stop
	// channel and socket as values, not through the Engine: a stop and the
	// next enable run on another goroutine.
	out := make(chan hostPkt, 2048)
	done := make(chan struct{})
	e.hostDone = done
	e.hostStackLog = log
	hostGSO := envknob.Get("HOST_STACK_GSO") != "" // opt-in HW-TSO super-frames (real NIC; reorders on veth)
	s, err := hoststack.New(addrs, mtu, hostGSO, hostEnqueue(out))
	if err != nil {
		gtx.Close()
		return err
	}
	e.host = s
	e.hostPumped = make(chan struct{})
	go e.hostPump(out, done, e.hostPumped, gtx)
	if envknob.Get("HOST_STACK_STATS") != "" {
		go e.hostStatsLoop(log, done)
	}
	run.SetLocalStack(s)

	// Demo listeners (only the explicit -host-stack flag): a :7777 echo server and
	// a :80 HTTP hello-world, the canonical "run an app on a dataplane IP" example.
	// The automatic (bgp-driven) path skips these so it binds no services -- the
	// stack terminates only what an in-process speaker (GoBGP) explicitly listens on.
	if demo {
		// One DUAL-STACK listener per port: an unspecified IPv6 bind accepts
		// IPv4 too (v4-mapped), and the stack refuses a second bind of the
		// same port for the other family. A v4-only listener answered every
		// IPv6 connection with a refusal that reads like a broken datapath,
		// which matters now that a router address can be a dual-stack tailnet
		// address reached over the tunnel.
		listenAny := func(port uint16) (net.Listener, error) {
			ln, err := s.ListenTCP(netip.AddrPortFrom(netip.IPv6Unspecified(), port))
			if err != nil { // no IPv6 in this stack: fall back to IPv4-only
				return s.ListenTCP(netip.AddrPortFrom(netip.IPv4Unspecified(), port))
			}
			return ln, nil
		}
		if ln, err := listenAny(HostStackDebugPort); err != nil {
			if log != nil {
				log.Warn("host-stack echo listener", "err", err)
			}
		} else {
			e.hostLns = append(e.hostLns, ln)
			go hostEchoServe(ln)
		}
		if ln, err := listenAny(80); err != nil {
			if log != nil {
				log.Warn("host-stack http listener", "err", err)
			}
		} else {
			e.hostLns = append(e.hostLns, ln)
			go http.Serve(ln, hostDemoMux())
		}
	}

	// Addresses a tailnet already assigned are router-owned but absent from
	// the config, so they are not in addrs. Add them now: the stack can be
	// enabled after a node came online (a commit that adds a bgp block, say),
	// and without this it would silently refuse everything sent to the node's
	// own tunnel address. The learn path (tsBindLearnedAddrs) adds them the
	// other way round and also rebinds BGP; no rebind is needed HERE because
	// any speaker is started after this call and binds the address normally.
	for _, n := range e.tsNodes {
		n.mu.Lock()
		learned := append([]netip.Prefix(nil), n.addrs...)
		n.mu.Unlock()
		for _, a := range learned {
			if err := s.AddAddress(a); err != nil && log != nil {
				log.Warn("host-stack tailnet address", "interface", n.name, "addr", a, "err", err)
			}
		}
	}

	if log != nil {
		log.Info("host stack up", "addresses", len(addrs), "mtu", mtu, "demo-listeners", demo)
	}
	return nil
}

// hostDemoMux is the demo HTTP application served on the host stack. "/" is the
// hello world; "/bulk" and "/sink" exist to measure throughput through the stack.
func hostDemoMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hello from the host stack")
	})
	// GET /bulk?mb=N — stream N MiB, to measure stack->client (TX) throughput.
	mux.HandleFunc("/bulk", func(w http.ResponseWriter, r *http.Request) {
		mb := 100
		if v := r.URL.Query().Get("mb"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				mb = n
			}
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		io.CopyN(w, &patternReader{}, int64(mb)<<20)
	})
	// POST /sink — drain the body, to measure client->stack (RX) throughput.
	mux.HandleFunc("/sink", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprintf(w, "sank %d bytes\n", n)
	})
	return mux
}

// patternBlock is a fixed, non-uniform 4096-byte block: byte i = (i*167+13)&0xff.
// The download endpoint streams it repeated, so a client can verify every byte
// (data == block repeated) — catching GSO/checksum corruption or truncation that
// a stream of zeros would hide. The client regenerates the same block:
// bytes((i*167+13)&0xff for i in range(4096)).
var patternBlock = func() [4096]byte {
	var b [4096]byte
	for i := range b {
		b[i] = byte(i*167 + 13)
	}
	return b
}()

// patternReader streams patternBlock repeated, tracking the running offset so it
// is byte-position-deterministic across Read boundaries.
type patternReader struct{ off int }

func (p *patternReader) Read(buf []byte) (int, error) {
	for i := range buf {
		buf[i] = patternBlock[p.off&4095]
		p.off++
	}
	return len(buf), nil
}

// hostPkt is one outbound packet from the stack plus its GSO/checksum descriptor.
type hostPkt struct {
	ip  []byte
	gso hoststack.GSOInfo
}

// egressL2 caches the resolved wire header for a destination.
type egressL2 struct {
	l2      []byte // Ethernet header (dst|src|ethertype), possibly VLAN-tagged
	ifIndex int
}

// egressKey keys the L2 cache by both destination and routing table, so a BGP
// peer that moves between VRFs (or two peers with the same IP in different VRFs,
// theoretical) never returns a stale header resolved in the wrong table.
type egressKey struct {
	dst   netip.Addr
	table string
}

// peerTableForDst returns the routing table a host-stack destination is
// resolved in, and whether the configuration names it for dst: dst is a BGP
// neighbor, in a VRF, in main by name, or in main for want of a `table`
// (every neighbor is registered in e.peerTable). For any other destination
// "main" is only where the resolver looks, not a statement of where its
// packets belong.
func (e *Engine) peerTableForDst(dst netip.Addr) (table string, isPeer bool) {
	return peerTableIn(e.peerTable.Load(), dst)
}

// peerTableIn is peerTableForDst in one published neighbor map (nil: none).
func peerTableIn(pt *map[netip.Addr]string, dst netip.Addr) (table string, isPeer bool) {
	if pt != nil {
		if t, ok := (*pt)[dst]; ok {
			if t == "" {
				t = "main"
			}
			return t, true
		}
	}
	return "main", false
}

// hostEnqueue is the stack's egress callback: it copies the packet and
// queues it for the pump, or counts it dropped when the queue is full.
//
// Never a blocking send: the stack calls this under its own drain lock, from
// a worker too (a packet the dataplane hands the stack is answered in that
// call), and the pump can be waiting for that worker.
func hostEnqueue(out chan<- hostPkt) func(ip []byte, gso hoststack.GSOInfo) {
	return func(ip []byte, gso hoststack.GSOInfo) {
		hsEnq.Add(1)
		if len(ip) > 1500 {
			hsBig.Add(1)
		}
		p := hostPkt{ip: append([]byte(nil), ip...), gso: gso} // view is recycled on return
		select {
		case out <- p:
			// The deepest the queue has been. An estimate when two callers
			// race for it, which is all a high-water mark needs to be.
			if n := uint64(len(out)); n > hsQueueHigh.Load() {
				hsQueueHigh.Store(n)
			}
		default: // queue full: drop (TCP retransmits)
			hsDropQueueFull.Add(1)
		}
	}
}

// hostPump drains the netstack egress queue. A packet for a destination with
// a kernel netdev goes straight to the wire via the PACKET_VNET_HDR socket:
// prepend the resolved Ethernet header + a virtio-net header describing the
// GSO/checksum offload, and let the kernel segment. That bypasses the
// forwarding graph for host-stack TX (the reason it can hit line rate); RX
// still goes through the graph into the stack. A packet only the graph can
// send is made ready here and handed to the graph queue, which a goroutine
// of its own empties into the graph (hostGraphConsume): this one never waits
// for a worker to take a packet. Single goroutine, so ordering is preserved
// and the L2 cache needs no lock.
//
// What still waits for a worker here is the first packet to a destination:
// its way out is resolved on one (ResolveEgressInTable), once, and
// remembered.
//
// The pump owns the socket and is the one that closes it, after its last send.
// A stop used to close it and clear the Engine's pointer while the pump could
// still be sending the session's closing packets, and the daemon then died on
// a nil socket during shutdown.
//
// A stop ends both goroutines from here, in order: the pump sends what the
// stack still queues (pumpHostPkts), then closes the graph queue, which only
// it writes to; the consumer submits what the queue still holds and returns;
// then pumped is closed. Whoever waits on pumped has waited for the last
// packet of both ways out.
func (e *Engine) hostPump(out <-chan hostPkt, done <-chan struct{}, pumped chan<- struct{}, gtx *afpacket.VirtioTx) {
	defer close(pumped)
	defer gtx.Close()
	e.pumpHostEgress(out, done, newHostEgressState(gtx.Send, newHostGraphQueue()))
}

// pumpHostEgress is hostPump with the pump's state made by the caller. It
// returns when both goroutines have sent their last packet.
func (e *Engine) pumpHostEgress(out <-chan hostPkt, done <-chan struct{}, st *hostEgressState) {
	consumed := make(chan struct{})
	go e.hostGraphConsume(st.graphq, consumed)
	pumpHostPkts(out, done, make(chan struct{}), func(p hostPkt) { e.addHostPkt(p, st) }, st.endDrain)
	close(st.graphq.ch) // by the goroutine that writes to it, and no other
	<-consumed
}

// hostDrainBatch bounds one drain of the egress queue, and how many packets
// one command to a worker carries. At 64 the command costs a sixth of what
// its packets cost one by one, and both are still short: the pump looks for
// a stop, and a worker for its next command, between two of them.
const hostDrainBatch = 64

// hostGraphQueueDepth is how many packets wait for the forwarding graph. The
// consumer keeps up with the stack in the steady state; the queue is for the
// moments a worker takes no command, 20 to 35 ms once or twice in a large
// withdrawal, while the stack goes on at 130,000 packets a second or more.
// Measured on a 10G pair with 100,000 routes sent to two neighbors behind an
// irb unit, and with every session on a dpdk port, the deepest it got was
// 5,100: 4,096 was too few (it overflowed in seven of ten fresh daemons, and
// a neighbor whose packets were dropped took up to a minute to catch up),
// and 16,384 was never used further than 8,192. More neighbors reached
// through the graph, or a larger table, need more. The payloads are the
// copies the egress queue made, not copied again: a full queue of 1,500-byte
// packets keeps 11.7 MiB.
const hostGraphQueueDepth = 8192

// hostGraphQueue carries packets from the pump to the goroutine that
// injects them (hostGraphConsume). Only the packet and the name of its table
// cross it: nothing of a runner, which may be another by the time the packet
// is injected. One goroutine offers and closes, one takes.
type hostGraphQueue struct {
	ch chan runner.HostInject
	// offered counts the packets the queue took, and is the pump's alone.
	// submitted counts those the consumer is done with, and progress is
	// poked when it moves: waitSubmitted is the only reader of either.
	offered   uint64
	submitted atomic.Uint64
	progress  chan struct{}
}

func newHostGraphQueue() *hostGraphQueue {
	return &hostGraphQueue{ch: make(chan runner.HostInject, hostGraphQueueDepth), progress: make(chan struct{}, 1)}
}

// offer queues a packet for the graph without waiting, or counts it dropped
// when the queue is full: it alone is lost, and nothing the pump has for a
// port is held up.
func (q *hostGraphQueue) offer(in runner.HostInject) {
	select {
	case q.ch <- in:
		q.offered++
		if n := uint64(len(q.ch)); n > hsGraphQueueHigh.Load() {
			hsGraphQueueHigh.Store(n)
		}
	default:
		hsDropGraphQueueFull.Add(1)
	}
}

// waitSubmitted returns when every packet offered so far has been submitted
// to the graph (or accounted for as not). The pump calls it in one case
// only, see addHostPkt.
func (q *hostGraphQueue) waitSubmitted() {
	for q.submitted.Load() < q.offered {
		<-q.progress
	}
}

// hostGraphConsume injects what the pump queued, until the pump closes the
// queue: it waits for one packet, takes what else is already there, up to
// hostDrainBatch in all, and submits them in one command to a worker. It
// never waits for more, so a lone packet leaves at once, and under load the
// batch grows with the backlog.
//
// It holds no lock of the Engine's and reads only e.run: a commit or a
// shutdown that waits for it while holding the Engine's lock cannot be
// waiting for itself.
func (e *Engine) hostGraphConsume(q *hostGraphQueue, consumed chan<- struct{}) {
	defer close(consumed)
	batch := make([]runner.HostInject, 0, hostDrainBatch)
	for in := range q.ch {
		batch = q.fill(append(batch, in))
		e.submitHostGraph(batch)
		q.done(batch)
		batch = batch[:0]
	}
}

// fill adds to batch what the queue holds right now, up to hostDrainBatch.
func (q *hostGraphQueue) fill(batch []runner.HostInject) []runner.HostInject {
	for len(batch) < hostDrainBatch {
		select {
		case in, ok := <-q.ch:
			if !ok {
				return batch
			}
			batch = append(batch, in)
		default:
			return batch
		}
	}
	return batch
}

// done says the batch was submitted, and drops its packet references so a
// quiet stack does not pin the last batch's copies.
func (q *hostGraphQueue) done(batch []runner.HostInject) {
	q.submitted.Add(uint64(len(batch)))
	clear(batch)
	select {
	case q.progress <- struct{}{}:
	default:
	}
}

// pumpHostPkts sends what the stack queues until done is closed, and then
// what the stack still has to say: the sessions were closed just before, and
// their last packets (a BGP Cease, a FIN) are queued by the stack's own
// goroutines, some of them after done. Stopping at once left a peer holding a
// session, and the routes it learned on it, until its hold timer ran out. It
// stops when nothing has come for hostDrainIdle, or after hostDrainMax, and
// closes pumped.
//
// It works in drains: it blocks for one packet, takes whatever else is
// already queued (up to hostDrainBatch in all), hands each to add in the
// order it arrived, and then calls flush, which ends the drain. It never
// waits for a drain to fill: at a trickle every drain is one packet.
func pumpHostPkts(out <-chan hostPkt, done <-chan struct{}, pumped chan<- struct{}, add func(hostPkt), flush func()) {
	defer close(pumped)
	drain := func(p hostPkt) {
		add(p)
	more:
		for n := 1; n < hostDrainBatch; n++ {
			select {
			case p = <-out:
				add(p)
			default:
				break more
			}
		}
		flush()
	}
	for stopping := false; !stopping; {
		select {
		case p := <-out:
			drain(p)
		case <-done:
			stopping = true
		}
	}
	end := time.After(hostDrainMax)
	for {
		select {
		case p := <-out:
			drain(p)
		case <-time.After(hostDrainIdle):
			return
		case <-end:
			return
		}
	}
}

const (
	hostDrainIdle = 50 * time.Millisecond
	hostDrainMax  = time.Second
)

// hostEgressState is the pump goroutine's private working set: the resolved
// header cache, the destinations whose permanent failure has already been
// logged (so a retransmitting session logs once, not per packet), and the
// reused frame scratch. One goroutine owns it, so none of it needs a lock.
type hostEgressState struct {
	cache  map[egressKey]egressL2
	warned map[egressKey]bool
	frame  []byte
	wire   func(ifIndex int, h afpacket.VirtioHdr, frame []byte) error // the pump's wire socket's Send

	// The drain in hand. peers is the neighbor map every packet of the drain
	// is classified by, so a destination's table cannot change in the middle
	// of one.
	draining bool
	peers    *map[netip.Addr]string

	// graphq is where a packet for the forwarding graph goes. viaGraph is
	// the destinations found to be reached that way, kept apart from the
	// cache so that it outlives an entry of it: see addHostPkt.
	graphq   *hostGraphQueue
	viaGraph map[egressKey]struct{}
}

func newHostEgressState(wire func(int, afpacket.VirtioHdr, []byte) error, q *hostGraphQueue) *hostEgressState {
	return &hostEgressState{
		cache:    map[egressKey]egressL2{},
		warned:   map[egressKey]bool{},
		frame:    make([]byte, 0, 1<<16),
		wire:     wire,
		graphq:   q,
		viaGraph: map[egressKey]struct{}{},
	}
}

// endDrain ends a drain: the next packet starts another, with the neighbor
// map as it is then.
func (st *hostEgressState) endDrain() { st.draining, st.peers = false, nil }

// warnOnce logs a permanently unresolvable destination the first time it is
// seen. Bounded: past hostWarnLimit distinct destinations it stops recording,
// so a scanning workload cannot grow the map without limit.
const hostWarnLimit = 256

// hostViaGraphLimit bounds the record of destinations reached through the
// graph, as hostWarnLimit bounds the other: past it the pump stops
// recording, and treats every destination that turns up behind a port as
// one that may have packets queued for the graph.
const hostViaGraphLimit = 4096

func (st *hostEgressState) warnOnce(key egressKey, status dataplane.EgressStatus, log *slog.Logger) {
	if st.warned[key] || len(st.warned) >= hostWarnLimit {
		return
	}
	st.warned[key] = true
	log.Warn("host stack cannot reach a destination and will not retry into a fix",
		"dst", key.dst, "table", key.table, "reason", status.String(),
		"hint", "the egress port has no kernel netdev (memif/vhost-user), so locally originated traffic -- BGP included -- cannot leave through it")
}

// addHostPkt takes the next packet of a drain. It resolves the wire header
// (cached per dst and table), builds the virtio-net header from the GSO
// descriptor, and transmits; both IP families. A destination only the
// forwarding graph can reach is not sent here: the resolver answers
// runner.TunnelIfIndex for a neighbor on an irb unit, across a loopback pair
// or through a tunnel, and for a dpdk port with no kernel netdev, and such a
// packet is made ready and handed to the graph queue. The frame scratch is
// kept in st for the next packet.
//
// Order is kept within a flow, which is all TCP asks: the packets of one
// destination and table all leave the same way, the queued ones in the
// order they came. A packet written to a port waits for nothing that is
// queued for the graph, with one exception: a destination that was reached
// through the graph and, resolved afresh, is now behind a port. Its earlier
// packets may still be queued, so that first packet waits until everything
// queued before it has been submitted.
func (e *Engine) addHostPkt(p hostPkt, st *hostEgressState) {
	frame := st.frame
	defer func() { st.frame = frame }()
	if !st.draining {
		st.draining, st.peers = true, e.peerTable.Load()
	}
	if len(p.ip) < 20 {
		hsDropMalformed.Add(1)
		return
	}
	// Destination address: IPv4 header has it at [16:20], IPv6 at [24:40].
	var dst netip.Addr
	switch p.ip[0] >> 4 {
	case 4:
		dst = netip.AddrFrom4([4]byte(p.ip[16:20]))
	case 6:
		if len(p.ip) < 40 {
			hsDropMalformed.Add(1)
			return
		}
		dst = netip.AddrFrom16([16]byte(p.ip[24:40]))
	default:
		hsDropMalformed.Add(1)
		return
	}
	// Resolve in the destination's table (main for everything but a VRF-bound BGP
	// peer). The table is recomputed per packet from the atomically-published map
	// (as this drain found it), so a peer moving VRFs yields a new cache key and
	// a fresh resolve — no explicit invalidation needed.
	table, isPeer := peerTableIn(st.peers, dst)
	key := egressKey{dst: dst, table: table}
	eg, ok := st.cache[key]
	if !ok {
		r := e.run.Load()
		if r == nil {
			hsDropNoRunner.Add(1)
			return
		}
		l2, ifidx, status := r.ResolveEgressInTable(dst, key.table)
		if status == dataplane.EgressStopped {
			// The runner still held here has no workers (a port restart is
			// replacing it): nothing was resolved, so nothing is remembered.
			hsDropNoRunner.Add(1)
			return
		}
		if status != dataplane.EgressOK {
			// Counted by reason: EgressPending clears itself when ARP answers
			// and TCP retransmits into a working session, while EgressNoNetdev
			// never will -- so that one also says so in the log, once.
			hsDropResolve[status].Add(1)
			if status == dataplane.EgressNoNetdev {
				st.warnOnce(key, status, e.hostLog())
			}
			return
		}
		eg = egressL2{l2: l2, ifIndex: ifidx}
		st.cache[key] = eg
		if _, was := st.viaGraph[key]; ifidx == runner.TunnelIfIndex {
			if !was && len(st.viaGraph) < hostViaGraphLimit {
				st.viaGraph[key] = struct{}{}
			}
		} else if was || len(st.viaGraph) >= hostViaGraphLimit {
			// What was remembered of this destination went, and it is now
			// behind a port: its earlier packets leave first. (With the
			// record of such destinations full, any destination may be one.)
			delete(st.viaGraph, key)
			st.graphq.waitSubmitted()
		}
	}

	// A destination that leaves through a userspace tunnel has no kernel
	// netdev to write to: the tunnel lives inside the forwarding graph, which
	// encrypts on egress. Inject instead of sending to a socket. Without this
	// the host stack could never answer anything over a tunnel (the packet was
	// silently dropped as unroutable), so a routing daemon peering across the
	// tunnel never got past the first SYN. A neighbor on an irb unit is
	// reached the same way: the bridge domain, not this pump, knows which
	// member port and VLAN tag the frame leaves with.
	//
	// TunnelIfIndex is older than its meaning: it is the resolver's answer
	// for every destination reachable only through the graph (an irb unit,
	// a loopback pair, a tunnel, a dpdk port without a netdev).
	if eg.ifIndex == runner.TunnelIfIndex {
		// The graph has no checksum-completion or segmentation node, so
		// anything the stack left for hardware must be finished here: a
		// super-segment cannot be finished (drop it, counted; TCP falls back
		// to MSS-sized sends), and a partial L4 checksum is completed in
		// software. Injecting either as-is fed the tunnel packets that died
		// unverifiable at the far end.
		// Same single-segment test as the wire path below: only a payload
		// EXCEEDING one MSS is a real super-segment. Testing len against
		// L3HdrLen+MSS alone would drop legitimate single-MSS packets (the
		// TCP header length is the difference). The drop is counted; the
		// stack retransmits (whether it then segments smaller is up to it).
		if p.gso.Kind != 0 && p.gso.MSS > 0 {
			if tcpOff := int(p.gso.L3HdrLen); tcpOff+13 <= len(p.ip) {
				hdrLen := tcpOff + int(p.ip[tcpOff+12]>>4)*4
				if len(p.ip)-hdrLen > int(p.gso.MSS) {
					hsDropSuperFrame.Add(1)
					return
				}
			}
		}
		if p.gso.NeedsCsum && !finishL4Checksum(p.ip, int(p.gso.L3HdrLen), int(p.gso.CsumOffset)) {
			hsDropMalformed.Add(1) // truncated header: never inject a partial checksum
			return
		}
		// The graph looks the packet up again. A packet of a BGP session
		// it looks up in the neighbor's table, the one resolved above: the
		// table of the packet's source address is another when the
		// session's local-address is. Every other packet injected here
		// keeps the table of its source address, which is the table its
		// request arrived in: a destination the configuration names no
		// table for, and what another service of the router sends to an
		// address that happens to be a neighbor's too. (That holds for
		// injected packets only. A packet that is not BGP, to a neighbor's
		// address that resolved to a plain port, is written to the port
		// chosen in the neighbor's table below, as it always was.)
		//
		// BFD, PCP and NAT logging do not come through the host stack:
		// they name the interface their packets belong to
		// (InjectLocalFrom).
		in := runner.HostInject{IP: p.ip}
		if isPeer && isBGPPacket(p.ip) {
			in.Table, in.InTable = key.table, true
		}
		st.graphq.offer(in)
		return
	}

	frame = append(frame[:0], eg.l2...)
	frame = append(frame, p.ip...)
	l2len := uint16(len(eg.l2))

	var vh afpacket.VirtioHdr
	if p.gso.NeedsCsum {
		vh.Flags = afpacket.VirtioNeedsCsum
		vh.CsumStart = l2len + p.gso.L3HdrLen
		vh.CsumOffset = p.gso.CsumOffset
	}
	// Only request segmentation when the payload actually EXCEEDS one MSS (a real
	// super-segment). A single MSS packet with gso_type set but payload <= gso_size
	// is rejected/dropped by the kernel — set gso_type=NONE and let NEEDS_CSUM alone
	// carry it (matches gVisor's fdbased endpoint).
	if p.gso.Kind != 0 && p.gso.MSS > 0 {
		if tcpOff := int(l2len + p.gso.L3HdrLen); tcpOff+12 < len(frame) {
			hdrLen := int(l2len+p.gso.L3HdrLen) + int(frame[tcpOff+12]>>4)*4
			if len(frame)-hdrLen > int(p.gso.MSS) { // more than one segment of payload
				if p.gso.Kind == 4 {
					vh.GSOType = afpacket.VirtioGSOTCPv4
				} else {
					vh.GSOType = afpacket.VirtioGSOTCPv6
				}
				vh.GSOSize = p.gso.MSS
				vh.HdrLen = uint16(hdrLen)
			}
		}
	}
	if err := st.wire(eg.ifIndex, vh, frame); err != nil {
		hsSendErr.Add(1)
		return
	}
	hsSent.Add(1)
}

// submitHostGraph hands a batch of packets to the forwarding graph in one
// command to a worker, and accounts for each of them once. The runner is
// loaded here, for this submission: a port restart replaces it, and nothing
// of the last one (the runner, a table's number, a worker) is kept.
func (e *Engine) submitHostGraph(batch []runner.HostInject) {
	n := uint64(len(batch))
	if n == 0 {
		return
	}
	r := e.run.Load()
	if r == nil {
		hsDropNoRunner.Add(n)
		return
	}
	res := r.InjectHostBatch(batch)
	if res.Stopped != 0 { // the workers are gone: no command ran
		hsDropNoRunner.Add(uint64(res.Stopped))
		return
	}
	hsGraphBatches.Add(1)
	hsGraphPkts.Add(n)
	// Injected is what the dataplane took. What it refused it has counted
	// by reason in its own drops (no buffer, as a rule: the lengths were
	// checked before the packet was queued).
	hsInjected.Add(uint64(res.Accepted))
	hsDropRefused.Add(uint64(res.Refused))
	hsDropResolve[dataplane.EgressNoTable].Add(uint64(res.NoTable)) // the table went since it was resolved
}

// bgpPort is the port the built-in speaker listens on: one end of every
// session's connection, whichever side opened it.
const bgpPort = 179

// isBGPPacket reports whether a packet of the host stack belongs to a BGP
// session: TCP, to or from port 179. The ports are read past the IPv4
// options or the IPv6 extension headers. A fragment other than the first
// carries no ports and is not one (the stack does not fragment TCP).
func isBGPPacket(ip []byte) bool {
	var l4 []byte
	switch ip[0] >> 4 {
	case 4:
		ihl := int(ip[0]&0x0f) * 4
		if ihl < 20 || len(ip) < ihl || ip[9] != 6 || (uint16(ip[6])<<8|uint16(ip[7]))&0x1fff != 0 {
			return false
		}
		l4 = ip[ihl:]
	case 6:
		if len(ip) < 40 {
			return false
		}
		next, off := ip[6], 40
		for hops := 0; next != 6; hops++ {
			if hops == 8 || off+8 > len(ip) {
				return false
			}
			switch next {
			case 0, 43, 60: // hop-by-hop, routing, destination options
				next, off = ip[off], off+(int(ip[off+1])+1)*8
			case 44: // fragment: only the first one has the ports
				if (uint16(ip[off+2])<<8|uint16(ip[off+3]))&0xfff8 != 0 {
					return false
				}
				next, off = ip[off], off+8
			default:
				return false
			}
		}
		if off > len(ip) {
			return false
		}
		l4 = ip[off:]
	default:
		return false
	}
	if len(l4) < 4 {
		return false
	}
	sport, dport := uint16(l4[0])<<8|uint16(l4[1]), uint16(l4[2])<<8|uint16(l4[3])
	return sport == bgpPort || dport == bgpPort
}

// finishL4Checksum completes a partial (offload-style) transport checksum in
// software: the checksum field already holds the un-complemented pseudo-header
// sum (gVisor's CHECKSUM_PARTIAL shape), and ones-complement addition is
// associative, so summing the whole L4 range (field included) and folding
// yields the final value — the field must NOT be zeroed first. Exactly what a
// NIC asked for CHECKSUM_PARTIAL would compute. The computed value is written
// verbatim; that is correct for TCP (the only current caller). UDP over IPv6
// would additionally need 0x0000 mapped to 0xFFFF. Reports false when the
// packet is too short to hold the field (caller drops).
func finishL4Checksum(ip []byte, l4Start, csumOff int) bool {
	fieldAt := l4Start + csumOff
	if fieldAt+2 > len(ip) {
		return false
	}
	var sum uint32
	l4 := ip[l4Start:]
	for i := 0; i+1 < len(l4); i += 2 {
		sum += uint32(l4[i])<<8 | uint32(l4[i+1])
	}
	if len(l4)%2 == 1 {
		sum += uint32(l4[len(l4)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	c := ^uint16(sum)
	ip[fieldAt] = byte(c >> 8)
	ip[fieldAt+1] = byte(c)
	return true
}

// Egress-path counters. Always maintained and always reported by
// `show counters`; TERAPLANE_HOST_STACK_STATS additionally logs a per-second line.
// Drops are counted BY REASON rather than as one number: a host-stack session
// that never comes up is otherwise invisible -- the bug that motivated this
// split showed only `drop=1` per second while every other health signal
// (routes, neighbors, ARP) looked correct.
var (
	hsEnq           atomic.Uint64 // packets netstack handed to the pump
	hsSent          atomic.Uint64 // frames written to the wire (VirtioTx)
	hsInjected      atomic.Uint64 // packets injected into the graph (tunnel, irb unit, dpdk port with no netdev)
	hsBig           atomic.Uint64 // of hsEnq, GSO super-frames (> 1500B)
	hsSendErr       atomic.Uint64 // VirtioTx send failures
	hsDropQueueFull atomic.Uint64 // pump queue full (netstack outran the pump)
	// graph queue full: the pump outran the injection into the graph
	hsDropGraphQueueFull atomic.Uint64
	hsGraphQueueHigh     atomic.Uint64 // the deepest the graph queue has been
	hsDropRefused        atomic.Uint64 // the dataplane took no buffer for an injected packet (its own drops say why)
	hsQueueHigh          atomic.Uint64 // the deepest the pump queue has been
	hsGraphBatches       atomic.Uint64 // commands that ran on a worker with packets for the graph
	hsGraphPkts          atomic.Uint64 // packets in those commands, taken, refused or without a table
	hsDropMalformed      atomic.Uint64 // too short to hold its own headers
	hsDropSuperFrame     atomic.Uint64 // super-frame bound for a tunnel: the graph cannot segment
	hsDropNoRunner       atomic.Uint64 // no dataplane attached (start/stop window)
	// hsDropResolve counts drops where egress resolution failed, indexed by
	// dataplane.EgressStatus so a new reason cannot silently land in a bucket
	// that means something else.
	hsDropResolve [dataplane.EgressNoNetdev + 1]atomic.Uint64
)

// hostDrops totals every egress drop reason -- the single number the
// per-second stats line reports.
func hostDrops() uint64 {
	n := hsDropQueueFull.Load() + hsDropGraphQueueFull.Load() + hsDropRefused.Load() + hsDropMalformed.Load() + hsDropSuperFrame.Load() + hsDropNoRunner.Load()
	for i := range hsDropResolve {
		n += hsDropResolve[i].Load()
	}
	return n
}

// HostStackCounters reports the embedded host stack's egress counters for
// `show counters`. Safe to call at any time, including before the stack is
// enabled (everything reads zero).
func (e *Engine) HostStackCounters() api.HostStackCounters {
	return api.HostStackCounters{
		Enqueued:            hsEnq.Load(),
		Sent:                hsSent.Load(),
		Injected:            hsInjected.Load(),
		SuperFrames:         hsBig.Load(),
		SendErrors:          hsSendErr.Load(),
		QueueHighWater:      hsQueueHigh.Load(),
		GraphQueueHighWater: hsGraphQueueHigh.Load(),
		DropGraphQueueFull:  hsDropGraphQueueFull.Load(),
		InjectBatches:       hsGraphBatches.Load(),
		InjectPackets:       hsGraphPkts.Load(),
		DropQueueFull:       hsDropQueueFull.Load(),
		DropRefused:         hsDropRefused.Load(),
		DropMalformed:       hsDropMalformed.Load(),
		DropSuperFrame:      hsDropSuperFrame.Load(),
		DropNoDataplane:     hsDropNoRunner.Load(),
		DropNoRoute:         hsDropResolve[dataplane.EgressNoRoute].Load(),
		DropArpPending:      hsDropResolve[dataplane.EgressPending].Load(),
		DropLocal:           hsDropResolve[dataplane.EgressLocal].Load(),
		DropNoTable:         hsDropResolve[dataplane.EgressNoTable].Load(),
		DropNoKernelPort:    hsDropResolve[dataplane.EgressNoNetdev].Load(),
	}
}

// hostLog returns the logger for host-stack egress events, defaulting to the
// process logger when the stack was enabled without one.
func (e *Engine) hostLog() *slog.Logger {
	if e.hostStackLog != nil {
		return e.hostStackLog
	}
	return slog.Default()
}

func (e *Engine) hostStatsLoop(log *slog.Logger, done <-chan struct{}) {
	var pe, pd, pi, pg uint64
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			e2, d2, i2, g2 := hsEnq.Load(), hostDrops(), hsSent.Load()+hsInjected.Load(), hsBig.Load()
			enq, drop, sent, big := e2-pe, d2-pd, i2-pi, g2-pg
			pe, pd, pi, pg = e2, d2, i2, g2
			if enq == 0 && sent == 0 {
				continue
			}
			log.Info("host-stack egress/s", "enq", enq, "drop", drop, "sent", sent,
				"superframes", big, "send_err", hsSendErr.Load())
		case <-done:
			return
		}
	}
}

func hostEchoServe(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			io.Copy(c, c) // echo until the peer closes
			c.Close()
		}(c)
	}
}

// routerAddrs collects every address the router owns (main interfaces + VLAN
// units) so the host stack's NIC can answer for them.
func routerAddrs(c *config.Config) []netip.Prefix {
	var out []netip.Prefix
	for _, ifc := range c.Interfaces {
		out = append(out, ifc.Addrs...)
		for _, sub := range ifc.VLANs {
			out = append(out, sub.Addrs...)
		}
	}
	return out
}
