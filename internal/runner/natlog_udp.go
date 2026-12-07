package runner

// UDP transport for attribution records, shared by the syslog and IPFIX sinks
// and by the flow exporter.
//
// Two behaviours matter more than throughput here, and both are about what
// happens when things are wrong:
//
//   - A collector that is down must never stall forwarding. UDP is
//     connectionless, so a send to a dead collector succeeds locally and the
//     datagram is simply lost — which is the desired failure mode, and the
//     reason the interim re-logging in the config exists to compensate for it.
//     The failures we CAN see (no route, address unreachable via ICMP on a
//     connected socket, no next hop in the dataplane) are counted and
//     surfaced, never swallowed.
//
//   - A collector whose address stops resolving, or a socket that errors, must
//     recover without a restart. The sender re-dials lazily on the next send
//     rather than giving up, so a collector that comes back is picked up
//     within a drain interval.
//
// A datagram leaves one of two ways, and the sender decides which by asking
// the dataplane (Runner.ResolveLocalUDPEgress) rather than assuming:
//
//   - the KERNEL socket, when the kernel can reach the collector: the
//     management network, or a port that still has a kernel netdev (afpacket,
//     af_xdp, a dpdk port with a bifurcated driver). This is the path every
//     deployment had before, and it is unchanged.
//
//   - INJECTION into the forwarding graph, when the kernel cannot: the
//     dataplane's FIB reaches the collector by a route more specific than
//     the default through a port with no kernel netdev (dpdk on vfio, memif,
//     vhost-user, a userspace tunnel) or through one whose netdev the kernel
//     would not use for this destination, or the kernel refuses the socket
//     (no route, a source address only the dataplane owns). The datagram is built
//     here with the egress interface's address as its source and routed,
//     resolved and transmitted by the same graph that forwards the
//     subscribers' traffic. Before this the kernel accepted such a datagram,
//     sent it out the management interface, and `sent` counted a record the
//     collector never saw.
//
// The choice is re-examined every udpRedialInterval, so a route change moves
// a collector between the two paths without a restart.

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// udpEgress is what a sender needs from the runner to originate a datagram
// on the dataplane. Nil (tests, or a sender built before the runner is up)
// means the kernel socket is the only path.
type udpEgress interface {
	resolveLocalUDPEgress(dst, source netip.Addr) localUDPEgress
	InjectLocalFromBatch(pkts []LocalInject) (accepted int, err error)
}

// udpPath is which of the two ways out a sender is using.
type udpPath uint8

const (
	udpPathUnknown udpPath = iota
	udpPathKernel          // a connected kernel UDP socket
	udpPathInject          // built here, injected into the forwarding graph
)

func (p udpPath) String() string {
	switch p {
	case udpPathKernel:
		return "kernel"
	case udpPathInject:
		return "dataplane"
	}
	return ""
}

// udpSender is one collector's socket.
type udpSender struct {
	addr   string // "host:port"
	source string // optional local address; "" lets the kernel choose

	// dst and src are addr and source parsed, for the injection path.
	dst netip.AddrPort
	src netip.Addr
	// srcPort is the injection path's source port, fixed for the life of the
	// sender the way a connected socket's ephemeral port is: an IPFIX
	// collector scopes sequence numbers to the transport session (RFC 7011
	// §3.1), so a rebuilt sender must look like a new session, and a live one
	// must not.
	srcPort uint16

	egress udpEgress
	path   udpPath
	// pinned records that only the dataplane can carry this collector's
	// datagrams: the source is an address the dataplane owns and the kernel
	// does not. A pinned sender never falls back to the kernel; a route it
	// loses is a failure, counted, not a reason to try the other path.
	pinned bool
	// injectSrc and injectIf are the resolved source and egress interface of
	// the injection path, cached between rechecks so a record does not cost
	// a worker round-trip each. injectSrc is cleared whenever a resolve says
	// the path is not (or no longer) resolved: a cached source would have
	// the next datagram injected toward an adjacency the dataplane just said
	// has no next hop, and counted sent.
	injectSrc netip.Addr
	injectIf  uint16
	// pending is the datagrams built for injection since the last flush:
	// one worker round-trip carries the whole batch a sink writes rather
	// than one per record, so the drain does not take the runner's lock per
	// record and a commit holding that lock does not stall it per record.
	pending []LocalInject
	// awaitFIB: the last resolve said the FIB is not programmed yet. Sinks
	// hold back what they can regenerate (templates) while it is set, so a
	// start-up does not book failures for datagrams nobody needed to send.
	awaitFIB bool
	// via is the egress interface of the injection path, for `show`; read
	// off the drain goroutine, hence atomic.
	via atomic.Pointer[string]
	// recheckAt is when the kernel-or-inject choice is next re-examined.
	recheckAt time.Time
	// injectHoldUntil throttles resolution of an injection path that has no
	// next hop, the way redialAt throttles a broken socket: datagrams in
	// between are counted failed without a worker round-trip or a wait,
	// so a collector nobody answers ARP for costs the drain nothing.
	injectHoldUntil time.Time
	// readyWaited records that this sender has already given the FIB its
	// one grace period at startup (see choosePath).
	readyWaited bool

	conn net.Conn
	// onConn is the datagrams written on conn: an error on a socket that
	// has carried some is the kernel reporting an ICMP error for one of
	// them, an error on its first write is about that write.
	onConn int
	// redialAt throttles reconnection attempts so a permanently unreachable
	// collector costs one syscall per interval rather than one per record.
	redialAt time.Time

	// sent is datagrams the kernel accepted, or that entered the forwarding
	// graph with a resolved next hop; failed is datagrams known not
	// delivered, including ones the kernel accepted and reported lost on a
	// later write. Both only grow: they are exported as Prometheus counters.
	sent    atomic.Uint64
	failed  atomic.Uint64
	lastErr atomic.Pointer[string]
	// pathSeen is the path the last datagram took, for `show`; atomic for
	// the same reason.
	pathSeen atomic.Uint32
}

// udpRedialInterval bounds how often a broken sender retries its socket, and
// how often a healthy one re-asks the dataplane which path to use.
const udpRedialInterval = 5 * time.Second

// udpWriteTimeout bounds one send. Generous — a local UDP write essentially
// never blocks — but finite, so a pathological socket cannot hold the drain.
const udpWriteTimeout = 100 * time.Millisecond

// udpResolveWait bounds how long the injection path waits for ARP/ND on the
// first datagram after a resolve: the request goes out on the resolve, an
// on-link collector answers in well under a millisecond, and a record is
// worth a few of them. After this the datagram is counted failed and the
// next one asks again.
const udpResolveWait = 20 * time.Millisecond

// udpReadyWait bounds how long a sender's first decision waits for the FIB
// to be programmed after Start. Past it the datagram is counted failed on the
// dataplane path, never handed to the kernel, and the next send asks again.
var udpReadyWait = 2 * time.Second // a var so a test need not wait it out

// udpInjectBatch bounds the datagrams queued between flushes, so a sink
// that writes a very long batch does not hold them all in memory.
const udpInjectBatch = 64

func newUDPSender(address string, port int, source string) *udpSender {
	u := &udpSender{
		addr:    net.JoinHostPort(address, fmt.Sprint(port)),
		source:  source,
		srcPort: uint16(49152 + rand.IntN(16384)), // the IANA dynamic range
	}
	if ip, err := netip.ParseAddr(address); err == nil && port > 0 && port <= 65535 {
		u.dst = netip.AddrPortFrom(ip.Unmap(), uint16(port))
	}
	if source != "" {
		if ip, err := netip.ParseAddr(source); err == nil {
			u.src = ip.Unmap()
		}
	}
	return u
}

// send writes one datagram. It is called only from the drain goroutine.
// A sink with a batch of datagrams in hand uses queue and one flush instead,
// so the injection path pays one worker round-trip for the batch.
func (u *udpSender) send(b []byte, now time.Time) {
	u.queue(b, now)
	u.flush()
}

// queue writes one datagram on the kernel path, or builds it and holds it
// for the injection path until flush.
func (u *udpSender) queue(b []byte, now time.Time) {
	if u.egress != nil && u.dst.IsValid() && (u.path == udpPathUnknown || !now.Before(u.recheckAt)) {
		u.choosePath(now)
	}
	if u.path == udpPathInject {
		u.sendInject(b, now)
		return
	}
	if u.conn == nil {
		if now.Before(u.redialAt) {
			u.failed.Add(1)
			return
		}
		if err := u.dial(); err != nil {
			// The kernel will not even open the socket: no route to the
			// collector, or a source address it does not own. If the
			// dataplane can carry the datagram, this is the moment to let
			// it, whatever the route's length: the alternative is a failure
			// counter and nothing on the wire.
			if u.egress != nil && u.injectable(now) {
				u.path = udpPathInject
				u.sendInject(b, now)
				return
			}
			u.redialAt = now.Add(udpRedialInterval)
			u.fail(err)
			return
		}
	}
	err := u.write(b)
	if err == nil {
		return
	}
	if u.onConn == 0 {
		// The first write on a fresh socket: the error is about this
		// datagram (no route, address unreachable), and a retry would draw
		// the same one. Hold the collector down.
		u.drop()
		u.redialAt = now.Add(udpRedialInterval)
		u.fail(err)
		return
	}
	// A connected UDP socket reports ICMP unreachable on the write AFTER the
	// datagram that drew it, and the kernel does not transmit the write that
	// reports it. So the error is the receipt for the PREVIOUS datagram:
	// count the failure against it (sent stays what it is, a counter the
	// metrics export must never see decrease). This datagram is unsent and
	// says nothing about the collector now -- one restarted between the two
	// writes is back -- and a fresh socket carries no stale error, so
	// re-dial and write it once more. Only a retry that fails too holds the
	// collector down; a dead one costs a few syscalls per datagram rather
	// than a five-second hold that also drops what follows a restart.
	u.fail(err)
	u.drop()
	if err := u.dial(); err != nil {
		u.redialAt = now.Add(udpRedialInterval)
		u.fail(err)
		return
	}
	if err := u.write(b); err != nil {
		u.drop()
		u.redialAt = now.Add(udpRedialInterval)
		u.fail(err)
	}
}

// choosePath asks the dataplane whether it, rather than the kernel, is the
// way to the collector. The kernel keeps every case it can genuinely serve
// and the dataplane takes the ones it cannot:
//
//   - a source the operator wrote that only the dataplane owns: the kernel
//     cannot bind it at all. This pins the sender to the dataplane for good,
//     whatever the route does later;
//   - a route more specific than the default through a port with no kernel
//     netdev: the kernel has no way onto that wire;
//   - a route more specific than the default through a port that does have
//     a netdev, when the kernel would nonetheless send from a different
//     address than the dataplane would, i.e. out a different interface.
//     A kernel socket connected to the collector says which local address
//     the kernel's routing picked; the dataplane's egress interface has its
//     own. When they agree (af_xdp with the address on the netdev too, the
//     common case) the kernel socket is right and is kept. When they do not,
//     the kernel would deliver the datagram to the wrong network. The probe
//     socket's dial failing is itself a kernel that cannot reach the
//     collector, and sends the datagram to the dataplane.
//
// A default route decides nothing on its own: it claims the management
// network too, and the kernel may well be the right way there. The dial's
// outright failure is the other trigger, handled in send through injectable.
//
// The operator's `source` settles either way: a management address is not
// the dataplane's, so the resolve reports no path and the kernel keeps the
// collector; a dataplane interface's address selects that interface's table.
//
// Two answers are not decisions. A FIB nobody has programmed yet
// (EgressNotReady, the first moments after Start) is waited for, once; a
// dataplane whose workers are gone (EgressStopped, shutdown) keeps whatever
// path the sender had. Neither ever chooses the kernel: a sender with no
// path yet takes the dataplane one, where the datagram is counted failed and
// the next send asks again. So the templates sent while the FIB is still
// empty, and the records drained at shutdown, for a collector behind a
// dataplane port are counted as the failures they are rather than sent out
// the management interface by a kernel socket.
func (u *udpSender) choosePath(now time.Time) {
	u.recheckAt = now.Add(udpRedialInterval)
	eg := u.egress.resolveLocalUDPEgress(u.dst.Addr(), u.src)
	if eg.Status == dataplane.EgressNotReady && !u.readyWaited {
		u.readyWaited = true
		deadline := time.Now().Add(udpReadyWait)
		for eg.Status == dataplane.EgressNotReady && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
			eg = u.egress.resolveLocalUDPEgress(u.dst.Addr(), u.src)
		}
	}
	want := udpPathKernel
	u.awaitFIB = eg.Status == dataplane.EgressNotReady
	reachable := eg.Status == dataplane.EgressOK || eg.Status == dataplane.EgressPending
	specific := reachable && !eg.Default
	switch {
	case undecided(eg.Status):
		// Not an answer about the route. Keep the path, and ask again on
		// the next send rather than in an interval: a FIB about to be
		// programmed deserves the next record, and a stopped dataplane
		// costs nothing to ask. A sender that never chose stays off the
		// kernel too: the record fails on the dataplane path, which asks
		// again on the next send, rather than leaving by the management
		// interface. The exporters start inside Runner.Start, before the
		// workers and the engine's first ApplyRoutes; on DPDK that gap is
		// the EAL's start-up, seconds on an X550, and the IPFIX templates
		// sent in it went out the management port on the kernel default.
		u.recheckAt = now
		want = udpPathInject
		if u.path != udpPathUnknown {
			want = u.path
		}
	case u.src.IsValid() && eg.Owned && !kernelOwnsAddr(u.src):
		u.pinned = true
		want = udpPathInject
	case specific && !eg.Netdev:
		want = udpPathInject
	case specific && eg.Src.IsValid():
		if u.path != udpPathKernel || u.conn == nil {
			// A fresh socket to compare against; kept below if the kernel
			// wins, so this costs nothing extra in the common case.
			if u.conn != nil {
				u.drop()
			}
			if err := u.dial(); err != nil {
				want = udpPathInject
				break
			}
		}
		if la, ok := u.conn.LocalAddr().(*net.UDPAddr); ok {
			if got, ok := netip.AddrFromSlice(la.IP); !ok || got.Unmap() != eg.Src.Unmap() {
				want = udpPathInject
			}
		}
	}
	if want != u.path {
		// Switching: the abandoned path's state must not outlive it. A
		// kernel socket's onConn would credit an old ICMP error to a new
		// datagram; a hold-down belongs to the path that earned it.
		if u.conn != nil && want == udpPathInject {
			u.drop()
		}
		u.path = want
		u.redialAt = time.Time{}
		u.injectHoldUntil = time.Time{}
	}
	if u.path != udpPathInject {
		return
	}
	// The probe socket has no business outliving the comparison it lost.
	if u.conn != nil {
		u.drop()
	}
	switch {
	case eg.Status == dataplane.EgressOK:
		u.setInject(eg)
	case undecided(eg.Status):
		// Nothing was learned about the route: the cached egress stands,
		// and the batch is counted by what the graph accepts of it.
	default:
		// On the dataplane with no resolved next hop (pending, or a route
		// that went away under a pinned sender): the next datagram resolves
		// afresh and is counted by what it finds, never by what was cached.
		u.injectSrc = netip.Addr{}
	}
}

// fibPending reports that the sender cannot decide yet because the FIB has
// not been programmed: the start-up window on a DPDK port, before
// the engine's first ApplyRoutes. A sink asks before sending something it can
// send again later, such as IPFIX templates; a record is sent regardless and
// counted by what happens to it. Once the FIB answers, the next send decides.
func (u *udpSender) fibPending() bool {
	if u.egress == nil || !u.dst.IsValid() || (u.path != udpPathUnknown && !u.awaitFIB) {
		return false
	}
	if u.egress.resolveLocalUDPEgress(u.dst.Addr(), u.src).Status == dataplane.EgressNotReady {
		u.awaitFIB = true
		return true
	}
	if u.awaitFIB {
		u.awaitFIB = false
		u.recheckAt = time.Time{}
	}
	return false
}

// undecided reports a resolve that said nothing about the route: the FIB
// is not programmed yet, or the workers are gone.
func undecided(st dataplane.EgressStatus) bool {
	return st == dataplane.EgressNotReady || st == dataplane.EgressStopped
}

// injectable reports whether the dataplane has any way to the collector,
// for the moment the kernel refused to open a socket at all. Route length
// does not matter here: with no kernel path, a dataplane default route is
// the only path there is.
func (u *udpSender) injectable(now time.Time) bool {
	eg := u.egress.resolveLocalUDPEgress(u.dst.Addr(), u.src)
	if u.src.IsValid() && !eg.Owned {
		return false
	}
	switch eg.Status {
	case dataplane.EgressOK, dataplane.EgressPending:
		u.recheckAt = now.Add(udpRedialInterval)
		u.redialAt = time.Time{}
		u.injectHoldUntil = time.Time{}
		u.injectSrc = netip.Addr{}
		if eg.Status == dataplane.EgressOK {
			u.setInject(eg)
		}
		return true
	}
	return false
}

// sendInject builds the datagram and queues it for the forwarding graph.
// The next hop is resolved before the packet is built: a record injected
// toward an unresolved adjacency is parked on it and freed when the
// neighbour entry gives up, and `sent` would have counted it.
func (u *udpSender) sendInject(b []byte, now time.Time) {
	if !u.injectSrc.IsValid() {
		if now.Before(u.injectHoldUntil) {
			u.failed.Add(1)
			return
		}
		// Not resolved yet (the collector's ARP/ND was kicked off by the
		// resolve that chose this path). Give it a moment: the first record
		// after a route comes up is the one worth waiting for. Only the
		// first: a next hop that does not answer holds the path down for an
		// interval rather than costing every record the wait. The clock is
		// read here, not taken from the batch: a batch that has already
		// run long would otherwise hand this a deadline in the past.
		deadline := time.Now().Add(udpResolveWait)
		for {
			eg := u.egress.resolveLocalUDPEgress(u.dst.Addr(), u.src)
			if eg.Status == dataplane.EgressOK {
				if !eg.Src.IsValid() {
					u.fail(fmt.Errorf("dataplane egress %s has no %s address to send from", eg.Interface, family(u.dst.Addr())))
					u.injectHoldUntil = now.Add(udpRedialInterval)
					return
				}
				u.setInject(eg)
				break
			}
			if eg.Status != dataplane.EgressPending || !time.Now().Before(deadline) {
				u.fail(fmt.Errorf("dataplane: %s", egressReason(eg.Status)))
				u.injectHoldUntil = now.Add(udpRedialInterval)
				if eg.Status != dataplane.EgressPending && !undecided(eg.Status) && !u.pinned {
					// The route is gone: stop believing in this path. The
					// next send re-asks, and falls back to the kernel if
					// that is where the collector now is. A pinned sender
					// has no kernel to fall back to and stays, failing,
					// until the route returns; so does one the dataplane
					// could not answer, which is no word on the route.
					u.path = udpPathUnknown
				}
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	src := netip.AddrPortFrom(u.injectSrc, u.srcPort)
	var pkt []byte
	switch {
	case src.Addr().Is4() && u.dst.Addr().Is4():
		// DF is set: the tunnel builder sets it for its own PMTU handling
		// and there is no feedback loop here. A record is at most 1428
		// octets on the wire, so only an egress MTU below that bites.
		pkt = buildUDPv4(src, u.dst, b, true)
	case src.Addr().Is6() && u.dst.Addr().Is6():
		pkt = buildUDPv6(src, u.dst, b)
	default:
		u.fail(errUDPFamily)
		return
	}
	u.pending = append(u.pending, LocalInject{IP: pkt, InputIf: u.injectIf})
	if len(u.pending) >= udpInjectBatch {
		u.flush()
	}
}

// flush hands the pending datagrams to the forwarding graph in one worker
// round-trip and counts them by what the graph accepted. The kernel path
// has nothing to flush.
func (u *udpSender) flush() {
	if len(u.pending) == 0 {
		return
	}
	n, err := u.egress.InjectLocalFromBatch(u.pending)
	queued := len(u.pending)
	for i := range u.pending {
		u.pending[i] = LocalInject{}
	}
	u.pending = u.pending[:0]
	if n > 0 {
		u.sent.Add(uint64(n))
		u.pathSeen.Store(uint32(udpPathInject))
	}
	if err != nil {
		u.failed.Add(uint64(queued - n))
		s := "dataplane: " + err.Error()
		u.lastErr.Store(&s)
		return
	}
	if n < queued {
		u.failed.Add(uint64(queued - n))
		s := "dataplane: buffer pool exhausted"
		u.lastErr.Store(&s)
	}
}

// setInject caches a resolved injection egress.
func (u *udpSender) setInject(eg localUDPEgress) {
	u.injectSrc = eg.Src
	u.injectIf = eg.IfID
	u.injectHoldUntil = time.Time{}
	via := eg.Interface
	u.via.Store(&via)
}

// egressReason words an EgressStatus for LAST ERROR.
func egressReason(st dataplane.EgressStatus) string {
	switch st {
	case dataplane.EgressNoRoute:
		return "no route to the collector"
	case dataplane.EgressPending:
		return "next hop unresolved (ARP/ND pending)"
	case dataplane.EgressLocal:
		return "the collector address is one of our own"
	case dataplane.EgressNoTable:
		return "no main table"
	case dataplane.EgressNotReady:
		return "the FIB is not programmed yet"
	case dataplane.EgressStopped:
		return "dataplane stopped"
	}
	return st.String()
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// kernelOwnsAddr reports whether the kernel has ip on any of its interfaces,
// i.e. whether a socket could bind it. The dataplane's addresses are its own
// configuration; the kernel has one of them only when the operator also put
// it on the netdev (or linux-cp mirrored it there), which is common for an
// af_xdp port and impossible for dpdk on vfio, memif or vhost-user. A var so
// a test can stand in for the host's interfaces.
var kernelOwnsAddr = func(ip netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if got, ok := netip.AddrFromSlice(n.IP); ok && got.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

// write is one datagram on the current socket, under a deadline: this runs
// on the single drain goroutine that serves every collector, and one socket
// with a full send buffer would otherwise stall all of them and let the
// store's buffer fill behind it. Records are worth more in time than in
// full. The clock is read here, per datagram, not once per batch: a batch
// that takes longer than udpWriteTimeout would otherwise hand every
// remaining datagram a deadline already in the past.
func (u *udpSender) write(b []byte) error {
	_ = u.conn.SetWriteDeadline(time.Now().Add(udpWriteTimeout))
	if _, err := u.conn.Write(b); err != nil {
		return err
	}
	u.sent.Add(1)
	u.onConn++
	u.pathSeen.Store(uint32(udpPathKernel))
	return nil
}

func (u *udpSender) drop() {
	u.conn.Close()
	u.conn = nil
	u.onConn = 0
}

func (u *udpSender) dial() error {
	var d net.Dialer
	if u.source != "" {
		// A source address is worth honouring exactly: on a router with many
		// addresses, which one a collector sees is often what its own filters
		// are written against.
		if ip := net.ParseIP(u.source); ip != nil {
			d.LocalAddr = &net.UDPAddr{IP: ip}
		}
	}
	conn, err := d.Dial("udp", u.addr)
	if err != nil {
		return err
	}
	u.conn = conn
	return nil
}

func (u *udpSender) fail(err error) {
	u.failed.Add(1)
	s := err.Error()
	u.lastErr.Store(&s)
}

func (u *udpSender) close() error {
	u.pending = nil
	if u.conn == nil {
		return nil
	}
	err := u.conn.Close()
	u.conn = nil
	return err
}

// stats reports what `show nat logging` prints per collector.
func (u *udpSender) stats() (sent, failed uint64, lastErr string) {
	if p := u.lastErr.Load(); p != nil {
		lastErr = *p
	}
	return u.sent.Load(), u.failed.Load(), lastErr
}

// transport names the path the last datagram took: "kernel", or
// "dataplane via <interface>"; "" before the first one.
func (u *udpSender) transport() string {
	p := udpPath(u.pathSeen.Load())
	if p == udpPathInject {
		if via := u.via.Load(); via != nil && *via != "" {
			return p.String() + " via " + *via
		}
	}
	return p.String()
}
