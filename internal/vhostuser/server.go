package vhostuser

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/peerconn"
	"github.com/atoonk/teraplane/internal/shmguard"
	"github.com/atoonk/teraplane/internal/sockpath"
)

// vhostDebug logs the handshake message-by-message when the VHOST_DEBUG knob is set —
// used to triage interop with real frontends (e.g. QEMU). Off by default.
var vhostDebug = envknob.Get("VHOST_DEBUG") != ""

// Config configures a vhost-user backend server.
type Config struct {
	Name   string // logical interface name, for logs
	Socket string // UNIX socket path to listen on (the backend is the server)
	Port   uint16 // dataplane physical-port index (used by step 2; unused here)
	// FirstMessageTimeout bounds how long a frontend may stay silent after
	// connecting, before it has said anything at all; 0 =>
	// DefaultFirstMessageTimeout.
	FirstMessageTimeout time.Duration

	// Hooks, for tests only. When set they run on the control goroutine for
	// each message, once it is handled: beforePublish before the server
	// decides whether the device is live, whilePublishing when the workers can
	// see the device and its link has not moved yet, and afterPublish when all
	// of that is done. They are how a test puts a fault or a panic there.
	beforePublish   func(request)
	whilePublishing func(*device)
	afterPublish    func(request)
}

// Server is a vhost-user backend: it listens on a UNIX socket, accepts one
// frontend (QEMU or the test harness) at a time, runs the handshake on a control
// goroutine, and publishes the ready device for the dataplane to poll. The hot
// path (Receive/Transmit via Device) observes connect/disconnect through a single
// atomic load; the control goroutine builds and retires devices but never mutates
// a published one, so the dataplane needs no locks. Mirrors memif's master.
type Server struct {
	cfg     Config
	lfd     int
	dev     atomic.Pointer[device]
	closed  atomic.Bool
	panics  atomic.Uint64 // recovered control-goroutine panics (hostile frontend); should be 0
	rejects atomic.Uint64 // control messages refused after go-live (hostile/buggy frontend)

	// link is the operational state LinkState reports, gen<<1 | up, in one
	// word so a reader sees an up bit and the generation it belongs to
	// together. Written only through setLink, by the control goroutine.
	link atomic.Uint64

	// mu guards active and activeDev, and what a device records about its
	// fault. Held for a few instructions and never while waiting for workers.
	// The control goroutine, Close and the goroutine that releases a device
	// take it, and a worker only when its device faulted.
	mu     sync.Mutex
	active *msgConn // the connection serve() is currently draining (nil when idle)
	// activeDev is the device active sets up and controls. One connection can
	// go through several: a guest reset replaces the device and keeps the
	// socket.
	activeDev *device

	faults   atomic.Uint64 // devices given up because guest memory went away
	faultLog peerconn.LogLimit

	acceptor   *peerconn.Acceptor
	acceptDone chan struct{}    // closed when acceptLoop (the serve goroutine) exits
	retired    peerconn.Retirer // retired devices a worker is still inside
}

// Listen opens the backend socket and starts accepting frontends. It returns
// immediately; a missing frontend is not an error (Device() is nil until one
// connects and finishes the handshake).
func Listen(cfg Config) (*Server, error) {
	if cfg.FirstMessageTimeout == 0 {
		cfg.FirstMessageTimeout = DefaultFirstMessageTimeout
	}
	lfd, err := listenStream(cfg.Socket)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, lfd: lfd, acceptDone: make(chan struct{}),
		acceptor: peerconn.NewAcceptor(lfd, "vhost-user", cfg.Name, cfg.Socket)}
	go s.acceptLoop()
	return s, nil
}

// Device returns the currently connected, fully-set-up device, or nil. The
// dataplane loads this once per batch and takes a reference (device.acquire)
// before it uses it: a retired device is released as soon as there is none.
func (s *Server) Device() *device { return s.dev.Load() }

// Connected reports whether a frontend has completed the handshake.
func (s *Server) Connected() bool { return s.dev.Load() != nil }

// GuestMTU is the MTU the connected frontend named in NET_SET_MTU (QEMU's
// `host_mtu=`), or 0 when it never sent one / nothing is connected.
func (s *Server) GuestMTU() int {
	d := s.dev.Load()
	if d == nil {
		return 0
	}
	return int(d.guestMTU.Load())
}

// QueuePairReady reports whether queue pair qp of the connected frontend is
// set up and enabled. Connected turns true at queue pair 0; the higher pairs
// of a multiqueue guest come up one message at a time after that, and a
// frame handed to a pair that is not yet enabled is a counted TX drop.
// It holds a reference on the device while it looks: queuePairReady reads
// d.mem, which close sets to nil, and a retired device is closed only when
// there is no reference left.
func (s *Server) QueuePairReady(qp int) bool {
	d := s.dev.Load()
	if d == nil || !d.acquire(0) {
		return false
	}
	defer d.release(0)
	return d.queuePairReady(qp)
}

// LinkState reports the interface's link for the link poller.
//
// up is queue pair 0 being ready: guest memory mapped, and the guest's
// receive and transmit rings of pair 0 (vrings 0 and 1) both set up, started
// and enabled. It is the threshold Connected uses to publish a device, but
// it also falls when the device stays published and pair 0 stops: on
// GET_VRING_BASE or SET_VRING_ENABLE 0 of either ring, on a device reset
// (the guest renegotiating features on the same connection), on disconnect
// or a dropped connection, on a recovered control-goroutine panic, and from
// the moment Close starts. Higher queue pairs do not count: a multiqueue
// guest whose pair 0 is stopped is down even while another pair still
// runs, and one whose pair 0 runs is up whatever the others do, because
// pair 0 is the one every guest driver brings up first and the one a
// single-queue guest uses alone.
//
// gen counts the times the link came up: 0 until pair 0 is first ready, and
// incremented on every down-to-up edge, never on a fall. A new connection, a
// device reset, and a ring restarted after GET_VRING_BASE or a disable each
// start a new generation, because each is a period the guest could not be
// reached in. Two polls that both read up with different gen values straddle
// a loss the poller did not see.
//
// One atomic load, no pointer chase: safe from any goroutine, concurrently
// with Close and after it.
func (s *Server) LinkState() (up bool, gen uint64) {
	v := s.link.Load()
	if s.closed.Load() {
		return false, v >> 1
	}
	return v&1 != 0, v >> 1
}

// setLink publishes a link transition. A down-to-up edge starts a new
// generation; repeating the current state changes nothing.
func (s *Server) setLink(up bool) {
	for {
		old := s.link.Load()
		if (old&1 != 0) == up {
			return
		}
		next := old &^ 1 // down: keep the generation
		if up {
			next = (old>>1+1)<<1 | 1
		}
		if s.link.CompareAndSwap(old, next) {
			return
		}
	}
}

// Panics returns recovered control-goroutine panics (hostile frontend). Always 0
// in normal operation.
func (s *Server) Panics() uint64 { return s.panics.Load() }

// Rejects returns the number of control messages refused because they arrived
// after the device (or a ring) went live and would have raced worker state — a
// hostile or buggy frontend. 0 in normal operation.
func (s *Server) Rejects() uint64 { return s.rejects.Load() }

// Socket returns the listen path.
func (s *Server) Socket() string { return s.cfg.Socket }

func (s *Server) acceptLoop() {
	defer close(s.acceptDone) // signal Close that serve has fully stopped
	for {
		nfd, ok := s.acceptor.Next()
		if !ok {
			return // closing, or the listener is broken
		}
		mc := &msgConn{fd: nfd}
		// Register as active under mu, refusing new work once closing, so Close
		// can shut down an in-progress recv() and know when none is running.
		s.mu.Lock()
		if s.closed.Load() {
			s.mu.Unlock()
			mc.close()
			return
		}
		s.active = mc
		s.mu.Unlock()

		s.serveGuarded(mc)
	}
}

// closeConn closes the connection, after making sure nobody can still shut
// its descriptor number down.
func (s *Server) closeConn(mc *msgConn) {
	s.mu.Lock()
	s.active, s.activeDev = nil, nil
	s.mu.Unlock()
	mc.close()
}

// takeOver makes nd the device the connection controls, in place of old. It
// refuses when old has faulted: the connection is being shut down for it, and
// what is still queued on the socket must not bring a device up.
func (s *Server) takeOver(old, nd *device) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old != nil && old.faulted {
		return false
	}
	s.activeDev = nd
	return true
}

// publish makes d the live device if its queue pair 0 is ready, and moves the
// link to match. It is one step for deviceFaulted: a device that a worker has
// given up is not published again and brings no link up, whatever the messages
// still queued on the socket say. Control goroutine only, after every message
// and not only the first that finds d ready:
//
//   - higher queue pairs are set up after pair 0 published d, and storing the
//     same pointer again is the release that makes them visible to their
//     workers, whose Device() per batch is the acquire;
//   - a published device stays published while its pair 0 is stopped or
//     disabled, and the link must fall then.
//
// ready() reads d.mem, which only the control goroutine writes.
func (s *Server) publish(d *device) {
	s.mu.Lock()
	defer s.mu.Unlock()
	up := s.activeDev == d && !d.faulted && d.ready()
	if up {
		s.dev.Store(d)
		d.published = true // freeze global config; see device post-publish safety
		if s.cfg.whilePublishing != nil {
			s.cfg.whilePublishing(d)
		}
	}
	s.setLink(up)
}

// deviceFaulted gives up d because guest memory went away under it. The
// worker that found out calls it, holding its reference, and goes on with its
// other ports: from here on no batch enters d, and the control goroutine,
// woken by the shutdown, retires it as it does when a guest leaves. A worker
// never unmaps, closes a descriptor or waits for another worker.
//
// Several workers can find out at once, and one can find out late, when d is
// long retired. The first of them counts it. The connection is shut down only
// while d is the device it controls: after a guest reset the same socket
// belongs to d's successor.
func (s *Server) deviceFaulted(d *device) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.faulted {
		return
	}
	d.faulted = true
	d.closing.Store(true)
	s.faults.Add(1)
	if s.active != nil && s.activeDev == d {
		s.active.shutdown()
	}
}

// contain ends one operation on d's guest memory, and is deferred with it:
//
//	defer p.srv.contain(d, shmguard.Arm())
//
// A fault in d's memory gives d up and the operation returns; any other panic
// goes on. What the operation owned is freed by its caller or by a cleanup
// deferred before this one.
func (s *Server) contain(d *device, old bool) {
	shmguard.Restore(old)
	if r := recover(); r != nil {
		if addr, ok := shmguard.FaultAddr(r); !ok || !d.mem.maps(addr) {
			panic(r)
		}
		s.deviceFaulted(d)
	}
}

// logFault says that d was given up on a fault: once for a device, and for the
// interface at most once a minute, so that a peer which keeps coming back
// without its memory does not fill the log. The control goroutine and the
// goroutine that releases d call it, so that no worker writes a log line.
func (s *Server) logFault(d *device) {
	s.mu.Lock()
	say := d.faulted && !d.said
	d.said = d.said || say
	s.mu.Unlock()
	if !say {
		return
	}
	if suppressed, ok := s.faultLog.Allow(); ok {
		slog.Warn("vhost-user: peer shared memory became inaccessible; the connection is dropped and the interface waits for a new one",
			"interface", s.cfg.Name, "socket", s.cfg.Socket, "suppressed", suppressed, "total", s.faults.Load())
	}
}

// PeerFaults returns how many devices were given up because guest memory
// became inaccessible.
func (s *Server) PeerFaults() uint64 { return s.faults.Load() }

// serveGuarded wraps serve with a recover backstop: the frontend is untrusted, so
// a malformed message that trips a decode panic drops the connection and is
// counted, never crashing the process. serve has cleaned up by then, as after
// any other end of a connection, so whoever sees the panic counted sees the
// link down. acceptLoop then serves the next frontend.
func (s *Server) serveGuarded(mc *msgConn) {
	defer func() {
		if r := recover(); r != nil {
			s.panics.Add(1)
			// Say so: the guest has just lost its network, and a counter
			// nothing reads is no evidence of why.
			slog.Error("vhost-user: dropped the frontend after a panic handling its message",
				"socket", s.cfg.Socket, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()
	s.serve(mc)
}

// serve runs one frontend connection: build a device, drive the handshake, and
// publish it once ready; on disconnect, retract and retire it.
// firstMessageTimeout bounds how long a frontend may stay silent after
// connecting, before it has said anything at all.
//
// The accept loop serves each frontend inline on a blocking socket, so a
// frontend that connects and never speaks -- a QEMU that hung during start-up
// -- held the listener and the next one could not attach. It cannot be a
// blanket read timeout: once attached, a frontend is legitimately quiet for
// long stretches, and timing that out would drop working VMs. So it applies
// only until the first message arrives, which is the case that was broken.
// Generous for the same reason memif's is: the bound exists to stop a stall,
// not to measure the protocol, and a value tight enough to look "obviously
// enough" cut off real handshakes on a loaded machine. It lives in Config
// rather than a package variable so a test can shorten it on its own Server
// without writing something another Server's accept goroutine is reading.
const DefaultFirstMessageTimeout = 30 * time.Second

func (s *Server) serve(mc *msgConn) {
	d := newDevice(mc)
	d.rejects = &s.rejects
	s.takeOver(nil, d)
	// However this ends, a panic included, the connection and the device it
	// controls by then are cleaned up here.
	defer func() {
		s.withdraw(d)
		s.closeConn(mc)
		s.reclaim(d)
	}()
	if err := mc.setReadTimeout(s.cfg.FirstMessageTimeout); err != nil {
		return
	}
	spoken := false
	for {
		h, payload, fds, err := mc.recv()
		if err == nil && !spoken {
			// It has said something: back to blocking, since silence is normal
			// from here on.
			spoken = true
			if e := mc.setReadTimeout(0); e != nil {
				closeAll(fds)
				return
			}
		}
		if err != nil {
			if vhostDebug {
				fmt.Fprintf(os.Stderr, "[vhost] recv error: %v\n", err)
			}
			return
		}
		if h.version() != flagVersion1 {
			if vhostDebug {
				fmt.Fprintf(os.Stderr, "[vhost] bad version: req=%v flags=%#x\n", h.req, h.flags)
			}
			closeAll(fds)
			return // unsupported protocol version
		}
		if vhostDebug {
			idx := int64(-1)
			if len(payload) >= 4 {
				idx = int64(le.Uint32(payload[0:4]))
			}
			fmt.Fprintf(os.Stderr, "[vhost] req=%v size=%d fds=%d idx=%d needReply=%v ready=%v\n",
				h.req, h.size, len(fds), idx, h.flags&flagNeedReply != 0, d.ready())
		}
		err = d.handle(h, payload, fds)
		if errors.Is(err, errRenegotiate) {
			// The guest reset the device. Retire this one as a disconnect
			// would and carry on on the same connection, which belongs to the
			// new device from here on: the frontend is not going to reconnect,
			// and dropping it here left the VM with no network unless QEMU was
			// started with reconnect.
			nd := d.successor()
			if !s.takeOver(d, nd) {
				return // d has faulted: the connection is going away
			}
			old := d
			d = nd
			s.withdraw(old)
			s.reclaim(old)
			// No descriptors this time: the first call closed any that came
			// with the message, and their numbers may be in use again.
			err = d.handle(h, payload, nil)
		}
		if err != nil {
			if vhostDebug {
				fmt.Fprintf(os.Stderr, "[vhost] handle %v FAILED: %v\n", h.req, err)
			}
			return // protocol error / hostile input: drop the connection
		}
		if s.cfg.beforePublish != nil {
			s.cfg.beforePublish(h.req)
		}
		s.publish(d)
		if s.cfg.afterPublish != nil {
			s.cfg.afterPublish(h.req)
		}
	}
}

// withdraw takes d away from the workers: none enters it from here on.
func (s *Server) withdraw(d *device) {
	s.dev.Store(nil)
	d.closing.Store(true)
	s.setLink(false)
}

// reclaim releases a device that was withdrawn: at once, or when the last
// worker inside it leaves. It does not wait for that worker, so the guest's
// next device, or the next frontend, can come up meanwhile.
func (s *Server) reclaim(d *device) {
	s.logFault(d)
	s.retired.Retire(func() bool { return d.refsHeld() != 0 },
		func() {
			d.close()
			s.logFault(d) // a worker may have found the fault on its way out
		},
		func() {
			slog.Warn("vhost-user: a worker is still inside a retired device; its memory stays mapped until it leaves",
				"interface", s.cfg.Name, "socket", s.cfg.Socket, "refs", d.refsHeld())
		})
}

// Close stops accepting, ends the connection, releases its device and removes
// the socket. The caller stops the workers first. One that is still inside a
// device keeps that device's memory mapped, and Close does not wait for it for
// long: the memory is released when the worker leaves.
func (s *Server) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	// shutdown(), not close(), is what unblocks a thread blocked in Accept on
	// Linux (a bare close leaves it blocked forever); shutting down the
	// in-progress connection likewise unblocks its recv without closing the fd
	// (serve still owns that close). Then wait for acceptLoop: by the time it is
	// done, serve has retired its device and the link word is down (LinkState
	// has read down since closed was set above).
	s.acceptor.Stop()
	_ = unix.Shutdown(s.lfd, unix.SHUT_RDWR)
	s.mu.Lock()
	if s.active != nil {
		s.active.shutdown()
	}
	s.mu.Unlock()
	<-s.acceptDone
	unix.Close(s.lfd)
	s.retired.Drain(2 * time.Second)
	sockpath.RemoveOwn(s.cfg.Socket) // only if still a socket
	return nil
}
