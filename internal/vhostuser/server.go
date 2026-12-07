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
	"github.com/atoonk/teraplane/internal/sockpath"
)

// vhostDebug logs the handshake message-by-message when the VHOST_DEBUG knob is set —
// used to triage interop with real frontends (e.g. QEMU). Off by default.
var vhostDebug = envknob.Get("VHOST_DEBUG") != ""

// Config configures a vhost-user backend server.
type Config struct {
	Socket string // UNIX socket path to listen on (the backend is the server)
	Port   uint16 // dataplane physical-port index (used by step 2; unused here)
	// FirstMessageTimeout bounds how long a frontend may stay silent after
	// connecting, before it has said anything at all; 0 =>
	// DefaultFirstMessageTimeout.
	FirstMessageTimeout time.Duration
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

	mu      sync.Mutex // guards retired + active; control goroutine + Close only, never hot path
	retired []*device  // disconnected devices kept mapped one cycle for worker safety
	active  *msgConn   // the connection serve() is currently draining (nil when idle)

	acceptDone chan struct{} // closed when acceptLoop (the serve goroutine) exits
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
	s := &Server{cfg: cfg, lfd: lfd, acceptDone: make(chan struct{})}
	go s.acceptLoop()
	return s, nil
}

// Device returns the currently connected, fully-set-up device, or nil. The
// dataplane loads this once per batch; the pointer stays valid for the batch
// because a retired device is unmapped only a cycle later.
func (s *Server) Device() *device { return s.dev.Load() }

// Connected reports whether a frontend has completed the handshake.
func (s *Server) Connected() bool { return s.dev.Load() != nil }

// QueuePairReady reports whether queue pair qp of the connected frontend is
// set up and enabled. Connected turns true at queue pair 0; the higher pairs
// of a multiqueue guest come up one message at a time after that, and a
// frame handed to a pair that is not yet enabled is a counted TX drop.
// GuestMTU is the MTU the connected frontend named in NET_SET_MTU (QEMU's
// `host_mtu=`), or 0 when it never sent one / nothing is connected.
func (s *Server) GuestMTU() int {
	d := s.dev.Load()
	if d == nil {
		return 0
	}
	return int(d.guestMTU.Load())
}

func (s *Server) QueuePairReady(qp int) bool {
	d := s.dev.Load()
	return d != nil && d.queuePairReady(qp)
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
		nfd, _, err := unix.Accept(s.lfd)
		if err != nil {
			if s.closed.Load() {
				return
			}
			if err == unix.EINTR {
				continue
			}
			return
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

		s.mu.Lock()
		s.active = nil
		s.mu.Unlock()
	}
}

// serveGuarded wraps serve with a recover backstop: the frontend is untrusted, so
// a malformed message that trips a decode panic drops the connection and is
// counted, never crashing the process; acceptLoop then serves the next frontend.
func (s *Server) serveGuarded(mc *msgConn) {
	defer func() {
		if r := recover(); r != nil {
			s.panics.Add(1)
			// Say so: the guest has just lost its network, and a counter
			// nothing reads is no evidence of why.
			slog.Error("vhost-user: dropped the frontend after a panic handling its message",
				"socket", s.cfg.Socket, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			s.dev.Store(nil)
			mc.close()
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
	if err := mc.setReadTimeout(s.cfg.FirstMessageTimeout); err != nil {
		mc.close()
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
				break
			}
		}
		if err != nil {
			if vhostDebug {
				fmt.Fprintf(os.Stderr, "[vhost] recv error: %v\n", err)
			}
			break
		}
		if h.version() != flagVersion1 {
			if vhostDebug {
				fmt.Fprintf(os.Stderr, "[vhost] bad version: req=%v flags=%#x\n", h.req, h.flags)
			}
			closeAll(fds)
			break // unsupported protocol version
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
			// The guest reset the device. Retire this one exactly as a
			// disconnect would and carry on on the same connection: the
			// frontend is not going to reconnect, and dropping it here left
			// the VM with no network unless QEMU was started with reconnect.
			nd := d.successor()
			s.retire(d)
			d = nd
			err = d.handle(h, payload, fds)
		}
		if err != nil {
			if vhostDebug {
				fmt.Fprintf(os.Stderr, "[vhost] handle %v FAILED: %v\n", h.req, err)
			}
			break // protocol error / hostile input: drop the connection
		}
		if d.ready() {
			// (Re)publish on every handled message once queue pair 0 is ready. The
			// first store makes qp0 live; each later store is a release barrier so
			// that higher queue pairs — set up AFTER qp0 triggers publish — become
			// visible to their workers, whose per-batch Device() load is the acquire.
			// Storing the same pointer is cheap and races nothing (single writer).
			s.dev.Store(d)
			d.published = true // freeze global config; see device post-publish safety
		}
	}
	// Retract the device from the hot path, then retire it: keep THIS one mapped
	// (a worker may still hold its pointer from a µs ago) and reclaim any device
	// retired in an earlier cycle — provably unreferenced now. Bounds retired to
	// one, closing the per-reconnect mmap/eventfd leak. (memif's pattern.)
	s.retire(d)
	mc.close()
}

// retire retracts d from the hot path and keeps it mapped one cycle (a worker
// may still hold its pointer from a microsecond ago), reclaiming the device
// retired before it, which no worker can reference any more. Bounds retired to
// one, closing the per-reconnect mmap/eventfd leak. (memif's pattern.)
func (s *Server) retire(d *device) {
	s.dev.Store(nil)
	s.mu.Lock()
	old := s.retired
	s.retired = []*device{d}
	s.mu.Unlock()
	for _, od := range old {
		od.close()
	}
}

// Close stops accepting, unmaps every device (live + retired), and removes the
// socket. The caller must stop any worker polling Device() first.
func (s *Server) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	// Stop the serve goroutine BEFORE tearing down any device, so it can't touch
	// dev/retired concurrently (the Close-vs-serve race on d.mem: ready() reading
	// it while close() nils it). shutdown() — NOT close() — is what unblocks a
	// thread blocked in Accept on Linux (a bare close leaves it blocked forever);
	// shutting down the in-progress connection likewise unblocks its recv without
	// closing the fd (serve still owns that close). Then wait for acceptLoop.
	_ = unix.Shutdown(s.lfd, unix.SHUT_RDWR)
	s.mu.Lock()
	if s.active != nil {
		s.active.shutdown()
	}
	s.mu.Unlock()
	<-s.acceptDone
	unix.Close(s.lfd)

	// serve has exited: it has retracted (s.dev == nil) and retired its device.
	if d := s.dev.Swap(nil); d != nil {
		d.close() // belt-and-suspenders; normally already nil
	}
	s.mu.Lock()
	retired := s.retired
	s.retired = nil
	s.mu.Unlock()
	for _, d := range retired {
		d.close()
	}
	sockpath.RemoveOwn(s.cfg.Socket) // only if still a socket
	return nil
}
