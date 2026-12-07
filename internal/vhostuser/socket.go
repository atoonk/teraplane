package vhostuser

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/atoonk/teraplane/internal/sockpath"
	"golang.org/x/sys/unix"
)

// msgConn is one end of a vhost-user control channel: an AF_UNIX SOCK_STREAM
// socket carrying variable-length messages (12-byte header + payload), each
// optionally accompanied by file descriptors in SCM_RIGHTS. Off the hot path —
// the control goroutine owns it.
//
// Unlike memif's SOCK_SEQPACKET (message-boundary-preserving), a stream socket
// has no framing, so recv reads the header first (capturing any fds, which QEMU
// attaches to the message's leading bytes) and then reads exactly header.size
// payload bytes.
type msgConn struct {
	fd int
}

// recv reads one message: its header, up to maxFDs descriptors, and the payload.
// It rejects an oversized payload before allocating. io.EOF => peer closed.
func (c *msgConn) recv() (h header, payload []byte, fds []int, err error) {
	hb := make([]byte, hdrSize)
	oob := make([]byte, unix.CmsgSpace(4*maxFDs))
	// Retry on EINTR: with a receive timeout set the call is not restarted by
	// the kernel, and the Go runtime's preemption signals would otherwise drop
	// a healthy frontend at random. See the memif twin of this comment.
	var n, oobn int
	for {
		n, oobn, _, _, err = unix.Recvmsg(c.fd, hb, oob, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return header{}, nil, nil, err
	}
	if n == 0 {
		return header{}, nil, nil, io.EOF
	}
	fds = parseRights(oob[:oobn])
	// A partial header on a stream socket shouldn't happen for QEMU (it writes
	// whole messages) but must not be trusted: read the rest if short.
	for n < hdrSize {
		m, e := unix.Read(c.fd, hb[n:])
		if e != nil || m == 0 {
			closeAll(fds)
			return header{}, nil, nil, io.EOF
		}
		n += m
	}
	h = decodeHeader(hb)
	if h.size > maxPayload {
		closeAll(fds)
		return header{}, nil, nil, fmt.Errorf("vhost-user: message %v size %d exceeds max %d", h.req, h.size, maxPayload)
	}
	if h.size > 0 {
		payload = make([]byte, h.size)
		if _, e := io.ReadFull(fdReader{c.fd}, payload); e != nil {
			closeAll(fds)
			return header{}, nil, nil, io.EOF
		}
	}
	return h, payload, fds, nil
}

// reply sends a reply message (header REPLY flag set) with the given payload.
func (c *msgConn) reply(req request, payload []byte) error {
	h := encodeHeader(header{req: req, flags: flagVersion1 | flagReply, size: uint32(len(payload))})
	return c.sendRaw(append(h, payload...), nil)
}

// ack sends a REPLY_ACK: a u64 reply (0 = success) to a message that set
// NEED_REPLY. Used only when the frontend requests it.
func (c *msgConn) ack(req request, ok bool) error {
	var v uint64
	if !ok {
		v = 1
	}
	p := make([]byte, 8)
	le.PutUint64(p, v)
	return c.reply(req, p)
}

func (c *msgConn) sendRaw(b []byte, fds []int) error {
	var oob []byte
	if len(fds) > 0 {
		oob = unix.UnixRights(fds...)
	}
	return unix.Sendmsg(c.fd, b, oob, nil, 0)
}

// setReadTimeout bounds how long recv blocks; zero restores blocking forever.
// A timed-out read surfaces as EAGAIN, which serve treats as a frontend that
// failed to say anything in time.
func (c *msgConn) setReadTimeout(d time.Duration) error {
	tv := unix.NsecToTimeval(d.Nanoseconds())
	return unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
}

func (c *msgConn) close() { unix.Close(c.fd) }

// shutdown unblocks a recv() in progress on another goroutine WITHOUT closing the
// fd (so the owner's later close() remains the sole close — no fd-reuse hazard).
// Used by Server.Close to stop the serve loop promptly.
func (c *msgConn) shutdown() { _ = unix.Shutdown(c.fd, unix.SHUT_RDWR) }

// fdReader adapts a raw fd to io.Reader for the payload read.
type fdReader struct{ fd int }

func (r fdReader) Read(p []byte) (int, error) {
	n, err := unix.Read(r.fd, p)
	if err != nil {
		return n, err
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

func parseRights(oob []byte) []int {
	if len(oob) == 0 {
		return nil
	}
	scms, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil
	}
	var out []int
	for _, scm := range scms {
		if fds, e := unix.ParseUnixRights(&scm); e == nil {
			out = append(out, fds...)
		}
	}
	if len(out) > maxFDs { // hostile: close the excess, keep a bounded set
		for _, fd := range out[maxFDs:] {
			unix.Close(fd)
		}
		out = out[:maxFDs]
	}
	return out
}

func closeAll(fds []int) {
	for _, fd := range fds {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
}

// listenStream creates a listening AF_UNIX SOCK_STREAM socket at path (the
// backend is the server), creating the parent dir and clearing a stale socket.
func listenStream(path string) (int, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return -1, err
		}
	}
	// Same guard as memif: the path is operator-supplied, so only a stale
	// Unix socket may be replaced (internal/sockpath).
	if err := sockpath.Prepare(path); err != nil {
		return -1, err
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("vhost-user socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("vhost-user bind %s: %w", path, err)
	}
	if err := unix.Listen(fd, 1); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("vhost-user listen %s: %w", path, err)
	}
	return fd, nil
}

// dialStream connects to a backend's socket (the frontend/test-harness side).
func dialStream(path string) (int, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("vhost-user socket: %w", err)
	}
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("vhost-user connect %s: %w", path, err)
	}
	return fd, nil
}
