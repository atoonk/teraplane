package memif

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/atoonk/teraplane/internal/sockpath"
	"golang.org/x/sys/unix"
)

// msgConn is one end of a memif control channel: an AF_UNIX SOCK_SEQPACKET
// socket over which fixed 128-byte messages are exchanged, each optionally
// carrying a single file descriptor (a shared-memory region or an interrupt
// eventfd) in its SCM_RIGHTS ancillary data. Off the hot path — the control
// goroutine owns it.
type msgConn struct {
	fd int
}

// send writes one control message, attaching fd via SCM_RIGHTS when fd >= 0.
func (c *msgConn) send(b []byte, fd int) error {
	var oob []byte
	if fd >= 0 {
		oob = unix.UnixRights(fd)
	}
	if err := unix.Sendmsg(c.fd, b, oob, nil, 0); err != nil {
		return fmt.Errorf("memif sendmsg: %w", err)
	}
	return nil
}

// recv reads one control message and, if present, the single fd it carries
// (else fd == -1). io.EOF signals a closed peer.
func (c *msgConn) recv() (buf []byte, fd int, err error) {
	p := make([]byte, MsgSize)
	oob := make([]byte, unix.CmsgSpace(4)) // room for exactly one fd
	n, oobn, err := recvmsgRetry(c.fd, p, oob)
	if err != nil {
		return nil, -1, err
	}
	if n == 0 {
		return nil, -1, io.EOF
	}
	fd = -1
	if oobn > 0 {
		if scms, e := unix.ParseSocketControlMessage(oob[:oobn]); e == nil {
			for _, scm := range scms {
				if fds, e2 := unix.ParseUnixRights(&scm); e2 == nil && len(fds) > 0 {
					fd = fds[0]
					for _, extra := range fds[1:] {
						unix.Close(extra) // v1 uses at most one fd per message
					}
				}
			}
		}
	}
	return p[:n], fd, nil
}

// recvmsgRetry is Recvmsg that survives a signal.
//
// Setting SO_RCVTIMEO makes the receive NON-RESTARTABLE: a signal arriving
// mid-wait returns EINTR instead of the kernel resuming the call, because
// resuming would defeat the timeout. The Go runtime sends SIGURG constantly for
// asynchronous preemption, so once the handshake had a receive timeout, a
// perfectly healthy peer's connection was dropped at random -- the master saw
// EINTR, treated it as a dead peer, and reset the connection mid-handshake.
// EINTR here means "nothing happened yet", so wait again.
func recvmsgRetry(fd int, p, oob []byte) (n, oobn int, err error) {
	for {
		n, oobn, _, _, err = unix.Recvmsg(fd, p, oob, 0)
		if err != unix.EINTR {
			return n, oobn, err
		}
	}
}

func (c *msgConn) close() { unix.Close(c.fd) }

// setReadTimeout bounds how long recv blocks; zero restores blocking forever.
// A timed-out read surfaces as EAGAIN, which the handshake treats as the peer
// having failed to say anything in time.
func (c *msgConn) setReadTimeout(d time.Duration) error {
	tv := unix.NsecToTimeval(d.Nanoseconds())
	return unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
}

// listenSeqpacket creates a listening AF_UNIX SOCK_SEQPACKET socket at path,
// creating the parent directory and clearing any stale socket file first.
func listenSeqpacket(path string) (int, error) {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return -1, err
		}
	}
	// Refuse anything that is not a replaceable stale socket. The path comes
	// from config, so an unconditional Remove here let a committed config make
	// the daemon (root) unlink an arbitrary file.
	if err := sockpath.Prepare(path); err != nil {
		return -1, err
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("memif socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("memif bind %s: %w", path, err)
	}
	if err := unix.Listen(fd, 1); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("memif listen %s: %w", path, err)
	}
	return fd, nil
}

// dialSeqpacket connects to a memif master's listening socket (peer/slave side).
func dialSeqpacket(path string) (int, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("memif socket: %w", err)
	}
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("memif connect %s: %w", path, err)
	}
	return fd, nil
}
