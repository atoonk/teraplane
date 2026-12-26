package peerconn

import (
	"log/slog"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	acceptBackoffMin = 10 * time.Millisecond
	acceptBackoffMax = time.Second
)

// Acceptor accepts peers on a listening socket and keeps doing so when accept
// fails for a reason that can pass, such as the process being out of
// descriptors: an interface whose listener gave up would never see a peer
// again.
type Acceptor struct {
	accept               func() (int, error)
	driver, intf, socket string // for the log

	once sync.Once
	stop chan struct{} // closed by Stop

	limit LogLimit // the failures logged
}

// NewAcceptor returns an Acceptor for the listening socket lfd of a driver's
// interface.
func NewAcceptor(lfd int, driver, intf, socket string) *Acceptor {
	return &Acceptor{accept: func() (int, error) {
		fd, _, err := unix.Accept(lfd)
		return fd, err
	}, driver: driver, intf: intf, socket: socket, stop: make(chan struct{})}
}

// Stop makes Next return false, now or when the accept it is in returns. It
// ends a backoff but does not wake a blocked accept, which takes a
// shutdown(2) of the listener after Stop.
func (a *Acceptor) Stop() { a.once.Do(func() { close(a.stop) }) }

func (a *Acceptor) stopped() bool {
	select {
	case <-a.stop:
		return true
	default:
		return false
	}
}

// Next returns the next peer's socket, or false when there will be none:
// after Stop, and when the listener itself is not usable. It runs on one
// goroutine.
func (a *Acceptor) Next() (fd int, ok bool) {
	failed, said := 0, false
	backoff := acceptBackoffMin
	for {
		fd, err := a.accept()
		if err == nil {
			if said {
				slog.Info(a.driver+": accepting peers again", "interface", a.intf, "socket", a.socket, "failed", failed)
			}
			return fd, true
		}
		if a.stopped() {
			return -1, false
		}
		switch err {
		case unix.EINTR, unix.ECONNABORTED: // nothing wrong here: a signal, or a peer that left at once
			continue
		case unix.EBADF, unix.ENOTSOCK, unix.EINVAL:
			slog.Error(a.driver+": the listening socket is not usable; no peer can connect any more",
				"interface", a.intf, "socket", a.socket, "error", err)
			return -1, false
		}
		failed++
		if suppressed, ok := a.limit.Allow(); ok {
			said = true
			slog.Warn(a.driver+": cannot accept a peer; trying again", "interface", a.intf, "socket", a.socket,
				"error", err, "failed", failed, "suppressed", suppressed)
		}
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		case <-a.stop:
			t.Stop()
			return -1, false
		}
		backoff = min(2*backoff, acceptBackoffMax)
	}
}
