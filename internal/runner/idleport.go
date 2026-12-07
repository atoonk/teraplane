package runner

import (
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// idlePollTimeout bounds how long a worker with no physical interface parks
// when nothing wakes it. It also bounds control-plane latency (the mailbox
// eventfd is not in the poll set, exactly as on the polling backends), so it
// matches afxdp's DefaultPollTimeout rather than being generous: a `show`
// command or an egress resolve on a tailscale-only router costs at most this.
const idlePollTimeout = 5 * time.Millisecond

// idlePort is the packet source/sink for a worker with no physical interface
// (a router whose only interfaces are virtual: a tailscale node, say). It
// never produces packets and drops anything addressed to a port that does not
// exist. It implements pollSource so the tunnel source wrapping it can park
// the worker on the tunnel's wake descriptors (AddWaitFD) and wake it the
// moment work is queued, exactly as it would over a physical backend.
type idlePort struct {
	pfds []unix.PollFd // descriptors registered via AddWaitFD
}

var (
	_ dataplane.Source = (*idlePort)(nil)
	_ dataplane.Sink   = (*idlePort)(nil)
	_ pollSource       = (*idlePort)(nil)
)

// Read never has packets. The tunnel source wrapping this port uses the
// pollSource methods instead; this blocking fallback exists only to satisfy
// dataplane.Source and parks for the poll timeout so a caller that does reach
// it cannot spin.
func (p *idlePort) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	time.Sleep(idlePollTimeout)
	return 0
}

// Sweep implements pollSource: there are no ports, so there is never anything
// to sweep.
func (p *idlePort) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return 0
}

// Wait implements pollSource: park until a registered wake descriptor fires
// or the timeout expires. With nothing registered yet it just sleeps.
func (p *idlePort) Wait(d time.Duration) bool {
	if len(p.pfds) == 0 {
		time.Sleep(d)
		return false
	}
	ms := int(d.Milliseconds())
	if ms <= 0 {
		ms = 1 // never turn a small positive timeout into "don't block"
	}
	for i := range p.pfds {
		p.pfds[i].Revents = 0
	}
	n, err := unix.Poll(p.pfds, ms)
	for err == unix.EINTR { // a signal is not a timeout: park again
		n, err = unix.Poll(p.pfds, ms)
	}
	return err == nil && n > 0
}

// WaitTimeout implements pollSource.
func (p *idlePort) WaitTimeout() time.Duration { return idlePollTimeout }

// AddWaitFD implements pollSource. Like the physical backends, it is only
// called on the worker goroutine (via the runner mailbox), so no lock.
func (p *idlePort) AddWaitFD(fd int) {
	for _, e := range p.pfds {
		if e.Fd == int32(fd) {
			return
		}
	}
	p.pfds = append(p.pfds, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
}

// Write drops: with no physical port, any frame reaching here was addressed to
// an interface that does not exist. Freeing the buffers keeps the pool honest.
func (p *idlePort) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	dp.Pool.FreeN(f.Buffers[:f.N])
	f.N = 0
}

func (p *idlePort) Close() error { return nil }
