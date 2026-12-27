//go:build linux

package runner

import "github.com/atoonk/teraplane/internal/pktio"

// AddPortWithFailedQueue gives the runner a port whose receive queue says err,
// for the tests in package runner_test, which can import the server.
func (r *Runner) AddPortWithFailedQueue(name string, port uint16, err error) {
	d := &mismatchDev{}
	d.rx.err.Store(&err)
	r.trackPktioPort(port, pktio.NewPort(name, d))
}
