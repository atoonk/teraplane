package runner

import (
	"net/netip"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// NewTestRunner is a Runner with ONE live worker over an idlePort (the same
// packet-less port a tunnel-only router runs on), for tests in other packages
// that need a real mailbox round trip -- the engine's linux-cp inject pump --
// without a NIC. dp is the worker's dataplane; set its Sink before calling.
// The runner says its packet buffers are the default size, as one started from
// a config with no raised MTU is, so a commit may set an MTU up to 1500.
// The returned stop ends the worker, and the VRRP monitor if a config with
// virtual routers started one, and the DHCP clients.
func NewTestRunner(dp *dataplane.Dataplane) (r *Runner, stop func()) {
	w := newWorker(0, dp, &idlePort{}, -1)
	go w.run(dataplane.MaxFrame)
	r = &Runner{Workers: []*Worker{w}, greTuns: map[string]greTunState{}, bviAddrs: map[uint16][]netip.Prefix{},
		poolBufSize: config.PoolBufSizeDefault}
	return r, func() { r.dhcpStop(); r.vrrpStopMonitor(); w.requestStop(); <-w.done }
}

// SetTestSlowTx makes fn take the frames the control side sends (LACPDUs,
// DHCP requests) in place of the workers, for tests in other packages that
// play the far end. Set it before the first frame is sent.
func (r *Runner) SetTestSlowTx(fn func([]dataplane.RawFrame)) { r.slowTx = fn }
