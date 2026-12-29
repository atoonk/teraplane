package runner

import (
	"fmt"
	"maps"
	"net/netip"
	"sync"

	"github.com/vishvananda/netlink"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/wire"
)

// NewTestRunner is a Runner with ONE live worker over an idlePort (the same
// packet-less port a tunnel-only router runs on), for tests in other packages
// that need a real mailbox round trip -- the engine's linux-cp inject pump --
// without a NIC. dp is the worker's dataplane; set its Sink before calling.
// The runner says its packet buffers are the default size, as one started from
// a config with no raised MTU is, so a commit may set an MTU up to 1500.
// The returned stop ends the worker, and the VRRP monitor if a config with
// virtual routers started one, and the DHCP clients and BFD sessions.
func NewTestRunner(dp *dataplane.Dataplane) (r *Runner, stop func()) {
	return newTestRunner(dp, &idlePort{})
}

// NewBusyTestRunner is NewTestRunner with a worker that never parks, so its
// mailbox is served at once, as the mailbox of a worker with traffic is. For
// tests in other packages that load or measure the round trip itself: over
// the idle port a command waits out the port's park (milliseconds), which
// says nothing about a router. It keeps a CPU busy until stop.
func NewBusyTestRunner(dp *dataplane.Dataplane) (r *Runner, stop func()) {
	return newTestRunner(dp, busyPort{})
}

// busyPort is a port with no packets whose Read returns at once.
type busyPort struct{}

func (busyPort) Read(*dataplane.Dataplane, *dataplane.Frame, int) int { return 0 }
func (busyPort) Write(*dataplane.Dataplane, *dataplane.Frame)         {}
func (busyPort) Close() error                                         { return nil }

func newTestRunner(dp *dataplane.Dataplane, io ioPort) (r *Runner, stop func()) {
	w := newWorker(0, dp, io, -1)
	go w.run(dataplane.MaxFrame)
	r = &Runner{Workers: []*Worker{w}, greTuns: map[string]greTunState{}, bviAddrs: map[uint16][]netip.Prefix{},
		poolBufSize: config.PoolBufSizeDefault, vxlanApplied: map[string]*appliedVXLAN{},
		vxlanStatic: map[string]*config.VXLANConfig{}, vxlanAppliedMACs: map[string]map[[6]byte]netip.Addr{},
		mplsLabelApplied: map[uint32]string{}}
	return r, func() {
		r.dhcpStop()
		r.bfdStop()
		r.vrrpStopMonitor()
		r.mu.Lock() // as Stop does: no command is posted past this
		w.requestStop()
		r.mu.Unlock()
		<-w.done
		w.closeWake()
	}
}

// SetTestSlowTx makes fn take the frames the control side sends (LACPDUs,
// DHCP requests) in place of the workers, for tests in other packages that
// play the far end. Set it before the first frame is sent.
func (r *Runner) SetTestSlowTx(fn func([]dataplane.RawFrame)) { r.slowTx = fn }

// SetTestGraphOnlyPorts marks ports as having no kernel netdev to write to,
// as a dpdk port this process owns outright is: what the host stack sends by
// one of them is injected into the forwarding graph. For tests in other
// packages. Set it before the first packet.
func (r *Runner) SetTestGraphOnlyPorts(ports ...uint16) {
	r.injectPorts = map[uint16]bool{}
	for _, p := range ports {
		r.injectPorts[p] = true
	}
}

// SetTestPortIfIndexes gives ports a kernel ifindex (port i gets idx[i]; 0 is
// none), as Start does for ports opened on a netdev: what the host stack
// sends by one of them is written to that netdev instead of injected. For
// tests in other packages. Set it before the first packet.
func (r *Runner) SetTestPortIfIndexes(idx ...int) { r.portIfIndex.Store(&idx) }

// SetTestBFDTx makes fn take the BFD control packets the sessions send (IP
// packets, with the interface they leave by) in place of the workers, for tests
// in other packages that play the peer. Set it before the first session.
func (r *Runner) SetTestBFDTx(fn func([]LocalInject)) { r.bfdTx = fn }

// SetTestEligible makes routing's answer for the port name (OperEligible)
// eligible or not, as its link follower would, for tests in other packages.
// The port's loss and prime stamps are kept.
func (r *Runner) SetTestEligible(name string, eligible bool) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	v := map[string]OperLink{}
	if old := r.operView.Load(); old != nil {
		maps.Copy(v, *old)
	}
	l := v[name]
	l.Eligible = eligible
	v[name] = l
	r.operView.Store(&v)
}

// SetTestBridgeHook makes fn be called as each SetBridge begins, with its
// arguments, for tests in other packages that act between the steps of a
// commit. Set it before the commit.
func (r *Runner) SetTestBridgeHook(fn func(dev string, vid wire.VLAN, bridge string)) {
	r.testBridgeHook = fn
}

// SetTestNetdevs makes each port of mtus a kernel netdev the kernel reports at
// that MTU and lets be changed, and returns what has been written to them so
// far ("name=mtu"), for tests that check something does not touch the kernel.
// Any other name is "not a netdev", as in SetTestNetdev.
func (r *Runner) SetTestNetdevs(mtus map[string]int) (writes func() []string) {
	var mu sync.Mutex
	var log []string
	r.mapMu.Lock()
	defer r.mapMu.Unlock()
	if r.netdevMTUOrig == nil {
		r.netdevMTUOrig = map[string]int{}
	}
	for dev, mtu := range mtus {
		r.netdevMTUOrig[dev] = mtu
	}
	r.netdevOps = &netdevOps{
		byName: func(name string) (netlink.Link, error) {
			mu.Lock()
			defer mu.Unlock()
			mtu, ok := mtus[name]
			if !ok {
				return nil, fmt.Errorf("%s: not a netdev (test)", name)
			}
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: mtu}}, nil
		},
		setMTU: func(l netlink.Link, to int) error {
			mu.Lock()
			defer mu.Unlock()
			log = append(log, fmt.Sprintf("%s=%d", l.Attrs().Name, to))
			mtus[l.Attrs().Name] = to
			return nil
		},
	}
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), log...) }
}

// SetTestNetdev makes port dev, for this runner, a kernel netdev the kernel
// reports at mtu and refuses to change, as one whose driver will not take a
// larger MTU does: raising it for a double-tagged unit then fails. The fake
// answers for dev alone, and any other name is "not a netdev": it makes no
// kernel call, so it cannot reach a netdev of the host. For tests in other
// packages.
func (r *Runner) SetTestNetdev(dev string, mtu int) {
	r.mapMu.Lock()
	defer r.mapMu.Unlock()
	if r.netdevMTUOrig == nil {
		r.netdevMTUOrig = map[string]int{}
	}
	r.netdevMTUOrig[dev] = mtu
	r.netdevOps = &netdevOps{
		byName: func(name string) (netlink.Link, error) {
			if name != dev {
				return nil, fmt.Errorf("%s: not a netdev (test)", name)
			}
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: mtu}}, nil
		},
		setMTU: func(l netlink.Link, to int) error {
			return fmt.Errorf("%s cannot be set to %d (test)", l.Attrs().Name, to)
		},
	}
}
