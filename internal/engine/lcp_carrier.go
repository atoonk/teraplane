package engine

// A twin's carrier follows its interface's link.
//
// A TAP has no cable, so a twin was always up with its carrier on. When the
// port lost its link, FRR or BIRD on the twin saw nothing: the routes over
// the dead link stayed installed and the sessions stayed open until a hold or
// dead timer ran out, which for BGP is minutes. On a router, a daemon learns
// of a link loss from the interface.
//
// So the TAP's carrier is switched with the link of the kernel netdev the
// interface is bound to. The 802.1Q twins stacked on the TAP follow it by the
// kernel's own rule. A port whose link the runner reads itself (a dpdk port
// on a PCI device or on a virtual device over a kernel interface, memif,
// vhost-user: config.LinkAt's Port) follows the runner's raw reading of it
// (runner.LinkReading), rung by the runner when it changes (OnLinkChange). An
// interface with nothing to read (a tunnel, a loopback) keeps its carrier on,
// as before.

import (
	"os"
	"slices"
	"strings"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// lcpLinkSrc is where an interface's link state is read from.
type lcpLinkSrc struct {
	// devs are kernel netdevs: the one the interface is bound to, or a bond's
	// members. Empty means there is nothing to read and the link counts as up.
	devs []string
	// bond applies the bond's own rules (runner.linkUp, BondConfig.MinLinks):
	// a member counts only in operstate "up", and the bond is up with minUp
	// of them.
	bond  bool
	minUp int
	// lacp, set for a bond, asks the dataplane: for a bond that runs LACP the
	// members' link state is not the answer (a link can be up with no partner
	// on it, or cabled to the wrong switch), the bundle is. isLACP false means
	// the bond is static and its members are read as above.
	lacp func() (up, isLACP bool)
	// port is the configured interface when its link is the runner's raw
	// reading of the port (config.LinkAt's Port), and read reads it
	// (lcpManager.lcpPortUp). Not known (not read yet, a read that failed, a
	// port restart) leaves the twin's carrier as it is.
	port string
	read func() (up, known bool)
}

// lcpOperstate is a netdev's operstate, "" when there is no such netdev.
// A variable so a test can stand in for sysfs.
var lcpOperstate = func(dev string) string {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/operstate")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// lcpLinkOf works out the link source of a configured interface. A plain
// interface whose netdev does not exist now has none: `driver dpdk` takes an
// interface name that may or may not be a netdev, and a twin must not lose
// its carrier for good because of a name.
func lcpLinkOf(cfg *config.Config, name string) lcpLinkSrc {
	ifc := cfg.Interfaces[name]
	if ifc == nil {
		return lcpLinkSrc{}
	}
	var src lcpLinkSrc
	if l := config.LinkAt(cfg, name); l.Port != "" {
		src.port = name
		return src
	}
	members := []string{name}
	if ifc.Bond != nil {
		members = ifc.Bond.Members
		src.bond, src.minUp = true, max(1, ifc.Bond.MinLinks)
	}
	for _, dev := range members {
		mi := cfg.Interfaces[dev]
		if mi == nil || mi.Bond != nil || mi.Tunnel != nil || mi.Loopback != nil {
			continue
		}
		switch mi.Driver {
		case "afpacket", "afpacketmmap", "afxdp", "mlx5":
		case "dpdk":
			if mi.DPDK.IsPCI() || mi.DPDK.IsVdev() {
				continue
			}
		default:
			continue
		}
		// A bond counts a member it cannot read as down, so it stays listed.
		if src.bond || lcpOperstate(dev) != "" {
			src.devs = append(src.devs, dev)
		}
	}
	return src
}

// sameSource reports whether s and o read the link from the same place: the
// same netdevs by the same rule, or the runner's reading of the same port.
// The read functions are not compared; they are bound to the manager.
func (s lcpLinkSrc) sameSource(o lcpLinkSrc) bool {
	return s.port == o.port && s.bond == o.bond && s.minUp == o.minUp && slices.Equal(s.devs, o.devs)
}

// state reports whether the link is up now, and whether that is known: only
// a port read by the runner can be unknown (lcpLinkSrc.port).
func (s lcpLinkSrc) state() (up, known bool) {
	if s.port != "" {
		if s.read == nil {
			return false, false
		}
		return s.read()
	}
	return s.up(), true
}

// up reports whether the link is up now. "unknown" is what a netdev that does
// not report its state reads (a TUN, a dummy): up, as forwarding groups take it.
func (s lcpLinkSrc) up() bool {
	if s.lacp != nil {
		if up, isLACP := s.lacp(); isLACP {
			return up
		}
	}
	if len(s.devs) == 0 {
		return true
	}
	n := 0
	for _, dev := range s.devs {
		switch lcpOperstate(dev) {
		case "up":
			n++
		case "unknown":
			if !s.bond {
				n++
			}
		}
	}
	return n >= max(1, s.minUp)
}

// lcpCarrier makes p's twin match its interface's link. It reads the state
// rather than taking it from the link update that rang: an update is one
// member's, can be a bridge-port message about a netdev that is not gone, and
// can be older than what sysfs says by the time it is read here.
//
// Called at start, then from the netlink goroutine alone.
//
// Two things ring it: a link update for a netdev the link is read from
// (lcpLink), and for a bond the dataplane's own doorbell (lcpBondBell), since
// an LACP bundle forms and falls apart with every member's link up.
func (e *Engine) lcpCarrier(m *lcpManager, p *lcpPair) {
	up, known := p.link.state()
	if !known || up == !p.carrierOff || p.setCarrier == nil {
		return // the twin already says so, or there is nothing to say
	}
	if err := p.setCarrier(up); err != nil {
		// Left as it was, so the next link update tries again.
		if m.log != nil {
			m.log.Warn("lcp: cannot switch the twin's carrier; it does not follow the interface's link",
				"iface", p.name, "host", p.host, "link-up", up, "err", err)
		}
		return
	}
	p.carrierOff = !up
	if m.log != nil {
		m.log.Info("lcp: twin carrier follows the interface's link", "iface", p.name,
			"host", p.host, "carrier", up, "netdevs", strings.Join(p.link.devs, ","), "port", p.link.port)
	}
}

// lcpBondAttach points the bond twins at run, the runner whose bonds they
// mirror, and has it ring when a bond gains its first member to send on or
// loses its last. Called when the twins are built and again when a commit
// replaces the runner under them. The bell is rung once here: the bond may
// have changed between the twin reading its state and the hook being in place.
func (m *lcpManager) lcpBondAttach(run *runner.Runner) {
	m.bondRun.Store(run)
	if len(m.bonds) == 0 {
		return
	}
	m.lcpBondDetach()
	m.bondOff = run.AddBondHook(m.lcpBondBell)
	m.lcpBondBell()
}

// lcpBondDetach removes the hook lcpBondAttach set.
func (m *lcpManager) lcpBondDetach() {
	if m.bondOff != nil {
		m.bondOff()
		m.bondOff = nil
	}
}

// lcpBondBell asks the netlink goroutine to look at the bond twins' carrier.
// The runner rings it with no lock of its own held, after a bond's bundle
// changed (AddBondHook): it only rings.
func (m *lcpManager) lcpBondBell() {
	select {
	case m.bondTrig <- struct{}{}:
	default:
	}
}

// lcpBondUp is a bond twin's lcpLinkSrc.lacp.
func (m *lcpManager) lcpBondUp(name string) func() (bool, bool) {
	return func() (bool, bool) {
		run := m.bondRun.Load()
		if run == nil {
			return false, false
		}
		return run.BondLACPUp(name)
	}
}

// lcpLinkAttach points the twins of ports the runner reads (lcpLinkSrc.port)
// at run, and has it ring when the raw reading of a port changes. Called when
// the twins are built and again when a commit replaces the runner under them
// (a port restart: the new runner reads the ports afresh, and its first
// readings ring). The hook on the runner before is removed. The bell is rung
// once here: a reading may have changed between the twin reading it and the
// hook being in place.
func (m *lcpManager) lcpLinkAttach(run *runner.Runner) {
	m.linkRun.Store(run)
	m.lcpLinkDetach()
	if len(m.ports) == 0 {
		return
	}
	m.linkOff = run.OnLinkChange(m.lcpLinkBell)
	m.lcpLinkBell()
}

// lcpLinkDetach removes the hook lcpLinkAttach set.
func (m *lcpManager) lcpLinkDetach() {
	if m.linkOff != nil {
		m.linkOff()
		m.linkOff = nil
	}
}

// lcpPortsCarrier makes the twins of ports the runner reads match its
// readings: on the netlink goroutine, when the runner rang (lcpLinkBell).
func (e *Engine) lcpPortsCarrier(m *lcpManager) {
	for _, p := range m.ports {
		e.lcpCarrier(m, p)
	}
}

// lcpLinkBell asks the netlink goroutine to look at the carrier of the twins
// of ports the runner reads. It is called on the runner's link monitor or
// poller: it only rings.
func (m *lcpManager) lcpLinkBell() {
	select {
	case m.linkTrig <- struct{}{}:
	default:
	}
}

// lcpPortUp is a twin's lcpLinkSrc.read for the port name: the raw reading
// of the runner the twins are attached to.
func (m *lcpManager) lcpPortUp(name string) func() (bool, bool) {
	return func() (bool, bool) {
		run := m.linkRun.Load()
		if run == nil {
			return false, false
		}
		up, known, _ := run.LinkReading(name)
		return up, known
	}
}
