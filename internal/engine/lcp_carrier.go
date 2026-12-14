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
// kernel's own rule. An interface with no netdev to read (memif, vhost-user,
// a DPDK port on vfio-pci, a tunnel) keeps its carrier on, as before.

import (
	"os"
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
	up := p.link.up()
	if up == !p.carrierOff || p.setCarrier == nil {
		return // the twin already says so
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
			"host", p.host, "carrier", up, "netdevs", strings.Join(p.link.devs, ","))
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
	run.SetBondHook(m.lcpBondBell)
	m.lcpBondBell()
}

// lcpBondBell asks the netlink goroutine to look at the bond twins' carrier.
// It is called on the runner's bond monitor with its lock held: it only rings.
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
