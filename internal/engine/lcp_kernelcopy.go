// The host kernel's own copy of what an afpacket port receives.
//
// A packet socket takes a copy of a frame; the frame itself still goes up the
// kernel's stack on the port. Without a twin that copy finds nothing to do.
// With one, the kernel holds this router's addresses (on the twin) and the
// routes a routing daemon installed through it, so it answers the copy and,
// when the host forwards, forwards it: out through the twin, onto the wire,
// and the neighbour gets the packet a second time.
//
// Whether the kernel takes the copy that far is a matter of host settings:
// IPv6 unless it is disabled on the port, IPv4 only when reverse-path
// filtering lets in a packet that arrived on a port without addresses.
//
// Two things live here. The warning, which a commit, a check and the log
// carry when the host's settings make the duplicate real. And the cut an
// operator asks for with TERAPLANE_AFPACKET_KERNEL_DROP=1: a tc ingress drop
// on the port, which the kernel runs after packet sockets have had the frame.
// It is opt-in because it takes the port away from the host for good: nothing
// that arrives on it reaches the kernel any more except through the twin.
package engine

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// kernelDropKnob is the environment knob (TERAPLANE_ prefixed) that turns the
// cut on.
const kernelDropKnob = "AFPACKET_KERNEL_DROP"

func kernelDropAsked() bool { return envknob.Get(kernelDropKnob) == "1" }

// kernelCopyDev is one netdev of an afpacket port that carries a twin.
type kernelCopyDev struct {
	iface string // the configured interface the twin belongs to (a bond, for a member)
	dev   string // the netdev the packet socket is on
	vlans []int  // its VLANs that have a twin of their own, ascending
}

// lcpAFPacketDevs lists the netdevs where the kernel and a twin both receive:
// afpacket ports with linux-cp on, and the afpacket members of such a bond.
// Sorted by netdev.
func lcpAFPacketDevs(cfg *config.Config) []kernelCopyDev {
	if cfg == nil {
		return nil
	}
	var out []kernelCopyDev
	for name, ifc := range cfg.Interfaces {
		if ifc == nil || ifc.LinuxCP == nil {
			continue
		}
		var vlans []int
		for vid, sub := range ifc.VLANs {
			if sub != nil && sub.LinuxCP != nil && !ifc.UnitInactive(vid) && !vid.IsStacked() {
				vlans = append(vlans, int(vid.Outer()))
			}
		}
		slices.Sort(vlans)
		members := []string{name}
		if ifc.Bond != nil {
			members = ifc.Bond.Members
		}
		for _, dev := range members {
			mi := cfg.Interfaces[dev]
			if mi == nil || mi.Bond != nil {
				continue
			}
			if mi.Driver != "afpacket" && mi.Driver != "afpacketmmap" {
				continue
			}
			out = append(out, kernelCopyDev{iface: name, dev: dev, vlans: vlans})
		}
	}
	slices.SortFunc(out, func(a, b kernelCopyDev) int { return strings.Compare(a.dev, b.dev) })
	return out
}

// kernelCopyHost is what the warning reads from the host. A variable so a
// test can describe a host instead of being one.
type kernelCopyHost struct {
	// sysctl returns the value under /proc/sys ("net/ipv4/ip_forward"), ""
	// when it does not exist.
	sysctl func(key string) string
	// hasIPv4 reports whether the kernel has an IPv4 address on dev.
	hasIPv4 func(dev string) bool
	// vlanDevs returns the 802.1Q devices the kernel has on parent, by VLAN id.
	vlanDevs func(parent string) map[int]string
}

var kernelCopyLive = kernelCopyHost{
	sysctl: func(key string) string {
		b, err := os.ReadFile("/proc/sys/" + key)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	},
	hasIPv4: func(dev string) bool {
		ifi, err := net.InterfaceByName(dev)
		if err != nil {
			return false
		}
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				return true
			}
		}
		return false
	},
	vlanDevs: func(parent string) map[int]string {
		pl, err := netlink.LinkByName(parent)
		if err != nil {
			return nil
		}
		links, err := netlink.LinkList()
		if err != nil {
			return nil
		}
		out := map[int]string{}
		for _, l := range links {
			if v, ok := l.(*netlink.Vlan); ok && v.Attrs().ParentIndex == pl.Attrs().Index {
				out[v.VlanId] = v.Attrs().Name
			}
		}
		return out
	},
}

// takes reports which families the kernel's IP stack accepts from dev, and
// whether it would go on to forward them.
//
// IPv4 is decided by reverse-path filtering. A port given to Teraplane
// normally has no address in the kernel, and the kernel then refuses what
// arrives on it under either filtering mode: the way back to the sender is
// the twin, not the port. A port that kept an address has routes of its own,
// and senders those routes cover pass, so it counts as taking IPv4.
func (h kernelCopyHost) takes(dev string) (v4, v6, fwd bool) {
	v6 = h.sysctl("net/ipv6/conf/"+dev+"/disable_ipv6") == "0"
	if rpDev := h.sysctl("net/ipv4/conf/" + dev + "/rp_filter"); rpDev != "" {
		rp, _ := strconv.Atoi(rpDev)
		all, _ := strconv.Atoi(h.sysctl("net/ipv4/conf/all/rp_filter"))
		rp = max(rp, all)
		v4 = rp == 0 || h.hasIPv4(dev)
	}
	fwd = (v4 && h.sysctl("net/ipv4/conf/"+dev+"/forwarding") == "1") ||
		(v6 && h.sysctl("net/ipv6/conf/all/forwarding") == "1")
	return v4, v6, fwd
}

// kernelCopyWarnings says, per port, that the neighbours of this router see
// duplicates, when the host as it is now makes that so. Nothing when the cut
// is asked for: it covers the whole port.
func kernelCopyWarnings(cfg *config.Config, h kernelCopyHost, cut bool) []string {
	if cut {
		return nil
	}
	var out []string
	for _, d := range lcpAFPacketDevs(cfg) {
		// Untagged frames reach the kernel on the port itself. Tagged ones
		// only where the kernel has a VLAN device of its own for that id;
		// without one it drops them.
		var where []string
		var v4, v6, fwd bool
		see := func(dev string) {
			a, b, f := h.takes(dev)
			if !a && !b {
				return
			}
			where = append(where, dev)
			v4, v6, fwd = v4 || a, v6 || b, fwd || f
		}
		see(d.dev)
		if len(d.vlans) > 0 {
			kv := h.vlanDevs(d.dev)
			for _, vid := range d.vlans {
				if name := kv[vid]; name != "" {
					see(name)
				}
			}
		}
		if len(where) == 0 {
			continue
		}
		fam := "IPv6"
		switch {
		case v4 && v6:
			fam = "IPv4 and IPv6"
		case v4:
			fam = "IPv4"
		}
		transit := ""
		if fwd {
			transit = " and, because the host forwards, forwards transit packets a second time"
		}
		out = append(out, fmt.Sprintf("interface %s: the host kernel also receives %s on %s "+
			"(driver afpacket takes a copy of each packet). With linux-cp on, the kernel answers "+
			"packets for this router a second time%s: neighbours see duplicates. To stop it, start "+
			"teraplane with TERAPLANE_%s=1 (drops the kernel's copy on the port), or use driver afxdp",
			d.iface, fam, strings.Join(where, ", "), transit, kernelDropKnob))
	}
	return out
}

// warningsFor is every non-fatal note about cfg: the ones the configuration
// alone decides, then the ones that depend on the host it runs on.
func warningsFor(cfg *config.Config) []string {
	return append(config.Warnings(cfg), kernelCopyWarnings(cfg, kernelCopyLive, kernelDropAsked())...)
}

// The cut is one matchall filter on the port's ingress hook, known as
// Teraplane's by its preference and handle so that a later run can find the
// one a killed run left behind.
const (
	kernelDropPref   = 1
	kernelDropHandle = 0x7e7a
)

func kernelDropFilter(ifindex int) *netlink.MatchAll {
	return &netlink.MatchAll{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: ifindex,
			Parent:    netlink.HANDLE_MIN_INGRESS,
			Priority:  kernelDropPref,
			Handle:    kernelDropHandle,
			Protocol:  unix.ETH_P_ALL,
		},
		Actions: []netlink.Action{&netlink.GenericAction{
			ActionAttrs: netlink.ActionAttrs{Action: netlink.TC_ACT_SHOT},
		}},
	}
}

// kernelDropPresent reports whether Teraplane's filter is on link.
func kernelDropPresent(link netlink.Link) bool {
	fs, err := netlink.FilterList(link, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return false
	}
	for _, f := range fs {
		if _, ok := f.(*netlink.MatchAll); ok &&
			f.Attrs().Priority == kernelDropPref && f.Attrs().Handle == kernelDropHandle {
			return true
		}
	}
	return false
}

// kernelDropOn puts the cut on dev. owned reports that the clsact qdisc the
// filter hangs on is Teraplane's to remove: it made it now, or a run that did
// not stop cleanly made it and left the filter in it.
func kernelDropOn(dev string) (owned bool, err error) {
	link, err := netlink.LinkByName(dev)
	if err != nil {
		return false, err
	}
	owned = kernelDropPresent(link)
	err = netlink.QdiscAdd(&netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: link.Attrs().Index,
		Handle:    netlink.MakeHandle(0xffff, 0),
		Parent:    netlink.HANDLE_CLSACT,
	}})
	switch {
	case err == nil:
		owned = true
	case !errors.Is(err, unix.EEXIST):
		return false, fmt.Errorf("add the clsact qdisc: %w", err)
	}
	if err := netlink.FilterReplace(kernelDropFilter(link.Attrs().Index)); err != nil {
		return owned, fmt.Errorf("add the ingress drop filter: %w", err)
	}
	return owned, nil
}

// kernelDropOff takes the cut off dev, and the qdisc with it when the qdisc
// is Teraplane's and nobody else has put a filter on it since. A netdev that
// is gone took the filter with it.
func kernelDropOff(dev string, owned bool) error {
	link, err := netlink.LinkByName(dev)
	if err != nil {
		var nf netlink.LinkNotFoundError
		if errors.As(err, &nf) {
			return nil
		}
		return err
	}
	if kernelDropPresent(link) {
		if err := netlink.FilterDel(kernelDropFilter(link.Attrs().Index)); err != nil {
			return fmt.Errorf("remove the ingress drop filter: %w", err)
		}
	}
	if !owned {
		return nil
	}
	for _, parent := range []uint32{netlink.HANDLE_MIN_INGRESS, netlink.HANDLE_MIN_EGRESS} {
		if fs, err := netlink.FilterList(link, parent); err != nil || len(fs) > 0 {
			return nil
		}
	}
	qs, err := netlink.QdiscList(link)
	if err != nil {
		return nil
	}
	for _, q := range qs {
		if _, ok := q.(*netlink.Clsact); ok {
			return netlink.QdiscDel(q)
		}
	}
	return nil
}

// kernelDropReconcileLocked makes the cuts on the host match cfg: on every
// afpacket netdev with a twin when the knob asks, on none otherwise. A nil
// cfg is shutdown. Callers hold e.mu.
//
// A filter found on a port without this run having put it there is a killed
// run's. It is taken off when the knob no longer asks for it: left in place
// it would keep the host off that port with nothing in the configuration or
// the environment to say why.
func (e *Engine) kernelDropReconcileLocked(cfg *config.Config, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	asked := kernelDropAsked()
	want := map[string]bool{}
	for _, d := range lcpAFPacketDevs(cfg) {
		if asked {
			want[d.dev] = true
			continue
		}
		if _, mine := e.kernelDrop[d.dev]; mine {
			continue
		}
		if link, err := netlink.LinkByName(d.dev); err == nil && kernelDropPresent(link) {
			if err := kernelDropOff(d.dev, true); err != nil {
				e.lcpProblem(log, "lcp: remove a stale kernel drop filter", "netdev", d.dev, "err", err)
				continue
			}
			log.Info("lcp: removed the kernel drop filter an earlier run left on the port", "netdev", d.dev)
		}
	}
	for dev, owned := range e.kernelDrop {
		if want[dev] {
			continue
		}
		if err := kernelDropOff(dev, owned); err != nil {
			e.lcpProblem(log, "lcp: remove the kernel drop filter", "netdev", dev, "err", err)
		}
		delete(e.kernelDrop, dev)
	}
	for dev := range want {
		if _, have := e.kernelDrop[dev]; have {
			continue
		}
		owned, err := kernelDropOn(dev)
		if err != nil {
			e.lcpProblem(log, "lcp: TERAPLANE_"+kernelDropKnob+"=1 but the kernel's copy is not dropped",
				"netdev", dev, "err", err)
			if owned {
				_ = kernelDropOff(dev, true)
			}
			continue
		}
		if e.kernelDrop == nil {
			e.kernelDrop = map[string]bool{}
		}
		e.kernelDrop[dev] = owned
		log.Info("lcp: the host kernel no longer receives on the port, only through its twin "+
			"(TERAPLANE_"+kernelDropKnob+"=1)", "netdev", dev)
	}
}
