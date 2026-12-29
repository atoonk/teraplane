package runner

import (
	"fmt"
	"log/slog"

	"github.com/vishvananda/netlink"
)

// netdevOps are the two kernel calls the netdev raise makes. A Runner uses the
// netlink ones unless a test gave it others (SetTestNetdev), so nothing is
// shared between runners and nothing here reaches a host netdev by name.
type netdevOps struct {
	byName func(string) (netlink.Link, error)
	setMTU func(netlink.Link, int) error
}

func (r *Runner) netdevKernel() netdevOps {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	if r.netdevOps != nil {
		return *r.netdevOps
	}
	return netdevOps{netlink.LinkByName, netlink.LinkSetMTU}
}

// ensureNetdevMTU raises a kernel netdev's MTU to what the port is configured
// for, before the port opens on it. What the NIC accepts off the wire is
// governed by the netdev MTU on every driver -- an AF_PACKET or AF_XDP socket
// sees only what the kernel took -- so a port configured at 9000 on a netdev
// left at 1500 would forward nothing larger than 1500 and count nothing for
// it. It runs before the port opens because a driver with an XDP program
// attached (ENA among them) refuses to change its MTU underneath it.
//
// Raise only: a netdev already above the configured MTU is left alone, since
// the graph enforces the interface MTU itself and nothing is gained by
// narrowing what the kernel accepts. The old value is restored when the
// runner closes, after the port on it has. Failure is the driver's answer
// and refuses the open -- a NIC that cannot take the MTU cannot carry it.
func (r *Runner) ensureNetdevMTU(dev string, mtu int) error {
	_, err := r.raiseNetdev(dev, mtu)
	return err
}

// raiseNetdev is ensureNetdevMTU, and says whether the netdev was found and
// now carries mtu (read at it or set to it). A netdev that is not there --
// a name that is not a kernel netdev, or one that is gone for the moment --
// is not an error here, but it is not settled either, and a caller that
// remembers having raised it must not remember that.
func (r *Runner) raiseNetdev(dev string, mtu int) (settled bool, err error) {
	k := r.netdevKernel()
	link, err := k.byName(dev)
	if err != nil {
		// Not a kernel netdev (a DPDK vdev name, say): nothing to set, and
		// the open that follows decides whether the name means anything.
		return false, nil
	}
	have := link.Attrs().MTU
	r.mapMu.Lock()
	if r.netdevMTUOrig == nil {
		r.netdevMTUOrig = map[string]int{}
	}
	orig, seen := r.netdevMTUOrig[dev]
	if !seen {
		r.netdevMTUOrig[dev] = have
	}
	r.mapMu.Unlock()
	if have >= mtu {
		return true, nil
	}
	if err := k.setMTU(link, mtu); err != nil {
		return false, fmt.Errorf("%s: the netdev must be at mtu %d for the configuration and is at %d; raising it failed: %w",
			dev, mtu, have, err)
	}
	slog.Info("raised the netdev MTU to the configured mtu", "interface", dev, "from", have, "to", mtu)
	if seen && orig < have {
		// Already raised once (at open); that restore covers this one.
		return true, nil
	}
	r.closeAll = append(r.closeAll, func() error {
		l, err := k.byName(dev)
		if err != nil {
			return nil
		}
		return k.setMTU(l, have)
	})
	return true, nil
}

// isNetdevPort reports whether dev is a port the runner opened on a kernel
// netdev (ensureNetdevMTU saw it at open).
func (r *Runner) isNetdevPort(dev string) bool {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	_, ok := r.netdevMTUOrig[dev]
	return ok
}

// netdevsOf lists the kernel netdevs a logical device's MTU governs: the
// device itself when it is a netdev port, or a bond's netdev members.
func (r *Runner) netdevsOf(dev string) []string {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	return r.netdevsOfLocked(dev)
}

// netdevsOfLocked is netdevsOf with mapMu held.
func (r *Runner) netdevsOfLocked(dev string) []string {
	if _, ok := r.netdevMTUOrig[dev]; ok {
		return []string{dev}
	}
	var out []string
	if b, ok := r.bonds[dev]; ok {
		for _, m := range b.members {
			if _, ok := r.netdevMTUOrig[m]; ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// restoreNetdevMTUAtClose puts a kernel netdev's MTU back to what it is now
// when the runner closes. It is for a port whose driver changes the netdev's
// MTU behind the runner's back: DPDK's mlx5 PMD is bifurcated, and its
// rte_eth_dev_set_mtu sets the KERNEL netdev's MTU (to the pool tier's
// ceiling, 1966 on the default tier) and leaves it there after the device
// closes. Nothing else in the box expects that: an AF_XDP zero-copy socket
// opened on the same netdev afterwards fails to bind with a bare EINVAL,
// because a 1966-byte MTU does not fit its 2048-byte frame.
//
// Call it BEFORE the open: closeAll runs last-in first-out, so the restore
// registered here runs after the device's own close, which is the order the
// PMD needs (a restore while the PMD still holds the port would be undone).
// A name that is not a netdev (a vdev, a PCI address) has nothing to restore.
// Unlike ensureNetdevMTU this does not make the port a netdev port for
// SetMTU: the PMD owns the MTU while it runs.
func (r *Runner) restoreNetdevMTUAtClose(dev string) {
	link, err := netlink.LinkByName(dev)
	if err != nil {
		return
	}
	want := link.Attrs().MTU
	r.closeAll = append(r.closeAll, func() error {
		l, err := netlink.LinkByName(dev)
		if err != nil {
			return nil
		}
		if l.Attrs().MTU == want {
			return nil
		}
		if err := netlink.LinkSetMTU(l, want); err != nil {
			slog.Warn("could not restore the netdev MTU the port found at open",
				"interface", dev, "mtu", l.Attrs().MTU, "want", want, "err", err)
			return err
		}
		slog.Info("restored the netdev MTU the port found at open",
			"interface", dev, "from", l.Attrs().MTU, "to", want)
		return nil
	})
}
