package engine

import (
	"errors"
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/config"
)

// lcpAnnounceAfter is how long after the twins are made their addresses are
// announced again.
//
// zebra 8.4.4 and 9.0.2 read new devices and new addresses from two sockets. On
// a busy host they can come to the address of a new twin before the twin; they
// then drop the address and never ask for it, and a BGP session from that
// address stays down until something announces it again. zebra gives no sign of
// this. (9.1.0 and 10.2.1 did not do it in 90 tries each.)
//
// The first time is soon, because a session waits for it, and the later ones are
// for a host that is still too busy then. With 8.4.4, 23 of 150 restarts on a
// busy host lost an address without this and none with it; the first time was
// enough in each. A repeat costs next to nothing, so there is no setting.
var lcpAnnounceAfter = []time.Duration{time.Second, 5 * time.Second, 15 * time.Second}

const (
	// lcpAnnounceBatch is how many twins are done under the engine lock at a
	// time: with 1,000 twins a commit then waited 7 ms for the lock at most, and
	// 45 ms when all were done at once.
	lcpAnnounceBatch = 32
	// lcpAnnouncePause is the time between two batches. Without it the lock is
	// taken again before a waiting commit wakes up.
	lcpAnnouncePause = 5 * time.Millisecond
	// lcpAnnounceTries is how often the addresses are read for one batch, when a
	// read was interrupted (lcpAnnounceSome) and lacks one.
	lcpAnnounceTries = 5
)

// lcpAnnounceAgain announces the addresses of m's twins at each of those times.
// Every manager gets one when it starts (startLinuxCPLocked), which ends when the
// manager is stopped. A commit that adds or removes a twin starts a new manager
// (replayLinuxCP), so none works with the twins of an earlier configuration.
func (e *Engine) lcpAnnounceAgain(m *lcpManager) {
	start := time.Now()
	for _, after := range lcpAnnounceAfter {
		t := time.NewTimer(time.Until(start.Add(after)))
		select {
		case <-m.done:
			t.Stop()
			return
		case <-t.C:
		}
		e.lcpAnnounce(m)
	}
}

// lcpAnnounce announces every address that the active configuration or a lease
// puts on a twin and that the twin has at this moment. It adds none: an address
// that a commit or an operator took away stays away.
func (e *Engine) lcpAnnounce(m *lcpManager) {
	pairs := make([]*lcpPair, 0, len(m.pairs)) // the map is fixed at start
	for _, p := range m.pairs {
		pairs = append(pairs, p)
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].vif < pairs[j].vif })
	var missed int
	var why error
	for some := range slices.Chunk(pairs, lcpAnnounceBatch) {
		for try := 1; ; try++ {
			inUse, lacks, err := e.lcpAnnounceSome(m, some, try == lcpAnnounceTries)
			if !inUse {
				return
			}
			time.Sleep(lcpAnnouncePause)
			if lacks > 0 && try < lcpAnnounceTries && errors.Is(err, netlink.ErrDumpInterrupted) {
				continue
			}
			if lacks > 0 {
				missed, why = missed+lacks, err
			}
			break
		}
	}
	if missed > 0 && m.log != nil {
		m.log.Warn("lcp: the kernel did not list all addresses of the twins, so some may not have been announced again",
			"addresses", missed, "err", why)
	}
}

// lcpAnnounceSome does it for some of the twins, under the engine lock. It says
// whether m is still the manager in use.
//
// The kernel calls its list interrupted when any device or address in the
// namespace changed meanwhile, and the list may then be incomplete. On a host
// where another program does that all the time, no list is ever clean, but nearly
// all have every address of the twins. So lacks is how many of them an incomplete
// list does not have, for the reason err; when there are any, nothing is
// announced yet, unless this is the last try.
func (e *Engine) lcpAnnounceSome(m *lcpManager, pairs []*lcpPair, last bool) (inUse bool, lacks int, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lcp != m {
		return false, 0, nil
	}
	type twinAddr struct {
		vif int
		pfx netip.Prefix
	}
	cfg := e.active.Load().Effective
	want := map[twinAddr]bool{} // and whether the kernel lists it
	for _, p := range pairs {
		for _, pfx := range e.twinAddrsLocked(cfg, p) {
			want[twinAddr{p.vif, pfx}] = false
		}
	}
	all, err := lcpAddrList(nil, netlink.FAMILY_ALL)
	var have []netlink.Addr
	for _, a := range all {
		pfx, ok := netlinkPrefix(a.IPNet)
		if !ok {
			continue
		}
		if _, ok := want[twinAddr{a.LinkIndex, pfx}]; ok {
			want[twinAddr{a.LinkIndex, pfx}] = true
			have = append(have, a)
		}
	}
	if err != nil {
		for _, listed := range want {
			if !listed {
				lacks++
			}
		}
		if lacks > 0 && !last {
			return true, lacks, err
		}
	}
	for _, a := range have {
		if a.ValidLft == 0 {
			continue // expired, the kernel is about to remove it: a replace would make it permanent
		}
		if err := lcpAnnounceAddr(a); err != nil && m.log != nil { // the twin or the address can be gone by now
			m.log.Debug("lcp: announce a twin's address again", "addr", a.IPNet, "vif", a.LinkIndex, "err", err)
		}
	}
	return true, lacks, err
}

// twinAddrsLocked is the addresses that cfg and the leases put on a twin: one that
// is not here is not announced again. Callers hold e.mu.
func (e *Engine) twinAddrsLocked(cfg *config.Config, p *lcpPair) []netip.Prefix {
	want := addrsOf(cfg, p.lif.Device, p.lif.VLAN)
	if l, ok := e.lcpLeased[p.lif]; ok && l.vif == p.vif && l.addr.IsValid() {
		want = append(slices.Clone(want), l.addr)
	}
	return want
}

// lcpAnnounceAddr replaces an address with itself, as addLinkAddr does for an
// address left on a device. For ordinary addresses installed by Teraplane, the
// kernel repeats the address announcement without changing the connected routes
// or repeating IPv6 duplicate address detection. A replace without the address's
// peer adds a second address, one without its lifetimes makes it permanent, and
// one without IFA_F_NOPREFIXROUTE adds a connected route: all three are passed on
// as the kernel listed them.
var lcpAnnounceAddr = func(a netlink.Addr) error {
	again := netlink.Addr{IPNet: a.IPNet, Peer: a.Peer, ValidLft: a.ValidLft, PreferedLft: a.PreferedLft,
		Flags: a.Flags & unix.IFA_F_NOPREFIXROUTE}
	if a.IP.To4() == nil {
		again.Flags |= unix.IFA_F_NODAD // no duplicate address detection: addLinkAddr
	}
	return netlink.AddrReplace(&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: a.LinkIndex}}, &again)
}
