package engine

// Keeping the linux-cp import equal to the kernel when the kernel does not say
// what changed.
//
// The import follows netlink notifications, and Linux leaves some changes out:
//
//   - A device set down loses its IPv4 routes with no RTM_DELROUTE.
//   - A deleted nexthop object takes the IPv4 routes that used it, silently,
//     and shrinks every group it was in without a route notification.
//   - A multipath route keeps a hop whose device went down, flagged dead, and
//     revives it when the device comes back; neither is announced.
//   - An IPv6 multipath route is deleted one hop at a time: the notification
//     is an RTM_DELROUTE naming a single hop, indistinguishable from the
//     deletion of a single-path route unless the other hops are remembered.
//   - A socket that overflows loses whatever was in flight.
//
// The first three are answered by reading the routes back (lcpSweep, in
// lcp.go) when a twin changes link state or a nexthop object is deleted. The
// fourth by remembering the hops (lcpMultipath6). The last by subscribing
// again and reading the state back, for neighbours and links here as
// lcpResubscribeRoutes does for routes.

import (
	"errors"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// lcpMPKey is the kernel's identity of a route.
type lcpMPKey struct {
	table, metric uint32
	pfx           netip.Prefix
}

// lcpMP is the hop list of one IPv6 multipath route in the kernel: all of
// them, including hops on devices that are not twins.
type lcpMP struct {
	proto netlink.RouteProtocol
	// opaque: a hop carries an encapsulation this record does not keep, so a
	// route cannot be rebuilt from it.
	opaque bool
	hops   []lcpMPHop
}

type lcpMPHop struct {
	gw   netip.Addr
	link int32
	hops uint8 // weight-1, the kernel's encoding
	dead bool
}

func lcpNewMP(r *netlink.Route) lcpMP {
	mp := lcpMP{proto: r.Protocol, hops: make([]lcpMPHop, 0, len(r.MultiPath))}
	for _, nh := range r.MultiPath {
		gw, _ := netip.AddrFromSlice(nh.Gw)
		if nh.Encap != nil || nh.NewDst != nil {
			mp.opaque = true
		}
		mp.hops = append(mp.hops, lcpMPHop{gw: gw.Unmap(), link: int32(nh.LinkIndex),
			hops: uint8(nh.Hops), dead: nh.Flags&unix.RTNH_F_DEAD != 0})
	}
	return mp
}

func lcpMPKeyOf(r *netlink.Route) lcpMPKey {
	return lcpMPKey{table: uint32(r.Table), metric: uint32(r.Priority), pfx: lcpPrefix(r.Dst, r.Family)}
}

// lcpMultipath6 follows the kernel's IPv6 multipath routes through one update
// and reports whether the update should go on to the import.
//
// Linux removes such a route hop by hop: `ip -6 route del P via A`, and BIRD
// or zebra withdrawing an ECMP route, each produce an RTM_DELROUTE that names
// ONE hop and looks exactly like the deletion of a single-path route. Taken
// at its word it withdrew the whole prefix while the kernel still forwarded
// over the hops that were left. With the hops remembered, the deletion of one
// becomes what it is: the route, replaced by its remainder. The update is
// rewritten in place to say so.
func (m *lcpManager) lcpMultipath6(u *netlink.RouteUpdate) (keep bool) {
	if u.Family != unix.AF_INET6 {
		return true
	}
	if m.mp6 == nil {
		m.mp6 = map[lcpMPKey]lcpMP{}
	}
	key := lcpMPKeyOf(&u.Route)
	if !key.pfx.IsValid() {
		return true
	}
	switch u.Type {
	case unix.RTM_NEWROUTE:
		// Every notification of a route with several hops carries them all.
		if len(u.MultiPath) > 1 {
			m.mp6[key] = lcpNewMP(&u.Route)
		} else {
			delete(m.mp6, key)
		}
		return true
	case unix.RTM_DELROUTE:
	default:
		return true
	}
	cur, tracked := m.mp6[key]
	if !tracked {
		return true // a single-path route, deleted
	}
	if len(u.MultiPath) > 0 {
		delete(m.mp6, key) // the kernel lists the hops only when it deleted them all
		return true
	}
	gw, _ := netip.AddrFromSlice(u.Gw)
	gw = gw.Unmap()
	at := -1
	for i, h := range cur.hops {
		if h.gw == gw && int(h.link) == u.LinkIndex {
			at = i
			break
		}
	}
	if at < 0 {
		// Not a hop this route has. After a re-read that is expected: the
		// deletion was queued before the dump and the dump already reflects
		// it (lcpMultipath6Reset keeps a one-hop record for exactly this).
		// With several hops on record it is not expected, so ask the kernel.
		// Either way the import is left as it is.
		if len(cur.hops) > 1 {
			m.sweepWant = "an IPv6 route lost a hop that was not on record"
		}
		return false
	}
	rest := make([]lcpMPHop, 0, len(cur.hops)-1)
	rest = append(rest, cur.hops[:at]...)
	rest = append(rest, cur.hops[at+1:]...)
	if len(rest) == 0 {
		delete(m.mp6, key)
		return true // the last hop: the route is gone
	}
	if len(rest) == 1 {
		delete(m.mp6, key) // an ordinary single-path route from here on
	} else {
		cur.hops = rest
		m.mp6[key] = cur
	}
	if cur.opaque {
		// The remainder cannot be rebuilt here; the kernel has it.
		m.sweepWant = "an IPv6 route with encapsulated hops lost one"
		return false
	}
	// NLM_F_REPLACE, so a remainder that is not importable (its hops are on
	// other devices) withdraws the prefix rather than leaving the old hops.
	r := netlink.Route{Family: u.Family, Dst: u.Dst, Table: u.Table, Priority: u.Priority, Protocol: cur.proto}
	if len(rest) == 1 {
		r.Gw, r.LinkIndex = rest[0].gw.AsSlice(), int(rest[0].link)
	} else {
		for _, h := range rest {
			nh := &netlink.NexthopInfo{LinkIndex: int(h.link), Hops: int(h.hops), Gw: h.gw.AsSlice()}
			if h.dead {
				nh.Flags = unix.RTNH_F_DEAD
			}
			r.MultiPath = append(r.MultiPath, nh)
		}
	}
	*u = netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, NlFlags: unix.NLM_F_REPLACE, Route: r}
	return true
}

// lcpMultipath6Reset rebuilds the hop records from a full dump.
//
// Updates queued before the dump are applied after it, so a one-hop deletion
// the dump already reflects is still on its way. For a route that had several
// hops on record and has one in the dump, that one hop is kept on record:
// the late deletion then names a hop the route does not have and is ignored,
// instead of being read as the deletion of the single-path route that is
// left. (One case stays open: a multipath route created while a socket was
// overflowing, and reduced to one hop between the new subscription and its
// dump, has no record to protect it.)
func (m *lcpManager) lcpMultipath6Reset(dump []netlink.Route) {
	old := m.mp6
	next := make(map[lcpMPKey]lcpMP, len(old))
	for i := range dump {
		r := &dump[i]
		if r.Family != unix.AF_INET6 {
			continue
		}
		key := lcpMPKeyOf(r)
		if !key.pfx.IsValid() {
			continue
		}
		if len(r.MultiPath) > 1 {
			next[key] = lcpNewMP(r)
			continue
		}
		if _, was := old[key]; !was {
			continue
		}
		if gw, ok := netip.AddrFromSlice(r.Gw); ok {
			next[key] = lcpMP{proto: r.Protocol, hops: []lcpMPHop{{gw: gw.Unmap(), link: int32(r.LinkIndex)}}}
		}
	}
	m.mp6 = next
}

// lcpSweepDelay is how long a sweep waits after the first request, so a burst
// of link changes is one sweep and the kernel has finished the flush that the
// link change announced.
const lcpSweepDelay = 150 * time.Millisecond

// lcpSweeper schedules lcpSweep for the netlink goroutine: requests coalesce,
// and a sweep does not start sooner than ten times the last one's duration
// after it (a minute at most), so re-reading a large table can take at most a
// tenth of the goroutine's time however often it is asked for.
type lcpSweeper struct {
	t       <-chan time.Time // nil when nothing is scheduled
	timer   *time.Timer
	why     string
	began   time.Time
	lastEnd time.Time
	lastDur time.Duration
}

// ring asks for a sweep. The first reason given is the one logged.
func (s *lcpSweeper) ring(why string) {
	if s.t != nil {
		return
	}
	s.why = why
	s.timer = time.NewTimer(s.delay(time.Now()))
	s.t = s.timer.C
}

// delay is how long a sweep requested at now waits.
func (s *lcpSweeper) delay(now time.Time) time.Duration {
	d := lcpSweepDelay
	if gap := min(10*s.lastDur, time.Minute); gap > 0 {
		d = max(d, s.lastEnd.Add(gap).Sub(now))
	}
	return d
}

func (s *lcpSweeper) start() string {
	s.t, s.timer = nil, nil
	s.began = time.Now()
	return s.why
}

func (s *lcpSweeper) finish() {
	s.lastEnd = time.Now()
	s.lastDur = s.lastEnd.Sub(s.began)
}

// cancel drops a scheduled sweep: something else just did its work.
func (s *lcpSweeper) cancel() {
	if s.timer != nil {
		s.timer.Stop()
	}
	s.t, s.timer = nil, nil
}

// lcpNexthopWatch rings m.sweepTrig when the kernel deletes a nexthop object.
//
// `ip nexthop del id N`, or the kernel dropping a nexthop whose device went
// away, removes the IPv4 routes that used it and takes it out of every group,
// and announces only the nexthop: RTM_DELNEXTHOP, no route message. The
// library has no subscription for that group, hence the socket of its own.
// The message is a doorbell and nothing more: which routes changed is read
// back from the kernel (lcpSweep). zebra deleting a group it no longer uses
// rings it too; that sweep finds nothing, and the sweeper's spacing bounds
// what it costs.
func (e *Engine) lcpNexthopWatch(m *lcpManager) {
	s, err := nl.Subscribe(unix.NETLINK_ROUTE, unix.RTNLGRP_NEXTHOP)
	if err != nil {
		if m.log != nil {
			m.log.Warn("lcp: nexthop subscribe; routes removed by deleting a nexthop object will not be noticed", "err", err)
		}
		return
	}
	go func() {
		<-m.done
		s.Close() // wakes Receive
	}()
	ring := func() {
		select {
		case m.sweepTrig <- "the kernel deleted a nexthop object":
		default:
		}
	}
	for {
		msgs, _, err := s.Receive()
		if err != nil {
			select {
			case <-m.done:
				return
			default:
			}
			if errors.Is(err, unix.ENOBUFS) {
				ring() // deletions were lost: assume one
				continue
			}
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			if m.log != nil {
				m.log.Warn("lcp: nexthop listener stopped; routes removed by deleting a nexthop object will not be noticed", "err", err)
			}
			s.Close()
			return
		}
		for i := range msgs {
			if msgs[i].Header.Type == unix.RTM_DELNEXTHOP {
				ring()
				break
			}
		}
	}
}

// lcpResubscribeNeighs replaces a neighbour subscription that overflowed and
// brings the imported neighbours back in line with the kernel's tables.
//
// Subscribe first, then list: a change between the two arrives on the new
// channel and is applied after the list, so nothing falls in the gap. Returns
// nil only when the kernel refuses the new subscription.
func (e *Engine) lcpResubscribeNeighs(m *lcpManager, nlBuf int, cberr func(error)) chan netlink.NeighUpdate {
	ch := make(chan netlink.NeighUpdate, 65536)
	if err := netlink.NeighSubscribeWithOptions(ch, m.done, netlink.NeighSubscribeOptions{
		ReceiveBufferSize: nlBuf, ReceiveBufferForceSize: true, ErrorCallback: cberr,
	}); err != nil {
		if m.log != nil {
			m.log.Error("lcp: netlink neighbor subscription lost and could not be renewed", "err", err)
		}
		return nil
	}
	live, dropped := e.lcpNeighResync(m)
	// The same socket carried zebra's bridge FDB changes to the EVPN mirror,
	// which re-reads the whole table when rung.
	select {
	case m.evpnTrig <- struct{}{}:
	default:
	}
	if m.log != nil {
		m.log.Warn("lcp: netlink neighbor subscription overflowed; resubscribed and resynced from the kernel's tables",
			"kernel_neighbors", live, "withdrawn_stale", dropped)
	}
	return ch
}

// lcpNeighResync makes each mirror's imported neighbours equal to what the
// kernel holds on its twin: every listed entry is applied as an update, and
// an imported neighbour the kernel no longer lists is withdrawn. A twin whose
// list fails keeps what it has.
func (e *Engine) lcpNeighResync(m *lcpManager) (live, dropped int) {
	for _, p := range m.byVif {
		seen := map[netip.Addr]struct{}{}
		failed := false
		for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
			ns, err := netlink.NeighList(p.vif, fam)
			if err != nil {
				failed = true
				if m.log != nil {
					m.log.Warn("lcp: neighbor resync", "host", p.host, "err", err)
				}
				continue
			}
			for i := range ns {
				e.lcpNeigh(m, netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: ns[i]})
				if !lcpNeighResolved(&ns[i]) {
					continue
				}
				if ip, ok := netip.AddrFromSlice(ns[i].IP); ok {
					seen[ip.Unmap()] = struct{}{}
				}
			}
		}
		live += len(seen)
		if failed {
			continue
		}
		var stale []netip.Addr
		m.cntMu.Lock()
		for ip := range p.neighs {
			if _, ok := seen[ip]; !ok {
				stale = append(stale, ip)
			}
		}
		m.cntMu.Unlock()
		for _, ip := range stale {
			e.lcpNeigh(m, netlink.NeighUpdate{Type: unix.RTM_DELNEIGH,
				Neigh: netlink.Neigh{LinkIndex: p.vif, IP: ip.AsSlice()}})
		}
		dropped += len(stale)
	}
	return live, dropped
}

// lcpResubscribeLinks replaces a link subscription that overflowed. The new
// one replays every link (ListExisting), which restores a MAC rewritten in the
// gap and shows a twin whose state differs now; a twin deleted in the gap is
// looked for by hand; and since a twin may have gone down and come back with
// nothing to show for it but its lost routes, the routes are read back too.
func (e *Engine) lcpResubscribeLinks(m *lcpManager, nlBuf int, cberr func(error)) chan netlink.LinkUpdate {
	ch := make(chan netlink.LinkUpdate, 1024)
	if err := netlink.LinkSubscribeWithOptions(ch, m.done, netlink.LinkSubscribeOptions{
		ListExisting: true, ReceiveBufferSize: nlBuf, ReceiveBufferForceSize: true, ErrorCallback: cberr,
	}); err != nil {
		if m.log != nil {
			m.log.Error("lcp: netlink link subscription lost and could not be renewed", "err", err)
		}
		return nil
	}
	for _, p := range m.byVif {
		var gone netlink.LinkNotFoundError
		if _, err := netlink.LinkByIndex(p.vif); errors.As(err, &gone) {
			e.lcpTwinGone(m, p)
		}
	}
	m.sweepWant = "the link subscription overflowed"
	if m.log != nil {
		m.log.Warn("lcp: netlink link subscription overflowed; resubscribed")
	}
	return ch
}
