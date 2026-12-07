package engine

// Linux Control Plane, MPLS half: mirror the kernel's label FIB (AF_MPLS
// routes, as FRR's LDP installs them via zebra) into the dataplane.
//
// The netlink route-subscription helper hard-codes the IPv4/IPv6 groups, so
// label routes need their own subscription on RTNLGRP_MPLS_ROUTE. The
// subscription is used purely as a TRIGGER: on any MPLS route event (or any
// receive error — an ENOBUFS overflow loses events, and a re-dump is the
// only honest recovery) the mirror re-reads the ENTIRE kernel label FIB via
// a RouteListFiltered dump and hands the complete set to the runner, which
// reconciles declaratively (level-triggered mark-and-sweep, Pim's linux-cp
// robustness model). Label counts at LDP scale are thousands; a full dump
// per coalesced burst is control-plane cheap.
//
// Ownership: netlink labels land in the runner's linux-cp layer; a static
// `mpls { label N ... }` config wins a collision (surfaced in show mpls).

import (
	"errors"
	"net/netip"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	// nlGroupMplsRoute is RTNLGRP_MPLS_ROUTE (not present in x/sys/unix).
	nlGroupMplsRoute = 27
	// mplsImplicitNull (3) means "push nothing" and never appears on the wire.
	mplsImplicitNull = 3
)

// lcpMplsWatch subscribes to kernel MPLS route notifications and re-syncs
// the full label FIB on every event burst. Runs until m.done closes. On a
// kernel without MPLS support the dump errors once (debug-logged) and the
// trigger socket simply never fires.
func (e *Engine) lcpMplsWatch(m *lcpManager) {
	sock, err := nl.Subscribe(unix.NETLINK_ROUTE, nlGroupMplsRoute)
	if err != nil {
		if m.log != nil {
			m.log.Warn("lcp: mpls subscribe", "err", err)
		}
		return
	}
	defer sock.Close()
	// A receive timeout turns the blocking read into a poll so m.done is
	// honored; a timeout is not an event.
	_ = sock.SetReceiveTimeout(&unix.Timeval{Sec: 1})
	e.lcpMplsSync(m) // initial dump (subscription already open: no gap)
	for {
		select {
		case <-m.done:
			return
		default:
		}
		msgs, _, err := sock.Receive()
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				continue // poll timeout: nothing happened
			}
			// Overflow (ENOBUFS) or another socket error: events were lost;
			// the dump below reconstructs the truth. Brief pause so an event
			// storm coalesces into few dumps.
			if m.log != nil {
				m.log.Debug("lcp: mpls netlink receive", "err", err)
			}
			time.Sleep(200 * time.Millisecond)
			e.lcpMplsSync(m)
			continue
		}
		relevant := false
		for _, msg := range msgs {
			if msg.Header.Type == unix.RTM_NEWROUTE || msg.Header.Type == unix.RTM_DELROUTE {
				relevant = true
				break
			}
		}
		if relevant {
			// Let the rest of a churn burst (an LDP session dropping hundreds
			// of bindings) land before dumping once for all of it.
			time.Sleep(50 * time.Millisecond)
			e.lcpMplsSync(m)
		}
	}
}

// lcpMplsSync reads the kernel's complete AF_MPLS route table and hands the
// usable subset (routes whose next hops egress our TAPs) to the runner as
// the linux-cp label layer.
func (e *Engine) lcpMplsSync(m *lcpManager) {
	// Dump and apply as one unit: see mplsSyncMu. Without this two callers
	// can both dump, then apply newest-first, and the LFIB keeps the stale
	// view. The runner is loaded INSIDE the lock for the same reason: a port
	// restart swaps it, and reading it first would let a sync dump under the
	// lock and then apply to a runner that had already been replaced.
	m.mplsSyncMu.Lock()
	defer m.mplsSyncMu.Unlock()
	run := e.run.Load()
	if run == nil {
		return
	}
	// The filter must be non-nil even with an empty mask: the library's
	// request builder dereferences it unconditionally.
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_MPLS, &netlink.Route{}, 0)
	if err != nil {
		if m.log != nil {
			m.log.Debug("lcp: mpls route dump", "err", err)
		}
		return
	}
	set := make(map[uint32]runner.LcpMplsLabel, len(routes))
	for _, r := range routes {
		if r.MPLSDst == nil {
			continue
		}
		label := uint32(*r.MPLSDst)
		var v runner.LcpMplsLabel
		if len(r.MultiPath) > 0 {
			for _, nh := range r.MultiPath {
				if p, ok := m.lcpMplsPath(nh.LinkIndex, nh.Via, nh.Gw, nh.NewDst); ok {
					v.Paths = append(v.Paths, p)
				}
			}
		} else if p, ok := m.lcpMplsPath(r.LinkIndex, r.Via, r.Gw, r.NewDst); ok {
			v.Paths = append(v.Paths, p)
		} else if pair := m.byVif[r.LinkIndex]; pair != nil && r.Via == nil && len(r.Gw) == 0 {
			// no next hop at all, egressing a TAP: a local disposition — pop
			// and route the payload. The family is deliberately NOT guessed:
			// neither LDP nor the kernel route states it, so the dataplane
			// reads it off the wire per packet (MplsPayloadAny).
			v.Pop = true
		}
		if v.Pop || len(v.Paths) > 0 {
			set[label] = v
		}
	}
	run.SetLcpMpls(set)
	m.cntMu.Lock()
	m.mplsLabels = len(set)
	m.cntMu.Unlock()
	if m.log != nil {
		m.log.Debug("lcp: mpls label fib synced", "labels", len(set))
	}
}

// lcpMplsPath converts one netlink MPLS next hop (oif + via/gw + optional
// out-label stack) to a dataplane path. Returns false when the next hop does
// not egress one of our TAPs or carries no usable address.
func (m *lcpManager) lcpMplsPath(oif int, via netlink.Destination, gw []byte, newDst netlink.Destination) (dataplane.MplsPath, bool) {
	pair := m.byVif[oif]
	if pair == nil {
		return dataplane.MplsPath{}, false
	}
	var nh netip.Addr
	if v, ok := via.(*netlink.Via); ok && v != nil {
		if a, ok := netip.AddrFromSlice(v.Addr); ok {
			nh = a.Unmap()
		}
	}
	if !nh.IsValid() && len(gw) > 0 {
		if a, ok := netip.AddrFromSlice(gw); ok {
			nh = a.Unmap()
		}
	}
	if !nh.IsValid() || nh.IsUnspecified() {
		return dataplane.MplsPath{}, false
	}
	p := dataplane.MplsPath{IfID: pair.ifID}
	if nh.Is6() {
		p.V6 = true
		p.NextHop6 = dataplane.IP6(nh.As16())
	} else {
		a4 := nh.As4()
		p.NextHop = uint32(a4[0])<<24 | uint32(a4[1])<<16 | uint32(a4[2])<<8 | uint32(a4[3])
	}
	if d, ok := newDst.(*netlink.MPLSDestination); ok && d != nil {
		for _, l := range d.Labels {
			if l == mplsImplicitNull {
				continue // "push nothing": PHP is the absence of RTA_NEWDST
			}
			p.Out = append(p.Out, uint32(l))
		}
	}
	return p, true
}
