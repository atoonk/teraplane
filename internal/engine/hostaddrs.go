package engine

// The addresses of the host stack, kept equal to the router's while it runs.
//
// Three things must agree on what the router's addresses are: the dataplane,
// which delivers packets for them; the host stack, which answers TCP on them;
// and the BGP speakers, which listen on some and source each session from
// one. A commit changes the first as it is applied. The other two follow
// here, once the commit stands, in this order:
//
//	the addresses that are new go into the stack
//	the speakers listen on, and dial from, what the router has now
//	the addresses that are gone leave the stack
//
// so that a speaker is never told to use an address the stack does not have.
// Taking an address off the stack ends no session: the speakers do that
// (bgpSourceAfterLocked), and a neighbor whose source the router does not have is
// kept out of its speaker until it does (bgpHoldDecideLocked).
//
// A lease or a tailnet address that changes outside a commit goes the same
// way (hostAddrsFollowLocked). What fails stays owed: the next commit, one
// that changes nothing included, tries it again.
//
// A leased address is on the stack, and no BGP session can be sourced from it
// yet: the speakers are planned from the configuration (bgpPlan).
//
// A new kind of address must be added to three places:
//
//	eachHostAddress        what the stack has. The routes to the router's own
//	                       addresses come from mirrorsLocked, and the two must
//	                       name the same ones.
//	hostAddrsFollowLocked  called when such an address changes outside a commit
//	sortedUnits and        for sessions to be sourced from it without a
//	addrOwnersOf           local-address, and to be held with its link

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/atoonk/teraplane/internal/config"
)

// eachHostAddress calls fn with every address the host stack should have under
// eff: those of the interfaces the dataplane has, the leased ones and the ones a
// tailnet assigned. It names an address twice when two interfaces have it. Not
// an IPv6 link-local address:
// the stack has one interface and could not tell on which link it is meant
// (the built-in speaker does not peer over them). Nor a virtual address of
// VRRP, on which the router terminates no TCP. Caller holds e.mu.
func (e *Engine) eachHostAddress(eff *config.Config, fn func(netip.Addr)) {
	run := e.run.Load()
	present := func(lif config.LogicalIf) bool { return run == nil || run.IfPresent(lif) }
	of := func(lif config.LogicalIf, bridge string, addrs []netip.Prefix) {
		if bridge != "" || len(addrs) == 0 || !present(lif) {
			return // a bridge member's addresses are not the router's (mirrorsOf)
		}
		for _, a := range addrs {
			if !a.Addr().Is6() || !a.Addr().IsLinkLocalUnicast() {
				fn(a.Addr().Unmap())
			}
		}
	}
	for name, ifc := range eff.Interfaces {
		of(config.LogicalIf{Device: name}, ifc.Bridge, ifc.Addrs)
		for vid, sub := range ifc.VLANs {
			of(config.LogicalIf{Device: name, VLAN: vid}, sub.Bridge, sub.Addrs)
		}
	}
	for _, m := range e.tsMirrors(eff) {
		if present(m.If) {
			fn(m.Prefix.Addr().Unmap())
		}
	}
	for lif, l := range e.dhcpLeases {
		if lifPresent(eff, lif) && present(lif) {
			fn(l.Addr.Addr().Unmap())
		}
	}
}

// markHostAddressesLocked goes through the router's addresses under eff once.
// It marks each one the stack has as the router's, and the others the stack has
// as no longer (hostHasLocked), for removeHostAddressesLocked; gone says there
// are such. It returns those the stack does not have. What the stack refused
// before is forgotten: those are tried again. Caller holds e.mu.
func (e *Engine) markHostAddressesLocked(eff *config.Config) (missing []netip.Addr, gone bool) {
	if e.hostAddrs == nil {
		e.hostAddrs = map[netip.Addr]bool{}
	}
	e.hostRefused = nil
	for a := range e.hostAddrs {
		e.hostAddrs[a] = false
	}
	marked := 0
	e.eachHostAddress(eff, func(a netip.Addr) {
		switch wanted, has := e.hostAddrs[a]; {
		case !has:
			missing = append(missing, a)
		case !wanted:
			e.hostAddrs[a] = true
			marked++
		}
	})
	return missing, marked < len(e.hostAddrs)
}

// addHostAddressesLocked gives the stack the missing addresses. It returns
// what the stack refused. Caller holds e.mu.
func (e *Engine) addHostAddressesLocked(missing []netip.Addr) (problems []string) {
	slices.SortFunc(missing, netip.Addr.Compare)
	for _, a := range slices.Compact(missing) {
		if err := e.hostAddrDo(a, func() error { return e.host.AddAddress(netip.PrefixFrom(a, a.BitLen())) }); err != nil {
			problems = append(problems, fmt.Sprintf("address %s: no BGP session can use it: %v", a, err))
			if e.hostRefused == nil {
				e.hostRefused = map[netip.Addr]error{}
			}
			e.hostRefused[a] = err
			continue
		}
		e.hostAddrs[a] = true
	}
	return problems
}

// removeHostAddressesLocked takes off the stack what the last
// markHostAddressesLocked found to be the router's no longer. An address the
// stack does not give up stays marked as no longer the router's, and is taken
// off at the next try. Caller holds e.mu.
func (e *Engine) removeHostAddressesLocked() (problems []string) {
	for a, wanted := range e.hostAddrs {
		if wanted {
			continue
		}
		if err := e.hostAddrDo(a, func() error { return e.host.RemoveAddress(a) }); err != nil {
			problems = append(problems, fmt.Sprintf("address %s: still on the host stack: %v", a, err))
			continue
		}
		delete(e.hostAddrs, a)
	}
	slices.Sort(problems)
	return problems
}

// hostAddrDo changes one address of the stack, or fails as a test asks.
func (e *Engine) hostAddrDo(a netip.Addr, do func() error) error {
	if e.hostAddrTest != nil {
		if err := e.hostAddrTest(a); err != nil {
			return err
		}
	}
	return do()
}

// hostHasLocked says whether a is an address of the router that the stack
// has. Caller holds e.mu.
func (e *Engine) hostHasLocked(a netip.Addr) bool { return e.hostAddrs[a.Unmap()] }

// hostWhyNotLocked is why a session cannot be sourced from a, which
// hostHasLocked denies: the router does not have it, or has it and the stack
// refused it. Caller holds e.mu.
func (e *Engine) hostWhyNotLocked(a netip.Addr) string {
	if err := e.hostRefused[a.Unmap()]; err != nil {
		return fmt.Sprintf("the host stack refused source address %s: %v; the next commit tries again", a, err)
	}
	return fmt.Sprintf("source address %s is not available", a)
}

// hostAddrsFollowLocked brings the stack and the speakers in line with the
// router's addresses under eff, the active configuration, when they are not:
// after a lease or a tailnet address changed, after a commit that was undone
// (the leases may be others than before it), and where a commit has nothing
// to apply, for what an earlier one could not do. It costs a comparison when
// there is nothing to do, and returns what it could not do. Caller holds
// e.mu.
func (e *Engine) hostAddrsFollowLocked(eff *config.Config) []string {
	if e.host == nil || e.bgpHoldWait || e.vrrpClosed {
		return nil // off, or a commit is being applied (its end does this), or closed
	}
	missing, gone := e.markHostAddressesLocked(eff)
	if len(missing) == 0 && !gone && (!e.bgpStarted || e.bgpListeningLocked(eff)) {
		return nil
	}
	problems := e.addHostAddressesLocked(missing)
	if e.bgpStarted { // before that there is no speaker to keep in line
		problems = append(problems, e.applyBGPLocked(eff, eff)...)
	}
	return append(problems, e.removeHostAddressesLocked()...)
}
