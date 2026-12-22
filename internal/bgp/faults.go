package bgp

import (
	"errors"
	"net/netip"
	"sync/atomic"
)

// Faults a test in another package injects to see what its caller does after
// a reconcile that failed in part: the next add of one peer, or the next
// build of the filters, fails once. Nothing sets them outside tests.
var (
	faultPeerAdd     atomic.Pointer[netip.Addr]
	faultPolicyBuild atomic.Bool
)

// FailNextPeerAdd makes the next add of the peer at addr fail, once.
func FailNextPeerAdd(addr netip.Addr) { faultPeerAdd.Store(&addr) }

// FailNextPolicyBuild makes the next build of a speaker's filters fail, once.
func FailNextPolicyBuild() { faultPolicyBuild.Store(true) }

// peerAddFault is the injected failure of adding ip, if one is set for it.
func peerAddFault(ip netip.Addr) error {
	if p := faultPeerAdd.Load(); p != nil && *p == ip && faultPeerAdd.CompareAndSwap(p, nil) {
		return errors.New("injected: the peer could not be added")
	}
	return nil
}

// policyBuildFault is the injected failure of a filter build, if one is set.
func policyBuildFault() error {
	if faultPolicyBuild.CompareAndSwap(true, false) {
		return errors.New("injected: the filters could not be built")
	}
	return nil
}
