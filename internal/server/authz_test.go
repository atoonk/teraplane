package server

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// TestAllowPeerFailsClosed: no credentials must mean no access. The management
// API mutates live dataplane state on a root daemon, so an unreadable peer is
// the one case where guessing is unacceptable.
func TestAllowPeerFailsClosed(t *testing.T) {
	s := &Server{}
	if ok, _ := s.allowPeer(nil); ok {
		t.Fatal("a connection with no peer credentials was allowed")
	}
}

// TestAllowPeerRootAndSelf: root always passes, and so does the uid the daemon
// itself runs as (a non-root daemon must remain manageable).
func TestAllowPeerRootAndSelf(t *testing.T) {
	s := &Server{}
	if ok, why := s.allowPeer(&unix.Ucred{Uid: 0, Gid: 0}); !ok {
		t.Errorf("root refused: %s", why)
	}
	self := uint32(os.Geteuid())
	if ok, why := s.allowPeer(&unix.Ucred{Uid: self, Gid: uint32(os.Getegid())}); !ok {
		t.Errorf("the daemon's own uid refused: %s", why)
	}
}

// TestAllowPeerRefusesOtherUsers is the behaviour that did not exist at all
// before: any local user who could open the socket had complete control.
func TestAllowPeerRefusesOtherUsers(t *testing.T) {
	s := &Server{}
	other := uint32(os.Geteuid() + 4242) // certainly not us, certainly not root
	ok, why := s.allowPeer(&unix.Ucred{Uid: other, Gid: other})
	if ok {
		t.Fatal("an unrelated uid was allowed to use the management API")
	}
	if why == "" {
		t.Error("refusal carried no reason for the operator")
	}
}

// TestAllowPeerGroupGrant: the configured group is the documented escape hatch
// for non-root operators (docs/DESIGN-MGMT.md 9).
func TestAllowPeerGroupGrant(t *testing.T) {
	s := &Server{}
	if err := s.SetAPIGroup("4242"); err != nil {
		t.Fatalf("SetAPIGroup: %v", err)
	}
	other := uint32(os.Geteuid() + 4242)
	if ok, why := s.allowPeer(&unix.Ucred{Uid: other, Gid: 4242}); !ok {
		t.Errorf("a member of the configured group was refused: %s", why)
	}
	if ok, _ := s.allowPeer(&unix.Ucred{Uid: other, Gid: 4243}); ok {
		t.Error("a non-member was allowed by the group grant")
	}
}

// TestSetAPIGroupEmptyGrantsNobody: the default must not widen access.
func TestSetAPIGroupEmptyGrantsNobody(t *testing.T) {
	s := &Server{}
	if err := s.SetAPIGroup(""); err != nil {
		t.Fatal(err)
	}
	if s.apiGIDSet {
		t.Error("an empty -api-group configured a group anyway")
	}
	if ok, _ := s.allowPeer(&unix.Ucred{Uid: 4242, Gid: 0}); ok {
		t.Error("gid 0 without a configured group granted access")
	}
}

// TestSetAPIGroupUnknownNameIsAnError: a typo must not silently grant nothing
// while the operator believes their group works.
func TestSetAPIGroupUnknownNameIsAnError(t *testing.T) {
	s := &Server{}
	if err := s.SetAPIGroup("no-such-group-here-4242"); err == nil {
		t.Fatal("an unknown group name was accepted silently")
	}
}
