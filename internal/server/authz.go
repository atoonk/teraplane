package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/api"
)

// Peer-credential authorization for the management socket.
//
// docs/DESIGN-MGMT.md §9 specifies this: "Peer credentials via SO_PEERCRED in
// ConnContext; UID 0 / configured group = read-write, others 403." It was
// never implemented, so the only control was filesystem permissions on the
// socket (0660) and its directory (0750). Anyone who could open the socket had
// complete control of the box: arbitrary config commit, arbitrary route
// injection, arbitrary paths for memif and geoip, and `system dpdk eal-args`
// (`-d plugin.so` loads code into the daemon). The daemon runs as root
// (the shipped unit sets no User=), so that is a root-equivalent grant handed
// out by group membership alone.
//
// The rule: the daemon's own uid and uid 0 always pass; a configured group
// passes; everyone else gets 403. No credentials means fail closed.

type peerCredKey struct{}

// peerCredContext extracts SO_PEERCRED for a new connection. Used as
// http.Server.ConnContext, so every request on that connection can see who
// opened it.
func peerCredContext(ctx context.Context, c net.Conn) context.Context {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return ctx // not a unix socket: no credentials, and authorize fails closed
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return ctx
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || cerr != nil {
		return ctx
	}
	return context.WithValue(ctx, peerCredKey{}, cred)
}

// resolveAPIGroup turns a group name (or numeric gid) into a gid. An empty
// name means "no group is granted access".
func resolveAPIGroup(name string) (gid int, ok bool, err error) {
	if name == "" {
		return 0, false, nil
	}
	if n, convErr := strconv.Atoi(name); convErr == nil {
		return n, true, nil
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, false, fmt.Errorf("api group %q: %w", name, err)
	}
	n, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, false, fmt.Errorf("api group %q has a non-numeric gid %q", name, g.Gid)
	}
	return n, true, nil
}

// SetAPIGroup grants read-write access to members of a group, by name or gid.
// Without it only root and the daemon's own uid may use the API.
func (s *Server) SetAPIGroup(name string) error {
	gid, ok, err := resolveAPIGroup(name)
	if err != nil {
		return err
	}
	s.apiGID, s.apiGIDSet = gid, ok
	return nil
}

// allowPeer reports whether a connection's credentials may use the API, and
// why not when they may not.
func (s *Server) allowPeer(cred *unix.Ucred) (bool, string) {
	if cred == nil {
		return false, "the management API could not read the caller's credentials"
	}
	if cred.Uid == 0 || int(cred.Uid) == os.Geteuid() {
		return true, ""
	}
	if s.apiGIDSet {
		// The primary gid from SO_PEERCRED, plus the caller's supplementary
		// groups: an operator's access normally comes from a supplementary
		// group, not their login group.
		if int(cred.Gid) == s.apiGID {
			return true, ""
		}
		if inGroup(int(cred.Uid), s.apiGID) {
			return true, ""
		}
	}
	// Name the remedy: a bare "not permitted" leaves an operator with nothing
	// to act on, and this is the message they will paste into a ticket.
	if s.apiGIDSet {
		return false, fmt.Sprintf("uid %d is not permitted to use the management API "+
			"(allowed: uid 0, the daemon's own uid, and gid %d from -api-group)", cred.Uid, s.apiGID)
	}
	return false, fmt.Sprintf("uid %d is not permitted to use the management API "+
		"(allowed: uid 0 and the daemon's own uid; set -api-group to grant a group)", cred.Uid)
}

// inGroup reports whether uid is a member of gid via its supplementary groups.
func inGroup(uid, gid int) bool {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return false
	}
	gids, err := u.GroupIds()
	if err != nil {
		return false
	}
	want := strconv.Itoa(gid)
	for _, g := range gids {
		if g == want {
			return true
		}
	}
	return false
}

// authorize rejects callers who are not permitted to use the management API.
func (s *Server) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cred, _ := r.Context().Value(peerCredKey{}).(*unix.Ucred)
		ok, why := s.allowPeer(cred)
		if !ok {
			if s.log != nil {
				s.log.Warn("management API request refused", "reason", why,
					"method", r.Method, "path", r.URL.Path)
			}
			fail(w, http.StatusForbidden, api.KindForbidden, why, nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}
