package main

// Robustness gap 1: a single commit that BOTH creates a subinterface (with its
// connected subnet) AND adds a static route whose next hop resolves only through
// that new subinterface. The route must be in the FIB after the one commit, not
// silently dropped until a later resync. See docs/DESIGN-ROBUSTNESS.md (M2).

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	teraplane "github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/server"
)

func TestCommitInterfaceAndRouteTogether(t *testing.T) {
	dir := t.TempDir()
	conf := `system { hostname ordering; }
interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket ` + filepath.Join(dir, "m0.sock") + `; id 0; } address 10.0.1.1/24; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket ` + filepath.Join(dir, "m1.sock") + `; id 0; } address 10.0.2.1/24; }
}
routing { table main { } }
`
	eng := bootMemifd(t, dir, conf)
	srv := server.New(eng, "ordering", slog.New(slog.NewTextHandler(io.Discard, nil)))
	apiSock := filepath.Join(dir, "api.sock")
	go func() { _ = srv.ListenAndServe(apiSock) }()
	defer srv.Shutdown(2 * time.Second)
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(apiSock); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cl := teraplane.New(apiSock)
	ctx := context.Background()

	// Routes follow the link, and a memif port's link is its peer: with none
	// connected, nothing through memif1 or a VLAN unit of it is in the table,
	// whatever the commit does. So memif1 has a peer, and routing uses it,
	// before the commit: what is asked below is then the commit's ordering
	// alone, with no hold time left to wait out.
	dialPeer(t, filepath.Join(dir, "m1.sock"), 0)
	waitPeer(t, eng, "memif1")

	// ONE commit: new VLAN subinterface with its connected subnet, plus a static
	// route whose next hop (10.0.100.9) is reachable only via that subnet.
	if err := cl.ApplySet(ctx, "set interfaces memif1 vlan 100 address 10.0.100.1/24\nset routing table main route 10.9.0.0/16 next-hop 10.0.100.9"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, err := cl.Commit(ctx, api.CommitRequest{Comment: "iface+route together"}); err != nil {
		t.Fatalf("commit: %v", err)
	}

	// the route must be in the dataplane FIB, resolving through the freshly
	// created subinterface (Resolved needs ARP, which we don't drive — Matched +
	// Prefix is the "route installed" signal).
	lk, err := cl.Lookup(ctx, "main", "10.9.0.5")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if lk.FIB == nil || !lk.FIB.Matched || lk.FIB.Prefix != "10.9.0.0/16" {
		t.Fatalf("route 10.9.0.0/16 not in the FIB after the combined commit (M2): %+v", lk.FIB)
	}
}
