package bgp

import (
	"context"
	"net/netip"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	gobgpsrv "github.com/osrg/gobgp/v3/pkg/server"

	"github.com/atoonk/teraplane/internal/hoststack"
)

// TestTwoServersOneStack is the foundation for per-table BGP instances (one gobgp
// server per VRF): it proves that multiple gobgp servers can share a single host
// stack, each binding a DIFFERENT dataplane address on :179, both accepting. This
// is why per-table instances need NO fork change for the shared-stack (distinct
// address) case -- the package-level host-stack hooks point at the one shared stack
// and each server binds its own table's addresses. (Per-table STACKS, for
// overlapping addresses across VRFs, would need per-server hooks -- a later step.)
func TestTwoServersOneStack(t *testing.T) {
	stk, err := hoststack.New([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.1/24"),
		netip.MustParsePrefix("10.1.0.1/24"),
	}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stk.Close()
	UseHostStack(stk)

	start := func(addr string) *gobgpsrv.BgpServer {
		s := gobgpsrv.NewBgpServer()
		go s.Serve()
		if err := s.StartBgp(context.Background(), &api.StartBgpRequest{Global: &api.Global{
			Asn: 65001, RouterId: addr, ListenPort: 179, ListenAddresses: []string{addr},
		}}); err != nil {
			t.Fatalf("StartBgp %s: %v", addr, err)
		}
		return s
	}
	sA := start("10.0.0.1")
	defer sA.Stop()
	sB := start("10.1.0.1")
	defer sB.Stop()
	time.Sleep(300 * time.Millisecond)

	for _, addr := range []string{"10.0.0.1:179", "10.1.0.1:179"} {
		dctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := stk.DialContextTCP(dctx, netip.MustParseAddrPort(addr))
		cancel()
		if err != nil {
			t.Fatalf("dial %s: %v", addr, err)
		}
		conn.Close()
		t.Logf("both servers accept on %s", addr)
	}
}
