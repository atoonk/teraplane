package engine

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// The static-route scale card: what committing N static routes costs through
// the engine (no ports, so this is the control plane alone: diff, RIB, FIB).
//
//	TP_SCALE=1000,2000,4000,8000 go test ./internal/engine -run TestStaticRouteScaleCard -v
//
// Columns: the first commit of N routes, a commit changing one route, a commit
// adding one, a rollback of that, and a commit deleting all N.
func TestStaticRouteScaleCard(t *testing.T) {
	sizes := scaleSizes(t)
	if sizes == nil {
		t.Skip("set TP_SCALE=1000,2000,... to run")
	}
	fmt.Printf("%-8s %12s %12s %12s %12s %12s %12s\n", "routes", "commit N", "us/route", "edit one", "add one", "rollback 1", "delete all")
	for _, n := range sizes {
		e := isoEngine(t)
		nh := netip.MustParseAddr("10.1.0.2")
		pfx := func(i int) netip.Prefix {
			return netip.PrefixFrom(netip.AddrFrom4([4]byte{20 + byte(i>>16), byte(i >> 8), byte(i), 0}), 24)
		}
		commit := func(what string, fn func(c *config.Config)) time.Duration {
			t.Helper()
			if err := e.EditCandidate(func(c *config.Config) error { fn(c); return nil }); err != nil {
				t.Fatalf("%s: edit: %v", what, err)
			}
			t0 := time.Now()
			if _, err := e.Commit(CommitOpts{Comment: what}); err != nil {
				t.Fatalf("%s: commit: %v", what, err)
			}
			return time.Since(t0)
		}
		load := commit("load", func(c *config.Config) {
			for i := 0; i < n; i++ {
				c.Routing.Tables["main"].Routes[pfx(i)] = config.Route{NextHop: nh}
			}
		})
		if got := len(e.RIB().Candidates("main")); got < n {
			t.Fatalf("after load: %d candidates in the RIB, want at least %d", got, n)
		}
		edit := commit("edit one", func(c *config.Config) {
			c.Routing.Tables["main"].Routes[pfx(0)] = config.Route{NextHop: netip.MustParseAddr("10.1.0.3")}
		})
		add := commit("add one", func(c *config.Config) {
			c.Routing.Tables["main"].Routes[pfx(n+1)] = config.Route{NextHop: nh}
		})
		t0 := time.Now()
		if _, err := e.Rollback(1); err != nil {
			t.Fatalf("rollback: %v", err)
		}
		rb := time.Since(t0)
		del := commit("delete all", func(c *config.Config) {
			for i := 0; i <= n+1; i++ {
				delete(c.Routing.Tables["main"].Routes, pfx(i))
			}
		})
		fmt.Printf("%-8d %12s %12d %12s %12s %12s %12s\n", n, load.Round(time.Millisecond),
			load.Microseconds()/int64(n), edit.Round(10*time.Microsecond), add.Round(10*time.Microsecond),
			rb.Round(10*time.Microsecond), del.Round(time.Millisecond))
		e.Close()
	}
}

func scaleSizes(t *testing.T) []int {
	v := os.Getenv("TP_SCALE")
	if v == "" {
		return nil
	}
	var out []int
	for _, f := range strings.Split(v, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n <= 0 {
			t.Fatalf("TP_SCALE: bad size %q", f)
		}
		out = append(out, n)
	}
	return out
}
