package bgp

import (
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/hoststack"
)

// localPaths counts, per prefix of family v6 or not, the paths of m's global
// table that m originated (local) and that it learned from a peer.
func localPaths(t *testing.T, m *Manager, v6 bool) (local, learned map[string]int) {
	t.Helper()
	fam := &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}
	if v6 {
		fam.Afi = api.Family_AFI_IP6
	}
	local, learned = map[string]int{}, map[string]int{}
	err := m.s.ListPath(m.ctx, &api.ListPathRequest{TableType: api.TableType_GLOBAL, Family: fam},
		func(d *api.Destination) {
			for _, p := range d.Paths {
				if p.NeighborIp == "" || p.NeighborIp == "<nil>" {
					local[d.Prefix]++
				} else {
					learned[d.Prefix]++
				}
			}
		})
	if err != nil {
		t.Fatalf("list paths: %v", err)
	}
	return local, learned
}

// Withdrawing what a speaker originated costs the same however many other
// paths its table holds: a full feed beside a handful of redistributed routes
// must not hold the engine for each one withdrawn.
func TestWithdrawCostDoesNotGrowWithTheTable(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}
	stk, err := hoststack.New(nets, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stk.Close() })
	m, err := Start(&config.BGPConfig{LocalAS: 65001, RouterID: nets[0].Addr()}, nets, stk, slog.Default(), func([]Route) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Stop)
	for i := range 20000 { // the rest of the table
		if err := m.Announce(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 32), netip.IPv4Unspecified()); err != nil {
			t.Fatal(err)
		}
	}
	ours := make([]Route, 100)
	for i := range ours {
		ours[i] = Route{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 2, 0, byte(i)}), 32), NextHop: netip.IPv4Unspecified()}
	}
	start := time.Now()
	if err := m.SetOriginated(ours); err != nil {
		t.Fatal(err)
	}
	add := time.Since(start)
	start = time.Now()
	if err := m.SetOriginated(nil); err != nil {
		t.Fatal(err)
	}
	del := time.Since(start)
	t.Logf("beside 20,000 paths: 100 originated in %v, withdrawn in %v", add, del)
	if add > 100*time.Millisecond || del > 100*time.Millisecond {
		t.Fatalf("100 routes beside 20,000: originated in %v, withdrawn in %v; the cost grows with the table", add, del)
	}
	local, _ := localPaths(t, m, false)
	for _, r := range ours {
		if local[r.Prefix.String()] != 0 {
			t.Fatalf("%s is still originated after the withdrawal", r.Prefix)
		}
	}
	if len(local) != 20000 {
		t.Fatalf("%d other paths left, want the 20,000 untouched", len(local))
	}
}

// A withdrawal takes this speaker's own path for the prefix and nothing
// else: the path a peer announced for the same prefix stays, in IPv4 and IPv6.
func TestWithdrawLeavesALearnedPathForThePrefix(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "v4", true: "v6"}[v6], func(t *testing.T) { withdrawLeavesLearned(t, v6) })
	}
}

func withdrawLeavesLearned(t *testing.T, v6 bool) {
	{
		pfx, any := netip.MustParsePrefix("10.99.0.0/24"), netip.IPv4Unspecified()
		if v6 {
			pfx, any = netip.MustParsePrefix("2001:db8:99::/48"), netip.IPv6Unspecified()
		}
		a, b, _, _ := twoSpeakersOpts(t, speakerOpts{v6: v6})
		if err := b.Announce(pfx, any); err != nil {
			t.Fatal(err)
		}
		learned := func() int { _, l := localPaths(t, a, v6); return l[pfx.String()] }
		for end := time.Now().Add(45 * time.Second); learned() == 0; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("v6=%v: a never learned %s from b", v6, pfx)
			}
		}
		if err := a.SetOriginated([]Route{{Prefix: pfx, NextHop: any}}); err != nil {
			t.Fatal(err)
		}
		if l, _ := localPaths(t, a, v6); l[pfx.String()] != 1 {
			t.Fatalf("v6=%v: a does not originate %s: %v", v6, pfx, l)
		}
		if err := a.SetOriginated(nil); err != nil {
			t.Fatal(err)
		}
		l, g := localPaths(t, a, v6)
		if l[pfx.String()] != 0 {
			t.Fatalf("v6=%v: a still originates %s", v6, pfx)
		}
		if g[pfx.String()] != 1 {
			t.Fatalf("v6=%v: the path b announced for %s went with ours: learned %v", v6, pfx, g)
		}
		// Quiet before the pair stops: b has taken our withdrawal, and the
		// UPDATEs that follow it are through. gobgp's StopBgp clears the
		// global config under a session reader that is in the middle of an
		// UPDATE (a race in gobgp, not here).
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if _, l := localPaths(t, b, v6); l[pfx.String()] == 0 {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("v6=%v: b never took the withdrawal of %s", v6, pfx)
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// A speaker that refuses a whole set does not log a line per route: the
// caller gets one error, and the engine logs it once per retry step.
func TestSetOriginatedRefusalIsOneError(t *testing.T) {
	a, _, _, _ := twoSpeakers(t, nil)
	var buf strings.Builder
	var mu sync.Mutex
	a.log = slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), &slog.HandlerOptions{Level: slog.LevelInfo}))
	a.Stop()
	routes := make([]Route, 50)
	for i := range routes {
		routes[i] = Route{Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 3, 0, byte(i)}), 32), NextHop: netip.IPv4Unspecified()}
	}
	err := a.SetOriginated(routes)
	if err == nil {
		t.Fatal("a stopped speaker took the routes")
	}
	if !strings.Contains(err.Error(), "50 of 50") {
		t.Fatalf("error %q does not say how many were refused", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if n := strings.Count(buf.String(), "\n"); n > 0 {
		t.Fatalf("the refusal logged %d lines:\n%s", n, buf.String())
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
