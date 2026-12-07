package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
)

// lookupText is what `show route <ip>` prints for lk.
func lookupText(t *testing.T, lk api.RouteLookup) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	func() {
		defer func() { os.Stdout = saved; w.Close() }()
		printLookup(lk)
	}()
	return <-done
}

// `show route <ip>` for an address under a next-table route: the RIB line
// names the table the lookup continues in, where it used to read as a static
// route with nothing after it, and a competing leak reads the same way in the
// candidate list.
func TestLookupRenderingOfALeak(t *testing.T) {
	leak := api.RibEntry{Source: "static", Distance: 1, NextTable: "wan", Status: "active"}
	out := lookupText(t, api.RouteLookup{IP: "10.9.1.1", Table: "main",
		RIB: &api.RibMatch{Prefix: "10.9.0.0/16", Best: leak, Candidates: []api.RibEntry{leak,
			{Source: "bgp", Distance: 20, NextHop: "192.0.2.1", Status: "shadowed", Reason: "higher distance"}}},
		FIB: &api.FIBLookup{Matched: true, Prefix: "10.9.1.0/24", Origin: "connected", Interface: "b",
			OutputPort: 1, Resolved: true, ViaTable: "wan"}})
	for _, want := range []string{
		"    selected: static (distance 1) next-table wan\n",
		"    candidate: bgp (distance 20) via 192.0.2.1, shadowed: higher distance\n",
		"  FIB: 10.9.1.0/24 (connected) [leaked via next-table to wan] dev b port 1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	// The leak as the loser: a connected route has the prefix.
	conn := api.RibEntry{Source: "connected", Interface: "a", Status: "active"}
	leak.Status, leak.Reason = "shadowed", "higher distance"
	out = lookupText(t, api.RouteLookup{IP: "10.1.0.9", Table: "main",
		RIB: &api.RibMatch{Prefix: "10.1.0.0/24", Best: conn, Candidates: []api.RibEntry{conn, leak}},
		FIB: &api.FIBLookup{Matched: true, Prefix: "10.1.0.0/24", Origin: "connected", Interface: "a"}})
	for _, want := range []string{
		"    selected: connected (distance 0) dev a\n",
		"    candidate: static (distance 1) next-table wan, shadowed: higher distance\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "leaked") {
		t.Errorf("a lookup that crossed no leak says it did:\n%s", out)
	}

	// A leak into a table with no route for the address.
	leak.Status, leak.Reason = "active", ""
	out = lookupText(t, api.RouteLookup{IP: "10.9.1.1", Table: "main",
		RIB: &api.RibMatch{Prefix: "10.9.0.0/16", Best: leak, Candidates: []api.RibEntry{leak}},
		FIB: &api.FIBLookup{}})
	if !strings.Contains(out, "next-table wan") || !strings.Contains(out, "FIB: no match") {
		t.Errorf("a leak into a table with no route:\n%s", out)
	}
}

// A losing candidate carries the reason the RIB wrote for it, which already
// says "shadowed by ...". The line used to put the status in front of it and
// read "shadowed: shadowed by static (distance 1 < 20)".
func TestLookupRenderingOfAShadowedCandidate(t *testing.T) {
	st := api.RibEntry{Source: "static", Distance: 1, NextHop: "10.2.0.7", Interface: "a", Status: "active"}
	out := lookupText(t, api.RouteLookup{IP: "10.9.0.55", Table: "main",
		RIB: &api.RibMatch{Prefix: "10.9.0.0/16", Best: st, Candidates: []api.RibEntry{st,
			{Source: "bgp-agent", Distance: 20, NextHop: "10.2.0.9", Status: "shadowed",
				Reason: "shadowed by static (distance 1 < 20)"},
			{Source: "ospf", Distance: 110, NextHop: "10.2.0.8", Status: "unresolved",
				Reason: "next hop 10.2.0.8 is not on any connected subnet or resolvable route"}}},
		FIB: &api.FIBLookup{Matched: true, Prefix: "10.9.0.0/16", Origin: "static", Interface: "a", Resolved: true}})
	for _, want := range []string{
		"    candidate: bgp-agent (distance 20) via 10.2.0.9, shadowed by static (distance 1 < 20)\n",
		"    candidate: ospf (distance 110) via 10.2.0.8, unresolved: next hop 10.2.0.8 is not on any connected subnet or resolvable route\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "shadowed: shadowed") {
		t.Errorf("the status is printed in front of a reason that already says it:\n%s", out)
	}
}

// `show route <ip>` for an address under a route into a tunnel interface: the
// RIB line names the tunnel, as the selected route and as a losing candidate.
func TestLookupRenderingOfATunnelRoute(t *testing.T) {
	tun := api.RibEntry{Source: "static", Distance: 1, Tunnel: "wg0", Status: "active"}
	out := lookupText(t, api.RouteLookup{IP: "10.77.0.1", Table: "main",
		RIB: &api.RibMatch{Prefix: "10.77.0.0/24", Best: tun, Candidates: []api.RibEntry{tun,
			{Source: "bgp", Distance: 20, NextHop: "192.0.2.1", Status: "shadowed", Reason: "higher distance"}}},
		FIB: &api.FIBLookup{Matched: true, Prefix: "10.77.0.0/24", Origin: "static", Interface: "wg0", Resolved: true}})
	for _, want := range []string{
		"    selected: static (distance 1) tunnel wg0\n",
		"    candidate: bgp (distance 20) via 192.0.2.1, shadowed: higher distance\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	conn := api.RibEntry{Source: "connected", Interface: "a", Status: "active"}
	tun.Status, tun.Reason = "shadowed", "higher distance"
	out = lookupText(t, api.RouteLookup{IP: "10.1.0.9", Table: "main",
		RIB: &api.RibMatch{Prefix: "10.1.0.0/24", Best: conn, Candidates: []api.RibEntry{conn, tun}},
		FIB: &api.FIBLookup{Matched: true, Prefix: "10.1.0.0/24", Origin: "connected", Interface: "a"}})
	for _, want := range []string{
		"    selected: connected (distance 0) dev a\n",
		"    candidate: static (distance 1) tunnel wg0, shadowed: higher distance\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
