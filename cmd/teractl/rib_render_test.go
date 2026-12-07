package main

import (
	"testing"

	"github.com/atoonk/teraplane/api"
)

// The three helpers decide what `show rib` and `show route` say about a
// candidate that has no next hop to print, or drops. A discard route, a
// next-table route and a route into a tunnel say what they do; a route that
// drops because its next hop lies inside a discard keeps its next hop and says
// why; and none of the rules may touch an ordinary route.
func TestRibRowRendering(t *testing.T) {
	for _, tc := range []struct {
		name            string
		e               api.RibEntry
		nh, why, oneLne string
	}{
		{"next-hop route",
			api.RibEntry{NextHop: "192.0.2.1", Status: "active"},
			"192.0.2.1", "", "via 192.0.2.1"},
		{"discard route",
			api.RibEntry{Discard: true, Status: "active"},
			"discard", "", "discard"},
		{"discard route, shadowed",
			api.RibEntry{Discard: true, Status: "shadowed", Reason: "higher distance"},
			"discard", "higher distance", "discard"},
		{"next hop inside a discard",
			api.RibEntry{NextHop: "192.0.2.1", Discard: true, Status: "active", ResolvedVia: "192.0.2.0/24"},
			"192.0.2.1", "discarded: next hop inside discard route 192.0.2.0/24", "via 192.0.2.1"},
		{"next hop inside a discard, but not the active route",
			api.RibEntry{NextHop: "192.0.2.1", Discard: true, Status: "shadowed", Reason: "higher distance",
				ResolvedVia: "192.0.2.0/24"},
			"192.0.2.1", "higher distance", "via 192.0.2.1"},
		{"next-table route",
			api.RibEntry{NextTable: "wan", Status: "active"},
			"next-table wan", "", "next-table wan"},
		{"next-table route, shadowed",
			api.RibEntry{NextTable: "wan", Status: "shadowed", Reason: "higher distance"},
			"next-table wan", "higher distance", "next-table wan"},
		{"tunnel route",
			api.RibEntry{Tunnel: "gre1", Status: "active"},
			"tunnel gre1", "", "tunnel gre1"},
		{"tunnel route, shadowed",
			api.RibEntry{Tunnel: "wg0", Status: "shadowed", Reason: "higher distance"},
			"tunnel wg0", "higher distance", "tunnel wg0"},
		{"unresolved",
			api.RibEntry{NextHop: "192.0.2.1", Status: "unresolved", Reason: "next hop unreachable"},
			"192.0.2.1", "next hop unreachable", "via 192.0.2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ribNextHop(tc.e); got != tc.nh {
				t.Errorf("next hop column %q, want %q", got, tc.nh)
			}
			if got := ribWhy(tc.e); got != tc.why {
				t.Errorf("why column %q, want %q", got, tc.why)
			}
			if got := ribVia(tc.e); got != tc.oneLne {
				t.Errorf("one-line form %q, want %q", got, tc.oneLne)
			}
		})
	}
}
