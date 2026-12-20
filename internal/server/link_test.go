package server

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
)

func TestWithLinks(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 14, 3, 7, 0, time.UTC)
	rows := []api.Interface{{Name: "eth0"}, {Name: "eth0.100", Parent: "eth0"}, {Name: "m0"}, {Name: "m0.5", Parent: "m0"}}
	withLinks(rows, func(n string) (string, time.Time, bool) { return "down", t0, n == "eth0" })
	for _, i := range rows[:2] {
		if i.Link != "down" || i.LinkSince != "2026-12-19T14:03:07Z" {
			t.Fatalf("%s: %q %q", i.Name, i.Link, i.LinkSince)
		}
	}
	for _, i := range rows[2:] {
		if i.Link != "" || i.LinkSince != "" {
			t.Fatalf("%s has a link: %q %q", i.Name, i.Link, i.LinkSince)
		}
	}
	withLinks(rows[:1], func(string) (string, time.Time, bool) { return "up", t0, true })
	if rows[0].Link != "up" {
		t.Fatalf("up: %q", rows[0].Link)
	}
	rows[0].LinkSince = ""
	withLinks(rows[:1], func(string) (string, time.Time, bool) { return "unknown", time.Time{}, true })
	if rows[0].Link != "unknown" || rows[0].LinkSince != "" {
		t.Fatalf("unknown: %q since %q", rows[0].Link, rows[0].LinkSince)
	}
}

// A port and its VLAN units agree within one answer, even if the link
// changes while the rows are filled: each port is read once.
func TestWithLinksOneReadingPerPort(t *testing.T) {
	rows := []api.Interface{{Name: "p"}, {Name: "p.10", Parent: "p"}, {Name: "p.20", Parent: "p"}}
	calls := 0
	withLinks(rows, func(string) (string, time.Time, bool) {
		calls++
		return state(calls == 1), time.Unix(int64(calls), 0), true // changes on every read
	})
	for _, r := range rows {
		if r.Link != "up" || r.LinkSince != rows[0].LinkSince {
			t.Fatalf("%s: %s since %s, want %s's", r.Name, r.Link, r.LinkSince, rows[0].Name)
		}
	}
	if calls != 1 {
		t.Fatalf("%d reads for one port", calls)
	}
}

func state(up bool) string {
	if up {
		return "up"
	}
	return "down"
}
