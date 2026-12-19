package server

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
)

func TestWithLinks(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 14, 3, 7, 0, time.UTC)
	rows := []api.Interface{{Name: "eth0"}, {Name: "eth0.100", Parent: "eth0"}, {Name: "m0"}, {Name: "m0.5", Parent: "m0"}}
	withLinks(rows, func(n string) (bool, time.Time, bool) { return false, t0, n == "eth0" })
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
	withLinks(rows[:1], func(string) (bool, time.Time, bool) { return true, t0, true })
	if rows[0].Link != "up" {
		t.Fatalf("up: %q", rows[0].Link)
	}
}
