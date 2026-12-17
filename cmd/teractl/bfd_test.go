package main

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
)

func TestPrintBFD(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	printBFD(&buf, api.BFDState{}, time.Time{})
	if buf.String() != "no bfd sessions\n" {
		t.Fatalf("got %q", buf.String())
	}
	buf.Reset()
	printBFD(&buf, api.BFDState{Sessions: []api.BFDInfo{
		{Interface: "wan0.100", Table: "main", Peer: "192.0.2.2", Local: "192.0.2.1", State: "up", RemoteState: "up", Diag: "none",
			TxMs: 300, DetectMs: 900, Downs: 2, Since: "2026-12-17T11:58:54.6Z", Clients: []string{"bgp 192.0.2.2", "static 0.0.0.0/0"}},
		{Table: "main", Peer: "198.51.100.9", State: "down", RemoteState: "down", Diag: "none", Reason: "no connected network",
			Clients: []string{"static 10.0.0.0/8"}},
	}}, now)
	want := "INTERFACE  PEER          LOCAL      STATE  REMOTE  DIAG  SINCE  TX     DETECT  DOWNS  CLIENTS\n" +
		"wan0.100   192.0.2.2     192.0.2.1  up     up      none  1m5s   300ms  900ms   2      bgp 192.0.2.2,static 0.0.0.0/0\n" +
		"-          198.51.100.9  -          down   down    none  -      -      -       0      static 10.0.0.0/8  (no connected network)\n"
	if buf.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", buf.String(), want)
	}
}

func TestEventSummaryBFD(t *testing.T) {
	sum := func(e api.BFDEvent) string {
		d, _ := json.Marshal(e)
		return eventSummary(api.Event{Type: api.EventBFD, Data: d})
	}
	if got, want := sum(api.BFDEvent{Interface: "wan0.100", Peer: "192.0.2.2", From: "init", To: "up", Diag: "none"}),
		"  wan0.100 bfd 192.0.2.2: init -> up"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := sum(api.BFDEvent{Interface: "wan0", Peer: "192.0.2.2", From: "up", To: "down", Diag: "detection-time-expired"}),
		"  wan0 bfd 192.0.2.2: up -> down (detection-time-expired)"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
