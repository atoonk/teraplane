package engine

import (
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/rib"
)

// A full-table change is one event; the replay ring keeps hundreds of them
// whether or not anyone listens. The event lists a bounded number of changes
// and counts the rest, so a flapping transit cannot grow the ring by its table.
func TestRouteEventIsBounded(t *testing.T) {
	e := &Engine{events: newEventHub()}
	ops := make([]rib.Op, 100000)
	for i := range ops {
		ops[i] = rib.Op{Table: "main", Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32), Source: "bgp"}
	}
	e.publishRouteEvent("bgp", ops)
	if len(e.events.replay) != 1 {
		t.Fatalf("%d events, want 1", len(e.events.replay))
	}
	var ev api.RouteEvent
	if err := json.Unmarshal(e.events.replay[0].Data, &ev); err != nil {
		t.Fatal(err)
	}
	if len(ev.Ops) != api.RouteEventMaxOps || ev.Total != len(ops) {
		t.Fatalf("event lists %d ops of total %d, want %d of %d", len(ev.Ops), ev.Total, api.RouteEventMaxOps, len(ops))
	}
	if n := len(e.events.replay[0].Data); n > 64<<10 {
		t.Fatalf("a full-table event is %d bytes", n)
	}

	// A small change is listed whole, as before.
	e.publishRouteEvent("bgp", ops[:3])
	_ = json.Unmarshal(e.events.replay[1].Data, &ev)
	if len(ev.Ops) != 3 || ev.Total != 3 {
		t.Fatalf("small event lists %d of %d", len(ev.Ops), ev.Total)
	}
}
