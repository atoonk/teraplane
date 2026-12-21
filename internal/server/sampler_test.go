package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
)

// The sampler: rates from counters over measured elapsed time, the total
// over ports alone, the minute roll-up, and the transitions it publishes.

func samplerRig(t *testing.T) (*sampler, <-chan api.Event) {
	t.Helper()
	s, _, e := webRig(t, webPlainConfig)
	ch, cancel := e.Subscribe(0)
	t.Cleanup(cancel)
	return newSampler(s), ch
}

// feed is one observation with only interface counters varying.
func feed(sm *sampler, at time.Time, ifs ...api.Interface) {
	sm.observe(at, ifs, api.FlowState{}, api.NATState{}, api.BGPState{}, api.FlowExport{})
}

func TestSamplerRatesOverMeasuredElapsed(t *testing.T) {
	sm, _ := samplerRig(t)
	t0 := time.Unix(1_700_000_000, 0)
	port := func(rxp, rxb, txp, txb, drop uint64) api.Interface {
		return api.Interface{Name: "eth0", Driver: "afxdp", RxPackets: rxp, RxBytes: rxb, TxPackets: txp, TxBytes: txb, RxNicDrops: drop}
	}
	feed(sm, t0, port(0, 0, 0, 0, 0))
	if r := sm.rates(10*time.Minute, ""); len(r.Total) != 0 || len(r.Interfaces["eth0"]) != 0 {
		t.Fatalf("a rate after one reading: %+v", r)
	}
	// Two seconds elapsed, not one: the rate divides by what actually passed.
	feed(sm, t0.Add(2*time.Second), port(2000, 2000*100, 1000, 1000*1500, 4))
	r := sm.rates(10*time.Minute, "")
	if !r.Sampled || r.Step != 1 || len(r.Interfaces["eth0"]) != 1 || len(r.Total) != 1 {
		t.Fatalf("rates: %+v", r)
	}
	s := r.Interfaces["eth0"][0]
	if s.RxPps != 1000 || s.TxPps != 500 || s.DropPps != 2 {
		t.Fatalf("pps rx=%v tx=%v drop=%v, want 1000/500/2", s.RxPps, s.TxPps, s.DropPps)
	}
	// Bits on the wire: (bytes + 24 B/frame overhead on a physical driver) * 8 / dt.
	if want := float64((2000*100+2000*24)*8) / 2; s.RxBps != want {
		t.Fatalf("rx bps %v, want %v", s.RxBps, want)
	}
	if s.Time != t0.Unix()+2 {
		t.Fatalf("sample time %d", s.Time)
	}
	if r.Total[0] != s {
		t.Fatalf("total %+v != the one port %+v", r.Total[0], s)
	}
}

// The total counts ports once: a VLAN sub-interface and a tunnel ride a
// port whose counters already include them.
func TestSamplerTotalIsPortsOnly(t *testing.T) {
	sm, _ := samplerRig(t)
	t0 := time.Unix(1_700_000_000, 0)
	set := func(n uint64) []api.Interface {
		return []api.Interface{
			{Name: "eth0", Driver: "afxdp", RxPackets: n, RxBytes: n * 100},
			{Name: "eth0.100", Parent: "eth0", Driver: "afxdp", RxPackets: n, RxBytes: n * 100},
			{Name: "wg0", Driver: "wireguard", RxPackets: n, RxBytes: n * 100},
			{Name: "eth1", Driver: "memif", RxPackets: n, RxBytes: n * 100},
			// A port opened on a kernel VLAN device has a dot in its name and
			// is a port: it was left out of the total while the name decided.
			{Name: "vlan.2154", Driver: "afpacket", RxPackets: n, RxBytes: n * 100},
		}
	}
	feed(sm, t0, set(0)...)
	feed(sm, t0.Add(time.Second), set(100)...)
	r := sm.rates(time.Minute, "")
	if len(r.Interfaces) != 5 {
		t.Fatalf("%d series, want every row", len(r.Interfaces))
	}
	if r.Total[0].RxPps != 300 {
		t.Fatalf("total rx pps %v, want 300 (eth0 + eth1 + vlan.2154)", r.Total[0].RxPps)
	}
	// Filtering by a port includes its sub-interfaces.
	r = sm.rates(time.Minute, "eth0")
	if len(r.Interfaces) != 2 || r.Interfaces["eth0.100"] == nil {
		t.Fatalf("eth0 filter: %v", r.Interfaces)
	}
	// A counter that stepped back (port restart) is one sample lost, never
	// a negative rate; a row that vanished is dropped from the history.
	feed(sm, t0.Add(2*time.Second), api.Interface{Name: "eth0", Driver: "afxdp", RxPackets: 5})
	r = sm.rates(time.Minute, "")
	if len(r.Interfaces) != 1 || len(r.Interfaces["eth0"]) != 1 {
		t.Fatalf("after the restart: %v", r.Interfaces)
	}
	feed(sm, t0.Add(3*time.Second), api.Interface{Name: "eth0", Driver: "afxdp", RxPackets: 15})
	if got := sm.rates(time.Minute, "").Interfaces["eth0"]; len(got) != 2 || got[1].RxPps != 10 {
		t.Fatalf("resumed: %+v", got)
	}
}

// One-second samples roll into one-minute means; a long window reads them.
func TestSamplerMinuteRollup(t *testing.T) {
	sm, _ := samplerRig(t)
	t0 := time.Unix(1_700_000_000, 0).Truncate(time.Minute)
	var n uint64
	for i := 0; i <= 121; i++ {
		// 100 pps for the first minute, 300 pps for the second; the 121st
		// second opens a third minute, which flushes the second.
		if i > 0 {
			if i <= 60 {
				n += 100
			} else {
				n += 300
			}
		}
		feed(sm, t0.Add(time.Duration(i)*time.Second), api.Interface{Name: "eth0", Driver: "dpdk", RxPackets: n})
	}
	r := sm.rates(24*time.Hour, "")
	if r.Step != 60 {
		t.Fatalf("step %d", r.Step)
	}
	got := r.Interfaces["eth0"]
	if len(got) != 2 {
		t.Fatalf("%d minute samples, want 2: %+v", len(got), got)
	}
	if got[0].RxPps != 100 || got[1].RxPps != 300 {
		t.Fatalf("minute means %v %v, want 100 300", got[0].RxPps, got[1].RxPps)
	}
	if got[1].Time-got[0].Time != 60 {
		t.Fatalf("minute stamps %d %d", got[0].Time, got[1].Time)
	}
	if len(sm.rates(10*time.Minute, "").Interfaces["eth0"]) != 121 {
		t.Fatal("the second ring lost samples")
	}
	// The second ring is bounded.
	for i := 122; i < secondSamples+200; i++ {
		n += 1
		feed(sm, t0.Add(time.Duration(i)*time.Second), api.Interface{Name: "eth0", Driver: "dpdk", RxPackets: n})
	}
	if got := sm.rates(10*time.Minute, "").Interfaces["eth0"]; len(got) != secondSamples || got[0].Time >= got[len(got)-1].Time {
		t.Fatalf("second ring: %d samples", len(got))
	}
}

func drainEvents(ch <-chan api.Event) []api.Event {
	var out []api.Event
	for {
		select {
		case ev := <-ch:
			out = append(out, ev)
		case <-time.After(50 * time.Millisecond):
			return out
		}
	}
}

func onlyType(t *testing.T, evs []api.Event, want api.EventType) []api.Event {
	t.Helper()
	var out []api.Event
	for _, ev := range evs {
		switch ev.Type {
		case api.EventCommit: // the rig's own
		case want:
			out = append(out, ev)
		default:
			t.Fatalf("unexpected event %s %s", ev.Type, ev.Data)
		}
	}
	return out
}

// Each edge detector publishes on a transition, once, and nothing on the
// first observation: a daemon that boots with a session down did not just
// lose it.
func TestSamplerEdges(t *testing.T) {
	sm, ch := samplerRig(t)
	t0 := time.Unix(1_700_000_000, 0)
	obs := func(i int, ifs []api.Interface, flows api.FlowState, nat api.NATState, bgp api.BGPState, exp api.FlowExport) {
		sm.observe(t0.Add(time.Duration(i)*time.Second), ifs, flows, nat, bgp, exp)
	}
	nb := func(state string) api.BGPState {
		return api.BGPState{Enabled: true, Neighbors: []api.BGPNeighborInfo{{Address: "10.0.0.2", PeerAS: 65002, Table: "main", SessionState: state}}}
	}
	link := func(up bool) []api.Interface {
		return []api.Interface{{Name: "m0", Driver: "memif", MemifConnected: up}, {Name: "eth0", Driver: "afxdp"}}
	}
	flows := func(full uint64) api.FlowState {
		return api.FlowState{Enabled: true, Active: 9, Capacity: 10, TableFull: full}
	}
	nat := func(oop uint64) api.NATState { return api.NATState{Enabled: true, OutOfPorts: oop} }
	coll := func(sent, failed uint64, lastErr string) api.FlowExport {
		return api.FlowExport{Enabled: true, Collectors: []api.FlowExportCollector{{Address: "192.0.2.9:4739", Format: "ipfix", Messages: sent, SendFails: failed, LastError: lastErr}}}
	}

	// Primed with everything already in a "bad" state: no events.
	obs(0, link(false), flows(5), nat(3), nb("active"), coll(0, 2, "refused"))
	obs(1, link(false), flows(5), nat(3), nb("active"), coll(0, 2, "refused"))
	if evs := onlyType(t, drainEvents(ch), ""); len(evs) != 0 {
		t.Fatalf("events on a steady state: %+v", evs)
	}

	// Everything transitions at once.
	obs(2, link(true), flows(6), nat(4), nb("established"), coll(0, 3, "refused"))
	evs := drainEvents(ch)
	got := map[api.EventType]json.RawMessage{}
	for _, ev := range evs {
		if ev.Type == api.EventCommit {
			continue
		}
		if _, dup := got[ev.Type]; dup {
			t.Fatalf("event %s published twice", ev.Type)
		}
		got[ev.Type] = ev.Data
	}
	var b api.BGPNeighborEvent
	if err := json.Unmarshal(got[api.EventBGPNeighbor], &b); err != nil || b.From != "active" || b.To != "established" || b.PeerAS != 65002 || b.Table != "main" {
		t.Fatalf("bgp-neighbor: %s (%v)", got[api.EventBGPNeighbor], err)
	}
	// A memif's peer connecting is the runner's to publish (a LinkChange
	// notice), as every port's link is: the sampler has no second word on it.
	if l, ok := got[api.EventLink]; ok {
		t.Fatalf("the sampler published a link event of its own: %s", l)
	}
	var f api.FlowTableEvent
	if err := json.Unmarshal(got[api.EventFlowTable], &f); err != nil || !f.Full || f.Active != 9 || f.Capacity != 10 {
		t.Fatalf("flow-table: %s", got[api.EventFlowTable])
	}
	var n api.NATPoolEvent
	if err := json.Unmarshal(got[api.EventNATPool], &n); err != nil || !n.Exhausted || n.OutOfPorts != 4 {
		t.Fatalf("nat-pool: %s", got[api.EventNATPool])
	}
	var c api.ExportCollectorEvent
	if err := json.Unmarshal(got[api.EventExportCollector], &c); err != nil || !c.Failing || c.Address != "192.0.2.9:4739" || c.LastError != "refused" {
		t.Fatalf("export-collector: %s", got[api.EventExportCollector])
	}

	// Held: nothing more. The flow table keeps refusing, the pool keeps dropping.
	obs(3, link(true), flows(7), nat(5), nb("established"), coll(0, 4, "refused"))
	if evs := drainEvents(ch); len(evs) != 0 {
		t.Fatalf("events on a held state: %+v", evs)
	}

	// One successful send after a failure is what an unreachable collector
	// produces too (the ICMP error lands on the write after the redial): not
	// a recovery.
	obs(4, link(true), flows(8), nat(6), nb("established"), coll(1, 4, "refused"))
	if evs := drainEvents(ch); len(evs) != 0 {
		t.Fatalf("one success recovered the collector: %+v", evs)
	}
	// Recovery: the counters stop growing, the collector moves a second
	// datagram in a row, the session drops.
	obs(5, link(false), flows(8), nat(6), nb("idle"), coll(2, 4, "refused"))
	evs = drainEvents(ch)
	if len(evs) != 4 {
		t.Fatalf("%d recovery events, want 4: %+v", len(evs), evs)
	}
	for _, ev := range evs {
		var m map[string]any
		_ = json.Unmarshal(ev.Data, &m)
		switch ev.Type {
		case api.EventBGPNeighbor:
			if m["to"] != "idle" {
				t.Fatalf("bgp: %s", ev.Data)
			}
		case api.EventLink:
			t.Fatalf("the sampler published a link event of its own: %s", ev.Data)
		case api.EventFlowTable:
			if m["full"] != false {
				t.Fatalf("flow-table: %s", ev.Data)
			}
		case api.EventNATPool:
			if m["exhausted"] != false {
				t.Fatalf("nat-pool: %s", ev.Data)
			}
		case api.EventExportCollector:
			if m["failing"] != false {
				t.Fatalf("export-collector: %s", ev.Data)
			}
		}
	}

	// A collector with nothing to send is neither failing nor recovered.
	obs(6, link(false), flows(8), nat(6), nb("idle"), coll(2, 4, "refused"))
	// A neighbor removed from the config is not a transition.
	obs(7, link(false), flows(8), nat(6), api.BGPState{Enabled: true}, coll(2, 4, "refused"))
	if evs := drainEvents(ch); len(evs) != 0 {
		t.Fatalf("spurious: %+v", evs)
	}
	// The alternating pattern of an unreachable collector: fail, ok, fail,
	// ok -- one failing event, never a recovery.
	obs(8, nil, flows(8), nat(6), api.BGPState{}, coll(2, 5, "refused"))
	obs(9, nil, flows(8), nat(6), api.BGPState{}, coll(3, 5, "refused"))
	obs(10, nil, flows(8), nat(6), api.BGPState{}, coll(3, 6, "refused"))
	obs(11, nil, flows(8), nat(6), api.BGPState{}, coll(4, 6, "refused"))
	evs = drainEvents(ch)
	if len(evs) != 1 || evs[0].Type != api.EventExportCollector || !strings.Contains(string(evs[0].Data), `"failing":true`) {
		t.Fatalf("alternating collector: %+v", evs)
	}
	// A live edit that rebuilds the sink at the same address (format,
	// source, domain) starts its counters at zero. That is a re-baseline,
	// not a recovery: the verdict holds until the new socket moves two
	// datagrams without a failure.
	obs(12, nil, flows(8), nat(6), api.BGPState{}, coll(0, 0, ""))
	if evs := drainEvents(ch); len(evs) != 0 {
		t.Fatalf("a rebuilt sink's zeroed counters produced events: %+v", evs)
	}
	obs(13, nil, flows(8), nat(6), api.BGPState{}, coll(2, 0, ""))
	evs = drainEvents(ch)
	if len(evs) != 1 || evs[0].Type != api.EventExportCollector || !strings.Contains(string(evs[0].Data), `"failing":false`) {
		t.Fatalf("rebuilt sink after two clean sends: %+v", evs)
	}
	// And a rebuilt sink that fails at once is a failure seen, not masked
	// by the smaller count.
	obs(14, nil, flows(8), nat(6), api.BGPState{}, coll(0, 0, ""))
	obs(15, nil, flows(8), nat(6), api.BGPState{}, coll(1, 1, "refused"))
	evs = drainEvents(ch)
	if len(evs) != 1 || !strings.Contains(string(evs[0].Data), `"failing":true`) {
		t.Fatalf("rebuilt sink's first failure: %+v", evs)
	}
}

// The state handlers carry the edge detector's present tense beside the
// counters, because a counter that says "ever" is not a health indicator: the
// page painted flow export red for the life of the daemon after one refused
// datagram, and the flow table and NAT chips had the same defect.
func TestSamplerHealthAnnotates(t *testing.T) {
	sm, _ := samplerRig(t)
	sm.s.sampler = sm
	obs := func(sec int, flowsFull, oop, sent, failed uint64) {
		sm.observe(time.Unix(1000+int64(sec), 0), nil, api.FlowState{Enabled: true, TableFull: flowsFull},
			api.NATState{Enabled: true, OutOfPorts: oop}, api.BGPState{},
			api.FlowExport{Enabled: true, Collectors: []api.FlowExportCollector{{Address: "192.0.2.9:4739", Messages: sent, SendFails: failed}}})
	}
	check := func(when string, full, out, failing bool) {
		t.Helper()
		f := api.FlowState{Enabled: true, TableFull: 99, Export: api.FlowExport{Enabled: true,
			Collectors: []api.FlowExportCollector{{Address: "192.0.2.9:4739", SendFails: 99}}}}
		n := api.NATState{Enabled: true, OutOfPorts: 99}
		sm.s.annotateFlows(&f)
		sm.s.annotateNAT(&n)
		if f.Full != full || n.Exhausted != out || f.Export.Collectors[0].Failing != failing {
			t.Fatalf("%s: full=%v exhausted=%v failing=%v, want %v %v %v", when,
				f.Full, n.Exhausted, f.Export.Collectors[0].Failing, full, out, failing)
		}
	}
	obs(0, 5, 3, 0, 2) // baseline: history, not a present failure
	check("primed", false, false, false)
	obs(1, 6, 4, 0, 3) // everything fails this second
	check("failing", true, true, true)
	obs(2, 6, 4, 1, 3) // one success: the alternating pattern, still failing
	check("one success", false, false, true)
	obs(3, 6, 4, 2, 3) // a second: recovered, with the counters still at 99
	check("recovered", false, false, false)

	var disabled api.FlowState
	sm.s.annotateFlows(&disabled)
	var s2 Server
	s2.annotateFlows(&disabled) // no sampler: a no-op, not a nil dereference
}

// The gauges ride the total series so one request draws flows and NAT
// sessions next to the rates.
func TestSamplerGauges(t *testing.T) {
	sm, _ := samplerRig(t)
	t0 := time.Unix(1_700_000_000, 0)
	sm.observe(t0, nil, api.FlowState{Active: 1}, api.NATState{SessActive: 2}, api.BGPState{}, api.FlowExport{})
	sm.observe(t0.Add(time.Second), nil, api.FlowState{Active: 3}, api.NATState{SessActive: 4}, api.BGPState{}, api.FlowExport{})
	r := sm.rates(time.Minute, "")
	if len(r.Total) != 1 || r.Total[0].Flows != 3 || r.Total[0].NATSessions != 4 {
		t.Fatalf("total: %+v", r.Total)
	}
}

// The HTTP face: a window is bounded and the default is ten minutes.
func TestRatesHandler(t *testing.T) {
	s, l, e := webRig(t, webPlainConfig)
	l.SetOverrides("127.0.0.1:0", "")
	if p := l.Reconcile(e.ActiveConfig().Effective); len(p) != 0 {
		t.Fatal(p)
	}
	base := "http://" + l.WebState().Listen
	code, _, body := webGet(t, base+"/api/v1/rates")
	if code != 200 || !containsAll(body, `"sampled":false`) {
		t.Fatalf("no sampler: %d %s", code, body)
	}
	s.sampler = newSampler(s)
	code, _, body = webGet(t, base+"/api/v1/rates?window=24h")
	if code != 200 || !containsAll(body, `"sampled":true`, `"step":60`) {
		t.Fatalf("24h: %d %s", code, body)
	}
	code, _, body = webGet(t, base+"/api/v1/rates")
	if code != 200 || !containsAll(body, `"window":"10m0s"`, `"step":1`) {
		t.Fatalf("default: %d %s", code, body)
	}
	if code, _, _ := webGet(t, base+"/api/v1/rates?window=48h"); code != 400 {
		t.Fatalf("48h accepted: %d", code)
	}
	if code, _, _ := webGet(t, base+"/api/v1/rates?window=soon"); code != 400 {
		t.Fatalf("garbage accepted: %d", code)
	}
}

func containsAll(body string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(body, sub) {
			return false
		}
	}
	return true
}
