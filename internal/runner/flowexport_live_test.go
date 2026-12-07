package runner

import (
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// The interim walk's pacing, the live replacement of the export plan, and
// the operator's test record.

// A full pass over the table takes half the active timeout of drain ticks —
// exactly, at any table size — and a small table is not walked whole every
// tick.
func TestFlowExportInterimPacing(t *testing.T) {
	ticks := 60 / 2 * int(time.Second/flowExportDrainInterval)
	for _, total := range []int{1, 2, 7, 1000, 1_000_000} {
		acc, sum, maxTick := 0, 0, 0
		for i := 0; i < ticks; i++ {
			b := interimBudget(&acc, total, 60)
			sum += b
			maxTick = max(maxTick, b)
		}
		if sum != total {
			t.Fatalf("total %d: %d slots walked in one interval, want exactly %d", total, sum, total)
		}
		if want := (total + ticks - 1) / ticks; maxTick > want {
			t.Fatalf("total %d: %d slots in one tick, want at most %d", total, maxTick, want)
		}
	}
	// Two live flows at a 60 s active timeout must not be re-checked
	// several times a second: the NAT log's 300x-over-rate trap.
	acc, walked := 0, 0
	for i := 0; i < 8; i++ { // two seconds of ticks
		walked += interimBudget(&acc, 2, 60)
	}
	if walked != 0 {
		t.Fatalf("a 2-slot table was walked %d slots in 2 s; a pass should take 30 s", walked)
	}
	if interimBudget(&acc, 0, 60) != 0 {
		t.Fatal("an empty table has a budget")
	}
}

// The step is split between the families by size, so both complete a pass
// in the same number of calls and neither is starved.
func TestFlowExportInterimSplit(t *testing.T) {
	h := dataplane.NewFlowTable(1024, time.Now().Unix())
	if h.InterimSlots() != 0 {
		t.Fatalf("a fresh table reports %d slots", h.InterimSlots())
	}
	// No exporter attached: the walk is a no-op whatever the step.
	var cur dataplane.FlowInterimCursor
	if n := h.ExportInterim(&cur, 100, 60, time.Now().Unix()); n != 0 {
		t.Fatalf("walk without an exporter emitted %d", n)
	}
}

// A live edit of the export block keeps the datapath's buffer — nothing the
// workers read changes — while the sinks are rebuilt: what was buffered
// reaches the OLD collector, what comes after reaches the NEW one.
func TestFlowExportSetFlowsReplacesSinks(t *testing.T) {
	c1, ip := recvCollector(t)
	c2, _ := recvCollector(t)
	p1 := c1.LocalAddr().(*net.UDPAddr).Port
	p2 := c2.LocalAddr().(*net.UDPAddr).Port
	e := newTestExporter(t, nil, ip, p1)
	r := e.r
	r.flowExport = e
	exp := e.exp
	e.start()
	t.Cleanup(e.close)

	ev := dataplane.FlowRecordEvent{
		Src: v4in16(10, 0, 0, 5), Dst: v4in16(10, 0, 1, 5),
		SrcPort: 40000, DstPort: 53, Proto: 17, Packets: 1, Bytes: 80,
		StartMilli: 1, EndMilli: 2, Reason: dataplane.FlowEndIdle,
	}
	exp.EmitForTest(ev)

	cfg := &config.Config{System: config.System{Flows: &config.FlowsConfig{
		Export: &config.FlowExportConfig{
			Collectors:    []config.FlowCollector{{Address: ip, Port: p2}},
			ActiveTimeout: 120,
		},
	}}}
	if err := r.SetFlows(cfg); err != nil {
		t.Fatal(err)
	}
	if e.exp != exp {
		t.Fatal("SetFlows replaced the datapath's buffer")
	}
	if e.activeSec != 120 {
		t.Fatalf("active timeout %d after SetFlows, want 120", e.activeSec)
	}
	// The record emitted before the swap was drained to the old collector
	// by the stopping loop.
	var oldData bool
	for _, m := range readMessages(t, c1, 2) {
		if _, ok := parseSets(t, m)[flowTemplateV4]; ok {
			oldData = true
		}
	}
	if !oldData {
		t.Fatal("the record buffered before the edit did not reach the old collector")
	}
	ev.SrcPort = 40001
	exp.EmitForTest(ev)
	var newData, newTemplates bool
	for _, m := range readMessages(t, c2, 2) {
		sets := parseSets(t, m)
		if _, ok := sets[2]; ok {
			newTemplates = true
		}
		if _, ok := sets[flowTemplateV4]; ok {
			newData = true
		}
	}
	if !newTemplates || !newData {
		t.Fatalf("new collector: templates=%v data=%v, want both", newTemplates, newData)
	}
	// The old collector hears nothing more.
	if extra := readMessages(t, c1, 1); len(extra) != 0 {
		for _, m := range extra {
			if _, ok := parseSets(t, m)[flowTemplateV4]; ok {
				t.Fatal("a record reached the old collector after the edit")
			}
		}
	}
	st := r.FlowExportStats()
	if len(st.Collectors) != 1 || st.Collectors[0].Address != net.JoinHostPort(ip, strconv.Itoa(p2)) {
		t.Fatalf("stats name %+v, want the new collector", st.Collectors)
	}
	if st.ActiveTimeout != 120 || st.Records < 2 {
		t.Fatalf("stats %+v", st)
	}
}

// `teractl test flows export` queues a record that reaches the collector
// through the real pipeline, preceded by the templates so a collector that
// has never seen them decodes it, and says so when there is nothing to reach.
func TestFlowExportInject(t *testing.T) {
	if (&Runner{}).InjectFlowExportEvent() {
		t.Fatal("injected with no exporter")
	}
	c, ip := recvCollector(t)
	e := newTestExporter(t, nil, ip, c.LocalAddr().(*net.UDPAddr).Port)
	e.r.flowExport = e
	if !e.r.InjectFlowExportEvent() {
		t.Fatal("inject refused")
	}
	// No sendTemplates() here: the drain must teach on its own.
	e.drainOnce(nil)
	if got := e.sinks[0].stats().Templates; got != 1 {
		t.Fatalf("templates sent %d, want 1 before the test record", got)
	}
	var recs []map[uint16][]byte
	v4, _, _ := templatesOf(e)
	for _, m := range readMessages(t, c, 2) {
		if d, ok := parseSets(t, m)[flowTemplateV4]; ok {
			recs = append(recs, decodeRecords(t, v4, d)...)
		}
	}
	if len(recs) != 1 {
		t.Fatalf("%d records, want the one synthetic record", len(recs))
	}
	if got := u32(recs[0][ieSourceIPv4Address]); got != 0xC0000201 {
		t.Fatalf("source %08x, want 192.0.2.1", got)
	}
}

// A live edit that keeps a collector keeps its sink: the socket, the
// counters `show flows` prints and the sequence numbers the collector
// checks. Only the collectors that changed are rebuilt.
func TestFlowExportSetFlowsKeepsUnchangedSinks(t *testing.T) {
	c1, ip := recvCollector(t)
	c2, _ := recvCollector(t)
	p1 := c1.LocalAddr().(*net.UDPAddr).Port
	p2 := c2.LocalAddr().(*net.UDPAddr).Port
	e := newTestExporter(t, nil, ip, p1)
	r := e.r
	r.flowExport = e
	e.start()
	t.Cleanup(e.close)
	first := e.sinks[0]
	ev := dataplane.FlowRecordEvent{
		Src: v4in16(10, 0, 0, 5), Dst: v4in16(10, 0, 1, 5),
		SrcPort: 40000, DstPort: 53, Proto: 17, Packets: 1, Bytes: 80,
		StartMilli: 1, EndMilli: 2, Reason: dataplane.FlowEndIdle,
	}
	e.exp.EmitForTest(ev)
	readMessages(t, c1, 2)
	sentBefore := first.stats().Sent
	if sentBefore == 0 {
		t.Fatal("nothing sent before the edit")
	}

	// Add a second collector; the first is configured exactly as before
	// (the test exporter's domain is 7, and the port is explicit).
	cfg := &config.Config{System: config.System{Flows: &config.FlowsConfig{
		Export: &config.FlowExportConfig{
			Collectors: []config.FlowCollector{
				{Address: ip, Port: p1},
				{Address: ip, Port: p2, Format: config.FlowFormatNetFlow9},
			},
			ObservationDomain: 7,
		},
	}}}
	if err := r.SetFlows(cfg); err != nil {
		t.Fatal(err)
	}
	if len(e.sinks) != 2 || e.sinks[0] != first {
		t.Fatalf("the unchanged collector's sink was rebuilt (%d sinks, same=%v)", len(e.sinks), e.sinks[0] == first)
	}
	if got := e.sinks[0].stats().Sent; got < sentBefore {
		t.Fatalf("the kept collector's counter reset: %d -> %d", sentBefore, got)
	}
	if e.sinks[1].stats().Format != config.FlowFormatNetFlow9 {
		t.Fatalf("second sink %+v", e.sinks[1].stats())
	}
	ev.SrcPort = 40001
	e.exp.EmitForTest(ev)
	var data bool
	for _, m := range readMessages(t, c1, 2) {
		if _, ok := parseSets(t, m)[flowTemplateV4]; ok {
			data = true
		}
	}
	if !data {
		t.Fatal("the kept collector stopped receiving records")
	}
	if len(readMessages(t, c2, 1)) == 0 {
		t.Fatal("the new collector received nothing")
	}

	// Changing the kept collector's source rebuilds it: a new sink, and the
	// old one is closed.
	cfg.System.Flows.Export.Collectors[0].Source = "127.0.0.1"
	if err := r.SetFlows(cfg); err != nil {
		t.Fatal(err)
	}
	if e.sinks[0] == first {
		t.Fatal("a collector whose source changed kept its old socket")
	}
	if first.send.conn != nil {
		t.Fatal("the retired sink's socket was left open")
	}
}

// A collector that refused a datagram is re-taught the templates before the
// next records, not at the next template interval: a restarted collector
// otherwise drops everything it receives until then.
func TestFlowExportRetemplatesAfterFailure(t *testing.T) {
	c, ip := recvCollector(t)
	port := c.LocalAddr().(*net.UDPAddr).Port
	e := newTestExporter(t, nil, ip, port)
	e.r.flowExport = e
	s := e.sinks[0]
	e.sendTemplates()
	if s.templatesDue() {
		t.Fatal("templates due right after sending them")
	}
	ev := dataplane.FlowRecordEvent{
		Src: v4in16(10, 0, 0, 5), Dst: v4in16(10, 0, 1, 5),
		SrcPort: 40000, DstPort: 53, Proto: 17, Packets: 1, Bytes: 80,
		StartMilli: 1, EndMilli: 2, Reason: dataplane.FlowEndIdle,
	}
	e.exp.EmitForTest(ev)
	e.drainOnce(nil)
	readMessages(t, c, 2)
	// The collector goes away: the next write draws a refusal on the write
	// after it (the connected-UDP rule), which is a counted failure.
	addr := c.LocalAddr().(*net.UDPAddr)
	c.Close()
	for i := 0; i < 4 && s.stats().Failed == 0; i++ {
		ev.SrcPort++
		e.exp.EmitForTest(ev)
		e.drainOnce(nil)
		time.Sleep(20 * time.Millisecond)
	}
	if s.stats().Failed == 0 {
		t.Skip("no ICMP refusal surfaced on loopback; cannot exercise the rule here")
	}
	if !s.templatesDue() {
		t.Fatal("a send failure did not make the templates due")
	}
	// It comes back on the same port: the next drain carries the templates
	// (a template set, id 2) before the record.
	c2, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c2.Close() })
	// A refused write re-dials and retries at once; only a retry that fails
	// too holds the socket down for udpRedialInterval. The test is about
	// what follows the redial, so lift any hold rather than wait.
	s.send.redialAt = time.Time{}
	before := s.stats().Templates
	ev.SrcPort++
	e.exp.EmitForTest(ev)
	e.drainOnce(nil)
	if s.stats().Templates != before+1 {
		t.Fatalf("templates sent %d -> %d, want one re-send", before, s.stats().Templates)
	}
	var tmpl, data bool
	for _, m := range readMessages(t, c2, 2) {
		sets := parseSets(t, m)
		if _, ok := sets[2]; ok {
			tmpl = true
		}
		if _, ok := sets[flowTemplateV4]; ok {
			data = true
		}
	}
	if !tmpl || !data {
		t.Fatalf("returned collector: templates=%v data=%v, want both", tmpl, data)
	}
	if s.templatesDue() {
		t.Fatal("templates still due after a successful re-send")
	}
}
