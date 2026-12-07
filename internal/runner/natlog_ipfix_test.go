package runner

// The IPFIX sink: RFC 8158 NAT events on the wire, decoded back.

import (
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/ipfix"
)

// --- a collector, so what is asserted is what a real one would receive ------

type ipfixCollector struct {
	pc   net.PacketConn
	host string
	port int
}

func newIPFIXCollector(t *testing.T) *ipfixCollector {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no UDP loopback available: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	return &ipfixCollector{pc: pc, host: host, port: port}
}

type ipfixMsg struct {
	sequence uint32
	domain   uint32
	sets     map[uint16][][]byte // set ID -> records (template sets kept raw)
	rawSets  []uint16
}

// receive reads datagrams until the deadline and parses them using the
// templates the exporter sent, which is exactly what a collector has to do.
func (c *ipfixCollector) receive(t *testing.T, want int) []ipfixMsg {
	t.Helper()
	tmplLen := map[uint16]int{}
	var out []ipfixMsg
	buf := make([]byte, 65535)
	// Generous for the first datagram (the exporter may still be dialling),
	// short after that: everything a single Write produces is already queued,
	// so waiting the full deadline for a message that will never come just
	// makes the suite slow.
	deadline := 3 * time.Second
	for len(out) < want {
		c.pc.SetReadDeadline(time.Now().Add(deadline))
		n, _, err := c.pc.ReadFrom(buf)
		if err != nil {
			break
		}
		deadline = 150 * time.Millisecond
		b := buf[:n]
		if len(b) < 16 {
			t.Fatalf("runt message: %d octets", len(b))
		}
		if v := binary.BigEndian.Uint16(b); v != 10 {
			t.Fatalf("version = %d, want 10", v)
		}
		if l := int(binary.BigEndian.Uint16(b[2:])); l != len(b) {
			t.Fatalf("header length %d != datagram %d", l, len(b))
		}
		m := ipfixMsg{
			sequence: binary.BigEndian.Uint32(b[8:]),
			domain:   binary.BigEndian.Uint32(b[12:]),
			sets:     map[uint16][][]byte{},
		}
		off := 16
		for off < len(b) {
			id := binary.BigEndian.Uint16(b[off:])
			l := int(binary.BigEndian.Uint16(b[off+2:]))
			if l < 4 || off+l > len(b) {
				t.Fatalf("bad set length %d at %d", l, off)
			}
			body := b[off+4 : off+l]
			m.rawSets = append(m.rawSets, id)
			switch id {
			case 2: // template set: learn the record lengths
				p := 0
				for p+4 <= len(body) {
					tid := binary.BigEndian.Uint16(body[p:])
					cnt := int(binary.BigEndian.Uint16(body[p+2:]))
					p += 4
					reclen := 0
					for i := 0; i < cnt && p+4 <= len(body); i++ {
						eid := binary.BigEndian.Uint16(body[p:])
						reclen += int(binary.BigEndian.Uint16(body[p+2:]))
						p += 4
						if eid&0x8000 != 0 {
							p += 4
						}
					}
					tmplLen[tid] = reclen
				}
			default:
				rl, ok := tmplLen[id]
				if !ok {
					t.Fatalf("data set %d arrived before its template — a collector "+
						"could not decode it", id)
				}
				if rl == 0 || len(body)%rl != 0 {
					t.Fatalf("set %d body is %d octets, not a multiple of the %d-octet record",
						id, len(body), rl)
				}
				for p := 0; p+rl <= len(body); p += rl {
					m.sets[id] = append(m.sets[id], body[p:p+rl])
				}
			}
			off += l
		}
		out = append(out, m)
	}
	return out
}

func testIPFIXSink(t *testing.T, c *ipfixCollector, events ...string) *ipfixSink {
	t.Helper()
	s := newIPFIXSink(config.NATCollector{
		Address: c.host, Port: c.port, Format: "ipfix", Events: events,
	}, 7, sinkEpoch)
	t.Cleanup(func() { s.Close() })
	return s
}

// TestIPFIXTemplatesPrecedeData is the property that decides whether the FIRST
// records after a restart are usable or thrown away: a collector cannot decode
// a data set whose template it has not seen.
func TestIPFIXTemplatesPrecedeData(t *testing.T) {
	c := newIPFIXCollector(t)
	s := testIPFIXSink(t, c)

	s.Write([]dataplane.NATLogEvent{{
		Kind: dataplane.NATLogBlockAlloc, InAddr: 0x64400A0A, ExtAddr: 0xC6336450,
		PortLo: 1024, PortHi: 1151, NowSec: 30,
	}})

	msgs := c.receive(t, 2)
	if len(msgs) == 0 {
		t.Fatal("nothing arrived")
	}
	// receive() fails the test itself if a data set precedes its template.
	total := 0
	for _, m := range msgs {
		total += len(m.sets[TemplateIDPortBlock])
	}
	if total != 1 {
		t.Fatalf("got %d port-block records, want 1", total)
	}
}

// TestIPFIXBlockRecordFields decodes the record an abuse desk resolves against.
func TestIPFIXBlockRecordFields(t *testing.T) {
	c := newIPFIXCollector(t)
	s := testIPFIXSink(t, c)

	s.Write([]dataplane.NATLogEvent{{
		Kind: dataplane.NATLogBlockAlloc, InAddr: 0x64400A0A, VRF: 42,
		ExtAddr: 0xC6336450, PortLo: 1024, PortHi: 1151, NowSec: 30,
	}})

	var rec []byte
	for _, m := range c.receive(t, 2) {
		if r := m.sets[TemplateIDPortBlock]; len(r) > 0 {
			rec = r[0]
			if m.domain != 7 {
				t.Errorf("observation domain = %d, want 7", m.domain)
			}
		}
	}
	if rec == nil {
		t.Fatal("no port-block record arrived")
	}
	wantMs := uint64(sinkEpoch.Add(30 * time.Second).UnixMilli())
	if ms := binary.BigEndian.Uint64(rec[0:]); ms != wantMs {
		t.Errorf("observationTimeMilliseconds = %d, want %d", ms, wantMs)
	}
	if rec[8] != natEventPortBlockAlloc {
		t.Errorf("natEvent = %d, want %d (RFC 8158 port block allocation)",
			rec[8], natEventPortBlockAlloc)
	}
	if v := binary.BigEndian.Uint32(rec[9:]); v != 0x64400A0A {
		t.Errorf("sourceIPv4Address = %08x, want the subscriber 64400a0a", v)
	}
	if v := binary.BigEndian.Uint32(rec[13:]); v != 0xC6336450 {
		t.Errorf("postNATSourceIPv4Address = %08x, want the public address c6336450", v)
	}
	if v := binary.BigEndian.Uint16(rec[17:]); v != 1024 {
		t.Errorf("portRangeStart = %d, want 1024", v)
	}
	if v := binary.BigEndian.Uint16(rec[19:]); v != 1151 {
		t.Errorf("portRangeEnd = %d, want 1151", v)
	}
	if v := binary.BigEndian.Uint32(rec[21:]); v != 42 {
		t.Errorf("ingressVRFID = %d, want 42", v)
	}
}

// TestIPFIXFreeUsesDeallocEvent: allocation and release share a template and
// are told apart by natEvent, which is how RFC 8158 models them.
func TestIPFIXFreeUsesDeallocEvent(t *testing.T) {
	c := newIPFIXCollector(t)
	s := testIPFIXSink(t, c)

	s.Write([]dataplane.NATLogEvent{
		{Kind: dataplane.NATLogBlockAlloc, InAddr: 1, ExtAddr: 2, PortLo: 1024, PortHi: 1151},
		{Kind: dataplane.NATLogBlockFree, InAddr: 1, ExtAddr: 2, PortLo: 1024, PortHi: 1151},
	})

	var events []uint8
	for _, m := range c.receive(t, 2) {
		for _, r := range m.sets[TemplateIDPortBlock] {
			events = append(events, r[8])
		}
	}
	if len(events) != 2 {
		t.Fatalf("got %d records, want 2", len(events))
	}
	if events[0] != natEventPortBlockAlloc || events[1] != natEventPortBlockDealloc {
		t.Fatalf("natEvents = %v, want [%d %d]", events,
			natEventPortBlockAlloc, natEventPortBlockDealloc)
	}
}

// TestIPFIXBatchesManyRecordsPerDatagram is the reason IPFIX is the default
// format: a hundred block records cost one datagram, where syslog costs a
// hundred.
func TestIPFIXBatchesManyRecordsPerDatagram(t *testing.T) {
	c := newIPFIXCollector(t)
	s := testIPFIXSink(t, c)

	const n = 40
	evs := make([]dataplane.NATLogEvent, n)
	for i := range evs {
		evs[i] = dataplane.NATLogEvent{
			Kind: dataplane.NATLogBlockAlloc, InAddr: uint32(0x64400001 + i),
			ExtAddr: 0xC6336450, PortLo: 1024, PortHi: 1151,
		}
	}
	s.Write(evs)

	msgs := c.receive(t, 4)
	records, datagrams := 0, 0
	for _, m := range msgs {
		if got := len(m.sets[TemplateIDPortBlock]); got > 0 {
			records += got
			datagrams++
		}
	}
	if records != n {
		t.Fatalf("got %d records, want %d", records, n)
	}
	if datagrams >= n {
		t.Fatalf("%d records took %d datagrams; batching is not working", n, datagrams)
	}
	t.Logf("%d records in %d datagram(s)", records, datagrams)
}

// TestIPFIXSequenceAdvancesAcrossDatagrams: a collector uses the sequence to
// detect loss, so it must count data records and never restart.
func TestIPFIXSequenceAdvancesAcrossDatagrams(t *testing.T) {
	c := newIPFIXCollector(t)
	s := testIPFIXSink(t, c)

	for i := 0; i < 3; i++ {
		s.Write([]dataplane.NATLogEvent{{
			Kind: dataplane.NATLogBlockAlloc, InAddr: uint32(i), ExtAddr: 2,
			PortLo: 1024, PortHi: 1151,
		}})
	}
	msgs := c.receive(t, 6)

	seen := 0
	for _, m := range msgs {
		n := len(m.sets[TemplateIDPortBlock])
		if n == 0 {
			continue // a template-only message
		}
		if m.sequence != uint32(seen) {
			t.Fatalf("message carrying records %d.. reported sequence %d, want %d",
				seen, m.sequence, seen)
		}
		seen += n
	}
	if seen != 3 {
		t.Fatalf("saw %d records, want 3", seen)
	}
}

// TestIPFIXQuotaRecordCarriesTheLimit: a refusal record that does not say what
// the limit was tells an operator something broke without saying what to change.
func TestIPFIXQuotaRecordCarriesTheLimit(t *testing.T) {
	c := newIPFIXCollector(t)
	s := testIPFIXSink(t, c, config.LogEventQuota)

	s.Write([]dataplane.NATLogEvent{{
		Kind: dataplane.NATLogQuota, InAddr: 0x64400A0A, Limit: 512,
	}})

	var rec []byte
	for _, m := range c.receive(t, 2) {
		if r := m.sets[TemplateIDQuota]; len(r) > 0 {
			rec = r[0]
		}
	}
	if rec == nil {
		t.Fatal("no quota record arrived")
	}
	if rec[8] != natEventQuotaExceeded {
		t.Errorf("natEvent = %d, want %d", rec[8], natEventQuotaExceeded)
	}
	if v := binary.BigEndian.Uint32(rec[9:]); v != quotaMaxEntriesPerUser {
		t.Errorf("natQuotaExceededEvent = %d, want %d", v, quotaMaxEntriesPerUser)
	}
	if v := binary.BigEndian.Uint32(rec[13:]); v != 512 {
		t.Errorf("maxEntriesPerUser = %d, want the configured 512", v)
	}
	if v := binary.BigEndian.Uint32(rec[17:]); v != 0x64400A0A {
		t.Errorf("sourceIPv4Address = %08x, want the subscriber", v)
	}
}

// TestIPFIXEventSelection: a collector receives only what it asked for.
func TestIPFIXEventSelection(t *testing.T) {
	c := newIPFIXCollector(t)
	s := testIPFIXSink(t, c, config.LogEventQuota) // no port-blocks

	s.Write([]dataplane.NATLogEvent{
		{Kind: dataplane.NATLogBlockAlloc, InAddr: 1, ExtAddr: 2, PortLo: 1024, PortHi: 1151},
		{Kind: dataplane.NATLogQuota, InAddr: 3, Limit: 512},
	})
	blocks, quotas := 0, 0
	for _, m := range c.receive(t, 3) {
		blocks += len(m.sets[TemplateIDPortBlock])
		quotas += len(m.sets[TemplateIDQuota])
	}
	if blocks != 0 {
		t.Errorf("a quota-only collector received %d block records", blocks)
	}
	if quotas != 1 {
		t.Errorf("got %d quota records, want 1", quotas)
	}
}

// TestIPFIXTemplateRefresh: templates must be re-sent on an interval, or a
// collector that restarts can never decode again.
func TestIPFIXTemplateRefresh(t *testing.T) {
	c := newIPFIXCollector(t)
	s := newIPFIXSink(config.NATCollector{
		Address: c.host, Port: c.port, Format: "ipfix", TemplateInterval: 1,
	}, 7, sinkEpoch)
	defer s.Close()

	ev := []dataplane.NATLogEvent{{
		Kind: dataplane.NATLogBlockAlloc, InAddr: 1, ExtAddr: 2, PortLo: 1024, PortHi: 1151,
	}}
	s.Write(ev)
	// Immediately again: inside the interval, so no second template set.
	s.Write(ev)
	// Past the interval: templates again.
	s.templatesAt = time.Now().Add(-2 * time.Second)
	s.Write(ev)

	templateSets := 0
	for _, m := range c.receive(t, 6) {
		for _, id := range m.rawSets {
			if id == 2 {
				templateSets++
			}
		}
	}
	if templateSets < 2 {
		t.Fatalf("templates were sent %d times across three writes spanning the "+
			"refresh interval, want at least 2", templateSets)
	}
}

// TestIPFIXCloseFlushesPending: records batched but not yet sent must go out
// when the collector is torn down, not be dropped.
func TestIPFIXCloseFlushesPending(t *testing.T) {
	c := newIPFIXCollector(t)
	s := newIPFIXSink(config.NATCollector{
		Address: c.host, Port: c.port, Format: "ipfix",
	}, 7, sinkEpoch)

	// Encode straight into the encoder without the Write-level flush, to leave
	// a record pending the way a partially filled message would be.
	s.enc.AddTemplate(tmplPortBlock)
	s.enc.AddRecord(tmplPortBlock, func(w ipfix.RecordWriter) {
		w.Millis(sinkEpoch)
		w.U8(natEventPortBlockAlloc)
		w.U32(0xAABBCCDD)
		w.U32(2)
		w.U16(1024)
		w.U16(1151)
		w.U32(0)
	})
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	found := false
	for _, m := range c.receive(t, 2) {
		for _, r := range m.sets[TemplateIDPortBlock] {
			if binary.BigEndian.Uint32(r[9:]) == 0xAABBCCDD {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("a record batched at close time never reached the collector")
	}
}

// TestIPFIXEncodingAllocatesNothing: IPFIX is the DEFAULT format, and the
// syslog sink has had a zero-allocation guarantee since it shipped. The record
// writer used to be a closure capturing the event, so every record escaped to
// the heap — on the path the majority of deployments will use.
func TestIPFIXEncodingAllocatesNothing(t *testing.T) {
	c := newIPFIXCollector(t)
	s := testIPFIXSink(t, c)
	s.templatesAt = time.Now() // don't re-send templates inside the measurement

	ev := dataplane.NATLogEvent{
		Kind: dataplane.NATLogBlockAlloc, InAddr: 0x64400A0A, ExtAddr: 0xC6336450,
		PortLo: 1024, PortHi: 1151,
	}
	now := time.Now()
	n := testing.AllocsPerRun(200, func() {
		tmpl, fill, ok := s.record(ev, now)
		if !ok {
			t.Fatal("record refused")
		}
		if !s.enc.AddRecord(tmpl, fill) {
			s.enc.Flush(now)
			s.enc.AddRecord(tmpl, fill)
		}
	})
	s.enc.Flush(now)
	if n != 0 {
		t.Fatalf("encoding a record allocated %v times, want 0", n)
	}
}

// TestIPFIXTemplatesKeepFlowingWhenIdle: drainOnce returns early when there is
// nothing to send, so an exporter with no events stopped re-sending templates
// entirely — and a collector that restarts during a quiet period could then
// never decode again.
func TestIPFIXTemplatesKeepFlowingWhenIdle(t *testing.T) {
	c := newIPFIXCollector(t)
	s := newIPFIXSink(config.NATCollector{
		Address: c.host, Port: c.port, Format: "ipfix", TemplateInterval: 1,
	}, 7, sinkEpoch)
	defer s.Close()

	s.Tick() // first tick sends them
	s.templatesAt = time.Now().Add(-2 * time.Second)
	s.Tick() // past the interval: again, with no events at all

	sets := 0
	for _, m := range c.receive(t, 4) {
		for _, id := range m.rawSets {
			if id == 2 {
				sets++
			}
		}
	}
	if sets < 2 {
		t.Fatalf("an idle exporter sent templates %d times across two intervals, want 2", sets)
	}
}
