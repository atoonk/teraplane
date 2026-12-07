package netflow9

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

var (
	boot = time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)
	tt   = boot.Add(90 * time.Second)
)

// flowTemplate is a cut-down copy of the flow record: an address pair, a
// counter and a fixed-width name — enough that padding matters (13 octets).
var flowTemplate = Template{
	ID: 324,
	Fields: []Field{
		{ID: 8, Length: 4},  // sourceIPv4Address
		{ID: 12, Length: 4}, // destinationIPv4Address
		{ID: 2, Length: 4},  // packetDeltaCount
		{ID: 96, Length: 1}, // applicationName, one octet here
	},
}

var ifNamesTemplate = Template{
	ID: 326,
	Fields: []Field{
		{ID: ScopeInterface, Length: 4},
		{ID: 82, Length: 8}, // interfaceName
	},
	ScopeFields: 1,
}

func addFlow(e *Encoder, src, dst, pkts uint32, app string) bool {
	return e.AddRecord(flowTemplate, func(w RecordWriter) {
		w.U32(src)
		w.U32(dst)
		w.U32(pkts)
		w.FixedString(app, 1)
	})
}

// --- an independent decoder ------------------------------------------------

type packet struct {
	version, count uint16
	uptime, secs   uint32
	seq, source    uint32
	sets           []flowSet
}

type flowSet struct {
	id      uint16
	payload []byte
}

func decode(t *testing.T, b []byte) packet {
	t.Helper()
	if len(b) < HeaderLen {
		t.Fatalf("packet is %d octets", len(b))
	}
	p := packet{
		version: binary.BigEndian.Uint16(b[0:]),
		count:   binary.BigEndian.Uint16(b[2:]),
		uptime:  binary.BigEndian.Uint32(b[4:]),
		secs:    binary.BigEndian.Uint32(b[8:]),
		seq:     binary.BigEndian.Uint32(b[12:]),
		source:  binary.BigEndian.Uint32(b[16:]),
	}
	if p.version != Version {
		t.Fatalf("version %d", p.version)
	}
	for off := HeaderLen; off < len(b); {
		if off+FlowSetHeaderLen > len(b) {
			t.Fatalf("truncated FlowSet header at %d", off)
		}
		id := binary.BigEndian.Uint16(b[off:])
		n := int(binary.BigEndian.Uint16(b[off+2:]))
		if n < FlowSetHeaderLen || off+n > len(b) {
			t.Fatalf("FlowSet %d at %d has length %d in a %d-octet packet", id, off, n, len(b))
		}
		if n%4 != 0 {
			t.Fatalf("FlowSet %d is %d octets, not padded to 32 bits", id, n)
		}
		p.sets = append(p.sets, flowSet{id, b[off+FlowSetHeaderLen : off+n]})
		off += n
	}
	return p
}

// dataRecords splits a data FlowSet into records of the template's length,
// ignoring the trailing padding as a collector does.
func dataRecords(t *testing.T, s flowSet, tmpl Template) [][]byte {
	t.Helper()
	if s.id != tmpl.ID {
		t.Fatalf("FlowSet %d, want %d", s.id, tmpl.ID)
	}
	n := tmpl.RecordLen()
	var out [][]byte
	for len(s.payload) >= n {
		out = append(out, s.payload[:n])
		s.payload = s.payload[n:]
	}
	if len(s.payload) >= 4 {
		t.Fatalf("%d octets left over: more than padding", len(s.payload))
	}
	return out
}

func TestHeaderAndSequence(t *testing.T) {
	e := NewEncoder(7, 0, boot)
	if !e.AddTemplate(flowTemplate) || !addFlow(e, 1, 2, 3, "a") || !addFlow(e, 4, 5, 6, "b") {
		t.Fatal("refused with an empty packet")
	}
	p := decode(t, e.Flush(tt))
	if p.count != 3 {
		t.Fatalf("count %d, want template + 2 records", p.count)
	}
	if p.uptime != 90_000 || p.secs != uint32(tt.Unix()) || p.source != 7 {
		t.Fatalf("header %+v", p)
	}
	if p.seq != 0 {
		t.Fatalf("first packet has sequence %d", p.seq)
	}
	if len(p.sets) != 2 || p.sets[0].id != FlowSetTemplate {
		t.Fatalf("sets %+v", p.sets)
	}
	// The template definition: ID, field count, then type/length pairs.
	want := []byte{1, 68, 0, 4, 0, 8, 0, 4, 0, 12, 0, 4, 0, 2, 0, 4, 0, 96, 0, 1}
	if !bytes.Equal(p.sets[0].payload, want) {
		t.Fatalf("template payload %v", p.sets[0].payload)
	}
	recs := dataRecords(t, p.sets[1], flowTemplate)
	if len(recs) != 2 || recs[1][12] != 'b' || binary.BigEndian.Uint32(recs[1][8:]) != 6 {
		t.Fatalf("records %v", recs)
	}

	// The sequence counts packets, not records.
	addFlow(e, 1, 2, 3, "c")
	if p2 := decode(t, e.Flush(tt.Add(time.Second))); p2.seq != 1 || p2.count != 1 || p2.uptime != 91_000 {
		t.Fatalf("second packet %+v", p2)
	}
	if e.Flush(tt) != nil {
		t.Fatal("an empty encoder flushed a packet")
	}
}

func TestOptionsTemplate(t *testing.T) {
	e := NewEncoder(1, 0, boot)
	e.AddTemplate(ifNamesTemplate)
	e.AddRecord(ifNamesTemplate, func(w RecordWriter) {
		w.U32(3)
		w.FixedString("eth0.100x", 8) // truncated to fit
	})
	p := decode(t, e.Flush(tt))
	if len(p.sets) != 2 || p.sets[0].id != FlowSetOptionsTemplate {
		t.Fatalf("sets %+v", p.sets)
	}
	// ID 326, scope length 4 (one field), option length 4, then the fields,
	// then two octets of padding to the 32-bit boundary.
	want := []byte{1, 70, 0, 4, 0, 4, 0, 2, 0, 4, 0, 82, 0, 8, 0, 0}
	if !bytes.Equal(p.sets[0].payload, want) {
		t.Fatalf("options template payload %v", p.sets[0].payload)
	}
	recs := dataRecords(t, p.sets[1], ifNamesTemplate)
	if len(recs) != 1 || string(recs[0][4:]) != "eth0.100" {
		t.Fatalf("records %q", recs)
	}
}

// A packet fills to the MTU and refuses the next record rather than
// exceeding it; after a Flush the record is taken, and the packets together
// carry every record in order.
func TestMTUSplit(t *testing.T) {
	const mtu = 200
	e := NewEncoder(1, mtu, boot)
	e.AddTemplate(flowTemplate)
	var packets [][]byte
	for i := uint32(0); i < 100; i++ {
		if !addFlow(e, i, i, i, "x") {
			msg := e.Flush(tt)
			if len(msg) > mtu {
				t.Fatalf("packet is %d octets over an MTU of %d", len(msg), mtu)
			}
			packets = append(packets, append([]byte(nil), msg...))
			if !addFlow(e, i, i, i, "x") {
				t.Fatalf("record %d refused by an empty packet", i)
			}
		}
	}
	packets = append(packets, e.Flush(tt))
	if len(packets) < 8 {
		t.Fatalf("%d packets for 100 13-octet records at MTU %d", len(packets), mtu)
	}
	var next uint32
	for i, b := range packets {
		p := decode(t, b)
		if p.seq != uint32(i) {
			t.Fatalf("packet %d has sequence %d", i, p.seq)
		}
		for _, s := range p.sets {
			if s.id != flowTemplate.ID {
				continue
			}
			for _, r := range dataRecords(t, s, flowTemplate) {
				if got := binary.BigEndian.Uint32(r); got != next {
					t.Fatalf("record %d, want %d", got, next)
				}
				next++
			}
		}
	}
	if next != 100 {
		t.Fatalf("%d records decoded", next)
	}
	if !e.Fits(flowTemplate) || e.Fits(Template{ID: 300, Fields: []Field{{ID: 1, Length: 500}}}) {
		t.Fatal("Fits is wrong about the MTU")
	}
}

// A record whose writer disagrees with the template is unwound completely: no
// FlowSet header, no packet header, no count.
func TestMismatchedRecordIsUnwound(t *testing.T) {
	e := NewEncoder(1, 0, boot)
	if e.AddRecord(flowTemplate, func(w RecordWriter) { w.U32(1) }) {
		t.Fatal("a short record was accepted")
	}
	if e.Pending() || e.Flush(tt) != nil {
		t.Fatal("something was left behind")
	}
	e.AddTemplate(flowTemplate)
	addFlow(e, 1, 1, 1, "a")
	if e.AddRecord(flowTemplate, func(w RecordWriter) { w.U64(1); w.U64(1) }) {
		t.Fatal("a long record was accepted")
	}
	p := decode(t, e.Flush(tt))
	if p.count != 2 || len(dataRecords(t, p.sets[1], flowTemplate)) != 1 {
		t.Fatalf("after the rejection: %+v", p)
	}
}

// Records of the same template pack into one FlowSet; a different template
// opens a new one; the packet stays 32-bit aligned throughout.
func TestFlowSetPacking(t *testing.T) {
	e := NewEncoder(1, 0, boot)
	addFlow(e, 1, 1, 1, "a")
	addFlow(e, 2, 2, 2, "b")
	e.AddRecord(ifNamesTemplate, func(w RecordWriter) { w.U32(1); w.FixedString("eth0", 8) })
	addFlow(e, 3, 3, 3, "c")
	p := decode(t, e.Flush(tt))
	ids := []uint16{}
	for _, s := range p.sets {
		ids = append(ids, s.id)
	}
	if len(ids) != 3 || ids[0] != 324 || ids[1] != 326 || ids[2] != 324 {
		t.Fatalf("FlowSets %v", ids)
	}
	if n := len(dataRecords(t, p.sets[0], flowTemplate)); n != 2 {
		t.Fatalf("first FlowSet holds %d records", n)
	}
}

func TestEncodingAllocatesNothing(t *testing.T) {
	e := NewEncoder(1, 0, boot)
	e.AddTemplate(flowTemplate)
	addFlow(e, 1, 1, 1, "a")
	e.Flush(tt)
	allocs := testing.AllocsPerRun(100, func() {
		for i := uint32(0); i < 20; i++ {
			addFlow(e, i, i, i, "a")
		}
		e.Flush(tt)
	})
	if allocs != 0 {
		t.Fatalf("%v allocations per packet", allocs)
	}
}
