package ipfix

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

var tt = time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)

// blockTemplate mirrors the shape the NAT exporter uses, so the encoder is
// tested against a realistic layout rather than a toy one.
var blockTemplate = Template{
	ID: 256,
	Fields: []Field{
		{ID: 323, Length: 8}, // observationTimeMilliseconds
		{ID: 230, Length: 1}, // natEvent
		{ID: 8, Length: 4},   // sourceIPv4Address
		{ID: 225, Length: 4}, // postNATSourceIPv4Address
		{ID: 361, Length: 2}, // portRangeStart
		{ID: 362, Length: 2}, // portRangeEnd
		{ID: 234, Length: 4}, // ingressVRFID
	},
}

func addBlock(e *Encoder, ev uint8, src, post uint32, lo, hi uint16, vrf uint32) bool {
	return e.AddRecord(blockTemplate, func(w RecordWriter) {
		w.Millis(tt)
		w.U8(ev)
		w.U32(src)
		w.U32(post)
		w.U16(lo)
		w.U16(hi)
		w.U32(vrf)
	})
}

// --- a minimal decoder, so round-trip is proved rather than assumed ---------

type decoded struct {
	version  uint16
	length   uint16
	export   uint32
	sequence uint32
	domain   uint32
	sets     []decodedSet
}

type decodedSet struct {
	id      uint16
	payload []byte
}

func decode(t *testing.T, b []byte) decoded {
	t.Helper()
	if len(b) < MessageHeaderLen {
		t.Fatalf("message is %d octets, shorter than the %d-octet header", len(b), MessageHeaderLen)
	}
	d := decoded{
		version:  binary.BigEndian.Uint16(b[0:]),
		length:   binary.BigEndian.Uint16(b[2:]),
		export:   binary.BigEndian.Uint32(b[4:]),
		sequence: binary.BigEndian.Uint32(b[8:]),
		domain:   binary.BigEndian.Uint32(b[12:]),
	}
	if int(d.length) != len(b) {
		t.Fatalf("header length %d does not match the %d octets present", d.length, len(b))
	}
	off := MessageHeaderLen
	for off < len(b) {
		if off+SetHeaderLen > len(b) {
			t.Fatalf("set header at %d runs past the message", off)
		}
		id := binary.BigEndian.Uint16(b[off:])
		l := int(binary.BigEndian.Uint16(b[off+2:]))
		if l < SetHeaderLen || off+l > len(b) {
			t.Fatalf("set at %d claims length %d, which does not fit", off, l)
		}
		d.sets = append(d.sets, decodedSet{id: id, payload: b[off+SetHeaderLen : off+l]})
		off += l
	}
	return d
}

// TestMessageHeader pins every header field.
func TestMessageHeader(t *testing.T) {
	e := NewEncoder(7, 0)
	e.AddTemplate(blockTemplate)
	msg := e.Flush(tt)
	d := decode(t, msg)

	if d.version != Version {
		t.Errorf("version = %d, want %d", d.version, Version)
	}
	if d.domain != 7 {
		t.Errorf("observation domain = %d, want 7", d.domain)
	}
	if d.export != uint32(tt.Unix()) {
		t.Errorf("export time = %d, want %d", d.export, tt.Unix())
	}
	if d.sequence != 0 {
		t.Errorf("first message sequence = %d, want 0", d.sequence)
	}
}

// TestSequenceCountsDataRecordsNotMessages is the field most often got wrong,
// and getting it wrong makes a collector report loss that did not happen. RFC
// 7011 §3.1: the count of data records sent BEFORE this message.
func TestSequenceCountsDataRecordsNotMessages(t *testing.T) {
	e := NewEncoder(1, 0)

	// A template-only message carries no data records, so it must not advance
	// the sequence.
	e.AddTemplate(blockTemplate)
	if d := decode(t, e.Flush(tt)); d.sequence != 0 {
		t.Fatalf("template message sequence = %d, want 0", d.sequence)
	}

	// Three records: this message still reports 0 (none sent before it).
	for i := 0; i < 3; i++ {
		addBlock(e, 16, 0x64400001, 0xC6336450, 1024, 1151, 0)
	}
	if d := decode(t, e.Flush(tt)); d.sequence != 0 {
		t.Fatalf("first data message sequence = %d, want 0", d.sequence)
	}

	// Two more: now three were sent before this message.
	for i := 0; i < 2; i++ {
		addBlock(e, 17, 0x64400001, 0xC6336450, 1024, 1151, 0)
	}
	if d := decode(t, e.Flush(tt)); d.sequence != 3 {
		t.Fatalf("second data message sequence = %d, want 3", d.sequence)
	}

	// And a template-only message in the middle must not disturb it.
	e.AddTemplate(blockTemplate)
	if d := decode(t, e.Flush(tt)); d.sequence != 5 {
		t.Fatalf("template message after 5 records reported %d, want 5", d.sequence)
	}
}

// TestTemplateSetEncoding decodes the template back field by field.
func TestTemplateSetEncoding(t *testing.T) {
	e := NewEncoder(1, 0)
	e.AddTemplate(blockTemplate)
	d := decode(t, e.Flush(tt))

	if len(d.sets) != 1 || d.sets[0].id != SetIDTemplate {
		t.Fatalf("expected one template set, got %+v", d.sets)
	}
	p := d.sets[0].payload
	if id := binary.BigEndian.Uint16(p[0:]); id != blockTemplate.ID {
		t.Errorf("template ID = %d, want %d", id, blockTemplate.ID)
	}
	n := binary.BigEndian.Uint16(p[2:])
	if int(n) != len(blockTemplate.Fields) {
		t.Fatalf("field count = %d, want %d", n, len(blockTemplate.Fields))
	}
	for i := 0; i < int(n); i++ {
		off := 4 + i*4
		gotID := binary.BigEndian.Uint16(p[off:])
		gotLen := binary.BigEndian.Uint16(p[off+2:])
		want := blockTemplate.Fields[i]
		if gotID != want.ID || gotLen != want.Length {
			t.Errorf("field %d = (%d,%d), want (%d,%d)", i, gotID, gotLen, want.ID, want.Length)
		}
	}
}

// TestDataRecordRoundTrip decodes a record's values back out.
func TestDataRecordRoundTrip(t *testing.T) {
	e := NewEncoder(1, 0)
	addBlock(e, 16, 0x64400A0A, 0xC6336450, 1024, 1151, 42)
	d := decode(t, e.Flush(tt))

	if len(d.sets) != 1 || d.sets[0].id != blockTemplate.ID {
		t.Fatalf("expected one data set with ID %d, got %+v", blockTemplate.ID, d.sets)
	}
	p := d.sets[0].payload
	if len(p) != blockTemplate.RecordLen() {
		t.Fatalf("record is %d octets, template says %d", len(p), blockTemplate.RecordLen())
	}
	if ms := binary.BigEndian.Uint64(p[0:]); ms != uint64(tt.UnixMilli()) {
		t.Errorf("timestamp = %d, want %d", ms, tt.UnixMilli())
	}
	if p[8] != 16 {
		t.Errorf("natEvent = %d, want 16", p[8])
	}
	if v := binary.BigEndian.Uint32(p[9:]); v != 0x64400A0A {
		t.Errorf("sourceIPv4Address = %08x, want 64400a0a", v)
	}
	if v := binary.BigEndian.Uint32(p[13:]); v != 0xC6336450 {
		t.Errorf("postNATSourceIPv4Address = %08x, want c6336450", v)
	}
	if v := binary.BigEndian.Uint16(p[17:]); v != 1024 {
		t.Errorf("portRangeStart = %d, want 1024", v)
	}
	if v := binary.BigEndian.Uint16(p[19:]); v != 1151 {
		t.Errorf("portRangeEnd = %d, want 1151", v)
	}
	if v := binary.BigEndian.Uint32(p[21:]); v != 42 {
		t.Errorf("ingressVRFID = %d, want 42", v)
	}
}

// TestRecordsOfOneTemplateSharePlaceInOneSet — this is where IPFIX's compactness
// comes from, and it is the reason block logging is cheap on the wire.
func TestRecordsOfOneTemplateSharePlaceInOneSet(t *testing.T) {
	e := NewEncoder(1, 0)
	const n = 10
	for i := 0; i < n; i++ {
		addBlock(e, 16, uint32(0x64400001+i), 0xC6336450, 1024, 1151, 0)
	}
	d := decode(t, e.Flush(tt))
	if len(d.sets) != 1 {
		t.Fatalf("%d records produced %d sets, want 1", n, len(d.sets))
	}
	if got, want := len(d.sets[0].payload), n*blockTemplate.RecordLen(); got != want {
		t.Fatalf("set payload is %d octets, want %d", got, want)
	}
	// The whole message is one header, one set header, and n records: 10
	// records in 4+16+10*25 = 270 octets, against ~200 octets EACH in syslog.
	if len(d.sets) == 1 {
		t.Logf("%d records in %d octets (%.1f per record)", n, d.length,
			float64(d.length)/float64(n))
	}
}

// TestMessageNeverExceedsPathMTU: IPFIX over UDP does no fragmentation of its
// own, so a message over the MTU is a message that does not arrive.
func TestMessageNeverExceedsPathMTU(t *testing.T) {
	const mtu = 200
	e := NewEncoder(1, mtu)
	sent := 0
	msgs := 0
	for i := 0; i < 100; i++ {
		if !addBlock(e, 16, uint32(i), 0xC6336450, 1024, 1151, 0) {
			msg := e.Flush(tt)
			if len(msg) > mtu {
				t.Fatalf("message is %d octets, over the %d-octet path MTU", len(msg), mtu)
			}
			msgs++
			if !addBlock(e, 16, uint32(i), 0xC6336450, 1024, 1151, 0) {
				t.Fatal("a record did not fit in an empty message")
			}
		}
		sent++
	}
	if msg := e.Flush(tt); len(msg) > mtu {
		t.Fatalf("final message is %d octets, over the %d-octet path MTU", len(msg), mtu)
	}
	if msgs == 0 {
		t.Fatal("expected the encoder to fill and roll over at least once")
	}
	t.Logf("%d records across %d messages at a %d-octet MTU", sent, msgs+1, mtu)
}

// TestTemplateAndDataInOneMessage: a collector that receives both together can
// decode immediately, which is what makes the first records after a restart
// usable instead of dropped.
func TestTemplateAndDataInOneMessage(t *testing.T) {
	e := NewEncoder(1, 0)
	if !e.AddTemplate(blockTemplate) {
		t.Fatal("template did not fit an empty message")
	}
	if !addBlock(e, 16, 0x64400001, 0xC6336450, 1024, 1151, 0) {
		t.Fatal("record did not fit after the template")
	}
	d := decode(t, e.Flush(tt))
	if len(d.sets) != 2 {
		t.Fatalf("want a template set and a data set, got %d sets", len(d.sets))
	}
	if d.sets[0].id != SetIDTemplate {
		t.Errorf("first set is %d, want the template set %d", d.sets[0].id, SetIDTemplate)
	}
	if d.sets[1].id != blockTemplate.ID {
		t.Errorf("second set is %d, want data set %d", d.sets[1].id, blockTemplate.ID)
	}
}

// TestFlushedMessageSurvivesTheNextEncode: the returned slice must stay intact
// while the caller sends it, or a collector receives a half-overwritten message.
func TestFlushedMessageSurvivesTheNextEncode(t *testing.T) {
	e := NewEncoder(1, 0)
	addBlock(e, 16, 0xAAAAAAAA, 0xBBBBBBBB, 1024, 1151, 0)
	first := e.Flush(tt)
	snapshot := append([]byte(nil), first...)

	// Encode a whole second message before looking at the first again.
	addBlock(e, 17, 0xCCCCCCCC, 0xDDDDDDDD, 2048, 2175, 0)
	_ = e.Flush(tt)

	for i := range snapshot {
		if first[i] != snapshot[i] {
			t.Fatalf("the flushed message was overwritten at octet %d before it could be sent", i)
		}
	}
}

// TestEmptyFlushSendsNothing: an idle exporter must not emit empty messages.
func TestEmptyFlushSendsNothing(t *testing.T) {
	e := NewEncoder(1, 0)
	if msg := e.Flush(tt); msg != nil {
		t.Fatalf("an idle encoder produced a %d-octet message", len(msg))
	}
	addBlock(e, 16, 1, 2, 3, 4, 0)
	if msg := e.Flush(tt); msg == nil {
		t.Fatal("a message with a record flushed as nil")
	}
	if msg := e.Flush(tt); msg != nil {
		t.Fatalf("a second flush produced a %d-octet message", len(msg))
	}
}

// TestMismatchedRecordIsRefused: a record whose fill writes the wrong number of
// octets would shift every record after it in the set, so it is rejected rather
// than corrupting the message.
func TestMismatchedRecordIsRefused(t *testing.T) {
	e := NewEncoder(1, 0)
	ok := e.AddRecord(blockTemplate, func(w RecordWriter) {
		w.Millis(tt)
		w.U8(16) // and then stops, four fields short
	})
	if ok {
		t.Fatal("a short record was accepted")
	}
	if e.Pending() {
		t.Fatal("the rejected record left bytes in the message")
	}
}

// TestEnterpriseFieldSetsTheBit: a vendor element is signalled by the top bit
// of the element ID plus a trailing enterprise number.
func TestEnterpriseFieldSetsTheBit(t *testing.T) {
	tpl := Template{ID: 300, Fields: []Field{{ID: 1, Length: 4, Enterprise: 12345}}}
	e := NewEncoder(1, 0)
	e.AddTemplate(tpl)
	d := decode(t, e.Flush(tt))
	p := d.sets[0].payload
	if id := binary.BigEndian.Uint16(p[4:]); id&0x8000 == 0 {
		t.Fatalf("enterprise field ID %04x does not set the enterprise bit", id)
	}
	if id := binary.BigEndian.Uint16(p[4:]) &^ 0x8000; id != 1 {
		t.Errorf("element ID = %d, want 1", id)
	}
	if n := binary.BigEndian.Uint32(p[8:]); n != 12345 {
		t.Errorf("enterprise number = %d, want 12345", n)
	}
}

func BenchmarkEncodeBlockRecords(b *testing.B) {
	e := NewEncoder(1, 0)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !addBlock(e, 16, uint32(i), 0xC6336450, 1024, 1151, 0) {
			e.Flush(tt)
			addBlock(e, 16, uint32(i), 0xC6336450, 1024, 1151, 0)
		}
	}
	e.Flush(tt)
}

// TestNoEmptySetsEverShip: a set with no records is wasted octets at best and a
// parser edge case at worst. After any sequence of accepted and rejected
// records, every set in every message must carry at least one.
func TestNoEmptySetsEverShip(t *testing.T) {
	e := NewEncoder(1, 0)
	// Interleave good records with ones that will be refused.
	for i := 0; i < 5; i++ {
		addBlock(e, 16, uint32(i), 0xC6336450, 1024, 1151, 0)
		e.AddRecord(blockTemplate, func(w RecordWriter) { w.U8(1) }) // short: refused
	}
	msg := e.Flush(tt)
	if msg == nil {
		t.Fatal("nothing flushed")
	}
	d := decode(t, msg)
	for i, s := range d.sets {
		if len(s.payload) == 0 {
			t.Fatalf("set %d (id %d) is empty", i, s.id)
		}
	}

	// And a message made only of refused records must not be sent at all.
	e2 := NewEncoder(1, 0)
	for i := 0; i < 3; i++ {
		e2.AddRecord(blockTemplate, func(w RecordWriter) { w.U8(1) })
	}
	if m := e2.Flush(tt); m != nil {
		t.Fatalf("refused records produced a %d-octet message", len(m))
	}
}

// TestFitsRejectsAnOversizeTemplate: a template larger than the path MTU can
// never be sent, and that is an exporter misconfiguration rather than a
// collector problem — the caller needs to tell them apart so it does not charge
// the collector's failure counter for its own bug.
func TestFitsRejectsAnOversizeTemplate(t *testing.T) {
	// 16 header + 4 set + 25 record = 45 octets, so 40 is too small and 64 is not.
	if NewEncoder(1, 40).Fits(blockTemplate) {
		t.Fatal("a 45-octet message reported as fitting a 40-octet MTU")
	}
	if !NewEncoder(1, 64).Fits(blockTemplate) {
		t.Fatal("a 45-octet message reported as not fitting a 64-octet MTU")
	}
	if !NewEncoder(1, 0).Fits(blockTemplate) {
		t.Fatal("a 25-octet record does not fit the default MTU")
	}
}

// TestFlushedMessageSurvivesAFullFurtherMessage extends the lifetime check by
// the step that actually matters: encode a WHOLE further message, not just
// flush twice, since the buffers alternate.
func TestFlushedMessageSurvivesAFullFurtherMessage(t *testing.T) {
	e := NewEncoder(1, 0)
	addBlock(e, 16, 0xAAAAAAAA, 0xBBBBBBBB, 1024, 1151, 0)
	first := e.Flush(tt)
	snapshot := append([]byte(nil), first...)

	addBlock(e, 17, 0xCCCCCCCC, 0xDDDDDDDD, 2048, 2175, 0)
	addBlock(e, 17, 0xEEEEEEEE, 0xFFFFFFFF, 4096, 4223, 0)
	_ = e.Flush(tt)

	for i := range snapshot {
		if first[i] != snapshot[i] {
			t.Fatalf("the flushed message was overwritten at octet %d by the "+
				"following message", i)
		}
	}
}

// TestResetKeepsTheSequence: a collector uses the sequence to detect loss.
// Rewinding it on a local rebuild makes real loss indistinguishable from
// bookkeeping.
func TestResetKeepsTheSequence(t *testing.T) {
	e := NewEncoder(1, 0)
	for i := 0; i < 5; i++ {
		addBlock(e, 16, uint32(i), 2, 1024, 1151, 0)
	}
	e.Flush(tt)
	before := e.Sequence()
	if before != 5 {
		t.Fatalf("sequence = %d after 5 records, want 5", before)
	}
	e.Reset()
	if got := e.Sequence(); got != before {
		t.Fatalf("Reset rewound the sequence to %d from %d", got, before)
	}
}

// Variable-length information elements (RFC 7011 §7), added for
// application-aware flow export: a record's application name is a string, and
// a fixed field would either truncate real names or waste a template's worth
// of padding on every record.
func TestVarLenRecordEncoding(t *testing.T) {
	tmpl := Template{
		ID: 300,
		Fields: []Field{
			{ID: 4, Length: 1},       // protocolIdentifier
			{ID: 96, Length: VarLen}, // applicationName
			{ID: 2, Length: 8},       // packetDeltaCount
		},
		MaxVarOctets: 64,
	}
	e := NewEncoder(7, DefaultPathMTU)
	if !e.AddTemplate(tmpl) {
		t.Fatal("template rejected")
	}
	if !e.AddRecord(tmpl, func(w RecordWriter) {
		w.U8(6)
		w.String("GitHub")
		w.U64(42)
	}) {
		t.Fatal("record rejected")
	}
	msg := e.Flush(time.Unix(1000, 0))
	if msg == nil {
		t.Fatal("no message")
	}
	data, ok := setPayload(decode(t, msg), 300)
	if !ok {
		t.Fatal("no data set for template 300")
	}
	// proto(1) + len(1) + "GitHub"(6) + count(8)
	if len(data) != 16 {
		t.Fatalf("record is %d octets, want 16: % x", len(data), data)
	}
	if data[0] != 6 {
		t.Fatalf("protocol = %d", data[0])
	}
	if data[1] != 6 || string(data[2:8]) != "GitHub" {
		t.Fatalf("application name mis-encoded: % x", data[1:8])
	}
	if binary.BigEndian.Uint64(data[8:]) != 42 {
		t.Fatal("packet count wrong")
	}
}

// A value of 255 octets or more takes the three-octet length form.
func TestVarLenLongValue(t *testing.T) {
	tmpl := Template{ID: 301, Fields: []Field{{ID: 96, Length: VarLen}}, MaxVarOctets: 400}
	e := NewEncoder(7, DefaultPathMTU)
	e.AddTemplate(tmpl)
	long := strings.Repeat("a", 300)
	if !e.AddRecord(tmpl, func(w RecordWriter) { w.String(long) }) {
		t.Fatal("record rejected")
	}
	data, _ := setPayload(decode(t, e.Flush(time.Unix(1000, 0))), 301)
	if data[0] != 255 {
		t.Fatalf("long value did not use the 3-octet form: %d", data[0])
	}
	if n := binary.BigEndian.Uint16(data[1:3]); int(n) != len(long) {
		t.Fatalf("encoded length %d, want %d", n, len(long))
	}
	if string(data[3:3+len(long)]) != long {
		t.Fatal("value corrupted")
	}
}

// An oversized value is truncated rather than allowed to overrun the room the
// encoder reserved — one bad application name must not corrupt the set.
func TestVarLenOversizedIsTruncated(t *testing.T) {
	tmpl := Template{ID: 302, Fields: []Field{{ID: 96, Length: VarLen}}, MaxVarOctets: maxVarValue + 16}
	e := NewEncoder(7, 4096)
	e.AddTemplate(tmpl)
	if !e.AddRecord(tmpl, func(w RecordWriter) { w.String(strings.Repeat("z", 5000)) }) {
		t.Fatal("record rejected")
	}
	data, _ := setPayload(decode(t, e.Flush(time.Unix(1000, 0))), 302)
	n := int(binary.BigEndian.Uint16(data[1:3]))
	if n != maxVarValue {
		t.Fatalf("truncated to %d, want %d", n, maxVarValue)
	}
}

// A value longer than the template's MaxVarOctets is truncated to that
// reservation, not rejected: the template promised the room, and losing the
// whole record over a long application name is worse than clipping the name.
func TestVarLenValueOverTemplateCapIsTruncated(t *testing.T) {
	tmpl := Template{ID: 304, Fields: []Field{{ID: 96, Length: VarLen}}, MaxVarOctets: 32}
	e := NewEncoder(7, DefaultPathMTU)
	e.AddTemplate(tmpl)
	if !e.AddRecord(tmpl, func(w RecordWriter) { w.String(strings.Repeat("q", 100)) }) {
		t.Fatal("AddRecord refused a value longer than MaxVarOctets")
	}
	data, _ := setPayload(decode(t, e.Flush(time.Unix(1000, 0))), 304)
	if n := int(data[0]); n != 32 {
		t.Fatalf("encoded length %d, want 32 (the template's MaxVarOctets)", n)
	}
	if got := string(data[1:33]); got != strings.Repeat("q", 32) {
		t.Fatalf("value not truncated to MaxVarOctets: %q", got)
	}
}

// A fill that skips a declared variable field must unwind the whole record,
// leaving no partial set behind — the fixed-field discipline, extended.
func TestVarLenMissingFieldUnwinds(t *testing.T) {
	tmpl := Template{ID: 303, Fields: []Field{{ID: 4, Length: 1}, {ID: 96, Length: VarLen}}, MaxVarOctets: 32}
	e := NewEncoder(7, DefaultPathMTU)
	e.AddTemplate(tmpl)
	if e.AddRecord(tmpl, func(w RecordWriter) { w.U8(6) }) { // forgot the string
		t.Fatal("a record missing its variable field was accepted")
	}
	// The template set is still there and parseable; no half record follows it.
	msg := e.Flush(time.Unix(1000, 0))
	if msg == nil {
		return // nothing pending is also acceptable
	}
	if _, bad := setPayload(decode(t, msg), 303); bad {
		t.Fatal("a data set was emitted for the unwound record")
	}
}

// setPayload returns a decoded message's payload for one set id.
func setPayload(d decoded, id uint16) ([]byte, bool) {
	for _, s := range d.sets {
		if s.id == id {
			return s.payload, true
		}
	}
	return nil, false
}

// TestOptionsTemplateSetEncoding pins the options-template record layout
// (RFC 7011 §3.4.2.2): its own set ID, and a scope field count between the
// field count and the fields. Data records of it are ordinary data records.
func TestOptionsTemplateSetEncoding(t *testing.T) {
	opt := Template{
		ID: 300,
		Fields: []Field{
			{ID: 10, Length: 4},  // ingressInterface (scope)
			{ID: 82, Length: 16}, // interfaceName
		},
		ScopeFields: 1,
	}
	e := NewEncoder(1, 0)
	if !e.AddTemplate(opt) {
		t.Fatal("options template refused")
	}
	if !e.AddRecord(opt, func(w RecordWriter) {
		w.U32(7)
		w.FixedString("eth0", 16)
	}) {
		t.Fatal("options record refused")
	}
	d := decode(t, e.Flush(tt))
	if len(d.sets) != 2 {
		t.Fatalf("expected an options-template set and a data set, got %+v", d.sets)
	}
	if d.sets[0].id != SetIDOptionsTemplate {
		t.Fatalf("set ID = %d, want %d", d.sets[0].id, SetIDOptionsTemplate)
	}
	p := d.sets[0].payload
	if got := binary.BigEndian.Uint16(p[0:]); got != 300 {
		t.Errorf("template ID = %d", got)
	}
	if got := binary.BigEndian.Uint16(p[2:]); got != 2 {
		t.Errorf("field count = %d, want 2", got)
	}
	if got := binary.BigEndian.Uint16(p[4:]); got != 1 {
		t.Errorf("scope field count = %d, want 1", got)
	}
	if got := binary.BigEndian.Uint16(p[6:]); got != 10 {
		t.Errorf("first (scope) field = %d, want 10", got)
	}
	if len(p) != 6+2*4 {
		t.Errorf("options template is %d octets, want %d", len(p), 6+2*4)
	}
	if d.sets[1].id != 300 || len(d.sets[1].payload) != 20 {
		t.Errorf("data set = id %d, %d octets; want 300, 20", d.sets[1].id, len(d.sets[1].payload))
	}
	if d.sequence != 0 {
		t.Errorf("sequence before any data = %d", d.sequence)
	}
}
