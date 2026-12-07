// Package netflow9 encodes NetFlow version 9 (RFC 3954) export packets.
//
// It is the sibling of internal/ipfix with the same surface — Template,
// Field, RecordWriter, Encoder, Flush — so an exporter that already speaks
// IPFIX gains v9 by choosing an encoder, not by growing a second record
// writer. The differences that matter on the wire, all handled here:
//
//   - The header is 20 octets, not 16: version 9, a record COUNT (templates
//     and data records in this packet), sysUptime in milliseconds, the UNIX
//     export time, a sequence number and a source ID.
//   - The sequence number counts PACKETS sent from this source ID, not
//     records as IPFIX does (RFC 3954 §5.1). A collector using it to detect
//     loss expects +1 per packet.
//   - FlowSet 0 carries templates, FlowSet 1 options templates, and data
//     FlowSets use the template ID (256 and up). FlowSets are padded to a
//     32-bit boundary, which the FlowSet length includes.
//   - An options template declares its scope as a LENGTH in octets and scope
//     fields drawn from a fixed list (system, interface, line card, cache,
//     template), not as an information element.
//   - There are no variable-length fields. A name is a fixed, NUL-padded
//     string (RecordWriter.FixedString).
//
// Field types are the 16-bit values of the IPFIX/IANA registry: the classic
// v9 types are the first 127 of it, and every current collector (nfdump,
// pmacct, goflow2, ElastiFlow) resolves the rest through the same table, so
// one template list serves both formats.
package netflow9

import (
	"encoding/binary"
	"time"
)

// Version is the value in the packet header.
const Version = 9

// HeaderLen is the fixed packet header: version, count, sysUptime, unixSecs,
// sequence, sourceID.
const HeaderLen = 20

// FlowSetHeaderLen is the FlowSet ID and length.
const FlowSetHeaderLen = 4

// Reserved FlowSet IDs (RFC 3954 §5.2, §6.1).
const (
	FlowSetTemplate        = 0
	FlowSetOptionsTemplate = 1
	// MinDataFlowSetID is the lowest ID a data FlowSet — and therefore a
	// template — may use.
	MinDataFlowSetID = 256
)

// Scope field types for options templates (RFC 3954 §6.1).
const (
	ScopeSystem    = 1
	ScopeInterface = 2
	ScopeLineCard  = 3
	ScopeCache     = 4
	ScopeTemplate  = 5
)

// DefaultPort is the port collectors conventionally listen on for NetFlow;
// v9 has no IANA assignment of its own.
const DefaultPort = 2055

// DefaultPathMTU is the packet-size ceiling when the caller does not set one;
// the same 1400 the IPFIX encoder uses, for the same reason.
const DefaultPathMTU = 1400

// Field is one field of a template: an IANA information-element type and its
// octet length. In an options template the first ScopeFields fields are
// scope fields and ID is a Scope* value.
type Field struct {
	ID     uint16
	Length uint16
}

// Template is a record layout the collector is taught before any data using
// it. ScopeFields, when non-zero, makes it an options template.
type Template struct {
	ID          uint16
	Fields      []Field
	ScopeFields int
}

// RecordLen is the octet length of one record using this template.
func (t Template) RecordLen() int {
	n := 0
	for _, f := range t.Fields {
		n += int(f.Length)
	}
	return n
}

// encodedLen is how many octets the template's definition occupies inside a
// template FlowSet.
func (t Template) encodedLen() int {
	n := 4 // template ID + field count, or template ID + scope length
	if t.ScopeFields > 0 {
		n += 2 // option length
	}
	return n + 4*len(t.Fields)
}

// Encoder builds packets for one source ID. Not safe for concurrent use: an
// exporter owns one per collector and drives it from one goroutine.
type Encoder struct {
	sourceID uint32
	pathMTU  int
	boot     time.Time

	// seq counts packets sent, which is what the header carries.
	seq uint32

	buf   []byte
	spare []byte
	// setStart is the offset of the open FlowSet's header, or -1; setID its ID.
	setStart int
	setID    uint16
	// count is the header's record count for the packet under construction:
	// templates plus data records.
	count uint16
}

// NewEncoder returns an encoder for a source ID. pathMTU <= 0 uses
// DefaultPathMTU. boot is the moment sysUptime counts from — the exporter's
// start — so the header's uptime is consistent across packets.
func NewEncoder(sourceID uint32, pathMTU int, boot time.Time) *Encoder {
	if pathMTU <= 0 {
		pathMTU = DefaultPathMTU
	}
	if pathMTU < HeaderLen+FlowSetHeaderLen+4 {
		pathMTU = HeaderLen + FlowSetHeaderLen + 4
	}
	return &Encoder{
		sourceID: sourceID,
		pathMTU:  pathMTU,
		boot:     boot,
		buf:      make([]byte, 0, pathMTU),
		spare:    make([]byte, 0, pathMTU),
		setStart: -1,
	}
}

// Sequence reports how many packets have been emitted, for observability.
func (e *Encoder) Sequence() uint32 { return e.seq }

// Pending reports whether a packet is under construction.
func (e *Encoder) Pending() bool { return len(e.buf) > HeaderLen }

// Fits reports whether one record of this template can ever fit a packet at
// this encoder's path MTU: false is a misconfiguration, not a full packet.
func (e *Encoder) Fits(t Template) bool {
	return HeaderLen+FlowSetHeaderLen+pad4(t.RecordLen()) <= e.pathMTU
}

func pad4(n int) int { return (n + 3) &^ 3 }

func (e *Encoder) begin() {
	if len(e.buf) != 0 {
		return
	}
	e.buf = append(e.buf, make([]byte, HeaderLen)...)
	e.count = 0
}

// room is how many octets a new item of n octets needs, given whether it can
// join the open FlowSet, INCLUDING the padding that closing the FlowSet may
// add.
func (e *Encoder) room(setID uint16, n int) bool {
	need := n + 3 // worst-case closing pad
	if e.setStart < 0 || e.setID != setID {
		need += FlowSetHeaderLen
	}
	return e.pathMTU-len(e.buf) >= need
}

func (e *Encoder) openSet(id uint16) {
	e.begin()
	if e.setStart >= 0 {
		if e.setID == id {
			return
		}
		e.closeSet()
	}
	e.setStart = len(e.buf)
	e.setID = id
	e.buf = append(e.buf, 0, 0, 0, 0)
	binary.BigEndian.PutUint16(e.buf[e.setStart:], id)
}

// closeSet pads the open FlowSet to a 32-bit boundary and writes its length.
func (e *Encoder) closeSet() {
	if e.setStart < 0 {
		return
	}
	for (len(e.buf)-e.setStart)%4 != 0 {
		e.buf = append(e.buf, 0)
	}
	binary.BigEndian.PutUint16(e.buf[e.setStart+2:], uint16(len(e.buf)-e.setStart))
	e.setStart = -1
}

// AddTemplate appends a template definition. Returns false when the packet is
// full, in which case the caller should Flush and retry.
func (e *Encoder) AddTemplate(t Template) bool {
	setID := uint16(FlowSetTemplate)
	if t.ScopeFields > 0 {
		setID = FlowSetOptionsTemplate
	}
	e.begin()
	if !e.room(setID, t.encodedLen()) {
		return false
	}
	e.openSet(setID)
	e.buf = binary.BigEndian.AppendUint16(e.buf, t.ID)
	if t.ScopeFields > 0 {
		// Scope and option lengths are in OCTETS of template definition,
		// four per field.
		e.buf = binary.BigEndian.AppendUint16(e.buf, uint16(4*t.ScopeFields))
		e.buf = binary.BigEndian.AppendUint16(e.buf, uint16(4*(len(t.Fields)-t.ScopeFields)))
	} else {
		e.buf = binary.BigEndian.AppendUint16(e.buf, uint16(len(t.Fields)))
	}
	for _, f := range t.Fields {
		e.buf = binary.BigEndian.AppendUint16(e.buf, f.ID)
		e.buf = binary.BigEndian.AppendUint16(e.buf, f.Length)
	}
	e.count++
	return true
}

// RecordWriter appends one record's fields; handed to the caller by
// AddRecord. It carries only the encoder pointer so it does not escape.
type RecordWriter struct{ e *Encoder }

func (w RecordWriter) U8(v uint8)   { w.e.buf = append(w.e.buf, v) }
func (w RecordWriter) U16(v uint16) { w.e.buf = binary.BigEndian.AppendUint16(w.e.buf, v) }
func (w RecordWriter) U32(v uint32) { w.e.buf = binary.BigEndian.AppendUint32(w.e.buf, v) }
func (w RecordWriter) U64(v uint64) { w.e.buf = binary.BigEndian.AppendUint64(w.e.buf, v) }

// Bytes16 writes a fixed 16-octet value (an IPv6 address).
func (w RecordWriter) Bytes16(v [16]byte) { w.e.buf = append(w.e.buf, v[:]...) }

// FixedString writes s into a fixed-length string field of n octets:
// truncated to fit, NUL-padded otherwise.
func (w RecordWriter) FixedString(s string, n int) {
	if len(s) > n {
		s = s[:n]
	}
	w.e.buf = append(w.e.buf, s...)
	for i := len(s); i < n; i++ {
		w.e.buf = append(w.e.buf, 0)
	}
}

// AddRecord appends one record for a template, calling fill to write its
// fields. Returns false when the packet has no room (Flush and retry), or
// when fill wrote a different length than the template declares, in which
// case the record is unwound and nothing is left behind.
func (e *Encoder) AddRecord(t Template, fill func(RecordWriter)) bool {
	need := t.RecordLen()
	e.begin()
	if !e.room(t.ID, need) {
		return false
	}
	wasLen, wasStart, wasID := len(e.buf), e.setStart, e.setID
	e.openSet(t.ID)
	start := len(e.buf)
	fill(RecordWriter{e})
	if len(e.buf)-start != need {
		e.buf = e.buf[:wasLen]
		e.setStart, e.setID = wasStart, wasID
		if len(e.buf) <= HeaderLen {
			e.buf = e.buf[:0]
			e.setStart = -1
		}
		return false
	}
	e.count++
	return true
}

// Flush finalises the packet under construction and returns it, or nil when
// there is nothing to send. As with the IPFIX encoder the returned slice
// stays intact until the next Flush.
func (e *Encoder) Flush(now time.Time) []byte {
	if len(e.buf) <= HeaderLen {
		e.buf = e.buf[:0]
		e.setStart = -1
		return nil
	}
	e.closeSet()
	up := now.Sub(e.boot).Milliseconds()
	if up < 0 {
		up = 0
	}
	binary.BigEndian.PutUint16(e.buf[0:], Version)
	binary.BigEndian.PutUint16(e.buf[2:], e.count)
	binary.BigEndian.PutUint32(e.buf[4:], uint32(up))
	binary.BigEndian.PutUint32(e.buf[8:], uint32(now.Unix()))
	binary.BigEndian.PutUint32(e.buf[12:], e.seq)
	binary.BigEndian.PutUint32(e.buf[16:], e.sourceID)
	e.seq++

	out := e.buf
	e.buf, e.spare = e.spare, e.buf[:0]
	if cap(e.buf) < e.pathMTU {
		e.buf = make([]byte, 0, e.pathMTU)
	}
	e.buf = e.buf[:0]
	e.count = 0
	return out
}

// Reset drops the packet under construction. The sequence number is kept: it
// is how a collector detects loss.
func (e *Encoder) Reset() {
	e.buf = e.buf[:0]
	e.setStart = -1
	e.count = 0
}
