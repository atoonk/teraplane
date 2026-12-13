// Package ipfix encodes IPFIX (RFC 7011) messages.
//
// It is deliberately generic — message framing, template management, sequence
// numbering — with no NAT in it. The CGNAT attribution exporter is its first
// user; flow export (docs/IDEAS.md) is the obvious second, and that is why the
// NAT-specific information elements and templates live in the caller rather
// than here.
//
// What an exporter owes a collector, and what this implements:
//
//   - Templates are not delivered reliably over UDP, so they must be re-sent
//     periodically or a collector that started after the exporter can decode
//     nothing (RFC 7011 §10.3.6). The caller drives that from a timer; this
//     package supplies the encoding.
//   - The sequence number counts DATA RECORDS, not messages, and is the count
//     of records sent BEFORE this message (RFC 7011 §3.1). Getting it wrong
//     makes a collector report phantom loss. A counter shared
//     across worker threads would let records arrive out of order; ours is owned
//     by the single sending goroutine.
//   - Messages must fit the path MTU, because IPFIX over UDP does no
//     fragmentation of its own.
package ipfix

import (
	"encoding/binary"
	"time"
)

// Version is the IPFIX protocol version in the message header. IPFIX is
// "NetFlow v10" in some tooling, and this is where that 10 comes from.
const Version = 10

// MessageHeaderLen is the fixed message header: version, length, export time,
// sequence number, observation domain.
const MessageHeaderLen = 16

// SetHeaderLen is the fixed set header: set ID and length.
const SetHeaderLen = 4

// Reserved set IDs (RFC 7011 §3.3.2).
const (
	SetIDTemplate        = 2
	SetIDOptionsTemplate = 3
	// MinDataSetID is the lowest ID a data set — and therefore a template —
	// may use. 0-255 are reserved.
	MinDataSetID = 256
)

// DefaultPort is the IANA-assigned IPFIX port (RFC 7011 §10.3.1).
const DefaultPort = 4739

// DefaultPathMTU is the message-size ceiling when the caller does not set one.
// RFC 7011 §10.3.3 gives 512 as the floor an exporter may assume; 1400 keeps a
// message inside a normal Ethernet MTU with room for tunnel headers, which is
// what actually decides whether it arrives.
const DefaultPathMTU = 1400

// Fits reports whether one record of this template can ever fit a message at
// this encoder's path MTU. A false here is an exporter misconfiguration — a
// template larger than the MTU — and is worth distinguishing from an ordinary
// "this message is full", which a Flush fixes.
func (e *Encoder) Fits(t Template) bool {
	return MessageHeaderLen+SetHeaderLen+t.RecordLen() <= e.pathMTU
}

// Field is one information element in a template.
type Field struct {
	// ID is the IANA information-element identifier. IDs above 32767 require an
	// enterprise number and set the enterprise bit on the wire.
	ID uint16
	// Length is the field's octet count. VarLen (65535) declares a
	// variable-length element, encoded per RFC 7011 §7.
	Length uint16
	// Enterprise is the private enterprise number for a vendor-specific
	// element; zero means an IANA-registered one.
	Enterprise uint32
}

// VarLen marks a variable-length information element (RFC 7011 §7). On the
// wire each such field carries its own length prefix: one octet for values
// under 255, or 255 followed by a two-octet length.
const VarLen uint16 = 65535

// Template is a record layout the collector is taught before any data using it.
type Template struct {
	ID     uint16
	Fields []Field
	// MaxVarOctets is the worst-case total payload of this template's
	// variable-length fields, so room can be checked BEFORE a record is
	// written. A template with no variable-length field ignores it.
	MaxVarOctets int
	// ScopeFields, when non-zero, makes this an OPTIONS template (RFC 7011
	// §3.4.2.2): the first ScopeFields fields are the scope — what the record
	// describes — and the rest are its properties. Records of an options
	// template are written exactly like data records.
	ScopeFields int
}

// RecordLen is the octet length of one data record using this template. For a
// template with variable-length fields it is the FIXED part plus the
// worst-case variable payload and its length prefixes — the bound the encoder
// reserves, not the size any particular record will be.
func (t Template) RecordLen() int {
	n := 0
	for _, f := range t.Fields {
		if f.Length == VarLen {
			n += 3 // worst-case length prefix (255 + uint16)
			continue
		}
		n += int(f.Length)
	}
	return n + t.MaxVarOctets
}

// fixedLen is the octet count of the non-variable fields, and varFields how
// many variable ones there are.
func (t Template) fixedLen() (fixed, varFields int) {
	for _, f := range t.Fields {
		if f.Length == VarLen {
			varFields++
			continue
		}
		fixed += int(f.Length)
	}
	return fixed, varFields
}

// encodedLen is how many octets this template's definition occupies inside a
// template set.
func (t Template) encodedLen() int {
	n := 4 // template ID + field count
	if t.ScopeFields > 0 {
		n += 2 // scope field count
	}
	for _, f := range t.Fields {
		n += 4
		if f.Enterprise != 0 {
			n += 4
		}
	}
	return n
}

// Encoder builds messages for one observation domain.
//
// It is not safe for concurrent use: an exporter owns one per collector and
// drives it from a single goroutine, which is also what keeps the sequence
// numbering correct.
type Encoder struct {
	domain  uint32
	pathMTU int

	// seq is the running count of data records sent, which is exactly what the
	// header must carry (the count BEFORE the current message).
	seq uint32

	// buf holds the message under construction; spare is the previous one,
	// still owned by the caller until it encodes again. Alternating the two is
	// what lets Flush return a slice the caller can hold across a send without
	// a copy.
	buf   []byte
	spare []byte
	// setStart is the offset of the open set's header, or -1 when no set is
	// open. setID is that set's ID.
	setStart int
	setID    uint16
	// records counts the data records in the message under construction.
	records uint32
	// varsWritten counts the variable-length fields the current record has
	// written, so AddRecord can verify the template was satisfied without a
	// heap-allocated counter.
	varsWritten int
	// varBudget is the variable-length payload the open record may still write:
	// the template's MaxVarOctets minus the values already written. Bytes bounds
	// each value to it, so a value larger than the template declared is truncated
	// rather than making AddRecord reject the whole record.
	varBudget int
}

// NewEncoder returns an encoder for an observation domain. pathMTU <= 0 uses
// DefaultPathMTU.
func NewEncoder(domain uint32, pathMTU int) *Encoder {
	if pathMTU <= 0 {
		pathMTU = DefaultPathMTU
	}
	if pathMTU < MessageHeaderLen+SetHeaderLen+1 {
		pathMTU = MessageHeaderLen + SetHeaderLen + 1
	}
	return &Encoder{
		domain:   domain,
		pathMTU:  pathMTU,
		buf:      make([]byte, 0, pathMTU),
		spare:    make([]byte, 0, pathMTU),
		setStart: -1,
	}
}

// Sequence reports how many data records have been emitted, for observability.
func (e *Encoder) Sequence() uint32 { return e.seq }

// Pending reports whether a message is under construction.
func (e *Encoder) Pending() bool { return len(e.buf) > MessageHeaderLen }

// begin starts a message if none is open.
func (e *Encoder) begin() {
	if len(e.buf) != 0 {
		return
	}
	e.buf = append(e.buf, make([]byte, MessageHeaderLen)...)
	e.records = 0
}

// Remaining reports how many octets are still available in the message under
// construction, accounting for an open set's header.
func (e *Encoder) Remaining() int {
	n := e.pathMTU - len(e.buf)
	if e.setStart < 0 {
		n -= SetHeaderLen
	}
	if n < 0 {
		return 0
	}
	return n
}

// openSet starts (or continues) a set with the given ID, closing any set with
// a different one. Records of the same template pack into one set, which is
// most of why IPFIX is compact.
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

// closeSet writes the open set's length.
func (e *Encoder) closeSet() {
	if e.setStart < 0 {
		return
	}
	binary.BigEndian.PutUint16(e.buf[e.setStart+2:], uint16(len(e.buf)-e.setStart))
	e.setStart = -1
}

// AddTemplate appends a template definition. Returns false when the message is
// full, in which case the caller should Flush and retry.
func (e *Encoder) AddTemplate(t Template) bool {
	need := t.encodedLen()
	setID := uint16(SetIDTemplate)
	if t.ScopeFields > 0 {
		setID = SetIDOptionsTemplate
	}
	e.begin()
	if e.setStart < 0 || e.setID != setID {
		if e.pathMTU-len(e.buf) < SetHeaderLen+need {
			return false
		}
	} else if e.pathMTU-len(e.buf) < need {
		return false
	}
	e.openSet(setID)
	e.buf = binary.BigEndian.AppendUint16(e.buf, t.ID)
	e.buf = binary.BigEndian.AppendUint16(e.buf, uint16(len(t.Fields)))
	if t.ScopeFields > 0 {
		e.buf = binary.BigEndian.AppendUint16(e.buf, uint16(t.ScopeFields))
	}
	for _, f := range t.Fields {
		id := f.ID
		if f.Enterprise != 0 {
			id |= 0x8000 // the enterprise bit
		}
		e.buf = binary.BigEndian.AppendUint16(e.buf, id)
		e.buf = binary.BigEndian.AppendUint16(e.buf, f.Length)
		if f.Enterprise != 0 {
			e.buf = binary.BigEndian.AppendUint32(e.buf, f.Enterprise)
		}
	}
	return true
}

// RecordWriter appends one data record's fields. It is handed to the caller by
// AddRecord so field encoding stays type-safe without this package knowing what
// the fields mean.
// RecordWriter carries only the encoder pointer. The count of
// variable-length fields written lives on the Encoder rather than behind a
// pointer in here: taking the address of a local for it made RecordWriter
// escape and cost one allocation per record, which
// TestIPFIXEncodingAllocatesNothing exists to catch.
type RecordWriter struct{ e *Encoder }

func (w RecordWriter) U8(v uint8)   { w.e.buf = append(w.e.buf, v) }
func (w RecordWriter) U16(v uint16) { w.e.buf = binary.BigEndian.AppendUint16(w.e.buf, v) }
func (w RecordWriter) U32(v uint32) { w.e.buf = binary.BigEndian.AppendUint32(w.e.buf, v) }
func (w RecordWriter) U64(v uint64) { w.e.buf = binary.BigEndian.AppendUint64(w.e.buf, v) }

// Millis writes a dateTimeMilliseconds field: milliseconds since the UNIX
// epoch, as an unsigned 64-bit value (RFC 7011 §6.1.9).
func (w RecordWriter) Millis(t time.Time) {
	w.U64(uint64(t.UnixMilli()))
}

// Bytes writes a variable-length field (RFC 7011 §7). Values of 255 octets or
// more take the three-octet form. A value longer than the template's declared
// MaxVarOctets is TRUNCATED rather than allowed to overrun the reservation —
// an application name is metadata, and a mis-sized one must not be able to
// corrupt the set that carries a hundred good records.
func (w RecordWriter) Bytes(b []byte) {
	w.e.varsWritten++
	n := len(b)
	if n > maxVarValue {
		n = maxVarValue
	}
	if n > w.e.varBudget {
		n = w.e.varBudget
	}
	b = b[:n]
	w.e.varBudget -= n
	if len(b) < 255 {
		w.e.buf = append(w.e.buf, uint8(len(b)))
	} else {
		w.e.buf = append(w.e.buf, 255)
		w.e.buf = binary.BigEndian.AppendUint16(w.e.buf, uint16(len(b)))
	}
	w.e.buf = append(w.e.buf, b...)
}

// Bytes16 writes a fixed 16-octet value (an IPv6 address).
func (w RecordWriter) Bytes16(v [16]byte) { w.e.buf = append(w.e.buf, v[:]...) }

// FixedString writes s into a fixed-length string field of n octets: truncated
// to fit, NUL-padded otherwise (RFC 7011 §6.1.10 — trailing NULs are not
// part of the value). The form a NetFlow v9 template, which has no
// variable-length fields, needs for a name.
func (w RecordWriter) FixedString(s string, n int) {
	if len(s) > n {
		s = s[:n]
	}
	w.e.buf = append(w.e.buf, s...)
	for i := len(s); i < n; i++ {
		w.e.buf = append(w.e.buf, 0)
	}
}

// String is Bytes for a string value.
func (w RecordWriter) String(s string) { w.Bytes([]byte(s)) }

// maxVarValue bounds a single variable-length value. Chosen so one value can
// never fill a path-MTU-sized message on its own.
const maxVarValue = 512

// AddRecord appends one data record for a template, calling fill to write its
// fields. Returns false when the message has no room, in which case the caller
// should Flush and retry.
//
// The record's length is checked against the template before fill runs, so a
// partially written record can never be left in the buffer.
func (e *Encoder) AddRecord(t Template, fill func(RecordWriter)) bool {
	fixed, varFields := t.fixedLen()
	need := t.RecordLen() // worst case, including any variable payload
	e.begin()
	if e.setStart < 0 || e.setID != t.ID {
		if e.pathMTU-len(e.buf) < SetHeaderLen+need {
			return false
		}
	} else if e.pathMTU-len(e.buf) < need {
		return false
	}
	// Snapshot enough state to unwind completely, not just back to the start of
	// the record: openSet may have written a set header, and begin may have
	// written a message header. Leaving either behind after a rejection means a
	// later Flush emits a message containing an empty set.
	wasLen, wasStart, wasID := len(e.buf), e.setStart, e.setID

	e.openSet(t.ID)
	start := len(e.buf)
	e.varsWritten = 0
	e.varBudget = t.MaxVarOctets
	if e.varBudget < 0 {
		e.varBudget = 0
	}
	fill(RecordWriter{e})
	wrote := e.varsWritten
	got := len(e.buf) - start
	ok := got == need
	if varFields > 0 {
		// With variable-length fields the record's size is not knowable in
		// advance; what IS checkable is that every declared variable field was
		// written and the fixed part is intact.
		ok = wrote == varFields && got >= fixed+varFields && got <= need
	}
	if !ok {
		// A template/encoder mismatch would shift every record after it in the
		// set, so unwind rather than emit a message the collector mis-parses.
		e.buf = e.buf[:wasLen]
		e.setStart, e.setID = wasStart, wasID
		if len(e.buf) <= MessageHeaderLen {
			e.buf = e.buf[:0] // the message was empty; do not leave a header
			e.setStart = -1
		}
		return false
	}
	e.records++
	return true
}

// Flush finalises the message under construction and returns it.
//
// The returned slice stays intact until the NEXT Flush: the encoder alternates
// between two buffers, so encoding a whole further message cannot overwrite it,
// which is what lets a caller send without copying.
//
// Returns nil when there is nothing to send.
func (e *Encoder) Flush(now time.Time) []byte {
	if len(e.buf) <= MessageHeaderLen {
		e.buf = e.buf[:0]
		e.setStart = -1
		return nil
	}
	e.closeSet()
	binary.BigEndian.PutUint16(e.buf[0:], Version)
	binary.BigEndian.PutUint16(e.buf[2:], uint16(len(e.buf)))
	binary.BigEndian.PutUint32(e.buf[4:], uint32(now.Unix()))
	// The header carries the count of records sent BEFORE this message, so the
	// counter advances only after it is written.
	binary.BigEndian.PutUint32(e.buf[8:], e.seq)
	binary.BigEndian.PutUint32(e.buf[12:], e.domain)
	e.seq += e.records

	// Swap buffers rather than resetting in place. Resetting would hand back a
	// slice aliasing the memory the next message immediately overwrites, which
	// is safe only as long as every caller sends before encoding again — a
	// footgun with no upside, since two buffers cost one path-MTU of memory.
	out := e.buf
	e.buf, e.spare = e.spare, e.buf[:0]
	if cap(e.buf) < e.pathMTU {
		e.buf = make([]byte, 0, e.pathMTU)
	}
	e.buf = e.buf[:0]
	e.records = 0
	return out
}

// Reset drops any message under construction without sending it. The sequence
// number is deliberately NOT restarted: a collector uses it to detect loss, and
// rewinding it mid-session makes real loss indistinguishable from a local
// rebuild.
func (e *Encoder) Reset() {
	e.buf = e.buf[:0]
	e.setStart = -1
	e.records = 0
}
