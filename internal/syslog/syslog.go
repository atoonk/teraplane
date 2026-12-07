// Package syslog builds RFC 5424 messages.
//
// It exists because the CGNAT attribution exporter needs to emit syslog with
// real STRUCTURED-DATA, and the standard library has no RFC 5424 writer
// (log/syslog speaks the older RFC 3164 and is frozen).
//
// Structured data rather than free-form text is a deliberate choice, and it is
// the minority one among carrier NATs: 6WIND and Juniper emit prose, Cisco
// emits an RFC 5424 header with everything crammed into MSG as positional
// fields separated by spaces with "-" for absent values, which needs a bespoke
// parser and exact knowledge of the field order. Real SD parses with stock
// rsyslog and Logstash, which is why ours uses it.
//
// Everything appends into a caller-supplied buffer: an exporter reuses one
// scratch slice per message, so steady-state encoding allocates nothing.
package syslog

import (
	"strconv"
	"time"
)

// Facility and Severity combine into the PRI value (RFC 5424 §6.2.1).
type Facility uint8

type Severity uint8

const (
	FacilityKern   Facility = 0
	FacilityUser   Facility = 1
	FacilityDaemon Facility = 3
	// FacilityLocal0 is what network equipment conventionally uses for its own
	// events, so a collector already filtering a mixed feed on local0 picks
	// these up without being reconfigured.
	FacilityLocal0 Facility = 16
	FacilityLocal1 Facility = 17
	FacilityLocal2 Facility = 18
	FacilityLocal3 Facility = 19
	FacilityLocal4 Facility = 20
	FacilityLocal5 Facility = 21
	FacilityLocal6 Facility = 22
	FacilityLocal7 Facility = 23
)

const (
	SeverityEmergency Severity = 0
	SeverityAlert     Severity = 1
	SeverityCritical  Severity = 2
	SeverityError     Severity = 3
	SeverityWarning   Severity = 4
	SeverityNotice    Severity = 5
	SeverityInfo      Severity = 6
	SeverityDebug     Severity = 7
)

// Nil is the NILVALUE: RFC 5424 spells an absent header field as "-", never as
// an empty field, because the header is space-separated and positional.
const Nil = "-"

// Field length limits from RFC 5424 §6.2. Over-long values are truncated rather
// than rejected: a record that arrives slightly clipped is worth more to an
// abuse desk than one that was never sent.
const (
	MaxHostname  = 255
	MaxAppName   = 48
	MaxProcID    = 128
	MaxMsgID     = 32
	MaxSDID      = 32
	MaxParamName = 32
)

// MaxDatagram is what an exporter should keep a UDP message under. RFC 5426
// §3.2 requires receivers to accept 480 octets and recommends 2048; 1400 keeps
// a message inside a normal Ethernet MTU with room for tunnel headers, which is
// what actually decides whether it arrives.
const MaxDatagram = 1400

// Header is one message's header fields.
type Header struct {
	Facility Facility
	Severity Severity
	Time     time.Time
	Hostname string // "" becomes NILVALUE
	AppName  string // "" becomes NILVALUE
	ProcID   string // "" becomes NILVALUE
	MsgID    string // "" becomes NILVALUE
}

// AppendHeader writes "<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID" and a
// trailing space, leaving dst positioned for structured data.
func (h Header) AppendHeader(dst []byte) []byte {
	dst = append(dst, '<')
	dst = strconv.AppendUint(dst, uint64(h.Facility)*8+uint64(h.Severity&7), 10)
	dst = append(dst, '>', '1', ' ')
	dst = appendTimestamp(dst, h.Time)
	dst = append(dst, ' ')
	dst = appendField(dst, h.Hostname, MaxHostname)
	dst = append(dst, ' ')
	dst = appendField(dst, h.AppName, MaxAppName)
	dst = append(dst, ' ')
	dst = appendField(dst, h.ProcID, MaxProcID)
	dst = append(dst, ' ')
	dst = appendField(dst, h.MsgID, MaxMsgID)
	dst = append(dst, ' ')
	return dst
}

// appendTimestamp writes RFC 3339 with microsecond precision, always UTC.
//
// UTC always, never local time: a CGNAT log is read months later by someone
// correlating it against another system's records, and a timezone-ambiguous
// timestamp in an attribution log is a defect. Cisco's documentation makes the
// same point about its NAT records.
func appendTimestamp(dst []byte, t time.Time) []byte {
	if t.IsZero() {
		return append(dst, '-')
	}
	t = t.UTC()
	y, mo, d := t.Date()
	hh, mm, ss := t.Clock()
	dst = pad(dst, y, 4)
	dst = append(dst, '-')
	dst = pad(dst, int(mo), 2)
	dst = append(dst, '-')
	dst = pad(dst, d, 2)
	dst = append(dst, 'T')
	dst = pad(dst, hh, 2)
	dst = append(dst, ':')
	dst = pad(dst, mm, 2)
	dst = append(dst, ':')
	dst = pad(dst, ss, 2)
	dst = append(dst, '.')
	dst = pad(dst, t.Nanosecond()/1000, 6)
	return append(dst, 'Z')
}

func pad(dst []byte, v, width int) []byte {
	if v < 0 {
		v = 0
	}
	var tmp [20]byte
	n := 0
	for {
		tmp[n] = byte('0' + v%10)
		n++
		v /= 10
		if v == 0 {
			break
		}
	}
	for i := n; i < width; i++ {
		dst = append(dst, '0')
	}
	for i := n - 1; i >= 0; i-- {
		dst = append(dst, tmp[i])
	}
	return dst
}

// appendField writes a header field, substituting NILVALUE for empty and
// dropping any octet the grammar does not allow (PRINTUSASCII, no space).
func appendField(dst []byte, s string, max int) []byte {
	if s == "" {
		return append(dst, '-')
	}
	n := 0
	start := len(dst)
	for i := 0; i < len(s) && n < max; i++ {
		c := s[i]
		if c < 33 || c > 126 {
			continue
		}
		dst = append(dst, c)
		n++
	}
	if len(dst) == start {
		return append(dst, '-')
	}
	return dst
}

// NoSD writes the NILVALUE that stands in for an empty STRUCTURED-DATA field.
func NoSD(dst []byte) []byte { return append(dst, '-') }

// OpenSD begins a structured-data element: "[SD-ID".
func OpenSD(dst []byte, id string) []byte {
	dst = append(dst, '[')
	return appendName(dst, id, MaxSDID)
}

// CloseSD ends the element.
func CloseSD(dst []byte) []byte { return append(dst, ']') }

// Param writes ` name="value"`, escaping the value per RFC 5424 §6.3.3.
func Param(dst []byte, name, value string) []byte {
	dst = append(dst, ' ')
	dst = appendName(dst, name, MaxParamName)
	dst = append(dst, '=', '"')
	dst = appendEscaped(dst, value)
	return append(dst, '"')
}

// ParamUint writes a numeric parameter without going through a string.
func ParamUint(dst []byte, name string, v uint64) []byte {
	dst = append(dst, ' ')
	dst = appendName(dst, name, MaxParamName)
	dst = append(dst, '=', '"')
	dst = strconv.AppendUint(dst, v, 10)
	return append(dst, '"')
}

// ParamIP4 writes a dotted-quad parameter from a big-endian address word, which
// is how the dataplane carries addresses.
func ParamIP4(dst []byte, name string, be uint32) []byte {
	dst = append(dst, ' ')
	dst = appendName(dst, name, MaxParamName)
	dst = append(dst, '=', '"')
	dst = AppendIP4(dst, be)
	return append(dst, '"')
}

// AppendIP4 writes a big-endian IPv4 address as a dotted quad.
func AppendIP4(dst []byte, be uint32) []byte {
	dst = strconv.AppendUint(dst, uint64(be>>24&0xff), 10)
	dst = append(dst, '.')
	dst = strconv.AppendUint(dst, uint64(be>>16&0xff), 10)
	dst = append(dst, '.')
	dst = strconv.AppendUint(dst, uint64(be>>8&0xff), 10)
	dst = append(dst, '.')
	return strconv.AppendUint(dst, uint64(be&0xff), 10)
}

// appendName writes an SD-ID or PARAM-NAME. The grammar forbids space, '=',
// ']' and '"' outright, so those are dropped rather than escaped — escaping is
// only defined for PARAM-VALUE.
func appendName(dst []byte, s string, max int) []byte {
	n := 0
	start := len(dst)
	for i := 0; i < len(s) && n < max; i++ {
		c := s[i]
		if c < 33 || c > 126 || c == '=' || c == ']' || c == '"' {
			continue
		}
		dst = append(dst, c)
		n++
	}
	if len(dst) == start {
		return append(dst, '-')
	}
	return dst
}

// appendEscaped writes a PARAM-VALUE with the three octets RFC 5424 §6.3.3
// requires escaping: '"', '\' and ']'.
//
// Formatting values straight into the message is harmless for numbers and
// addresses and produces an unparseable record for anything else. Escaping
// costs one compare per byte on a path that runs a few times a second.
func appendEscaped(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\', ']':
			dst = append(dst, '\\', c)
		default:
			if c < 32 || c == 127 {
				continue // control characters have no representation here
			}
			dst = append(dst, c)
		}
	}
	return dst
}
