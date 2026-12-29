package wire

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// The two tag protocol identifiers: 802.1Q (customer tag) and 802.1ad
// (service tag).
const (
	TPID8021Q  = 0x8100
	TPID8021AD = 0x88a8
)

// VLAN is the tagging of a logical interface: 0 for none, otherwise a VID (or
// an irb unit number) in the low 16 bits and, for a double-tagged interface,
// the inner VID in the high 16 bits. A single tag therefore has the value it
// always had as a uint16, and a map keyed by VLAN lists plain and stacked
// units side by side.
type VLAN uint32

// Stacked is the double-tagged VLAN with service tag s and customer tag c.
func Stacked(s, c uint16) VLAN { return VLAN(c)<<16 | VLAN(s) }

// Outer is the only VID of a single-tagged VLAN, the service tag of a stacked
// one.
func (v VLAN) Outer() uint16 { return uint16(v) }

// Inner is the customer tag of a stacked VLAN, 0 for any other.
func (v VLAN) Inner() uint16 { return uint16(v>>16) & 0x7fff }

// IsStacked reports whether the VLAN carries two tags.
func (v VLAN) IsStacked() bool { return v&0x7fff0000 != 0 }

// outer8021Q marks a pair whose outer tag is an 802.1Q one (a service-vlan with
// protocol 802.1q), not an 802.1ad one. It is set where a unit enters the
// dataplane and nowhere else: it is not part of the unit's name, its order, its
// JSON or its inner tag.
const outer8021Q VLAN = 1 << 31

// WithOuter8021Q marks a pair as carrying an 802.1Q outer tag. A single tag has
// no outer tag to mark.
func (v VLAN) WithOuter8021Q() VLAN {
	if v.IsStacked() {
		return v | outer8021Q
	}
	return v
}

// OuterIs8021Q reports whether a pair's outer tag is 802.1Q.
func (v VLAN) OuterIs8021Q() bool { return v&outer8021Q != 0 }

// TagLen is the bytes the tags take on the wire: 0, 4 or 8.
func (v VLAN) TagLen() int {
	switch {
	case v.IsStacked():
		return 8
	case v != 0:
		return 4
	}
	return 0
}

// AppendTags appends the tags as they follow the MAC addresses: 0x8100 and
// the VID for a single tag, 0x88a8 (0x8100 if marked) + service VID then 0x8100 + customer VID
// for a pair. The final EtherType is not included.
func (v VLAN) AppendTags(b []byte) []byte {
	switch {
	case v.IsStacked():
		tpid := TPID8021AD
		if v.OuterIs8021Q() {
			tpid = TPID8021Q
		}
		return append(b, byte(tpid>>8), byte(tpid), byte(v>>8), byte(v),
			TPID8021Q>>8, TPID8021Q&0xff, byte(v>>24)&0x7f, byte(v>>16))
	case v != 0:
		return append(b, TPID8021Q>>8, TPID8021Q&0xff, byte(v>>8), byte(v))
	}
	return b
}

// String is "100" for a single tag and "100.20" for a pair.
func (v VLAN) String() string {
	if v.IsStacked() {
		return strconv.Itoa(int(v.Outer())) + "." + strconv.Itoa(int(v.Inner()))
	}
	return strconv.FormatUint(uint64(v), 10)
}

// Compare orders by outer tag, then inner: 100, 100.20, 101.
func (v VLAN) Compare(o VLAN) int {
	switch {
	case v.Outer() != o.Outer():
		return int(v.Outer()) - int(o.Outer())
	default:
		return int(v.Inner()) - int(o.Inner())
	}
}

// ParseVLAN reads the String form. Range limits (1..4094) belong to the
// config validation; here a pair only has to be two canonical VIDs in 1..4094,
// so that String and ParseVLAN invert each other.
func ParseVLAN(s string) (VLAN, error) {
	outer, inner, pair := strings.Cut(s, ".")
	if !pair {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return 0, fmt.Errorf("invalid vlan %q", s)
		}
		return VLAN(n), nil
	}
	vid := func(p string) (uint16, bool) {
		n, err := strconv.ParseUint(p, 10, 16)
		return uint16(n), err == nil && n >= 1 && n <= 4094 && strconv.FormatUint(n, 10) == p
	}
	o, ok1 := vid(outer)
	i, ok2 := vid(inner)
	if !ok1 || !ok2 {
		return 0, fmt.Errorf("invalid vlan %q: want <vid> or <outer>.<inner>, each 1..4094", s)
	}
	return Stacked(o, i), nil
}

// MarshalText makes VLAN a JSON map key ("100", "100.20").
func (v VLAN) MarshalText() ([]byte, error) { return []byte(v.String()), nil }

func (v *VLAN) UnmarshalText(b []byte) error {
	p, err := ParseVLAN(string(b))
	*v = p
	return err
}

// MarshalJSON keeps the JSON shape of a plain VLAN what it was as a uint16, a
// number; a pair is the string "100.20".
func (v VLAN) MarshalJSON() ([]byte, error) {
	if v.IsStacked() {
		return json.Marshal(v.String())
	}
	return []byte(strconv.FormatUint(uint64(v), 10)), nil
}

func (v *VLAN) UnmarshalJSON(b []byte) error {
	if string(b) == "null" { // as a uint16 it left the value alone
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		// A quoted plain VLAN ("100") is read too, though a uint16 refused it:
		// encoding/json hands a map key to UnmarshalJSON as a quoted string, so
		// a VLAN map written by MarshalText could not be read back otherwise.
		return v.UnmarshalText([]byte(s))
	}
	var n uint16
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*v = VLAN(n)
	return nil
}
