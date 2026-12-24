package wire

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestVLANTags(t *testing.T) {
	for _, c := range []struct {
		v    VLAN
		want []byte
		n    int
	}{
		{0, nil, 0},
		{100, []byte{0x81, 0x00, 0x00, 0x64}, 4},
		{Stacked(100, 20), []byte{0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14}, 8},
	} {
		got := c.v.AppendTags([]byte{0xee})
		if !bytes.Equal(got, append([]byte{0xee}, c.want...)) {
			t.Errorf("%v: tags % x, want % x", c.v, got[1:], c.want)
		}
		if c.v.TagLen() != c.n {
			t.Errorf("%v: TagLen %d, want %d", c.v, c.v.TagLen(), c.n)
		}
	}
	if VLAN(100) != Stacked(100, 0) || VLAN(100).IsStacked() || !Stacked(100, 20).IsStacked() {
		t.Error("a plain VID must equal its uint16 and not be stacked")
	}
	if s := Stacked(100, 20); s.Outer() != 100 || s.Inner() != 20 {
		t.Errorf("Outer/Inner = %d/%d", s.Outer(), s.Inner())
	}
}

// The JSON shape of a plain VLAN is what it was as a uint16: a number as a
// value, a decimal string as a map key.
func TestVLANJSONShape(t *testing.T) {
	m := map[VLAN]int{100: 1, Stacked(100, 20): 2}
	b, err := json.Marshal(m)
	if err != nil || string(b) != `{"100":1,"100.20":2}` {
		t.Fatalf("map = %s, %v", b, err)
	}
	var back map[VLAN]int
	if err := json.Unmarshal(b, &back); err != nil || len(back) != 2 || back[Stacked(100, 20)] != 2 {
		t.Fatalf("round trip = %v, %v", back, err)
	}
	type row struct {
		V VLAN `json:"vid,omitempty"`
	}
	for _, c := range []struct {
		r    row
		want string
	}{
		{row{}, `{}`},
		{row{100}, `{"vid":100}`},
		{row{Stacked(100, 20)}, `{"vid":"100.20"}`},
	} {
		b, err := json.Marshal(c.r)
		if err != nil || string(b) != c.want {
			t.Errorf("%v = %s, %v; want %s", c.r.V, b, err, c.want)
		}
		var r row
		if err := json.Unmarshal(b, &r); err != nil || r != c.r {
			t.Errorf("%s round trip = %v, %v", b, r, err)
		}
	}
}

func TestParseVLANRefuses(t *testing.T) {
	for _, s := range []string{"", "-1", "65536", "100.", ".20", "0.20", "100.0", "4095.1", "100.4095", "100.20.30", "100.020", "a", "1.b"} {
		if v, err := ParseVLAN(s); err == nil {
			t.Errorf("ParseVLAN(%q) = %v, want an error", s, v)
		}
	}
	for s, want := range map[string]VLAN{"0": 0, "65535": 65535, "100": 100, "100.20": Stacked(100, 20), "4094.4094": Stacked(4094, 4094)} {
		if v, err := ParseVLAN(s); err != nil || v != want {
			t.Errorf("ParseVLAN(%q) = %v, %v; want %v", s, v, err, want)
		}
	}
}

func TestVLANCompare(t *testing.T) {
	vs := []VLAN{101, Stacked(100, 20), 100, Stacked(100, 3)}
	for i := range vs { // insertion sort on Compare
		for j := i; j > 0 && vs[j].Compare(vs[j-1]) < 0; j-- {
			vs[j], vs[j-1] = vs[j-1], vs[j]
		}
	}
	var got []string
	for _, v := range vs {
		got = append(got, v.String())
	}
	if strings.Join(got, " ") != "100 100.3 100.20 101" {
		t.Fatalf("order = %v", got)
	}
}

// A JSON null leaves a VLAN alone, as it did when the type was a uint16.
func TestVLANUnmarshalNullKeepsTheValue(t *testing.T) {
	v := VLAN(100)
	if err := json.Unmarshal([]byte("null"), &v); err != nil || v != 100 {
		t.Fatalf("null: %v, %v; want 100 untouched", v, err)
	}
	var s struct{ VID VLAN }
	s.VID = Stacked(100, 20)
	if err := json.Unmarshal([]byte(`{"VID":null}`), &s); err != nil || s.VID != Stacked(100, 20) {
		t.Fatalf("null in a struct: %v, %v; want the pair untouched", s.VID, err)
	}
}

// A VLAN reads back what it writes, as a value and as a map key: encoding/json
// gives a map key to UnmarshalJSON as a quoted string, so the quoted plain form
// ("100") has to be read, though a plain VLAN is written as a number.
func TestVLANJSONRoundTrip(t *testing.T) {
	var v VLAN
	for in, want := range map[string]VLAN{`100`: 100, `"100.20"`: Stacked(100, 20), `"100"`: 100} {
		if err := json.Unmarshal([]byte(in), &v); err != nil || v != want {
			t.Errorf("%s: %v, %v; want %v", in, v, err, want)
		}
	}
	in := map[VLAN]int{100: 1, Stacked(100, 20): 2}
	b, err := json.Marshal(in)
	if err != nil || string(b) != `{"100":1,"100.20":2}` {
		t.Fatalf("%s, %v", b, err)
	}
	var out map[VLAN]int
	if err := json.Unmarshal(b, &out); err != nil || len(out) != 2 || out[100] != 1 || out[Stacked(100, 20)] != 2 {
		t.Fatalf("map keys: %v, %v", out, err)
	}
	for _, bad := range []string{`"100.020"`, `"0.5"`, `"x"`, `"100.4095"`} {
		if err := json.Unmarshal([]byte(bad), &v); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// The 802.1Q-outer mark (a service-vlan with protocol 802.1q) changes the first
// TPID and nothing else: not the name, the order, the JSON or the inner tag.
func TestVLANOuter8021QMark(t *testing.T) {
	ad, q := Stacked(300, 10), Stacked(300, 10).WithOuter8021Q()
	if ad.OuterIs8021Q() || !q.OuterIs8021Q() {
		t.Fatal("OuterIs8021Q")
	}
	if got := fmt.Sprintf("% x", ad.AppendTags(nil)); got != "88 a8 01 2c 81 00 00 0a" {
		t.Errorf("802.1ad tags = %s", got)
	}
	if got := fmt.Sprintf("% x", q.AppendTags(nil)); got != "81 00 01 2c 81 00 00 0a" {
		t.Errorf("802.1q tags = %s", got)
	}
	if q.TagLen() != 8 || !q.IsStacked() || q.Outer() != 300 || q.Inner() != 10 {
		t.Errorf("stacked view of the marked VLAN: %d %v %d %d", q.TagLen(), q.IsStacked(), q.Outer(), q.Inner())
	}
	if q.String() != "300.10" || q.Compare(ad) != 0 {
		t.Errorf("String %q, Compare %d", q.String(), q.Compare(ad))
	}
	if b, _ := json.Marshal(q); string(b) != `"300.10"` {
		t.Errorf("JSON %s", b)
	}
	if VLAN(100).WithOuter8021Q() != VLAN(100) {
		t.Error("a single tag has no outer to mark")
	}
}
