package syslog

import (
	"strings"
	"testing"
	"time"
)

var testTime = time.Date(2026, 8, 14, 11, 25, 30, 252715000, time.UTC)

// TestGoldenMessage pins the exact bytes on the wire.
//
// The reference is VPP's own documented NAT record, because a collector that
// parses VPP's NAT logs should parse ours without being told anything new:
//
//	<134>1 2018-11-12T11:25:30.252715Z 172.16.4.1 NAT 5901 SADD
//	  [nsess SSUBIX="0" SVLAN="0" IATYP="IPv4" ISADDR="10.0.0.2" ...]
func TestGoldenMessage(t *testing.T) {
	h := Header{
		Facility: FacilityLocal0,
		Severity: SeverityInfo,
		Time:     testTime,
		Hostname: "172.16.4.1",
		AppName:  "NAT",
		ProcID:   "5901",
		MsgID:    "SADD",
	}
	buf := h.AppendHeader(nil)
	buf = OpenSD(buf, "nsess")
	buf = ParamUint(buf, "SSUBIX", 0)
	buf = ParamUint(buf, "SVLAN", 0)
	buf = Param(buf, "IATYP", "IPv4")
	buf = ParamIP4(buf, "ISADDR", 0x0A000002)
	buf = ParamUint(buf, "ISPORT", 6303)
	buf = Param(buf, "XATYP", "IPv4")
	buf = ParamIP4(buf, "XSADDR", 0x0A000003)
	buf = ParamUint(buf, "XSPORT", 16253)
	buf = ParamUint(buf, "PROTO", 17)
	buf = CloseSD(buf)

	want := `<134>1 2026-08-14T11:25:30.252715Z 172.16.4.1 NAT 5901 SADD` +
		` [nsess SSUBIX="0" SVLAN="0" IATYP="IPv4" ISADDR="10.0.0.2" ISPORT="6303"` +
		` XATYP="IPv4" XSADDR="10.0.0.3" XSPORT="16253" PROTO="17"]`
	if got := string(buf); got != want {
		t.Fatalf("wire format changed\n got: %s\nwant: %s", got, want)
	}
}

// TestPriorityEncoding: PRI is facility*8+severity. local0/informational is
// 134, which is what every carrier NAT emits and what a collector filters on.
func TestPriorityEncoding(t *testing.T) {
	cases := []struct {
		f    Facility
		s    Severity
		want string
	}{
		{FacilityLocal0, SeverityInfo, "<134>"},
		{FacilityKern, SeverityEmergency, "<0>"},
		{FacilityUser, SeverityNotice, "<13>"},
		{FacilityLocal7, SeverityDebug, "<191>"},
		{FacilityLocal0, SeverityWarning, "<132>"},
	}
	for _, tc := range cases {
		got := Header{Facility: tc.f, Severity: tc.s}.AppendHeader(nil)
		if !strings.HasPrefix(string(got), tc.want) {
			t.Errorf("facility %d severity %d = %q, want prefix %q",
				tc.f, tc.s, string(got), tc.want)
		}
	}
}

// TestTimestampIsUTCMicroseconds. An attribution log read months later against
// another system's records must not be timezone-ambiguous.
func TestTimestampIsUTCMicroseconds(t *testing.T) {
	// A non-UTC input must still render as UTC with the Z designator.
	loc := time.FixedZone("UTC+5", 5*3600)
	local := testTime.In(loc)
	got := string(appendTimestamp(nil, local))
	want := "2026-08-14T11:25:30.252715Z"
	if got != want {
		t.Fatalf("non-UTC input rendered as %q, want %q", got, want)
	}

	// Zero padding on every field, including a sub-millisecond fraction.
	early := time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)
	if got := string(appendTimestamp(nil, early)); got != "2026-01-02T03:04:05.000006Z" {
		t.Fatalf("padding wrong: %q", got)
	}
	if got := string(appendTimestamp(nil, time.Time{})); got != "-" {
		t.Fatalf("zero time rendered as %q, want NILVALUE", got)
	}
}

// TestNilValues: an absent header field is "-", never an empty field. The
// header is positional and space-separated, so an empty field shifts every
// field after it.
func TestNilValues(t *testing.T) {
	got := string(Header{Time: testTime}.AppendHeader(nil))
	want := "<0>1 2026-08-14T11:25:30.252715Z - - - - "
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if n := len(strings.Split(strings.TrimSuffix(got, " "), " ")); n != 6 {
		t.Fatalf("header has %d space-separated fields, want 6", n)
	}
}

// TestParamValueEscaping pins the RFC 5424 §6.3.3 requirement. Our
// values are numbers and addresses today, but an unescaped ']' would end the
// structured-data element early and silently corrupt every field after it.
func TestParamValueEscaping(t *testing.T) {
	cases := []struct{ in, want string }{
		{`plain`, `plain`},
		{`has"quote`, `has\"quote`},
		{`has\backslash`, `has\\backslash`},
		{`has]bracket`, `has\]bracket`},
		{`all"\]three`, `all\"\\\]three`},
		{"ctrl\x01char", "ctrlchar"},
	}
	for _, tc := range cases {
		got := string(Param(nil, "P", tc.in))
		want := ` P="` + tc.want + `"`
		if got != want {
			t.Errorf("Param(%q) = %q, want %q", tc.in, got, want)
		}
	}
}

// TestSDIDAndParamNameSanitised: the grammar forbids space, '=', ']' and '"'
// in names outright — there is no escape for them, so they must be dropped.
func TestSDIDAndParamNameSanitised(t *testing.T) {
	got := string(OpenSD(nil, `bad]id"with=stuff and space`))
	if strings.ContainsAny(got[1:], `]="`+" ") {
		t.Fatalf("SD-ID kept a forbidden octet: %q", got)
	}
	got = string(Param(nil, `bad name]`, "v"))
	if strings.Count(got, "]") != 0 {
		t.Fatalf("param name kept a ']': %q", got)
	}
}

// TestFieldTruncation: over-long fields are clipped to the RFC's limits rather
// than rejected. A slightly clipped record beats one that was never sent.
func TestFieldTruncation(t *testing.T) {
	h := Header{
		Time:    testTime,
		AppName: strings.Repeat("a", 100),
		MsgID:   strings.Repeat("m", 100),
	}
	got := string(h.AppendHeader(nil))
	// <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID
	//   0       1         2        3       4     5
	fields := strings.Split(strings.TrimSuffix(got, " "), " ")
	if len(fields) != 6 {
		t.Fatalf("header has %d fields, want 6: %q", len(fields), got)
	}
	if len(fields[3]) != MaxAppName {
		t.Errorf("APP-NAME is %d octets, want %d", len(fields[3]), MaxAppName)
	}
	if len(fields[5]) != MaxMsgID {
		t.Errorf("MSGID is %d octets, want %d", len(fields[5]), MaxMsgID)
	}
}

func TestAppendIP4(t *testing.T) {
	cases := []struct {
		be   uint32
		want string
	}{
		{0x00000000, "0.0.0.0"},
		{0xFFFFFFFF, "255.255.255.255"},
		{0x64400001, "100.64.0.1"},
		{0xC6336450, "198.51.100.80"},
		{0x0A000002, "10.0.0.2"},
	}
	for _, tc := range cases {
		if got := string(AppendIP4(nil, tc.be)); got != tc.want {
			t.Errorf("AppendIP4(%08x) = %q, want %q", tc.be, got, tc.want)
		}
	}
}

func TestNoSD(t *testing.T) {
	got := string(NoSD(Header{Time: testTime, AppName: "NAT"}.AppendHeader(nil)))
	if !strings.HasSuffix(got, " -") {
		t.Fatalf("empty structured data rendered as %q, want a trailing NILVALUE", got)
	}
}

// TestEncodingAllocatesNothing: the exporter reuses one scratch buffer, so a
// steady stream of records must not produce garbage.
func TestEncodingAllocatesNothing(t *testing.T) {
	buf := make([]byte, 0, 512)
	h := Header{Facility: FacilityLocal0, Severity: SeverityInfo, Time: testTime,
		Hostname: "router1", AppName: "NAT", ProcID: "1234", MsgID: "PBADD"}
	n := testing.AllocsPerRun(200, func() {
		buf = buf[:0]
		buf = h.AppendHeader(buf)
		buf = OpenSD(buf, "npblock")
		buf = ParamIP4(buf, "ISADDR", 0x64400001)
		buf = ParamIP4(buf, "XSADDR", 0xC6336450)
		buf = ParamUint(buf, "PBLO", 1024)
		buf = ParamUint(buf, "PBHI", 1151)
		buf = CloseSD(buf)
	})
	if n != 0 {
		t.Fatalf("encoding allocated %v times per message, want 0", n)
	}
}

func BenchmarkEncodeBlockRecord(b *testing.B) {
	buf := make([]byte, 0, 512)
	h := Header{Facility: FacilityLocal0, Severity: SeverityInfo,
		Hostname: "router1", AppName: "NAT", ProcID: "1234", MsgID: "PBADD"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h.Time = testTime
		buf = buf[:0]
		buf = h.AppendHeader(buf)
		buf = OpenSD(buf, "npblock")
		buf = ParamIP4(buf, "ISADDR", 0x64400001)
		buf = ParamIP4(buf, "XSADDR", 0xC6336450)
		buf = ParamUint(buf, "PBLO", 1024)
		buf = ParamUint(buf, "PBHI", 1151)
		buf = CloseSD(buf)
	}
	_ = buf
}
