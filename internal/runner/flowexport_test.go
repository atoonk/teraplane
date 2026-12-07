package runner

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/ipfix"
)

// Flow export end to end: records go in one side, well-formed IPFIX comes out
// the other. A real UDP socket, because "the encoder produced bytes" and "a
// collector received a parseable message" are different claims.

func recvCollector(t *testing.T) (*net.UDPConn, string) {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, c.LocalAddr().(*net.UDPAddr).IP.String()
}

func newTestExporter(t *testing.T, reg *dataplane.AppRegistry, collector string, port int) *flowExporter {
	t.Helper()
	// A runner with no workers and no geo table: egress and AS numbers
	// resolve to zero, which is also what a box with no route answers.
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{
		{Device: "eth0"}: 1, {Device: "eth1"}: 2, {Device: "eth1", VLAN: 100}: 3,
	}}
	e := &flowExporter{
		stop: make(chan struct{}),
		r:    r,
		exp:  dataplane.NewFlowExporter(256),
		reg:  reg,
	}
	e.configure(&config.FlowExportConfig{
		Collectors:        []config.FlowCollector{{Address: collector, Port: port}},
		ObservationDomain: 7,
	})
	t.Cleanup(func() {
		for _, s := range e.sinks {
			s.close()
		}
	})
	return e
}

// templatesOf is the sink's template set, for decoding what it sent.
func templatesOf(e *flowExporter) (v4, v6, ifNames ipfix.Template) {
	enc := e.sinks[0].enc.(*ipfixFlowEncoder)
	return enc.tpl[flowTplV4], enc.tpl[flowTplV6], enc.tpl[flowTplIfNames]
}

// decodeRecords splits a data set's payload into records by the template's
// field list, keyed by information element. Offsets are derived from the
// template rather than hard-coded, so a test asserts the wire meaning of a
// field and not a byte position that every layout change would move.
func decodeRecords(t *testing.T, tmpl ipfix.Template, payload []byte) []map[uint16][]byte {
	t.Helper()
	var out []map[uint16][]byte
	off := 0
	for off < len(payload) {
		rec := map[uint16][]byte{}
		for _, f := range tmpl.Fields {
			n := int(f.Length)
			if f.Length == ipfix.VarLen {
				n = int(payload[off])
				off++
			}
			if off+n > len(payload) {
				t.Fatalf("record runs past the set at field %d", f.ID)
			}
			rec[f.ID] = payload[off : off+n]
			off += n
		}
		out = append(out, rec)
	}
	return out
}

func u16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func u32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }
func u64(b []byte) uint64 { return binary.BigEndian.Uint64(b) }

// readMessages drains whatever arrived within a short window.
func readMessages(t *testing.T, c *net.UDPConn, atLeast int) [][]byte {
	t.Helper()
	var out [][]byte
	deadline := time.Now().Add(3 * time.Second)
	for len(out) < atLeast && time.Now().Before(deadline) {
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		if err != nil {
			continue
		}
		out = append(out, buf[:n])
	}
	return out
}

// parseSets splits an IPFIX message into (setID -> payload) pairs.
func parseSets(t *testing.T, msg []byte) map[uint16][]byte {
	t.Helper()
	if len(msg) < 16 {
		t.Fatalf("message is %d octets", len(msg))
	}
	if v := binary.BigEndian.Uint16(msg); v != 10 {
		t.Fatalf("version %d, want 10", v)
	}
	if l := int(binary.BigEndian.Uint16(msg[2:])); l != len(msg) {
		t.Fatalf("header length %d, %d octets present", l, len(msg))
	}
	out := map[uint16][]byte{}
	for off := 16; off+4 <= len(msg); {
		id := binary.BigEndian.Uint16(msg[off:])
		l := int(binary.BigEndian.Uint16(msg[off+2:]))
		if l < 4 || off+l > len(msg) {
			t.Fatalf("set at %d claims %d octets", off, l)
		}
		out[id] = append(out[id], msg[off+4:off+l]...)
		off += l
	}
	return out
}

func testRegistry() *dataplane.AppRegistry {
	return dataplane.NewAppRegistry([]dataplane.AppEntry{
		{ExternalID: 1, Name: "TLS"}, {ExternalID: 2, Name: "BitTorrent"},
	})
}

// An IPv4 flow record: templates first, then a record a collector can parse,
// carrying the application NAME — and a second record for the reply
// direction with every directional field swapped.
func TestFlowExportV4Record(t *testing.T) {
	c, ip := recvCollector(t)
	port := c.LocalAddr().(*net.UDPAddr).Port
	reg := testRegistry()
	e := newTestExporter(t, reg, ip, port)

	bt, _ := reg.Lookup("BitTorrent")
	e.exp.EmitForTest(dataplane.FlowRecordEvent{
		Src: v4in16(10, 0, 0, 5), Dst: v4in16(93, 184, 216, 34),
		SrcPort: 51324, DstPort: 6881, Proto: 6, Scope: 0, InIf: 1,
		StartMilli: 1700000000000, EndMilli: 1700000012000,
		Packets: 42, Bytes: 51200, RevPackets: 30, RevBytes: 4000,
		TCPFlagsFwd: 0x02 | 0x10 | 0x18, TCPFlagsRev: 0x12, ToS: 0xb8,
		App: bt, Reason: dataplane.FlowEndIdle, Denied: true,
	})
	e.sendTemplates()
	e.drainOnce(nil)

	msgs := readMessages(t, c, 2)
	if len(msgs) < 2 {
		t.Fatalf("received %d messages, want at least 2 (templates + data)", len(msgs))
	}
	var data []byte
	sawTemplate, sawOptions := false, false
	for _, m := range msgs {
		sets := parseSets(t, m)
		if _, ok := sets[2]; ok {
			sawTemplate = true
		}
		if _, ok := sets[3]; ok {
			sawOptions = true
		}
		if d, ok := sets[flowTemplateV4]; ok {
			data = d
		}
	}
	if !sawTemplate {
		t.Fatal("no template set was sent")
	}
	if !sawOptions {
		t.Fatal("no options template (interface names) was sent")
	}
	if data == nil {
		t.Fatal("no v4 data record arrived")
	}
	v4, _, _ := templatesOf(e)
	recs := decodeRecords(t, v4, data)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2 (one per direction)", len(recs))
	}
	fwd, rev := recs[0], recs[1]
	if u64(fwd[ieFlowStartMilliseconds]) != 1700000000000 || u64(fwd[ieFlowEndMilliseconds]) != 1700000012000 {
		t.Fatal("flow times wrong")
	}
	if u32(fwd[ieSourceIPv4Address]) != 0x0a000005 || u32(fwd[ieDestinationIPv4Address]) != 0x5db8d822 {
		t.Fatal("forward addresses wrong")
	}
	if u16(fwd[ieSourceTransportPort]) != 51324 || u16(fwd[ieDestinationTransportPort]) != 6881 {
		t.Fatal("forward ports wrong")
	}
	if fwd[ieProtocolIdentifier][0] != 6 {
		t.Fatalf("protocol = %d", fwd[ieProtocolIdentifier][0])
	}
	if u32(fwd[ieIngressInterface]) != 1 || u32(fwd[ieEgressInterface]) != 0 {
		t.Fatalf("forward interfaces = %d -> %d, want 1 -> 0 (no route on a runner with no workers)",
			u32(fwd[ieIngressInterface]), u32(fwd[ieEgressInterface]))
	}
	if u64(fwd[iePacketDeltaCount]) != 42 || u64(fwd[ieOctetDeltaCount]) != 51200 {
		t.Fatal("forward counters wrong")
	}
	if u16(fwd[ieTCPControlBits]) != 0x1a || fwd[ieIPClassOfService][0] != 0xb8 {
		t.Fatalf("tcp flags %#x tos %#x", u16(fwd[ieTCPControlBits]), fwd[ieIPClassOfService][0])
	}
	if fwd[ieFlowEndReason][0] != dataplane.FlowEndIdle {
		t.Fatalf("flowEndReason = %d", fwd[ieFlowEndReason][0])
	}
	if fwd[ieFirewallEvent][0] != fwEventFlowDenied {
		t.Fatalf("firewallEvent = %d, want %d for an application-denied flow", fwd[ieFirewallEvent][0], fwEventFlowDenied)
	}
	if got := string(fwd[ieApplicationName]); got != "BitTorrent" {
		t.Fatalf("applicationName = %q", got)
	}
	// The reply record: responder -> initiator, its own counters and flags,
	// the interfaces the other way round, the same application and reason.
	if u32(rev[ieSourceIPv4Address]) != 0x5db8d822 || u32(rev[ieDestinationIPv4Address]) != 0x0a000005 {
		t.Fatal("reverse addresses not swapped")
	}
	if u16(rev[ieSourceTransportPort]) != 6881 || u16(rev[ieDestinationTransportPort]) != 51324 {
		t.Fatal("reverse ports not swapped")
	}
	if u32(rev[ieIngressInterface]) != 0 || u32(rev[ieEgressInterface]) != 1 {
		t.Fatal("reverse interfaces not swapped")
	}
	if u64(rev[iePacketDeltaCount]) != 30 || u64(rev[ieOctetDeltaCount]) != 4000 {
		t.Fatal("reverse counters wrong")
	}
	if u16(rev[ieTCPControlBits]) != 0x12 {
		t.Fatalf("reverse tcp flags = %#x", u16(rev[ieTCPControlBits]))
	}
	if string(rev[ieApplicationName]) != "BitTorrent" || rev[ieFlowEndReason][0] != dataplane.FlowEndIdle {
		t.Fatal("reverse record lost the application or the reason")
	}
}

// A flow that never saw a reply exports ONE record: a zero-count reverse
// record would be a row of nothing on the collector.
func TestFlowExportNoReplyIsOneRecord(t *testing.T) {
	c, ip := recvCollector(t)
	port := c.LocalAddr().(*net.UDPAddr).Port
	e := newTestExporter(t, testRegistry(), ip, port)
	e.exp.EmitForTest(dataplane.FlowRecordEvent{
		Src: v4in16(10, 0, 0, 5), Dst: v4in16(1, 1, 1, 1), Proto: 17, Packets: 3, Bytes: 300,
	})
	e.sendTemplates()
	e.drainOnce(nil)
	var data []byte
	for _, m := range readMessages(t, c, 2) {
		if d, ok := parseSets(t, m)[flowTemplateV4]; ok {
			data = d
		}
	}
	v4, _, _ := templatesOf(e)
	if n := len(decodeRecords(t, v4, data)); n != 1 {
		t.Fatalf("got %d records, want 1", n)
	}
}

// The options template names every interface, scoped by the same index the
// data records carry, so a collector can label them.
func TestFlowExportInterfaceNames(t *testing.T) {
	c, ip := recvCollector(t)
	port := c.LocalAddr().(*net.UDPAddr).Port
	e := newTestExporter(t, testRegistry(), ip, port)
	e.sendTemplates()
	var data []byte
	for _, m := range readMessages(t, c, 1) {
		if d, ok := parseSets(t, m)[flowTemplateIfNames]; ok {
			data = d
		}
	}
	if data == nil {
		t.Fatal("no interface-name records arrived")
	}
	_, _, ifNames := templatesOf(e)
	recs := decodeRecords(t, ifNames, data)
	got := map[uint32]string{}
	for _, r := range recs {
		got[u32(r[ieIngressInterface])] = strings.TrimRight(string(r[ieInterfaceName]), "\x00")
	}
	want := map[uint32]string{1: "eth0", 2: "eth1", 3: "eth1.100"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for id, name := range want {
		if got[id] != name {
			t.Fatalf("interface %d = %q, want %q", id, got[id], name)
		}
	}
}

// IPv6 flows export under their own template, with 16-octet addresses and a
// 16-octet next hop.
func TestFlowExportV6Record(t *testing.T) {
	c, ip := recvCollector(t)
	port := c.LocalAddr().(*net.UDPAddr).Port
	reg := testRegistry()
	e := newTestExporter(t, reg, ip, port)

	var src, dst [16]byte
	src[0], src[1], src[15] = 0x20, 0x01, 0x10
	dst[0], dst[1], dst[15] = 0x20, 0x01, 0x20
	tls, _ := reg.Lookup("TLS")
	e.exp.EmitForTest(dataplane.FlowRecordEvent{
		Src: src, Dst: dst, V6: true, SrcPort: 40000, DstPort: 443, Proto: 6,
		StartMilli: 1, EndMilli: 2, Packets: 7, Bytes: 700, RevPackets: 5, RevBytes: 500, App: tls,
		Reason: dataplane.FlowEndForced,
	})
	e.sendTemplates()
	e.drainOnce(nil)

	var data []byte
	for _, m := range readMessages(t, c, 2) {
		if d, ok := parseSets(t, m)[flowTemplateV6]; ok {
			data = d
		}
	}
	if data == nil {
		t.Fatal("no v6 data record arrived")
	}
	_, v6, _ := templatesOf(e)
	recs := decodeRecords(t, v6, data)
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2", len(recs))
	}
	fwd, rev := recs[0], recs[1]
	if string(fwd[ieSourceIPv6Address]) != string(src[:]) || string(fwd[ieDestinationIPv6Address]) != string(dst[:]) {
		t.Fatal("v6 addresses wrong")
	}
	if len(fwd[ieIPNextHopIPv6Address]) != 16 {
		t.Fatal("v6 next hop is not 16 octets")
	}
	if fwd[ieFlowEndReason][0] != dataplane.FlowEndForced {
		t.Fatalf("flowEndReason = %d, want forced (a clear)", fwd[ieFlowEndReason][0])
	}
	if fwd[ieFirewallEvent][0] != fwEventFlowDeleted {
		t.Fatalf("firewallEvent = %d", fwd[ieFirewallEvent][0])
	}
	if string(rev[ieSourceIPv6Address]) != string(dst[:]) || u64(rev[iePacketDeltaCount]) != 5 {
		t.Fatal("v6 reverse record wrong")
	}
	if string(fwd[ieApplicationName]) != "TLS" {
		t.Fatalf("applicationName = %q", fwd[ieApplicationName])
	}
}

// Both families in one drain: two templates, two data sets, one exporter.
func TestFlowExportMixedFamilies(t *testing.T) {
	c, ip := recvCollector(t)
	port := c.LocalAddr().(*net.UDPAddr).Port
	e := newTestExporter(t, testRegistry(), ip, port)
	var v6src [16]byte
	v6src[0] = 0x20
	for i := 0; i < 10; i++ {
		e.exp.EmitForTest(dataplane.FlowRecordEvent{
			Src: v4in16(10, 0, 0, byte(i)), Dst: v4in16(1, 1, 1, 1), Proto: 17, Packets: 1, Bytes: 100,
		})
		e.exp.EmitForTest(dataplane.FlowRecordEvent{
			Src: v6src, V6: true, Proto: 6, Packets: 1, Bytes: 100,
		})
	}
	e.sendTemplates()
	e.drainOnce(nil)
	v4Sets, v6Sets := 0, 0
	for _, m := range readMessages(t, c, 2) {
		sets := parseSets(t, m)
		if d, ok := sets[flowTemplateV4]; ok {
			v4Sets += len(d)
		}
		if d, ok := sets[flowTemplateV6]; ok {
			v6Sets += len(d)
		}
	}
	if v4Sets == 0 || v6Sets == 0 {
		t.Fatalf("mixed drain produced v4=%d v6=%d octets", v4Sets, v6Sets)
	}
}

// A full buffer drops records and COUNTS them — an attribution hole an
// operator can see, never a silent one.
func TestFlowExportBoundedAndCounted(t *testing.T) {
	exp := dataplane.NewFlowExporter(64)
	for i := 0; i < 10000; i++ {
		exp.EmitForTest(dataplane.FlowRecordEvent{Proto: 6, Packets: 1})
	}
	st := exp.Stats()
	if st.Dropped == 0 {
		t.Fatal("an overflowing buffer dropped nothing")
	}
	if st.Buffered > st.Capacity {
		t.Fatalf("buffered %d exceeds capacity %d", st.Buffered, st.Capacity)
	}
	if st.Emitted+st.Dropped != 10000 {
		t.Fatalf("emitted %d + dropped %d != 10000", st.Emitted, st.Dropped)
	}
	// After a drain the buffer accepts again — a collector outage is
	// survivable, not terminal.
	exp.Drain(nil)
	before := exp.Stats().Dropped
	exp.EmitForTest(dataplane.FlowRecordEvent{Proto: 6})
	if exp.Stats().Dropped != before {
		t.Fatal("a drained buffer still refused a record")
	}
}

func v4in16(a, b, c, d byte) [16]byte {
	var out [16]byte
	out[12], out[13], out[14], out[15] = a, b, c, d
	return out
}
