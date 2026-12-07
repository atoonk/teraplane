package runner

// The syslog sink: what actually lands on a collector.

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

var sinkEpoch = time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)

func testSyslogSink(t *testing.T, events ...string) *syslogSink {
	t.Helper()
	s := newSyslogSink(config.NATCollector{
		Address: "127.0.0.1", Port: 5514, Format: "syslog", Events: events,
	}, "router1", sinkEpoch)
	s.hostname = "router1"
	s.procID = "4242"
	return s
}

// TestSyslogBlockRecordFormat pins the record an abuse desk will actually read.
func TestSyslogBlockRecordFormat(t *testing.T) {
	s := testSyslogSink(t)
	got := string(s.encode(nil, dataplane.NATLogEvent{
		Kind:    dataplane.NATLogBlockAlloc,
		InAddr:  0x64400A0A, // 100.64.10.10
		VRF:     0,
		ExtAddr: 0xC6336450, // 198.51.100.80
		PortLo:  1024,
		PortHi:  1151,
		NowSec:  90,
	}))
	want := `<134>1 2026-08-14T12:01:30.000000Z router1 NAT 4242 PBADD ` +
		`[npblock SVLAN="0" IATYP="IPv4" ISADDR="100.64.10.10" ` +
		`XATYP="IPv4" XSADDR="198.51.100.80" PBLO="1024" PBHI="1151"]`
	if got != want {
		t.Fatalf("block record changed\n got: %s\nwant: %s", got, want)
	}
}

// TestSyslogEventTimestampIsAbsolute: the store stamps events with seconds
// since its own construction, so the exporter is the only place absolute time
// gets attached. Getting this wrong would put every record at the epoch.
func TestSyslogEventTimestampIsAbsolute(t *testing.T) {
	s := testSyslogSink(t)
	for _, secs := range []uint32{0, 1, 3600, 86400} {
		got := string(s.encode(nil, dataplane.NATLogEvent{
			Kind: dataplane.NATLogBlockAlloc, InAddr: 1, NowSec: secs,
		}))
		want := sinkEpoch.Add(time.Duration(secs) * time.Second).Format("2006-01-02T15:04:05")
		if !strings.Contains(got, want) {
			t.Errorf("event at +%ds rendered without %q: %s", secs, want, got)
		}
	}
}

// TestSyslogMsgIDPerEvent: each event kind gets its own MSGID, which is what a
// collector filters and routes on.
func TestSyslogMsgIDPerEvent(t *testing.T) {
	s := testSyslogSink(t, config.LogEventPortBlocks, config.LogEventExhaustion, config.LogEventQuota)
	cases := []struct {
		kind dataplane.NATLogKind
		want string
	}{
		{dataplane.NATLogBlockAlloc, "PBADD"},
		{dataplane.NATLogBlockFree, "PBDEL"},
		{dataplane.NATLogBlockActive, "PBACT"},
		{dataplane.NATLogPoolExhaust, "POOLEX"},
		{dataplane.NATLogQuota, "QUOTA"},
	}
	for _, tc := range cases {
		got := string(s.encode(nil, dataplane.NATLogEvent{Kind: tc.kind, InAddr: 1}))
		if !strings.Contains(got, " "+tc.want+" ") {
			t.Errorf("%v did not render MSGID %s: %s", tc.kind, tc.want, got)
		}
	}
}

// TestSyslogSeverityEscalatesRefusals: block lifecycle is informational, but a
// subscriber being refused service is a warning — so an operator's existing
// severity-based routing escalates it without a content filter.
func TestSyslogSeverityEscalatesRefusals(t *testing.T) {
	s := testSyslogSink(t, config.LogEventPortBlocks, config.LogEventExhaustion, config.LogEventQuota)
	info := string(s.encode(nil, dataplane.NATLogEvent{Kind: dataplane.NATLogBlockAlloc, InAddr: 1}))
	if !strings.HasPrefix(info, "<134>") { // local0.info
		t.Errorf("block record priority = %.5s, want <134> (local0.info)", info)
	}
	for _, k := range []dataplane.NATLogKind{dataplane.NATLogPoolExhaust, dataplane.NATLogQuota} {
		warn := string(s.encode(nil, dataplane.NATLogEvent{Kind: k, InAddr: 1}))
		if !strings.HasPrefix(warn, "<132>") { // local0.warning
			t.Errorf("%v priority = %.5s, want <132> (local0.warning)", k, warn)
		}
	}
}

// TestSyslogBlockRecordHasNoProto: our blocks serve TCP, UDP and ICMP alike, so
// emitting a protocol to fill the column would be a fiction.
func TestSyslogBlockRecordHasNoProto(t *testing.T) {
	s := testSyslogSink(t)
	got := string(s.encode(nil, dataplane.NATLogEvent{
		Kind: dataplane.NATLogBlockAlloc, InAddr: 1,
	}))
	if strings.Contains(got, "PROTO=") {
		t.Fatalf("block record carries a protocol it does not have: %s", got)
	}
}

// TestSyslogEventSelection: a collector must only receive what it asked for.
func TestSyslogEventSelection(t *testing.T) {
	blocksOnly := testSyslogSink(t, config.LogEventPortBlocks)
	if !blocksOnly.wants(dataplane.NATLogBlockAlloc) {
		t.Error("port-blocks collector rejects a block event")
	}
	if blocksOnly.wants(dataplane.NATLogQuota) {
		t.Error("port-blocks collector accepts a quota event it did not ask for")
	}

	nocOnly := testSyslogSink(t, config.LogEventQuota, config.LogEventExhaustion)
	if nocOnly.wants(dataplane.NATLogBlockAlloc) {
		t.Error("quota/exhaustion collector accepts block events")
	}
	if !nocOnly.wants(dataplane.NATLogQuota) || !nocOnly.wants(dataplane.NATLogPoolExhaust) {
		t.Error("quota/exhaustion collector rejects what it asked for")
	}

	// The default set: blocks, exhaustion and quota, but never sessions.
	def := testSyslogSink(t)
	if !def.wants(dataplane.NATLogBlockAlloc) || !def.wants(dataplane.NATLogQuota) ||
		!def.wants(dataplane.NATLogPoolExhaust) {
		t.Error("default event set is missing an affordable class")
	}
}

// TestSyslogDatagramRoundTrip is the one that proves records leave the box:
// a real UDP socket, a real listener, one datagram per record (RFC 5426 §3.1).
func TestSyslogDatagramRoundTrip(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no UDP loopback available: %v", err)
	}
	defer pc.Close()
	host, portStr, _ := net.SplitHostPort(pc.LocalAddr().String())
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port %q: %v", portStr, err)
	}

	sink := newSyslogSink(config.NATCollector{
		Address: host, Port: port, Format: "syslog",
	}, "router1", sinkEpoch)
	defer sink.Close()

	sink.Write([]dataplane.NATLogEvent{
		{Kind: dataplane.NATLogBlockAlloc, InAddr: 0x64400A0A, ExtAddr: 0xC6336450,
			PortLo: 1024, PortHi: 1151, NowSec: 5},
		{Kind: dataplane.NATLogBlockFree, InAddr: 0x64400A0A, ExtAddr: 0xC6336450,
			PortLo: 1024, PortHi: 1151, NowSec: 300},
	})

	buf := make([]byte, 4096)
	got := make([]string, 0, 2)
	pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	for i := 0; i < 2; i++ {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatalf("expected 2 datagrams, got %d: %v", i, err)
		}
		got = append(got, string(buf[:n]))
	}

	if !strings.Contains(got[0], "PBADD") || !strings.Contains(got[0], `ISADDR="100.64.10.10"`) {
		t.Errorf("first datagram is not the allocation record: %s", got[0])
	}
	if !strings.Contains(got[1], "PBDEL") {
		t.Errorf("second datagram is not the release record: %s", got[1])
	}
	// One message per datagram: neither may contain two records.
	for i, d := range got {
		if strings.Count(d, "<13") != 1 {
			t.Errorf("datagram %d carries more than one message (RFC 5426 3.1): %s", i, d)
		}
	}

	sent, failed, lastErr := sink.stats().stats()
	if sent != 2 || failed != 0 {
		t.Fatalf("counters wrong: sent=%d failed=%d lastErr=%q", sent, failed, lastErr)
	}
}

// TestSyslogUnreachableCollectorIsCountedNotFatal: a collector that is not
// there must cost counters, never the pipeline. A sender that
// drops on error and logs nothing leaves a gap nobody can see.
func TestSyslogUnreachableCollectorIsCountedNotFatal(t *testing.T) {
	// Port 1 on loopback: nothing listens, and a connected UDP socket gets
	// ICMP port-unreachable back, which surfaces on a subsequent write.
	sink := newSyslogSink(config.NATCollector{
		Address: "127.0.0.1", Port: 1, Format: "syslog",
	}, "router1", sinkEpoch)
	defer sink.Close()

	ev := dataplane.NATLogEvent{Kind: dataplane.NATLogBlockAlloc, InAddr: 1, PortLo: 1024, PortHi: 1151}
	for i := 0; i < 20; i++ {
		sink.Write([]dataplane.NATLogEvent{ev})
		time.Sleep(2 * time.Millisecond)
	}
	sent, failed, _ := sink.stats().stats()
	// Every record is written once (sent), and each one the kernel later
	// reports lost is counted failed as well; a datagram reported lost is
	// in both counters, so sent alone is the record count.
	if sent != 20 {
		t.Fatalf("20 records produced %d sent + %d failed; every record must be written once",
			sent, failed)
	}
	// The point is not that it fails — UDP to a dead port often "succeeds" —
	// but that the pipeline survives and the numbers add up.
}

// TestSyslogWriteAllocatesNothingSteadyState: the sink reuses one scratch
// buffer, so a steady record stream must not produce garbage for the collector
// to pause on.
func TestSyslogWriteAllocatesNothingSteadyState(t *testing.T) {
	s := testSyslogSink(t)
	ev := dataplane.NATLogEvent{
		Kind: dataplane.NATLogBlockAlloc, InAddr: 0x64400A0A, ExtAddr: 0xC6336450,
		PortLo: 1024, PortHi: 1151,
	}
	n := testing.AllocsPerRun(200, func() {
		s.buf = s.encode(s.buf[:0], ev)
	})
	if n != 0 {
		t.Fatalf("encoding a record allocated %v times, want 0", n)
	}
}
