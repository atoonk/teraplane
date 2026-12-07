package dataplane

import (
	"testing"
	"time"
	"unsafe"
)

// The export sidecar: per-direction counters, TCP flags and ToS kept OFF the
// flow record, and the deltas an interim record leaves behind.

// Sizes are load-bearing: the record stays one cache line with the sidecar
// present, the sidecar itself is 48 bytes (the memory line in the docs), and
// the per-packet tracking context did not grow to carry the ToS byte.
func TestFlowExportSidecarSizes(t *testing.T) {
	if got := sizeofFlowRec(); got != 64 {
		t.Fatalf("flowRec is %d bytes, want 64", got)
	}
	if got := unsafe.Sizeof(flowExpSide{}); got != 48 {
		t.Fatalf("flowExpSide is %d bytes, want 48", got)
	}
	if got := unsafe.Sizeof(flowTrack{}); got != 48 {
		t.Fatalf("flowTrack is %d bytes, want 48", got)
	}
}

// exportRig is a tracked v4 rig with an exporter attached before any packet,
// so every flow is born with a sidecar. The clock is the table's epoch plus
// *now, which the test advances; the ACL node re-reads it every vector, so
// only dp.Clock — not dp.flowSec — pins it.
func exportRig(t *testing.T) (*Dataplane, *FlowHandle, *FlowExporter, *int64) {
	t.Helper()
	dp, h := flowRig(t, permitAll(), true)
	exp := NewFlowExporter(256)
	h.SetExporter(exp)
	now := h.ft.epoch + 10
	dp.Clock = func() time.Time { return time.Unix(now, 0) }
	return dp, h, exp, &now
}

// With the sidecar, a record carries the reply direction's own counters, the
// TCP flags per direction and the first packet's ToS — and the forward
// counters are the conversation total minus the reply.
func TestFlowExportPerDirectionCounters(t *testing.T) {
	dp, h, exp, now := exportRig(t)
	syn := mkV4TCPFull(0x0a000001, 0x0a000002, 1234, 80, tcpFlagSYN)
	syn[EthHeaderLen+1] = 0xb8 // ToS on the first packet only
	syn[EthHeaderLen+10], syn[EthHeaderLen+11] = 0, 0
	ck := ChecksumIPv4(syn[EthHeaderLen : EthHeaderLen+IPv4HeaderLen])
	syn[EthHeaderLen+10], syn[EthHeaderLen+11] = byte(ck>>8), byte(ck)
	sendPkt(t, dp, syn)
	sendPkt(t, dp, mkV4TCPFull(0x0a000002, 0x0a000001, 80, 1234, tcpFlagSYN|tcpFlagACK))
	sendPkt(t, dp, mkV4TCPFull(0x0a000001, 0x0a000002, 1234, 80, tcpFlagACK))
	sendPkt(t, dp, mkV4TCPFull(0x0a000001, 0x0a000002, 1234, 80, tcpFlagACK|tcpFlagPSH))
	sendPkt(t, dp, mkV4TCPFull(0x0a000002, 0x0a000001, 80, 1234, tcpFlagACK))

	h.Clear(FlowFilter{}, *now)
	recs := exp.Drain(nil)
	if len(recs) != 1 {
		t.Fatalf("%d records for one flow", len(recs))
	}
	r := recs[0]
	pkt := uint64(len(syn) - EthHeaderLen) // IP octets, not the frame
	if r.Packets != 3 || r.RevPackets != 2 {
		t.Fatalf("packets fwd=%d rev=%d, want 3/2", r.Packets, r.RevPackets)
	}
	if r.Bytes != 3*pkt || r.RevBytes != 2*pkt {
		t.Fatalf("bytes fwd=%d rev=%d, want %d/%d", r.Bytes, r.RevBytes, 3*pkt, 2*pkt)
	}
	if r.TCPFlagsFwd != tcpFlagSYN|tcpFlagACK|tcpFlagPSH || r.TCPFlagsRev != tcpFlagSYN|tcpFlagACK {
		t.Fatalf("tcp flags fwd=%#x rev=%#x", r.TCPFlagsFwd, r.TCPFlagsRev)
	}
	if r.ToS != 0xb8 {
		t.Fatalf("tos = %#x, want 0xb8", r.ToS)
	}
	if r.InIf != 0 {
		t.Fatalf("inIf = %d, want 0 (the rig's ingress port)", r.InIf)
	}
	if r.Reason != FlowEndForced {
		t.Fatalf("reason = %d", r.Reason)
	}
}

// An interim record carries what happened since the previous record, and the
// final record what happened after it: the two sum to the flow's totals, the
// interim one is marked active-timeout with the flow still alive, and a flow
// idle since its last record produces nothing on the walk.
func TestFlowExportInterimThenFinal(t *testing.T) {
	dp, h, exp, now := exportRig(t)
	fwd := mkL4(0x0a000001, 0x0a000002, protoUDP, 5000, 53)
	rev := mkL4(0x0a000002, 0x0a000001, protoUDP, 53, 5000)
	sendPkt(t, dp, fwd)
	sendPkt(t, dp, fwd)
	sendPkt(t, dp, rev)

	// Too young for the active timeout: the walk emits nothing.
	var cur FlowInterimCursor
	if n := h.ExportInterim(&cur, 1024, 60, *now+30); n != 0 {
		t.Fatalf("interim emitted %d records before the active timeout", n)
	}
	*now += 70
	sendPkt(t, dp, fwd) // keeps lastSeen moving
	if n := h.ExportInterim(&cur, 1024, 60, *now); n != 1 {
		t.Fatalf("interim emitted %d records, want 1", n)
	}
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("interim export ended the flow: %d active", got)
	}
	// Nothing new since: a second walk is silent.
	cur = FlowInterimCursor{}
	if n := h.ExportInterim(&cur, 1024, 60, *now+120); n != 0 {
		t.Fatalf("a flow idle since its last record emitted %d records", n)
	}
	sendPkt(t, dp, rev)
	sendPkt(t, dp, rev)
	h.Clear(FlowFilter{}, *now)

	recs := exp.Drain(nil)
	if len(recs) != 2 {
		t.Fatalf("%d records, want interim + final", len(recs))
	}
	in, fin := recs[0], recs[1]
	if in.Reason != FlowEndActive || fin.Reason != FlowEndForced {
		t.Fatalf("reasons %d then %d, want active then forced", in.Reason, fin.Reason)
	}
	if in.Packets != 3 || in.RevPackets != 1 {
		t.Fatalf("interim fwd=%d rev=%d, want 3/1", in.Packets, in.RevPackets)
	}
	if fin.Packets != 0 || fin.RevPackets != 2 {
		t.Fatalf("final fwd=%d rev=%d, want 0/2", fin.Packets, fin.RevPackets)
	}
	pkt := uint64(len(fwd) - EthHeaderLen) // IP octets, not the frame
	if in.Bytes+fin.Bytes != 3*pkt || in.RevBytes+fin.RevBytes != 3*pkt {
		t.Fatalf("bytes do not sum to the totals: fwd %d+%d rev %d+%d",
			in.Bytes, fin.Bytes, in.RevBytes, fin.RevBytes)
	}
	// The final record starts where the interim one ended.
	if fin.StartMilli != in.EndMilli {
		t.Fatalf("final starts at %d, interim ended at %d", fin.StartMilli, in.EndMilli)
	}
	if in.StartMilli != uint64(h.ft.epoch+10)*1000 {
		t.Fatalf("interim starts at %d, flow was created at %d", in.StartMilli, uint64(h.ft.epoch+10)*1000)
	}
}

// A flow whose every packet was already reported dies without a final record:
// a zero-count row tells a collector nothing.
func TestFlowExportSilentFinalWhenNothingNew(t *testing.T) {
	dp, h, exp, now := exportRig(t)
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 5000, 53))
	*now += 70
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 5000, 53)) // still active
	var cur FlowInterimCursor
	if n := h.ExportInterim(&cur, 1024, 60, *now); n != 1 {
		t.Fatalf("interim emitted %d", n)
	}
	h.Clear(FlowFilter{}, *now)
	if recs := exp.Drain(nil); len(recs) != 1 {
		t.Fatalf("%d records, want the interim one alone", len(recs))
	}
}

// A flow older than the active timeout but idle — a DNS query waiting out a
// 300 s UDP timeout — is not an active-timeout record: the walk leaves it to
// the idle expiry, which reports it whole with the end reason a collector
// expects.
func TestFlowExportIdleFlowIsNotInterim(t *testing.T) {
	dp, h, exp, now := exportRig(t)
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 5000, 53))
	*now += 70
	var cur FlowInterimCursor
	if n := h.ExportInterim(&cur, 1024, 60, *now); n != 0 {
		t.Fatalf("an idle flow produced %d interim records", n)
	}
	h.Clear(FlowFilter{}, *now)
	recs := exp.Drain(nil)
	if len(recs) != 1 || recs[0].Reason != FlowEndForced || recs[0].Packets != 1 {
		t.Fatalf("records %+v, want one final carrying the packet", recs)
	}
}

// Without a sidecar (exporter attached after the flow was born, or never) a
// record is the conversation total in the forward direction: what the record
// alone knows, never a fabricated split.
func TestFlowExportWithoutSidecarIsTotals(t *testing.T) {
	dp, h := flowRig(t, permitAll(), true)
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 5000, 53))
	sendPkt(t, dp, mkL4(0x0a000002, 0x0a000001, protoUDP, 53, 5000))
	exp := NewFlowExporter(64)
	h.ft.exporter = exp // the exporter without its sidecar
	h.Clear(FlowFilter{}, dp.flowClockUnix())
	recs := exp.Drain(nil)
	if len(recs) != 1 {
		t.Fatalf("%d records", len(recs))
	}
	if recs[0].Packets != 2 || recs[0].RevPackets != 0 || recs[0].TCPFlagsFwd != 0 {
		t.Fatalf("record without sidecar: fwd=%d rev=%d flags=%#x", recs[0].Packets, recs[0].RevPackets, recs[0].TCPFlagsFwd)
	}
}

// The sidecar is reset when a slot is reused: a flow born in a slot a dead
// flow left behind starts from zero, not from the old flow's reply count.
func TestFlowExportSidecarResetOnReuse(t *testing.T) {
	dp, h, exp, now := exportRig(t)
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 5000, 53))
	sendPkt(t, dp, mkL4(0x0a000002, 0x0a000001, protoUDP, 53, 5000))
	sendPkt(t, dp, mkL4(0x0a000002, 0x0a000001, protoUDP, 53, 5000))
	h.Clear(FlowFilter{}, *now)
	exp.Drain(nil)
	// The free list hands the same slot back.
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000003, protoUDP, 5001, 53))
	h.Clear(FlowFilter{}, *now)
	recs := exp.Drain(nil)
	if len(recs) != 1 || recs[0].Packets != 1 || recs[0].RevPackets != 0 {
		t.Fatalf("reused slot: %+v", recs)
	}
}

// A TCP flow closed by the REPLY side (the server's RST, or its FIN completing
// the pair) is reclaimed at the closed timeout, and the final record carries
// what the last interim did not. Before the fix the packet path handed
// expedite the reply's own key, which is not the key the wheel is guarded
// by, so the flow kept its established deadline (600 s): a 10 s iperf flow
// on the EC2 rig lost its last 3% until the daemon was stopped.
func TestFlowExportReplyCloseIsReclaimedAtClosedTimeout(t *testing.T) {
	dp, h, exp, now := exportRig(t)
	a, b := uint32(0x0a000001), uint32(0x0a000002)
	sendPkt(t, dp, mkTCPFlagsPkt(a, b, 40000, 5201, tcpFlagSYN))
	sendPkt(t, dp, mkTCPFlagsPkt(b, a, 5201, 40000, tcpFlagSYN|tcpFlagACK))
	for i := 0; i < 5; i++ {
		sendPkt(t, dp, mkTCPFlagsPkt(a, b, 40000, 5201, tcpFlagACK|tcpFlagPSH))
	}
	*now += 15
	sendPkt(t, dp, mkTCPFlagsPkt(a, b, 40000, 5201, tcpFlagACK|tcpFlagPSH))
	var cur FlowInterimCursor
	if n := h.ExportInterim(&cur, 1024, 10, *now); n != 1 {
		t.Fatalf("interim emitted %d records, want 1", n)
	}
	// The tail: two more data packets, then the server resets the connection.
	sendPkt(t, dp, mkTCPFlagsPkt(a, b, 40000, 5201, tcpFlagACK|tcpFlagPSH))
	sendPkt(t, dp, mkTCPFlagsPkt(a, b, 40000, 5201, tcpFlagACK|tcpFlagPSH))
	sendPkt(t, dp, mkTCPFlagsPkt(b, a, 5201, 40000, tcpFlagRST|tcpFlagACK))
	closedAt := *now
	for s := int64(1); s <= 60 && h.Stats().Active != 0; s++ {
		*now = closedAt + s
		h.SweepControlPlane(*now)
	}
	if got := h.Stats().Active; got != 0 {
		t.Fatalf("a flow reset by the reply side is still live 60 s later (tcpClosed timeout is %d s)", h.ft.timeouts.tcpClosed)
	}
	if lived := *now - closedAt; lived > int64(h.ft.timeouts.tcpClosed)+2*flowTickSec {
		t.Fatalf("reclaimed %d s after the reset, want about the closed timeout (%d s)", lived, h.ft.timeouts.tcpClosed)
	}
	recs := exp.Drain(nil)
	if len(recs) != 2 {
		t.Fatalf("%d records, want interim + final", len(recs))
	}
	in, fin := recs[0], recs[1]
	if in.Reason != FlowEndActive || fin.Reason != FlowEndIdle {
		t.Fatalf("reasons %d then %d, want active then idle", in.Reason, fin.Reason)
	}
	if in.Packets != 7 || in.RevPackets != 1 {
		t.Fatalf("interim fwd=%d rev=%d, want 7/1", in.Packets, in.RevPackets)
	}
	if fin.Packets != 2 || fin.RevPackets != 1 {
		t.Fatalf("final fwd=%d rev=%d, want 2/1 (the tail after the interim)", fin.Packets, fin.RevPackets)
	}
	if fin.TCPFlagsRev&tcpFlagRST == 0 {
		t.Fatalf("final reply flags %#x carry no RST", fin.TCPFlagsRev)
	}
}
