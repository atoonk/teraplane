package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// Tunnel-ingress TCP aggregation (tunnelgro.go). The decisive test is the
// round trip: segments merge into a train, the train traverses the graph once,
// and the software segmenter slices it back at a chain-incapable egress into a
// stream that is byte-equivalent to forwarding every segment individually.
// Everything else pins the merge rules the round trip cannot see.

// tgroRig is ttlRig4 plus a tailscale-style tunnel interface: route
// 203.0.0.0/8 leaves port 1, and packets enter through BeginTunnelRx exactly
// as tundev delivers them (bare IP, no L2).
func tgroRig(t *testing.T) (*Dataplane, uint16) {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.AddNeighborStatic(1, 0xcb000002, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddRouteV4(0xcb000000, 8, 0xcb000002, 1)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	// Port 1 must carry chains, because aggregation is deliberately gated on
	// a chain-capable egress (tunnelgro.go): merging for an egress that would
	// immediately software-segment buys nothing and reorders the batch.
	dp.SetPortGSOCapable(1, true)
	ts := dp.AddTunnelInterface([6]byte{0x02, 0x74, 0x73, 0, 0, 7})
	dp.SetTunnelGRO(true)
	return dp, ts
}

// tgroSeg builds one bare inner IPv4 TCP segment as wireguard would deliver
// it: valid IP header checksum (ip4-input verifies it) and a valid TCP
// checksum (the merge must not depend on it, but real traffic has one).
func tgroSeg(seq uint32, payload []byte, flags byte, opts []byte) []byte {
	ipLen := 20
	tcpLen := 20 + len(opts)
	p := make([]byte, ipLen+tcpLen+len(payload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:6], uint16(0x4000+seq&0xff)) // distinct IDs
	p[6] = 0x40                                                 // DF
	p[8] = 64
	p[9] = 6
	binary.BigEndian.PutUint32(p[12:16], 0x64400005) // 100.64.0.5
	binary.BigEndian.PutUint32(p[16:20], wan4)
	binary.BigEndian.PutUint16(p[10:12], ChecksumIPv4(p[:20]))
	tcp := p[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 40000)
	binary.BigEndian.PutUint16(tcp[2:4], 9001)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], 0x11223344)
	tcp[12] = byte(tcpLen/4) << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 512)
	copy(tcp[20:], opts)
	copy(p[20+tcpLen:], payload)
	pseudo := gsoRefSum(p[12:20]) + 6 + uint32(tcpLen+len(payload))
	binary.BigEndian.PutUint16(tcp[16:18], ^ChecksumFold(pseudo+ChecksumSum(p[20:])))
	return p
}

func tgroPayload(n int, salt byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)*3 + salt
	}
	return b
}

// tgroRun feeds segments through a tunnel batch and returns the frames that
// reached tx, in order.
func tgroRun(t *testing.T, dp *Dataplane, ts uint16, segs ...[]byte) [][]byte {
	t.Helper()
	var out [][]byte
	dp.TxHook = func(id BufferID, m *PacketBuffer, b []byte) {
		if m.GSOType != 0 {
			// A chain: gather it whole so the caller can inspect it.
			whole := make([]byte, dp.Pool.Total(id))
			dp.Pool.ChainInto(id, whole)
			out = append(out, whole)
			return
		}
		out = append(out, append([]byte(nil), b...))
	}
	batch := dp.BeginTunnelRx(ts)
	for _, s := range segs {
		batch.Add(s)
	}
	batch.Flush()
	dp.RunPending()
	dp.TxHook = nil
	return out
}

// tgroRunSeg aggregates with a chain-capable egress (which is what the ingress
// gate requires), then makes the egress incapable before the graph runs, so the
// SOFTWARE SEGMENTER has to reproduce the stream. That is the path a capability
// change mid-flight produces, and the strongest check of the merge: it must be
// reversible, byte for byte.
func tgroRunSeg(t *testing.T, dp *Dataplane, ts uint16, segs ...[]byte) [][]byte {
	t.Helper()
	var out [][]byte
	dp.TxHook = func(id BufferID, m *PacketBuffer, b []byte) {
		out = append(out, append([]byte(nil), b...))
	}
	batch := dp.BeginTunnelRx(ts)
	for _, s := range segs {
		batch.Add(s)
	}
	batch.Flush()
	dp.SetPortGSOCapable(1, false) // now the chain must be segmented
	dp.RunPending()
	dp.TxHook = nil
	dp.SetPortGSOCapable(1, true)
	return out
}

// The round trip: ten contiguous segments become one train, the incapable
// egress slices it back, and the receiver-visible TCP stream is byte-identical
// to the input, with TTL decremented exactly once and every checksum valid.
func TestTunnelGRORoundTripThroughSegmenter(t *testing.T) {
	dp, ts := tgroRig(t)

	const mss, n = 100, 10
	var segs [][]byte
	var wantPayload []byte
	for i := 0; i < n; i++ {
		pl := tgroPayload(mss, byte(i))
		segs = append(segs, tgroSeg(1000+uint32(i*mss), pl, tcpFlagACK, nil))
		wantPayload = append(wantPayload, pl...)
	}
	out := tgroRunSeg(t, dp, ts, segs...)

	if dp.TunnelGRO.Trains != 1 || dp.TunnelGRO.MergedSegs != n {
		t.Fatalf("trains=%d merged=%d, want 1 train of %d",
			dp.TunnelGRO.Trains, dp.TunnelGRO.MergedSegs, n)
	}
	if len(out) != n {
		t.Fatalf("egress produced %d packets, want %d slices", len(out), n)
	}
	var gotPayload []byte
	for i, seg := range out {
		if len(seg) != 14+20+20+mss {
			t.Fatalf("slice %d is %dB, want %d", i, len(seg), 14+20+20+mss)
		}
		ip := seg[14:]
		if ip[8] != 63 {
			t.Errorf("slice %d TTL=%d, want 63: the train must be decremented exactly once", i, ip[8])
		}
		if !gsoIPValid(seg, 20) {
			t.Errorf("slice %d has an invalid IP checksum", i)
		}
		if !gsoL4Valid(seg, true, 34, 6) {
			t.Errorf("slice %d has an invalid TCP checksum", i)
		}
		if got := binary.BigEndian.Uint32(seg[34+4 : 34+8]); got != 1000+uint32(i*mss) {
			t.Errorf("slice %d seq=%d, want %d", i, got, 1000+uint32(i*mss))
		}
		gotPayload = append(gotPayload, seg[14+20+20:]...)
	}
	if !bytes.Equal(gotPayload, wantPayload) {
		t.Fatal("reassembled payload differs from the input stream")
	}
}

// A capable egress carries the train as ONE chain with an honest descriptor.
func TestTunnelGROChainOnCapableEgress(t *testing.T) {
	dp, ts := tgroRig(t)

	const mss, n = 100, 8
	var segs [][]byte
	for i := 0; i < n; i++ {
		segs = append(segs, tgroSeg(uint32(i*mss), tgroPayload(mss, 1), tcpFlagACK, nil))
	}

	var heads []BufferID
	dp.TxHook = func(id BufferID, m *PacketBuffer, b []byte) {
		if m.GSOType != 0 {
			heads = append(heads, id)
			_, gsoSize, hdrLen, csumStart, csumOff := dp.Pool.GSO(id)
			if gsoSize != mss || hdrLen != 14+40 || csumStart != 14+20 || csumOff != 16 {
				t.Errorf("descriptor gsoSize=%d hdrLen=%d csumStart=%d csumOff=%d, want %d/%d/%d/16 "+
					"(the rewrite must have shifted it for the pushed Ethernet header)",
					gsoSize, hdrLen, csumStart, csumOff, mss, 14+40, 14+20)
			}
			if total := dp.Pool.Total(id); total != 14+40+n*mss {
				t.Errorf("chain total=%d, want %d", total, 14+40+n*mss)
			}
		}
	}
	batch := dp.BeginTunnelRx(ts)
	for _, s := range segs {
		batch.Add(s)
	}
	batch.Flush()
	dp.RunPending()
	dp.TxHook = nil

	if len(heads) != 1 {
		t.Fatalf("capable egress saw %d chains, want exactly 1", len(heads))
	}
}

// The merge rules, each pinned by what reaches tx.
func TestTunnelGROMergeRules(t *testing.T) {
	seg := func(seq uint32, flags byte) []byte { return tgroSeg(seq, tgroPayload(100, 9), flags, nil) }

	cases := []struct {
		name       string
		segs       [][]byte
		wantOut    int    // packets at a chain-incapable egress
		wantTrains uint64 // multi-segment trains built
	}{
		{"seq gap starts a new train", [][]byte{
			seg(0, tcpFlagACK), seg(100, tcpFlagACK),
			seg(500, tcpFlagACK), seg(600, tcpFlagACK),
		}, 4, 2},
		{"PSH closes the train", [][]byte{
			seg(0, tcpFlagACK), seg(100, tcpFlagACK), seg(200, tcpFlagACK|tcpFlagPSH),
			seg(300, tcpFlagACK),
		}, 4, 1}, // PSH merged into train 1; the trailer is a plain single
		{"FIN never merges", [][]byte{
			seg(0, tcpFlagACK), seg(100, 0x11 /* FIN|ACK */),
		}, 2, 0},
		{"a single segment stays plain", [][]byte{
			seg(0, tcpFlagACK),
		}, 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dp, ts := tgroRig(t)
			out := tgroRunSeg(t, dp, ts, tc.segs...)
			if len(out) != tc.wantOut {
				t.Errorf("egress packets=%d, want %d", len(out), tc.wantOut)
			}
			if dp.TunnelGRO.Trains != tc.wantTrains {
				t.Errorf("trains=%d, want %d", dp.TunnelGRO.Trains, tc.wantTrains)
			}
		})
	}
}

// A changed ack, window or option bytes must not merge: replicating the head's
// values across slices would rewrite what the peer actually sent.
func TestTunnelGROHeaderChangesFlush(t *testing.T) {
	base := func() []byte { return tgroSeg(0, tgroPayload(100, 2), tcpFlagACK, nil) }
	next := func() []byte { return tgroSeg(100, tgroPayload(100, 2), tcpFlagACK, nil) }

	mutate := map[string]func(p []byte){
		"ack":    func(p []byte) { binary.BigEndian.PutUint32(p[20+8:20+12], 0x99999999) },
		"window": func(p []byte) { binary.BigEndian.PutUint16(p[20+14:20+16], 77) },
		"ttl": func(p []byte) {
			p[8] = 32
			p[10], p[11] = 0, 0
			binary.BigEndian.PutUint16(p[10:12], ChecksumIPv4(p[:20]))
		},
	}
	for name, mut := range mutate {
		t.Run(name, func(t *testing.T) {
			dp, ts := tgroRig(t)
			a, b := base(), next()
			mut(b)
			out := tgroRun(t, dp, ts, a, b)
			if dp.TunnelGRO.Trains != 0 {
				t.Errorf("a %s change merged anyway (trains=%d)", name, dp.TunnelGRO.Trains)
			}
			if len(out) != 2 {
				t.Errorf("egress packets=%d, want 2 individually", len(out))
			}
		})
	}
}

// Identical TCP options merge (the timestamp case, ubiquitous in practice);
// differing option bytes do not.
func TestTunnelGROOptions(t *testing.T) {
	opts := []byte{0x01, 0x01, 0x08, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8} // NOP NOP TS
	dp, ts := tgroRig(t)
	out := tgroRunSeg(t, dp, ts,
		tgroSeg(0, tgroPayload(100, 3), tcpFlagACK, opts),
		tgroSeg(100, tgroPayload(100, 3), tcpFlagACK, opts),
	)
	if dp.TunnelGRO.Trains != 1 || len(out) != 2 {
		t.Fatalf("identical options: trains=%d out=%d, want 1 train sliced to 2", dp.TunnelGRO.Trains, len(out))
	}
	if len(out[0]) != 14+20+32+100 {
		t.Fatalf("slice carries %dB, want options replicated (%d)", len(out[0]), 14+20+32+100)
	}

	dp2, ts2 := tgroRig(t)
	opts2 := append([]byte(nil), opts...)
	opts2[8] = 0xEE // a different tsval
	out2 := tgroRunSeg(t, dp2, ts2,
		tgroSeg(0, tgroPayload(100, 3), tcpFlagACK, opts),
		tgroSeg(100, tgroPayload(100, 3), tcpFlagACK, opts2),
	)
	if dp2.TunnelGRO.Trains != 0 || len(out2) != 2 {
		t.Fatalf("differing options merged: trains=%d out=%d", dp2.TunnelGRO.Trains, len(out2))
	}
}

// Interleaved non-TCP traffic closes the train first, and ORDER IS PRESERVED.
// This is the property the egress-capability gate exists to protect: when a
// train was software-segmented instead of carried, its slices re-entered the
// graph as a new frame and landed AFTER packets that followed them in the
// batch. Measured before the gate: a FIN arriving right behind its own data
// was emitted BEFORE it. Kernel GRO preserves order and so must this.
func TestTunnelGROKeepsOrderAroundOtherTraffic(t *testing.T) {
	dp, ts := tgroRig(t)
	udp := make([]byte, 20+8+4)
	udp[0] = 0x45
	binary.BigEndian.PutUint16(udp[2:4], uint16(len(udp)))
	udp[8], udp[9] = 64, 17
	binary.BigEndian.PutUint32(udp[12:16], 0x64400005)
	binary.BigEndian.PutUint32(udp[16:20], wan4)
	binary.BigEndian.PutUint16(udp[10:12], ChecksumIPv4(udp[:20]))
	binary.BigEndian.PutUint16(udp[22:24], 9002)
	binary.BigEndian.PutUint16(udp[24:26], 12)

	out := tgroRun(t, dp, ts,
		tgroSeg(0, tgroPayload(100, 4), tcpFlagACK, nil),
		tgroSeg(100, tgroPayload(100, 4), tcpFlagACK, nil),
		udp,
		tgroSeg(200, tgroPayload(100, 4), tcpFlagACK, nil),
	)
	// The train rides the capable egress whole, so: chain, UDP, trailing single.
	if len(out) != 3 {
		t.Fatalf("egress packets=%d, want 3 (one chain + udp + one single)", len(out))
	}
	if got := out[0][14+9]; got != 6 {
		t.Errorf("packet 1 proto=%d, want the TCP train first", got)
	}
	if got := out[1][14+9]; got != 17 {
		t.Errorf("packet 2 proto=%d, want the UDP packet second: order was not preserved", got)
	}
	if got := out[2][14+9]; got != 6 {
		t.Errorf("packet 3 proto=%d, want the trailing TCP segment last", got)
	}
}

// A FIN right behind its own data must never overtake it.
func TestTunnelGROFINNeverOvertakesItsData(t *testing.T) {
	dp, ts := tgroRig(t)
	out := tgroRun(t, dp, ts,
		tgroSeg(0, tgroPayload(100, 4), tcpFlagACK, nil),
		tgroSeg(100, tgroPayload(100, 4), tcpFlagACK, nil),
		tgroSeg(200, tgroPayload(50, 4), 0x11 /* FIN|ACK */, nil),
	)
	if len(out) != 2 {
		t.Fatalf("egress packets=%d, want 2 (the train, then the FIN)", len(out))
	}
	if seq := binary.BigEndian.Uint32(out[0][34+4 : 34+8]); seq != 0 {
		t.Errorf("first packet seq=%d, want the data train (seq 0)", seq)
	}
	if flags := out[1][34+13]; flags&0x01 == 0 {
		t.Errorf("second packet flags=%#x, want the FIN last", flags)
	}
}

// The segment cap closes a train and the next segment starts fresh; nothing is
// lost across the boundary.
func TestTunnelGROSegCap(t *testing.T) {
	dp, ts := tgroRig(t)
	const mss = 100
	var segs [][]byte
	n := tunnelGROMaxSegs + 3
	for i := 0; i < n; i++ {
		segs = append(segs, tgroSeg(uint32(i*mss), tgroPayload(mss, 5), tcpFlagACK, nil))
	}
	out := tgroRunSeg(t, dp, ts, segs...)
	if len(out) != n {
		t.Fatalf("egress packets=%d, want %d", len(out), n)
	}
	if dp.TunnelGRO.Trains != 2 {
		t.Fatalf("trains=%d, want 2 (cap plus remainder)", dp.TunnelGRO.Trains)
	}
}

// Nothing leaks: every buffer the aggregator touches is back in the pool after
// the run, trains and singles alike.
func TestTunnelGROConservesBuffers(t *testing.T) {
	dp, ts := tgroRig(t)
	before := dp.Pool.NumFree()
	var segs [][]byte
	for i := 0; i < 30; i++ {
		segs = append(segs, tgroSeg(uint32(i*100), tgroPayload(100, 6), tcpFlagACK, nil))
	}
	_ = tgroRun(t, dp, ts, segs...)
	if after := dp.Pool.NumFree(); after != before {
		t.Fatalf("pool free %d -> %d: buffers leaked", before, after)
	}
}
