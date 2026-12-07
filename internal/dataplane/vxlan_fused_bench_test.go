package dataplane

// Measurement-driven investigation of the teraplane-vs-VPP VXLAN cycle gap
// (~261 cyc/pkt teraplane vs ~86 cyc/pkt VPP). These are BENCHMARK-ONLY experiments:
// a fused single-loop path that does byte-identical VXLAN forwarding work while
// bypassing graph/node transitions, plus controlled variants that isolate each
// structural cost. Nothing here is production; the fused path establishes the
// achievable lower bound and attributes the gap.
//
// Run:  go test ./internal/dataplane -run x -bench 'VXLANExp' -benchtime=... -count=..
// Cycles: wrap the compiled binary in `perf stat -e cycles` (see the writeup).

import (
	"encoding/binary"
	"testing"
)

const expBatch = 64 // packets per iteration (one frame's worth)

// expRig builds the known-unicast VXLAN egress setup and a batch of pristine
// inner-frame buffers, and returns a reset() that restores their metadata so a
// benchmark can re-run the (destructive) encap over the same buffers. The inner
// bytes survive because encap/rewrite prepend into headroom, before DataOff.
func expRig(tb testing.TB) (dp *Dataplane, tun *vxlanTunnel, bdIdx uint16, ids []BufferID, reset func()) {
	tb.Helper()
	dp, tunIf := vxlanRig(tb)
	tenantDst := [6]byte{2, 0xbb, 0, 0, 0, 0x02}
	dp.AddL2FibStatic(1, tenantDst, tunIf)
	tun = dp.ifs.entries[tunIf].vxlanTun
	bdIdx = dp.BdIndex(1)

	const baseOff = Headroom // 64 bytes headroom covers the 36B encap + 14B underlay L2
	ids = make([]BufferID, expBatch)
	innerLens := make([]int, expBatch)
	for i := range ids {
		id, ok := dp.Pool.Alloc()
		if !ok {
			tb.Fatal("pool exhausted")
		}
		// 64B tenant frame, varied 5-tuple for realistic entropy spread.
		f := memifExpFrame(tenantDst, [6]byte{2, 0xaa, 0, 0, 0, byte(i)},
			0x0a000100|uint32(i&0xff), 0x14000000|uint32(i&0xffff)<<4|0x05,
			uint16(1000+i%64), uint16(2000+i%64))
		copy(dp.Pool.Data(id)[baseOff:], f)
		ids[i] = id
		innerLens[i] = len(f)
	}
	reset = func() {
		for i, id := range ids {
			m := dp.Pool.Meta(id)
			m.DataOff = baseOff
			m.Length = uint16(innerLens[i])
			m.L3Off = EthHeaderLen
			m.InputIf = 0
			m.NextHop = 0
			m.OutputIf = 0
			m.Error = 0
			m.GSOType = 0
		}
	}
	return dp, tun, bdIdx, ids, reset
}

// memifExpFrame: a 64B Ethernet/IPv4/UDP tenant frame.
func memifExpFrame(dst, src [6]byte, sip, dip uint32, sport, dport uint16) []byte {
	f := make([]byte, 64)
	copy(f[0:6], dst[:])
	copy(f[6:12], src[:])
	binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
	ip := f[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 50)
	ip[8] = 64
	ip[9] = 17
	binary.BigEndian.PutUint32(ip[12:16], sip)
	binary.BigEndian.PutUint32(ip[16:20], dip)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:20]))
	binary.BigEndian.PutUint16(ip[20:22], sport)
	binary.BigEndian.PutUint16(ip[22:24], dport)
	return f
}

// fusedVXLANOne does the equivalent work of l2-input(learn+lookup) ->
// l2-output(encap) -> ip4-lookup(outer) -> ip4-rewrite for ONE known-unicast
// packet, in a single function with no node transitions. Byte-identical output.
func (dp *Dataplane) fusedVXLANOne(id BufferID, bdIdx uint16, tun *vxlanTunnel) {
	m := dp.Pool.Meta(id)
	buf := dp.Pool.Data(id)
	off := int(m.DataOff)
	data := buf[off : off+int(m.Length)]
	// l2-input: learn source, look up destination (-> the tunnel).
	if data[6]&1 == 0 {
		dp.l2fib.learn(l2Key(bdIdx, macU64(data[6:12])), m.InputIf)
	}
	_, _ = dp.l2fib.lookup(l2Key(bdIdx, macU64(data[0:6])))
	// l2-output: VXLAN encap (entropy src port + incremental IP csum).
	dp.encapVXLAN4(m, buf, tun)
	// ip4-lookup: resolve the outer destination (the remote VTEP).
	o := int(m.DataOff)
	dst := binary.BigEndian.Uint32(buf[o+16 : o+20])
	m.NextHop = dp.v4Fibs[dp.ifV4Fib[m.InputIf]].Lookup(dst)
	// ip4-rewrite: outer TTL--/csum + underlay L2 rewrite.
	dp.rewriteIPv4(0, m, buf)
}

// TestVXLANFusedByteIdentical proves the fused path produces exactly the same
// wire bytes as the real graph for the same input.
func TestVXLANFusedByteIdentical(t *testing.T) {
	// graph reference.
	dpg, _, _, gids, greset := expRig(t)
	greset()
	var gout []byte
	dpg.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		if gout == nil {
			gout = append([]byte(nil), b...)
		}
	}
	f := dpg.GetFrame()
	f.Buffers[0] = gids[0]
	f.N = 1
	dpg.SendFrame(dpg.EthernetInput, f)
	dpg.RunPending()

	// fused.
	dpf, tun, bdIdx, fids, freset := expRig(t)
	freset()
	dpf.fusedVXLANOne(fids[0], bdIdx, tun)
	mf := dpf.Pool.Meta(fids[0])
	fout := dpf.Pool.Data(fids[0])[mf.DataOff : int(mf.DataOff)+int(mf.Length)]

	if gout == nil {
		t.Fatal("graph produced no output")
	}
	if string(gout) != string(fout) {
		t.Fatalf("fused != graph:\n graph %x\n fused %x", gout, fout)
	}
}

// retainSink keeps tx buffers alive (no free) so a benchmark can reset + reuse
// the same buffer set across iterations.
type retainSink struct{}

func (retainSink) Write(dp *Dataplane, f *Frame) {}
func (retainSink) Close() error                  { return nil }

// BenchmarkVXLANExpHarness is the reset-only cost (subtract from every variant).
func BenchmarkVXLANExpHarness(b *testing.B) {
	_, _, _, _, reset := expRig(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reset()
	}
}

// BenchmarkVXLANExpGraph: the real vector graph (classify -> l2-input ->
// l2-output/encap -> ip4-lookup -> ip4-rewrite -> tx), full node dispatch.
func BenchmarkVXLANExpGraph(b *testing.B) {
	dp, _, _, ids, reset := expRig(b)
	dp.Sink = retainSink{}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reset()
		f := dp.GetFrame()
		for _, id := range ids {
			f.Buffers[f.N] = id
			f.N++
		}
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
}

// BenchmarkVXLANExpFusedCall: fused single loop, per-packet outer lookup, using
// the production encapVXLAN4 + rewriteIPv4 (byte-identical). No graph plumbing.
func BenchmarkVXLANExpFusedCall(b *testing.B) {
	dp, tun, bdIdx, ids, reset := expRig(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reset()
		for _, id := range ids {
			dp.fusedVXLANOne(id, bdIdx, tun)
		}
	}
}

// BenchmarkVXLANExpFusedCachedAdj: as FusedCall but the underlay adjacency is
// resolved ONCE (a batched VXLAN node knows its tunnel's remote VTEP), removing
// the per-packet ip4-lookup. Isolates the outer-lookup cost.
func BenchmarkVXLANExpFusedCachedAdj(b *testing.B) {
	dp, tun, bdIdx, ids, reset := expRig(b)
	// resolve the adjacency for the remote VTEP once.
	reset()
	dp.fusedVXLANOne(ids[0], bdIdx, tun)
	adjIdx := dp.Pool.Meta(ids[0]).NextHop
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reset()
		for _, id := range ids {
			m := dp.Pool.Meta(id)
			buf := dp.Pool.Data(id)
			off := int(m.DataOff)
			data := buf[off : off+int(m.Length)]
			if data[6]&1 == 0 {
				dp.l2fib.learn(l2Key(bdIdx, macU64(data[6:12])), m.InputIf)
			}
			_, _ = dp.l2fib.lookup(l2Key(bdIdx, macU64(data[0:6])))
			dp.encapVXLAN4(m, buf, tun)
			m.NextHop = adjIdx // cached, no per-packet FIB lookup
			dp.rewriteIPv4(0, m, buf)
		}
	}
}

// fusedInline hand-inlines encapVXLAN4 + rewriteIPv4 (cached adjacency rw/port)
// into one body — no function-call boundaries. doHash=true is byte-identical to
// production; doHash=false substitutes a constant source port (isolates entropy).
func (dp *Dataplane) fusedInline(id BufferID, bdIdx uint16, tun *vxlanTunnel, rw []byte, port uint16, doHash bool) {
	m := dp.Pool.Meta(id)
	buf := dp.Pool.Data(id)
	start := int(m.DataOff)
	innerLen := int(m.Length)
	data := buf[start : start+innerLen]
	if data[6]&1 == 0 {
		dp.l2fib.learn(l2Key(bdIdx, macU64(data[6:12])), m.InputIf)
	}
	_, _ = dp.l2fib.lookup(l2Key(bdIdx, macU64(data[0:6])))
	enc := tun.encap
	encLen := len(enc)
	newOff := start - encLen
	copy(buf[newOff:start], enc)
	sp := uint16(vxlanSrcPortBase)
	if doHash {
		sp = vxlanSrcPort(buf, start, innerLen)
	}
	binary.BigEndian.PutUint16(buf[newOff+20:newOff+22], sp)
	total := uint16(encLen + innerLen)
	binary.BigEndian.PutUint16(buf[newOff+2:newOff+4], total)
	csum := tun.ipCsumBase + uint32(total)
	csum = (csum & 0xffff) + (csum >> 16)
	csum = (csum & 0xffff) + (csum >> 16)
	stored := ^uint16(csum) // encap checksum (ttl 64)
	// outer TTL 64->63: RFC 1624 incremental on the COMPLEMENTED value (+0x0100).
	buf[newOff+8] = 63
	c := uint32(stored) + 0x0100
	if c >= 0xffff {
		c++
	}
	binary.BigEndian.PutUint16(buf[newOff+10:newOff+12], uint16(c))
	binary.BigEndian.PutUint16(buf[newOff+24:newOff+26], uint16(8+vxlanHdrLen+innerLen))
	l2off := newOff - len(rw)
	copy(buf[l2off:newOff], rw)
	m.Length = uint16(innerLen + encLen + len(rw))
	m.DataOff = uint16(l2off)
	m.L3Off = uint16(len(rw))
	m.OutputIf = port
}

// adjRW resolves the cached underlay adjacency (rw bytes + port) once.
func (dp *Dataplane) expAdj(tun *vxlanTunnel, bdIdx uint16, id BufferID) ([]byte, uint16) {
	dp.fusedVXLANOne(id, bdIdx, tun)
	adj := &dp.Adj[dp.Pool.Meta(id).NextHop]
	return adj.rw(), adj.Port
}

func BenchmarkVXLANExpFusedInline(b *testing.B) {
	dp, tun, bdIdx, ids, reset := expRig(b)
	reset()
	rw, port := dp.expAdj(tun, bdIdx, ids[0])
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reset()
		for _, id := range ids {
			dp.fusedInline(id, bdIdx, tun, rw, port, true)
		}
	}
}

func BenchmarkVXLANExpFusedNoEntropy(b *testing.B) {
	dp, tun, bdIdx, ids, reset := expRig(b)
	reset()
	rw, port := dp.expAdj(tun, bdIdx, ids[0])
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reset()
		for _, id := range ids {
			dp.fusedInline(id, bdIdx, tun, rw, port, false)
		}
	}
}

// BenchmarkVXLANExpFused4: stage-interleaved over groups of 4 buffers so the
// independent load/compute chains overlap (a quad loop) — tests whether
// multi-packet processing recovers cycles without a vector-engine redesign.
func BenchmarkVXLANExpFused4(b *testing.B) {
	dp, tun, bdIdx, ids, reset := expRig(b)
	reset()
	rw, port := dp.expAdj(tun, bdIdx, ids[0])
	l2len := len(rw)
	enc := tun.encap
	encLen := len(enc)
	base := tun.ipCsumBase
	b.ResetTimer()
	for it := 0; it < b.N; it++ {
		reset()
		var m [4]*PacketBuffer
		var buf [4][]byte
		var start, innerLen [4]int
		for g := 0; g < len(ids); g += 4 {
			// stage A: gather metadata + learn/lookup (independent per lane)
			for j := 0; j < 4; j++ {
				id := ids[g+j]
				m[j] = dp.Pool.Meta(id)
				buf[j] = dp.Pool.Data(id)
				start[j] = int(m[j].DataOff)
				innerLen[j] = int(m[j].Length)
				d := buf[j][start[j] : start[j]+innerLen[j]]
				if d[6]&1 == 0 {
					dp.l2fib.learn(l2Key(bdIdx, macU64(d[6:12])), m[j].InputIf)
				}
				_, _ = dp.l2fib.lookup(l2Key(bdIdx, macU64(d[0:6])))
			}
			// stage B: entropy hashes (4 independent -> overlap the loads)
			var sp [4]uint16
			for j := 0; j < 4; j++ {
				sp[j] = vxlanSrcPort(buf[j], start[j], innerLen[j])
			}
			// stage C: encap + outer rewrite per lane
			for j := 0; j < 4; j++ {
				b4 := buf[j]
				no := start[j] - encLen
				copy(b4[no:start[j]], enc)
				binary.BigEndian.PutUint16(b4[no+20:no+22], sp[j])
				total := uint16(encLen + innerLen[j])
				binary.BigEndian.PutUint16(b4[no+2:no+4], total)
				c := base + uint32(total)
				c = (c & 0xffff) + (c >> 16)
				c = (c & 0xffff) + (c >> 16)
				st := uint32(^uint16(c)) + 0x0100
				if st >= 0xffff {
					st++
				}
				b4[no+8] = 63
				binary.BigEndian.PutUint16(b4[no+10:no+12], uint16(st))
				binary.BigEndian.PutUint16(b4[no+24:no+26], uint16(8+vxlanHdrLen+innerLen[j]))
				lo := no - l2len
				copy(b4[lo:no], rw)
				m[j].Length = uint16(innerLen[j] + encLen + l2len)
				m[j].DataOff = uint16(lo)
				m[j].L3Off = uint16(l2len)
				m[j].OutputIf = port
			}
		}
	}
}

func TestVXLANFusedInlineByteIdentical(t *testing.T) {
	dpg, _, _, gids, greset := expRig(t)
	greset()
	var gout []byte
	dpg.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		if gout == nil {
			gout = append([]byte(nil), b...)
		}
	}
	f := dpg.GetFrame()
	f.Buffers[0] = gids[0]
	f.N = 1
	dpg.SendFrame(dpg.EthernetInput, f)
	dpg.RunPending()

	dpf, tun, bdIdx, fids, freset := expRig(t)
	freset()
	rw, port := dpf.expAdj(tun, bdIdx, fids[1]) // resolve on a different buffer
	freset()
	dpf.fusedInline(fids[0], bdIdx, tun, rw, port, true)
	mf := dpf.Pool.Meta(fids[0])
	fout := dpf.Pool.Data(fids[0])[mf.DataOff : int(mf.DataOff)+int(mf.Length)]
	if string(gout) != string(fout) {
		t.Fatalf("fusedInline != graph:\n graph %x\n inline %x", gout, fout)
	}
}
