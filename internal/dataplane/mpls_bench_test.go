package dataplane

// MPLS microbenchmarks — the M1 performance gates. One op == one packet
// through the FULL vector graph (ethernet-input onward), so ns/op is ns/pkt
// end to end and every variant pays the identical per-iteration template
// copy + alloc; the deltas between benchmarks are the real per-op costs.
//
// Gates (docs/DESIGN-MPLS.md): swap <= plain-IPv4 forward; impose <= IPv4 +
// 15ns; pop->v4 <= IPv4 + 10ns; zero allocations on every path.

import (
	"encoding/binary"
	"testing"
)

// benchMplsRun drives one template frame through the graph b.N times.
func benchMplsRun(b *testing.B, dp *Dataplane, port uint16, tmpl []byte, wantTx bool) {
	b.Helper()
	dp.Sink = nil
	f := dp.GetFrame()
	txBefore := dp.TxPackets
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id, ok := dp.Pool.Alloc()
		if !ok {
			b.Fatal("pool exhausted")
		}
		copy(dp.Pool.Data(id)[Headroom:], tmpl)
		dp.Pool.meta[id].Reset(Headroom, uint16(len(tmpl)), port)
		f.Buffers[0] = id
		f.N = 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	b.StopTimer()
	if wantTx && dp.TxPackets-txBefore != uint64(b.N) {
		b.Fatalf("only %d/%d packets forwarded: drops %v", dp.TxPackets-txBefore, b.N, dp.Drops)
	}
}

func benchIPv4Frame(dstMAC [6]byte) []byte {
	f := make([]byte, EthHeaderLen)
	copy(f[0:6], dstMAC[:])
	copy(f[6:12], mHostMAC[:])
	binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
	return append(f, mplsPayload4(mHostIP, 0x08080808, 64, 1000)...)
}

// BenchmarkMplsBaselineIPv4 is the gate reference: a plain IPv4 forward
// through the same rig and harness.
func BenchmarkMplsBaselineIPv4(b *testing.B) {
	dp := mplsRig(b)
	dp.AddRouteV4(0x08080000, 16, mCoreANH, 1)
	benchMplsRun(b, dp, 0, benchIPv4Frame(mIf0MAC), true)
}

func BenchmarkMplsSwap(b *testing.B) {
	dp := mplsRig(b)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
	tmpl := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, true, 60)}, mplsPayload4(mHostIP, 0x08080808, 64, 1000))
	benchMplsRun(b, dp, 1, tmpl, true)
}

func BenchmarkMplsSwapPush2(b *testing.B) {
	dp := mplsRig(b)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{17000, 16002}}})
	tmpl := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, true, 60)}, mplsPayload4(mHostIP, 0x08080808, 64, 1000))
	benchMplsRun(b, dp, 1, tmpl, true)
}

func BenchmarkMplsPHP(b *testing.B) {
	dp := mplsRig(b)
	dp.AddMplsSwap(16010, []MplsPath{{NextHop: mCoreBNH, IfID: 2}})
	tmpl := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16010, 0, true, 60)}, mplsPayload4(mHostIP, 0x08080808, 64, 1000))
	benchMplsRun(b, dp, 1, tmpl, true)
}

func BenchmarkMplsPopV4(b *testing.B) {
	dp := mplsRig(b)
	dp.AddMplsPop(16020, MplsPayloadV4, 0, true)
	tmpl := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16020, 0, true, 60)}, mplsPayload4(0x08080808, mHostIP, 64, 1000))
	benchMplsRun(b, dp, 1, tmpl, true)
}

func BenchmarkMplsImpose1(b *testing.B) {
	dp := mplsRig(b)
	dp.AddRouteV4Labels(0x08080000, 16, mCoreANH, 1, []uint32{16001})
	benchMplsRun(b, dp, 0, benchIPv4Frame(mIf0MAC), true)
}

func BenchmarkMplsImpose2(b *testing.B) {
	dp := mplsRig(b)
	dp.AddRouteV4Labels(0x08080000, 16, mCoreANH, 1, []uint32{17000, 24001})
	benchMplsRun(b, dp, 0, benchIPv4Frame(mIf0MAC), true)
}

func BenchmarkMplsImposeECMP(b *testing.B) {
	dp := mplsRig(b)
	dp.AddRouteV4MultiLabels(0x08080000, 16,
		[]uint32{mCoreANH, mCoreBNH}, []uint16{1, 2},
		[][]uint32{{16001}, {16002}}, nil)
	benchMplsRun(b, dp, 0, benchIPv4Frame(mIf0MAC), true)
}
