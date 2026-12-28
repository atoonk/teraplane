package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// TestSolicitationAtTheEndOfItsBuffer: a solicitation without an option is 8 bytes shorter
// than the answer, which is made in the same buffer. The answer is the same wherever the
// solicitation lies, up to the buffer's last byte.
func TestSolicitationAtTheEndOfItsBuffer(t *testing.T) {
	_, host := borderHost(0)
	us := host
	us[15] = 1
	ns := mkNS(0, host, us, greHostMAC)
	ns = ns[:len(ns)-8]
	binary.BigEndian.PutUint16(ns[EthHeaderLen+4:], 24)
	icmp := ns[EthHeaderLen+IPv6HeaderLen:]
	icmp[2], icmp[3] = 0, 0
	putICMP6Checksum(ns[EthHeaderLen:], icmp)

	answer := func(vector bool, capacity, off int) []byte {
		t.Helper()
		dp := borderRouted(t)
		dp.Pool = newOwnPool(8, capacity, capacity+64)
		dp.Pool.EnableDebug()
		dp.Pool.AllocN(make([]BufferID, 3))
		id, _ := dp.Pool.Alloc()
		copy(dp.Pool.Data(id)[off:], ns)
		dp.Pool.Meta(id).Reset(uint16(off), uint16(len(ns)), 0)
		var out []byte
		dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = append(out, b...) }
		if src := (&oneFrame{id: id}); vector {
			dp.RunVector(src, 1, 1)
		} else {
			dp.RunScalar(src, 1, 1)
		}
		for id := range BufferID(dp.Pool.Cap()) {
			dp.Pool.checkGuard(id)
		}
		if free := dp.Pool.NumFree(); free != dp.Pool.Cap()-3 {
			t.Errorf("%d of %d buffers came back", free, dp.Pool.Cap()-3)
		}
		return out
	}
	for _, vector := range []bool{true, false} {
		for _, capacity := range poolTiers {
			want := answer(vector, capacity, Headroom)
			if len(want) != len(ns)+8 || want[EthHeaderLen+IPv6HeaderLen] != icmp6NeighAdv {
				t.Fatalf("vector %v, buffers of %d: no answer: % x", vector, capacity, want)
			}
			for free := range 10 {
				if got := answer(vector, capacity, capacity-len(ns)-free); !bytes.Equal(got, want) {
					t.Errorf("vector %v, buffers of %d, %d bytes behind it: % x, want % x", vector, capacity, free, got, want)
				}
			}
		}
	}
}

// oneFrame is a Source with one packet that is in its buffer already.
type oneFrame struct{ id BufferID }

func (s *oneFrame) Read(_ *Dataplane, f *Frame, _ int) int {
	f.Buffers[f.N] = s.id
	f.N++
	return 1
}

func (s *oneFrame) Close() error { return nil }
