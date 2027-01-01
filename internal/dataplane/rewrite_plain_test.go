package dataplane

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
)

// TestRewritePlainMatchesRun: ip4RewritePlain in front of ip4RewriteRun leaves
// everything as ip4RewriteRun alone does. Two equal dataplanes get the same
// random adjacencies, interfaces and packets, also such as no configuration
// makes (a header length that nothing has, a rewrite kept apart, counters that
// are too short, a packet without room for its header), and every byte, every
// packet's metadata, the counters, the arcs and where the loops stop have to be
// the same. Much of what it makes ends in a panic of ip4RewriteRun, as it would
// without the new loop: then both have to be at the same point with the same
// state. What needs ip4RewriteSpecial is left as it is, by both.
func TestRewritePlainMatchesRun(t *testing.T) {
	cnt := map[string]int{}
	total, plain, panics, full := 0, 0, 0, 0
	rounds := 20000
	if testing.Short() {
		rounds = 2000
	}
	dps := [3][2]*Dataplane{}
	for g := range dps {
		for s := range 2 {
			dp := NewForwarder(Config{Routes: 64})
			dp.Pool = newOwnPool(40, 300, 300+[]int{0, 64, 212}[g])
			dps[g][s] = dp
			for len(dp.ifs.entries) < 12 {
				dp.ifs.entries = append(dp.ifs.entries, dp.ifs.entries[0])
			}
		}
	}
	for seed := 0; seed < rounds; seed++ {
		r := rand.New(rand.NewSource(int64(seed)))
		pair := dps[seed%3]
		// configuration
		nA := 6
		adjs := make([]Adjacency, nA)
		easy := r.Intn(3) != 0
		for a := range adjs {
			x := &adjs[a]
			r.Read(x.L2[:])
			x.L2Len = []uint8{14, 18, 14, 18, 14, 18, 0, 4, 22, 46}[r.Intn(10)]
			if easy {
				x.L2Len = []uint8{14, 18}[r.Intn(2)]
			}
			if x.L2Len > 18 || (!easy && r.Intn(12) == 0 && x.L2Len > 0) {
				x.spill = make([]byte, x.L2Len)
				r.Read(x.spill)
			}
			if !easy {
				x.Midchain = r.Intn(15) == 0
				x.V6 = r.Intn(8) == 0
				x.Mpls = r.Intn(8) == 0
				x.Kind = uint8(r.Intn(3))
				x.OuterV6 = r.Intn(9) == 0
				if r.Intn(8) == 0 {
					x.rwArc = uint8(r.Intn(6))
				}
			}
			x.Port, x.IfID = uint16(r.Intn(9)), uint16(r.Intn(12))
			if !easy && r.Intn(20) == 0 {
				x.IfID = uint16(r.Intn(40))
			}
		}
		lp, lb := 12, 12
		if r.Intn(4) == 0 {
			lp, lb = r.Intn(14), r.Intn(14)
		}
		mtus := make([]uint16, 12)
		bonds := make([]int, 12)
		for i := range mtus {
			if r.Intn(2) == 0 {
				mtus[i] = uint16([]int{68, 576, 1499, 1500, 1501, 9000, 65535}[r.Intn(7)])
			}
			bonds[i] = r.Intn(4)
		}
		mss, bond := r.Intn(12) == 0, r.Intn(10) == 0
		n := 1 + r.Intn(40)
		perm := r.Perm(40)
		buf := make([]byte, len(pair[0].Pool.data))
		r.Read(buf)
		meta := make([]PacketBuffer, 40)
		loc := make([]bool, 40)
		live := 0
		withLocal := r.Intn(10) == 0
		for i := range 40 {
			m := &meta[i]
			m.DataOff = uint16([]int{64, 64, 64, 0, 4, 46, 100, r.Intn(120)}[r.Intn(8)])
			m.L3Off = uint16([]int{14, 14, 18, 18, 0, 22, 4, r.Intn(60)}[r.Intn(8)])
			if r.Intn(400) == 0 {
				m.DataOff = uint16(65500 + r.Intn(36))
			}
			m.Length = uint16(r.Intn(1600))
			m.InputIf = uint16(r.Intn(12))
			m.OutputIf = uint16(r.Intn(99))
			m.Error = uint8(r.Intn(3))
			if r.Intn(60) == 0 {
				m.GSOType = 1
			}
			m.NextHop = uint32(r.Intn(nA))
			if r.Intn(1500) == 0 {
				m.NextHop = uint32(nA + r.Intn(3))
			}
			h := i*pair[0].Pool.stride + int(m.DataOff) + int(m.L3Off)
			if h+20 <= len(buf) {
				buf[h] = 0x45
				if r.Intn(40) != 0 {
					buf[h+8] = byte(2 + r.Intn(254))
				} else {
					buf[h+8] = byte(r.Intn(3))
				}
				l := []int{20, 576, 1499, 1500, 100, 300, r.Intn(1500)}[r.Intn(7)]
				if r.Intn(40) == 0 {
					l = []int{577, 1501, 1502, 9000, 9001, 65535}[r.Intn(6)]
				}
				buf[h+2], buf[h+3] = byte(l>>8), byte(l)
				if r.Intn(4) == 0 {
					c := []int{0xfeff, 0xfefe, 0xffff, 0xfffe, 0xff00, 0, 0xfeff - 1}[r.Intn(7)]
					buf[h+10], buf[h+11] = byte(c>>8), byte(c)
				}
			}
			if withLocal && r.Intn(5) == 0 {
				loc[i] = true
				live++
			}
		}
		ready := r.Intn(5) == 0
		var ends [2][]string
		var nx [2][MaxFrame]uint8
		for s, dp := range pair {
			p := dp.Pool
			copy(p.data, buf)
			copy(p.meta, meta)
			copy(p.local, loc)
			p.localLive = live
			dp.Adj = append([]Adjacency(nil), adjs...)
			dp.hasTCPMSS, dp.hasBond = mss, bond
			dp.TxPerIfLog, dp.TxBytesPerIfLog = make([]uint64, lp), make([]uint64, lb)
			for i := range 12 {
				dp.ifs.entries[i].mtu = mtus[i]
				dp.ifs.entries[i].bond = nil
				if bond && bonds[i] == 1 {
					dp.ifs.entries[i].bond = &bondState{}
				}
				if bond && bonds[i] == 2 {
					dp.ifs.entries[i].bond = &bondState{buckets: make([]uint16, 4)}
				}
			}
			in := &Frame{N: n}
			for i := range n {
				in.Buffers[i] = BufferID(perm[i])
			}
			func() {
				defer func() {
					if e := recover(); e != nil {
						ends[s] = append(ends[s], "panic")
						if s == 0 {
							panics++
						}
					}
				}()
				for i := 0; i < n; {
					if s == 0 {
						j := dp.ip4RewritePlain(in, i)
						for _, id := range in.Buffers[i:j] {
							a := adjs[meta[id].NextHop]
							cnt[fmt.Sprintf("l2=%d l3off=%d", a.L2Len, min(meta[id].L3Off, 23))]++
						}
						plain += j - i
						total += n - i
						if j == n {
							full++
						}
						i = j
					}
					i = dp.ip4RewriteRun(in, i, false, &nx[s])
					ends[s] = append(ends[s], fmt.Sprint(i))
					if i < n && ready && adjs[meta[in.Buffers[i]].NextHop].L2Len != 0 && !adjs[meta[in.Buffers[i]].NextHop].Midchain {
						f1 := *in
						f1.N = i + 1
						dp.ip4RewriteRun(&f1, i, true, &nx[s])
					}
					i++
				}
			}()
		}
		a, b := pair[0], pair[1]
		if !reflect.DeepEqual(ends[0], ends[1]) || nx[0] != nx[1] || !bytes.Equal(a.Pool.data, b.Pool.data) || !reflect.DeepEqual(a.Pool.meta, b.Pool.meta) ||
			!reflect.DeepEqual(a.TxPerIfLog, b.TxPerIfLog) || !reflect.DeepEqual(a.TxBytesPerIfLog, b.TxBytesPerIfLog) || !reflect.DeepEqual(a.Adj, b.Adj) {
			for i := range a.Pool.meta {
				if a.Pool.meta[i] != b.Pool.meta[i] {
					t.Errorf("meta %d: was %+v\n got %+v\nwant %+v", i, meta[i], a.Pool.meta[i], b.Pool.meta[i])
					break
				}
			}
			t.Fatalf("seed %d: ends %v want %v, nexts eq %v data eq %v tx %v/%v", seed, ends[0], ends[1], nx[0] == nx[1], bytes.Equal(a.Pool.data, b.Pool.data), a.TxPerIfLog, b.TxPerIfLog)
		}
	}
	t.Logf("%d of %d packets by the loop for the plain case, %d frames wholly, %d panics; by header and L3 offset: %v", plain, total, full, panics, cnt)
	if plain < rounds || cnt["l2=18 l3off=14"] == 0 || cnt["l2=14 l3off=18"] == 0 || cnt["l2=14 l3off=0"] == 0 {
		t.Errorf("the loop for the plain case had too little to do")
	}
}
