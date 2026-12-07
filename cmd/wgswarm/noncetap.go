package main

// noncetap: a diagnostic Dataplane wrapper that records the WireGuard
// transport counter (cleartext bytes 8..16 of every type-4 datagram) in TRUE
// ARRIVAL ORDER, per outer port, exactly as the XSK delivers it. It exists to
// attribute replay-window rejections: if the recorded sequence already jumps
// backward by more than the 8128-packet window, the reorder happened at or
// before the NIC (DUT TX, fabric); if it is monotone, the fault is in the
// fleet's own processing. Enabled with -nonce-tap; costs one atomic and one
// slice append per packet while sampling.

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/wgconn"
	"github.com/tailscale/wireguard-go/replay"
)

const tapMaxPerPort = 400_000

type nonceTap struct {
	inner wgconn.Dataplane

	mu    sync.Mutex
	seqs  map[uint16]*tapSeq
	done  atomic.Bool
	limit int
}

type tapSeq struct {
	mu      sync.Mutex
	ctrs    []uint64
	workers []int32

	// Window replicas: the exact RFC6479 filter the receiver runs, fed every
	// arrival (not just the sampled prefix), so rejects can be classified as
	// beyond-window (reorder) vs in-window duplicate (true dup).
	//
	// KEYED BY RECEIVER INDEX, one filter per keypair, because that is what
	// the real receiver does. A rekey starts a fresh keypair whose counter
	// restarts at zero; a single whole-run filter would classify every packet
	// after the first rekey as a duplicate. That is not hypothetical -- it
	// reported 12.6M "duplicates" on a wire that a MAC-counter check proved
	// was carrying exactly what the router sent.
	byIndex   map[uint32]*replay.Filter
	total     uint64
	rejDup    uint64
	rejBeyond uint64
	rekeys    uint64
	runMax    map[uint32]uint64
}

func newNonceTap(inner wgconn.Dataplane, limit int) *nonceTap {
	if limit <= 0 || limit > tapMaxPerPort {
		limit = tapMaxPerPort
	}
	return &nonceTap{inner: inner, seqs: map[uint16]*tapSeq{}, limit: limit}
}

func (t *nonceTap) seq(port uint16) *tapSeq {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.seqs[port]
	if s == nil {
		s = &tapSeq{}
		t.seqs[port] = s
	}
	return s
}

func (t *nonceTap) ClaimUDPPort(port uint16, deliver func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)) {
	if deliver == nil {
		t.inner.ClaimUDPPort(port, nil)
		return
	}
	s := t.seq(port)
	t.inner.ClaimUDPPort(port, func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int) {
		if !t.done.Load() && len(payload) >= 16 && payload[0] == 4 {
			c := binary.LittleEndian.Uint64(payload[8:16])
			s.mu.Lock()
			if len(s.ctrs) < t.limit {
				s.ctrs = append(s.ctrs, c)
				s.workers = append(s.workers, int32(worker))
			}
			idx := binary.LittleEndian.Uint32(payload[4:8])
			s.total++
			if s.byIndex == nil {
				s.byIndex = map[uint32]*replay.Filter{}
				s.runMax = map[uint32]uint64{}
			}
			f := s.byIndex[idx]
			if f == nil {
				f = &replay.Filter{}
				s.byIndex[idx] = f
				s.rekeys++
			}
			if c > s.runMax[idx] {
				s.runMax[idx] = c
			}
			if !f.ValidateCounter(c, 1<<60) {
				if s.runMax[idx]-c > 8128 {
					s.rejBeyond++
				} else {
					s.rejDup++
				}
			}
			s.mu.Unlock()
		}
		deliver(payload, srcIP, srcPort, dstIP, worker)
	})
}

func (t *nonceTap) ClaimUDPPort6(port uint16, deliver func(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int)) {
	t.inner.ClaimUDPPort6(port, deliver)
}
func (t *nonceTap) QueueUDP(src, dst netip.AddrPort, payload []byte) error {
	return t.inner.QueueUDP(src, dst, payload)
}
func (t *nonceTap) QueueUDPBatch(src, dst netip.AddrPort, payloads [][]byte) error {
	return t.inner.QueueUDPBatch(src, dst, payloads)
}

// report summarizes each port's arrival sequence: monotone? how many backward
// steps, and how far back (max and p99 displacement)? Written as JSON.
func (t *nonceTap) report(path string) error {
	t.done.Store(true)
	type portReport struct {
		Port           int           `json:"port"`
		Samples        int           `json:"samples"`
		Backward       int           `json:"backward"`     // arrivals with counter < max seen so far
		BeyondWin      int           `json:"beyondWindow"` // displacement > 8128 (a replay reject)
		MaxDisp        uint64        `json:"maxDisplacement"`
		RunTotal       uint64        `json:"runTotal"`
		RunRejBeyond   uint64        `json:"runRejBeyondWindow"`
		RunRejDup      uint64        `json:"runRejDuplicate"`
		RunKeypairs    uint64        `json:"runKeypairsSeen"`
		SampleDistinct int           `json:"sampleDistinctCounters"`
		SampleRepeats  int           `json:"sampleLiteralRepeats"`
		Workers        map[int32]int `json:"workers"`
		P99Disp        uint64        `json:"p99Displacement"`
		First20        []uint64      `json:"first20"`
		WorstWindow    []uint64      `json:"aroundWorst,omitempty"` // 12 counters around the worst jump
	}
	var out []portReport
	t.mu.Lock()
	defer t.mu.Unlock()
	for port, s := range t.seqs {
		s.mu.Lock()
		ctrs := s.ctrs
		r := portReport{Port: int(port), Samples: len(ctrs), Workers: map[int32]int{},
			RunTotal: s.total, RunRejBeyond: s.rejBeyond, RunRejDup: s.rejDup,
			RunKeypairs: s.rekeys}
		for _, w := range s.workers {
			r.Workers[w]++
		}
		// Filter-INDEPENDENT duplicate check: how many of the recorded
		// arrivals carry a counter value seen before, by exact set membership.
		// The RFC6479 replica can in principle misclassify under heavy
		// reordering; a literal repeat cannot be argued with.
		seenCtr := make(map[uint64]struct{}, len(ctrs))
		for _, c := range ctrs {
			if _, ok := seenCtr[c]; ok {
				r.SampleRepeats++
			} else {
				seenCtr[c] = struct{}{}
			}
		}
		r.SampleDistinct = len(seenCtr)

		var maxSeen uint64
		var disps []uint64
		worstAt := -1
		for i, c := range ctrs {
			if c > maxSeen {
				maxSeen = c
				continue
			}
			d := maxSeen - c
			r.Backward++
			if d > 8128 {
				r.BeyondWin++
			}
			disps = append(disps, d)
			if d > r.MaxDisp {
				r.MaxDisp = d
				worstAt = i
			}
		}
		if len(disps) > 0 {
			sort.Slice(disps, func(a, b int) bool { return disps[a] < disps[b] })
			r.P99Disp = disps[len(disps)*99/100]
		}
		if n := len(ctrs); n > 0 {
			k := n
			if k > 20 {
				k = 20
			}
			r.First20 = append(r.First20, ctrs[:k]...)
		}
		if worstAt >= 0 {
			lo := worstAt - 6
			if lo < 0 {
				lo = 0
			}
			hi := worstAt + 6
			if hi > len(ctrs) {
				hi = len(ctrs)
			}
			r.WorstWindow = append(r.WorstWindow, ctrs[lo:hi]...)
		}
		s.mu.Unlock()
		out = append(out, r)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Port < out[b].Port })
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", " ")
	return enc.Encode(out)
}
