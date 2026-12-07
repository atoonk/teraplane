package trafficgen

import (
	"math/bits"
	"time"
)

// One-way delay accounting for the sink.
//
// The generator stamps a wall-clock nanosecond timestamp into every packet (see
// stampPacket) when it is asked to; the sink subtracts it from its own clock on
// arrival. That measures the delay from generator to sink INCLUDING whatever is
// being tested, which is the number a load test wants, and it is the one thing
// iperf cannot report.
//
// Two honesty notes that belong with any figure this produces:
//
//   - Generator and sink usually sit on different machines, so every sample
//     carries the offset between their two clocks. The offset is constant over a
//     run, so the SPREAD (p99 against min) is trustworthy even on unsynchronised
//     clocks, and comparing two arms measured back to back is trustworthy; the
//     absolute p50 is only meaningful with synchronised clocks or a shared one.
//   - A negative delay proves the clocks disagree. Those are counted separately
//     rather than quietly clamped, so the report can say so.
//
// The histogram is HDR-style: a leading-bit exponent plus 5 mantissa bits, so
// every bucket spans at most 1/32 of the values in it, from 1ns to hours, in
// 16 KB with no allocation and no configuration. That 3% resolution is the
// reason for 5 bits rather than 4 (which would be 6%): the point of these
// numbers is comparing one arm's p99 against another's, and a resolution near
// the difference being measured would swallow it.
const (
	latSubBits  = 5
	latSubCount = 1 << latSubBits // buckets per octave
	latLinear   = 2 * latSubCount // below this, one bucket per nanosecond
	latBuckets  = 2048
)

// latBucket maps a delay in nanoseconds to its bucket index.
func latBucket(v uint64) int {
	if v < latLinear {
		return int(v)
	}
	e := bits.Len64(v) - 1 // exponent of the leading set bit, >= 5
	m := int(v>>(uint(e)-latSubBits)) & (latSubCount - 1)
	i := (e-latSubBits-1)*latSubCount + latLinear + m
	if i >= latBuckets {
		return latBuckets - 1
	}
	return i
}

// latValue is the inverse: the lowest delay a bucket holds. Quantiles report
// this, so a quoted percentile is never higher than the samples behind it.
func latValue(i int) uint64 {
	if i < latLinear {
		return uint64(i)
	}
	e := (i-latLinear)/latSubCount + latSubBits + 1
	m := (i - latLinear) % latSubCount
	return uint64(latSubCount+m) << uint(e-latSubBits)
}

// latHist accumulates delays. It is written by a single sink goroutine with no
// synchronisation, exactly like Sink.last, so it must only be read once that
// goroutine has stopped.
type latHist struct {
	buckets  [latBuckets]uint64
	count    uint64
	negative uint64
	min, max uint64
}

// add records one delay. Negative samples (the sink's clock is behind the
// generator's) are counted and recorded as zero, never discarded: a run with
// any negative sample has unsynchronised clocks and the report has to say so.
func (h *latHist) add(d int64) {
	if d < 0 {
		h.negative++
		d = 0
	}
	v := uint64(d)
	h.buckets[latBucket(v)]++
	h.count++
	if h.count == 1 || v < h.min {
		h.min = v
	}
	if v > h.max {
		h.max = v
	}
}

func (h *latHist) merge(o *latHist) {
	if o.count == 0 {
		return
	}
	for i := range o.buckets {
		h.buckets[i] += o.buckets[i]
	}
	if h.count == 0 || o.min < h.min {
		h.min = o.min
	}
	if o.max > h.max {
		h.max = o.max
	}
	h.count += o.count
	h.negative += o.negative
}

// quantile returns the lowest delay at or above the qth fraction of samples.
func (h *latHist) quantile(q float64) uint64 {
	if h.count == 0 {
		return 0
	}
	want := uint64(q * float64(h.count))
	if want >= h.count {
		want = h.count - 1
	}
	var seen uint64
	for i, n := range h.buckets {
		seen += n
		if seen > want {
			return latValue(i)
		}
	}
	return h.max
}

func (h *latHist) stats() LatencyStats {
	return LatencyStats{
		Count:    h.count,
		Negative: h.negative,
		Min:      time.Duration(h.min),
		P50:      time.Duration(h.quantile(0.50)),
		P95:      time.Duration(h.quantile(0.95)),
		P99:      time.Duration(h.quantile(0.99)),
		P999:     time.Duration(h.quantile(0.999)),
		Max:      time.Duration(h.max),
	}
}

// LatencyStats is the one-way delay distribution a sink observed. Count is 0
// when the generator was not asked to stamp timestamps, which is the default;
// see GenConfig.Stamp.
type LatencyStats struct {
	Count    uint64
	Negative uint64 // samples that arrived "before" they were sent: clock skew
	Min      time.Duration
	P50      time.Duration
	P95      time.Duration
	P99      time.Duration
	P999     time.Duration
	Max      time.Duration
}

// Measured reports whether there is any distribution to talk about.
func (l LatencyStats) Measured() bool { return l.Count > 0 }

// Skewed reports whether the generator's and sink's clocks provably disagree,
// which makes the absolute values an offset and leaves only the spread usable.
func (l LatencyStats) Skewed() bool { return l.Negative > 0 }
