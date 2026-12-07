package trafficgen

import (
	"context"
	"testing"
	"time"
)

// The bucket mapping has to be monotonic and never over-report: a quoted
// percentile must be a value the samples actually reached or exceeded. It also
// has to hold the ~3% relative precision the doc comment claims, because that
// is what makes a p99 comparison between two arms meaningful.
func TestLatencyBucketsAreMonotonicAndWithinResolution(t *testing.T) {
	var prev int
	for _, v := range []uint64{0, 1, 15, 31, 32, 33, 63, 64, 100, 999, 1000, 12345,
		1e6, 5e6, 1e9, 60e9, 3600e9} {
		b := latBucket(v)
		if b < prev {
			t.Fatalf("latBucket(%d) = %d went backwards from %d", v, b, prev)
		}
		prev = b

		lo := latValue(b)
		if lo > v {
			t.Errorf("latBucket(%d) -> bucket %d whose floor is %d: a quantile would "+
				"report MORE than the sample behind it", v, b, lo)
		}
		if v >= latLinear {
			// relative error of reporting the bucket floor
			if err := float64(v-lo) / float64(v); err > 0.032 {
				t.Errorf("v=%d reported as %d: %.1f%% low, worse than the ~3%% claimed",
					v, lo, err*100)
			}
		} else if lo != v {
			t.Errorf("v=%d is below the linear region and must be exact, got %d", v, lo)
		}
	}
}

// Nothing may land outside the array, including a delay far past anything real.
func TestLatencyBucketBounded(t *testing.T) {
	for _, v := range []uint64{1 << 40, 1 << 55, ^uint64(0)} {
		if b := latBucket(v); b < 0 || b >= latBuckets {
			t.Fatalf("latBucket(%d) = %d out of range", v, b)
		}
	}
}

func TestLatencyQuantiles(t *testing.T) {
	var h latHist
	// 990 samples at 100us, 10 at 50ms: p50 is the body, p99.9 is the tail.
	for i := 0; i < 990; i++ {
		h.add(100 * 1000)
	}
	for i := 0; i < 10; i++ {
		h.add(50 * 1000 * 1000)
	}
	got := h.stats()

	if got.Count != 1000 {
		t.Fatalf("count = %d, want 1000", got.Count)
	}
	if !within(got.P50, 100*time.Microsecond, 0.032) {
		t.Errorf("p50 = %v, want ~100us", got.P50)
	}
	if !within(got.P999, 50*time.Millisecond, 0.032) {
		t.Errorf("p99.9 = %v, want ~50ms: the tail must survive into the high quantile", got.P999)
	}
	if got.Min != 100*time.Microsecond || got.Max != 50*time.Millisecond {
		t.Errorf("min/max = %v/%v, want exactly 100us/50ms (both are tracked exactly, not bucketed)",
			got.Min, got.Max)
	}
}

// A negative delay proves the two clocks disagree. Silently clamping it would
// turn "these numbers are an offset" into a plausible-looking p50, which is the
// failure mode this whole measurement exists to avoid.
func TestLatencyCountsClockSkewInsteadOfHidingIt(t *testing.T) {
	var h latHist
	h.add(-5 * 1000 * 1000)
	h.add(200 * 1000)
	got := h.stats()

	if !got.Skewed() {
		t.Error("a sample that arrived before it was sent did not mark the run as skewed")
	}
	if got.Negative != 1 {
		t.Errorf("negative = %d, want 1", got.Negative)
	}
	if got.Count != 2 {
		t.Errorf("count = %d, want 2: a skewed sample is still a sample", got.Count)
	}
}

func TestLatencyMergePreservesDistribution(t *testing.T) {
	var a, b latHist
	for i := 0; i < 100; i++ {
		a.add(1 * 1000 * 1000) // 1ms
	}
	for i := 0; i < 100; i++ {
		b.add(9 * 1000 * 1000) // 9ms
	}
	b.add(-1)
	a.merge(&b)

	got := a.stats()
	if got.Count != 201 || got.Negative != 1 {
		t.Fatalf("merged count/negative = %d/%d, want 201/1", got.Count, got.Negative)
	}
	if got.Min != 0 || !within(got.Max, 9*time.Millisecond, 0.032) {
		t.Errorf("merged min/max = %v/%v, want 0/~9ms", got.Min, got.Max)
	}
	if !within(got.P50, 1*time.Millisecond, 0.032) {
		t.Errorf("merged p50 = %v, want ~1ms (the lower half is a's)", got.P50)
	}
}

// An empty histogram must report "no data", not a confident zero.
func TestLatencyUnmeasuredIsDistinctFromZero(t *testing.T) {
	var h latHist
	if got := h.stats(); got.Measured() {
		t.Errorf("an empty histogram claims to have measured something: %+v", got)
	}
	h.add(0)
	if got := h.stats(); !got.Measured() || got.Count != 1 {
		t.Errorf("a genuine zero-delay sample must count as measured, got %+v", got)
	}
}

// The sink only measures packets that carry a stamp. A generator run without
// -latency leaves the field zero, and the sink must not turn that into a
// gigantic delay measured from the epoch.
func TestSinkIgnoresUnstampedPackets(t *testing.T) {
	tmpl := buildTemplate(64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1, 2, 0)
	b := make([]byte, 64)
	stampPacket(b, tmpl, 0, 0, 0x0a000001, 0x0a000002, 0)

	s := NewSink(nil)
	s.handle(b, 0)

	if s.Received() != 1 {
		t.Fatalf("received = %d, want 1", s.Received())
	}
	if got := s.Latency(); got.Measured() {
		t.Errorf("an unstamped packet produced a latency sample (%+v): the epoch would "+
			"read as a 56-year delay", got)
	}
}

// The whole path: a generator asked to stamp produces packets the sink turns
// into a plausible delay.
func TestGenToSinkMeasuresLatency(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cap := &captureTx{limit: 200, cancel: cancel}
	g := NewGenerator(GenConfig{
		PacketSize: 64, Flows: 4, Batch: 16, DstIP: 2, SrcIP: 1, Stamp: true,
	}, cap)
	if err := g.Run(ctx); err != nil {
		t.Fatal(err)
	}

	s := NewSink(nil)
	for _, f := range cap.frames {
		s.handle(f, 0)
	}
	got := s.Latency()

	if !got.Measured() {
		t.Fatal("Stamp: true produced no latency samples")
	}
	if got.Count != uint64(len(cap.frames)) {
		t.Errorf("samples = %d, frames = %d: every stamped packet should yield one",
			got.Count, len(cap.frames))
	}
	if got.Skewed() {
		t.Errorf("same-process generator and sink reported clock skew (%d negative samples)",
			got.Negative)
	}
	// Generated and consumed in one process with nothing in between, so this is
	// the cost of the loop itself. A whole second means we are reading the wrong
	// field, not that the machine is slow.
	if got.Max > time.Second {
		t.Errorf("max delay %v through an in-process loop: the timestamp is not being "+
			"read back from where it was written", got.Max)
	}
}

// The timestamp must be written after the pacer sleeps, not while the batch is
// being assembled. Stamping during assembly puts the whole pacing interval
// between the stamp and the departure, and the sink reports that interval as
// latency: a veth loopback measured 3 ms of "delay" at 100 kpps, which was
// nothing but the generator's own sleep. Caught end to end, so it is pinned
// here rather than left to the next person to rediscover.
func TestLatencyStampIsDepartureTimeNotBuildTime(t *testing.T) {
	// 1000 pps in batches of 100 is a 100 ms pacing interval, two orders of
	// magnitude above the tolerance below, so the bug cannot hide in the noise.
	ctx, cancel := context.WithCancel(context.Background())
	tx := &sendTimeTx{limit: 300, cancel: cancel}
	g := NewGenerator(GenConfig{
		PacketSize: 64, Flows: 4, Batch: 100, DstIP: 2, SrcIP: 1,
		PPS: 1000, Stamp: true,
	}, tx)
	if err := g.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(tx.stamped) < 200 {
		t.Fatalf("only %d frames captured", len(tx.stamped))
	}

	var worst time.Duration
	for _, s := range tx.stamped {
		if d := s.sentAt.Sub(s.stamp); d > worst {
			worst = d
		}
	}
	if worst > 5*time.Millisecond {
		t.Errorf("worst stamp-to-send gap %v: the timestamp is being written before the "+
			"pacer sleeps, so the sink would report the sleep as latency", worst)
	}
}

// sendTimeTx records, per frame, the timestamp inside it and the wall time the
// generator handed it over.
type sendTimeTx struct {
	stamped []struct {
		stamp  time.Time
		sentAt time.Time
	}
	limit  int
	cancel context.CancelFunc
}

func (c *sendTimeTx) SendBatch(fr [][]byte) (int, error) {
	now := time.Now()
	for _, f := range fr {
		_, _, _, _, ts, ok := parsePacket(f)
		if !ok {
			continue
		}
		c.stamped = append(c.stamped, struct {
			stamp  time.Time
			sentAt time.Time
		}{time.Unix(0, int64(ts)), now})
		if c.limit > 0 && len(c.stamped) >= c.limit {
			c.cancel()
		}
	}
	return len(fr), nil
}
func (c *sendTimeTx) Close() error { return nil }

// Each queue sink keeps its own histogram; the report is the union.
func TestMultiSinkMergesLatency(t *testing.T) {
	tmpl := buildTemplate(64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1, 2, 0)
	mk := func(flow uint16, seq uint32, ago time.Duration) []byte {
		b := make([]byte, 64)
		stampPacket(b, tmpl, flow, seq, 0x0a000001, 0x0a000002,
			uint64(time.Now().Add(-ago).UnixNano()))
		return b
	}
	m := &MultiSink{sinks: []*Sink{NewSink(nil), NewSink(nil)}}
	m.sinks[0].handle(mk(0, 0, 2*time.Millisecond), 0)
	m.sinks[1].handle(mk(1, 0, 40*time.Millisecond), 0)

	got := m.Latency()
	if got.Count != 2 {
		t.Fatalf("merged samples = %d, want 2 (one per queue sink)", got.Count)
	}
	if got.Max < 35*time.Millisecond {
		t.Errorf("merged max = %v, want at least ~40ms: the slow queue's tail was lost", got.Max)
	}
}

func within(got, want time.Duration, tol float64) bool {
	d := float64(got - want)
	if d < 0 {
		d = -d
	}
	return d/float64(want) <= tol
}
