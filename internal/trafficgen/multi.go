package trafficgen

import (
	"context"
	"errors"
	"sync"
	"time"
)

// GenRunner is the common surface of a single Generator and a multi-queue
// MultiGen, so a caller can drive either without knowing the queue count.
type GenRunner interface {
	Run(ctx context.Context) error
	Sent() uint64
	Bytes() uint64
}

// SinkRunner is the common surface of a single Sink and a multi-queue MultiSink.
type SinkRunner interface {
	Run(ctx context.Context, dur time.Duration) error
	Received() uint64
	Bytes() uint64
	Loss() uint64
	Dup() uint64
	Reorder() uint64
	Corrupt() uint64
	ActiveSeconds() float64
	Latency() LatencyStats
}

var (
	_ GenRunner  = (*Generator)(nil)
	_ GenRunner  = (*MultiGen)(nil)
	_ SinkRunner = (*Sink)(nil)
	_ SinkRunner = (*MultiSink)(nil)
)

// MultiGen runs one Generator per queue in parallel. The aggregate PPS/BPS in
// base is split evenly across the workers, and each gets a distinct FlowBase so
// their flows stay globally unique (and RSS-spread across the sink's queues).
type MultiGen struct {
	gens []*Generator
}

func NewMultiGen(base GenConfig, txs []TxBackend) *MultiGen {
	n := len(txs)
	gens := make([]*Generator, n)
	for i, tx := range txs {
		c := base
		if n > 1 {
			c.PPS = base.PPS / uint64(n)
			c.BPS = base.BPS / uint64(n)
		}
		c.FlowBase = uint16(i * base.Flows)
		gens[i] = NewGenerator(c, tx)
	}
	return &MultiGen{gens: gens}
}

func (m *MultiGen) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	errs := make([]error, len(m.gens))
	for i, g := range m.gens {
		wg.Add(1)
		// A generator that dies on a permanent send error must be reported, not
		// swallowed: with the error discarded, Sent() silently under-reports and
		// the run still claims success, which is a benchmark-poisoning failure.
		go func(i int, g *Generator) { defer wg.Done(); errs[i] = g.Run(ctx) }(i, g)
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (m *MultiGen) Sent() uint64  { return sumGen(m.gens, (*Generator).Sent) }
func (m *MultiGen) Bytes() uint64 { return sumGen(m.gens, (*Generator).Bytes) }

func sumGen(gens []*Generator, f func(*Generator) uint64) uint64 {
	var t uint64
	for _, g := range gens {
		t += f(g)
	}
	return t
}

// MultiSink runs one Sink per queue in parallel. Each sink has its own per-flow
// state (no sharing), and the counters are summed.
type MultiSink struct {
	sinks []*Sink
}

func NewMultiSink(rxs []RxBackend) *MultiSink {
	sinks := make([]*Sink, len(rxs))
	for i, rx := range rxs {
		sinks[i] = NewSink(rx)
	}
	return &MultiSink{sinks: sinks}
}

func (m *MultiSink) Run(ctx context.Context, dur time.Duration) error {
	var wg sync.WaitGroup
	for _, s := range m.sinks {
		wg.Add(1)
		go func(s *Sink) { defer wg.Done(); _ = s.Run(ctx, dur) }(s)
	}
	wg.Wait()
	return nil
}

func (m *MultiSink) sum(f func(*Sink) uint64) uint64 {
	var t uint64
	for _, s := range m.sinks {
		t += f(s)
	}
	return t
}

func (m *MultiSink) Received() uint64 { return m.sum((*Sink).Received) }
func (m *MultiSink) Bytes() uint64    { return m.sum((*Sink).Bytes) }
func (m *MultiSink) Loss() uint64     { return m.sum((*Sink).Loss) }
func (m *MultiSink) Dup() uint64      { return m.sum((*Sink).Dup) }
func (m *MultiSink) Reorder() uint64  { return m.sum((*Sink).Reorder) }
func (m *MultiSink) Corrupt() uint64  { return m.sum((*Sink).Corrupt) }

// Latency merges every queue sink's delay histogram into one distribution.
func (m *MultiSink) Latency() LatencyStats {
	var h latHist
	for _, s := range m.sinks {
		h.merge(&s.lat)
	}
	return h.stats()
}

// ActiveSeconds is the union span across all queue sinks: earliest first frame
// to latest last frame.
func (m *MultiSink) ActiveSeconds() float64 {
	var start, end int64
	for _, s := range m.sinks {
		if s.activeStart == 0 {
			continue
		}
		if start == 0 || s.activeStart < start {
			start = s.activeStart
		}
		if s.activeEnd > end {
			end = s.activeEnd
		}
	}
	if start == 0 || end <= start {
		return 0
	}
	return float64(end-start) / 1e9
}
