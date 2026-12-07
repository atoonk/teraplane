package trafficgen

import "time"

// pacer meters a stream to a target rate of "units" per second — units are
// packets (pps mode) or bytes (bps mode / 8). It is deadline-based rather than a
// leaky bucket: it schedules cumulative work against a fixed start time, so it
// neither drifts nor allows a burst to bank unlimited credit. rate <= 0 disables
// pacing (free-run). The clock is injectable so the scheduling is unit-testable
// without real sleeping.
type pacer struct {
	rate  float64 // units per second; <= 0 => unlimited
	now   func() time.Time
	sleep func(time.Duration)

	started bool
	start   time.Time
	units   float64 // cumulative units reserved
}

func newPacer(rate float64) *pacer {
	return &pacer{rate: rate, now: time.Now, sleep: time.Sleep}
}

// reserve accounts for n more units and sleeps until they are "due" at the target
// rate. Call it just before transmitting the corresponding batch.
func (p *pacer) reserve(n float64) {
	if p.rate <= 0 {
		return
	}
	t := p.now()
	if !p.started {
		p.start, p.started = t, true
	}
	p.units += n
	dueNs := p.units / p.rate * float64(time.Second)
	target := p.start.Add(time.Duration(dueNs))
	if d := target.Sub(t); d > 0 {
		p.sleep(d)
	}
}
