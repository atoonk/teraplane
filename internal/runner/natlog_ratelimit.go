package runner

// Per-class rate limiting for attribution records.
//
// A limiter that does not count what it discarded hides the event it exists to
// summarise: an operator whose pool is thrashing sees one record a second and
// has no way to learn that it stood for ten thousand.
//
// So: every suppressed record is COUNTED and reported, and the limit applies
// only to the classes where a burst is genuinely repetitive (exhaustion and
// quota — the same refusal restated). The counting half is the half that
// matters. The rate itself is not yet a config knob — the source-side
// per-subscriber suppression in nat_log.go does the heavy lifting, and this is
// the second line of defence — so do not describe it as tunable until it is.
// Block lifecycle records are NEVER rate limited: they are the attribution
// record itself, and dropping one to save bandwidth would defeat the entire
// feature.

import "time"

// Defaults. Exhaustion and quota are bursty by nature — a pool that runs out
// refuses every subsequent session until something frees up — so a few per
// second carries the signal while a flood carries nothing extra.
const (
	defaultExhaustionRate = 10 // records/second
	defaultQuotaRate      = 10
)

// tokenBucket is a simple per-class limiter. It is driven from the single drain
// goroutine, so it needs no locking.
type tokenBucket struct {
	rate   float64 // tokens per second; 0 disables limiting entirely
	burst  float64
	tokens float64
	last   time.Time

	suppressed uint64
}

func newTokenBucket(perSec float64) *tokenBucket {
	return &tokenBucket{rate: perSec, burst: perSec, tokens: perSec}
}

// allow reports whether one record may be sent, refilling from elapsed time.
func (b *tokenBucket) allow(now time.Time) bool {
	if b == nil || b.rate <= 0 {
		return true
	}
	if b.last.IsZero() {
		b.last = now
	}
	if d := now.Sub(b.last); d > 0 {
		b.tokens += d.Seconds() * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	b.suppressed++
	return false
}
