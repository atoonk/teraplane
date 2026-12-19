package bgp

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// Two urgent requests raised before one push are answered by that push: the
// second must not start another full-table walk or spend another early end.
func TestCoalescerTwoUrgentsOnePush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		start := time.Now()
		var starts []time.Duration
		c := newCoalescer(bgpQuietWindow, bgpMaxPushDelay, timed(func() {
			starts = append(starts, time.Since(start))
			time.Sleep(time.Second)
		}))
		c.rest = bgpPushRest
		c.urgent()
		go c.run(ctx)
		synctest.Wait()
		time.Sleep(1500 * time.Millisecond) // the first push is done, the coalescer rests
		synctest.Wait()
		c.urgent() // two sessions drop together
		c.urgent()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if len(starts) != 2 {
			t.Errorf("pushes started at %v: want two, the second answering both requests", starts)
		}
		if b := c.budget; b.tokens != b.burst-1 {
			t.Errorf("%d early ends left of %d: want one spent", b.tokens, b.burst)
		}
	})
}

// A session lost during every push cannot keep pushes back to back, however
// long a push takes: after bgpUrgentBurst early ends in a row comes a full
// rest. (A push longer than the refill interval earns back the early end it
// spent, so the time budget alone does not bound this.)
func TestCoalescerUrgentRestsEvenWhenPushesAreSlow(t *testing.T) {
	for _, work := range []time.Duration{time.Second, 5 * time.Second, 8 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			const pushes = 20
			var c *coalescer
			start := time.Now()
			n := 0
			c = newCoalescer(bgpQuietWindow, bgpMaxPushDelay, timed(func() {
				n++
				time.Sleep(work)
				if n == pushes {
					cancel()
					return
				}
				c.urgent() // a session drops during this push
			}))
			c.rest = bgpPushRest
			c.urgent()
			c.run(ctx)
			rested := time.Since(start) - pushes*work
			// 19 follow-up pushes, at most bgpUrgentBurst early ends between
			// full rests: at least three full rests, each of 2*work up to the cap.
			full := min(bgpPushRest*work, bgpMaxRest)
			if rested < 3*full {
				t.Errorf("push of %v: %d pushes rested %v in all, want at least %v", work, pushes, rested, 3*full)
			}
		})
	}
}
