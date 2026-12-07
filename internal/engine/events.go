package engine

// The event hub: commits, auto-rollbacks, and confirmations publish here;
// the SSE handler subscribes. A small replay ring lets reconnecting
// clients resume from Last-Event-ID without missing events.

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/atoonk/teraplane/api"
)

const (
	eventReplay  = 512 // events kept for Last-Event-ID resume; a fresh page shows this much history
	eventBacklog = 128 // per-subscriber slack beyond the replay, before a slow reader loses events
)

// subscribeBuffer is the per-subscriber channel size. subscribe primes the
// channel with the replay under h.mu, before the subscriber reads anything,
// so the whole ring must fit or the priming send blocks with the lock held
// and every publisher (commit, the sampler, BMP) stalls behind it.
const subscribeBuffer = eventReplay + eventBacklog

type eventHub struct {
	mu     sync.Mutex
	nextID uint64
	replay []api.Event // ring, oldest first
	subs   map[chan api.Event]struct{}
}

func newEventHub() *eventHub {
	return &eventHub{nextID: 1, subs: map[chan api.Event]struct{}{}}
}

// publish stamps and fans out. Slow subscribers lose events rather than
// block the engine (SSE clients resync via Last-Event-ID).
func (h *eventHub) publish(t api.EventType, payload any) {
	data, _ := json.Marshal(payload)
	h.mu.Lock()
	defer h.mu.Unlock()
	ev := api.Event{ID: h.nextID, Type: t,
		Time: time.Now().Format(time.RFC3339), Data: data}
	h.nextID++
	h.replay = append(h.replay, ev)
	if len(h.replay) > eventReplay {
		h.replay = h.replay[len(h.replay)-eventReplay:]
	}
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// subscribe returns a channel primed with any replayable events after
// lastID (0 = none), plus a cancel func. The priming never blocks: the
// channel holds the entire ring (subscribeBuffer).
func (h *eventHub) subscribe(lastID uint64) (<-chan api.Event, func()) {
	ch := make(chan api.Event, subscribeBuffer)
	h.mu.Lock()
	for _, ev := range h.replay {
		if ev.ID > lastID {
			ch <- ev
		}
	}
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	cancel := func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
	return ch, cancel
}

// Publish emits a runtime event from outside the engine: the rate sampler's
// transitions (a BGP session changing state, a port's link, the flow table
// filling). Config-plane events are published by the engine itself.
func (e *Engine) Publish(t api.EventType, payload any) { e.events.publish(t, payload) }

// Subscribe exposes the hub to the API server. lastID resumes a
// reconnecting client (0 = new subscription, replay everything buffered).
func (e *Engine) Subscribe(lastID uint64) (<-chan api.Event, func()) {
	return e.events.subscribe(lastID)
}
