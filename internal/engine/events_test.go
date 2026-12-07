package engine

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
)

// A fresh subscriber is primed with the whole replay ring under the hub's
// lock, before it reads anything. The ring grew from 64 to 512 while the
// channel stayed at 128, and the 129th priming send blocked with the lock
// held: one page load froze every publisher, and with it the next commit.
func TestSubscribeAfterFullReplayDoesNotBlock(t *testing.T) {
	h := newEventHub()
	for i := 0; i < eventReplay+50; i++ {
		h.publish(api.EventCommit, nil)
	}
	done := make(chan struct{})
	var ch <-chan api.Event
	go func() {
		ch, _ = h.subscribe(0)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("subscribe(0) blocked with a full replay ring")
	}
	if got := len(ch); got != eventReplay {
		t.Fatalf("primed with %d events, want %d", got, eventReplay)
	}
	// The hub is still usable: a publish after the subscribe lands.
	published := make(chan struct{})
	go func() { h.publish(api.EventCommit, nil); close(published) }()
	select {
	case <-published:
	case <-time.After(2 * time.Second):
		t.Fatal("publish blocked after a subscribe")
	}
	if got := len(ch); got != eventReplay+1 {
		t.Fatalf("subscriber holds %d events after one more publish, want %d", got, eventReplay+1)
	}
}
