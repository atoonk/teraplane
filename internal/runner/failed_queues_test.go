//go:build linux

package runner

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/pktio"
)

// A queue that has failed receives nothing, like one on a quiet link.
// It has to show in FailedQueues, which the API, the CLI and the metrics read,
// and once in the log. One that was closed has not failed.
func TestAFailedQueueIsReported(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	r := &Runner{}
	devs := make([]*mismatchDev, 3)
	for i := range devs {
		devs[i] = &mismatchDev{}
		r.trackPktioPort(3, pktio.NewPort("q0", devs[i]))
	}
	set := func(d *mismatchDev, err error) { d.rx.err.Store(&err) }
	set(devs[0], packetio.ErrClosed)
	if got := r.FailedQueues(); len(got) != 0 || log.Len() != 0 {
		t.Fatalf("two healthy queues and a closed one: %v, log %q", got, log.String())
	}
	set(devs[1], fmt.Errorf("%w: a frame was lost", packetio.ErrQueueFailed))
	for i := 0; i < 3; i++ { // the sampler asks every second
		got := r.FailedQueues()
		if len(got) != 1 || got[3].Count != 1 || !strings.Contains(got[3].Why, "receive queue 0") || !strings.Contains(got[3].Why, "a frame was lost") {
			t.Fatalf("FailedQueues() = %v, want one receive queue on port 3 and why", got)
		}
	}
	if n := strings.Count(log.String(), "interface=q0"); n != 1 {
		t.Fatalf("%d log lines over three readings, want 1:\n%s", n, log.String())
	}
	set(devs[2], packetio.ErrQueueFailed)
	if got := r.FailedQueues(); got[3].Count != 2 || !strings.Contains(got[3].Why, "a frame was lost") {
		t.Fatalf("with a second failed queue FailedQueues() = %v, want 2 and the same reason", got)
	}
}
