//go:build linux

package runner

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/api"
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
	if !strings.Contains(log.String(), "a queue of the network card has failed. "+api.FailedQueueAdvice) {
		t.Errorf("the log does not say what to do:\n%s", log.String())
	}
	set(devs[2], packetio.ErrQueueFailed)
	if got := r.FailedQueues(); got[3].Count != 2 || !strings.Contains(got[3].Why, "a frame was lost") {
		t.Fatalf("with a second failed queue FailedQueues() = %v, want 2 and the same reason", got)
	}
}

// A driver that delivers packets in other memory would do so again after a restart. The log
// says both that a restart is the way unless the reason says otherwise, and that it does.
func TestALogOfAFailureThatStays(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	r, d := &Runner{}, &mismatchDev{}
	r.trackPktioPort(3, pktio.NewPort("q0", d))
	err := fmt.Errorf("%w: receive queue 0 of DPDK port 0 (mlx5_pci): the driver delivered a packet in other memory than "+
		"the buffer it was given (for example an external or indirect mbuf), which is not supported", packetio.ErrQueueFailed)
	d.rx.err.Store(&err)
	r.FailedQueues()
	want := `level=ERROR msg="a queue of the network card has failed. Restart Teraplane to use a failed queue again, unless its reason ` +
		`says that this does not help. A commit that restarts the ports does the same, but is refused while a net_ena port is open. ` +
		`Until then the queue's traffic is lost; other queues and ports go on." interface=q0 why="receive queue 0: ` + err.Error() +
		`. A restart does not help: the driver would do the same again. Look at the devargs of the interface"` + "\n"
	if !strings.HasSuffix(log.String(), want) {
		t.Errorf("the log says\n%s\nwant at its end\n%s", log.String(), want)
	}
}
