//go:build linux

package runner_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/server"
)

// A failed queue gets from the runner's port to that interface's row in the API
// and to its line in the metrics, and to no other interface's.
func TestAFailedQueueReachesTheAPIAndTheMetrics(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    eth0 { driver afpacket; address 10.1.0.1/24; }
    eth1 { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{Ports: map[string]uint16{"eth0": 0, "eth1": 1}}
	run.AddPortWithFailedQueue("eth1", 1, fmt.Errorf("%w: a frame was lost", packetio.ErrQueueFailed))
	e := engine.New(cfg, run, "", t.TempDir())
	t.Cleanup(e.Close)
	s := server.New(e, "test", slog.New(slog.DiscardHandler))
	sock := filepath.Join(t.TempDir(), "s")
	go s.ListenAndServe(sock)
	t.Cleanup(func() { s.Shutdown(time.Second) })

	var ifs []api.Interface
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if ifs, err = client.New(sock).Interfaces(context.Background()); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	got := map[string]string{}
	for _, i := range ifs {
		got[i.Name] = fmt.Sprint(i.FailedQueues, " ", i.QueueError)
	}
	if got["eth0"] != "0 " || got["eth1"] != "1 receive queue 0: packetio: queue failed: a frame was lost" {
		t.Errorf("the API says %q", got)
	}

	rec := httptest.NewRecorder()
	s.MetricsServer().Handler.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	for _, want := range []string{
		`teraplane_interface_failed_queues{interface="eth0"} 0`,
		`teraplane_interface_failed_queues{interface="eth1"} 1`,
	} {
		if !strings.Contains(rec.Body.String(), want+"\n") {
			t.Errorf("the metrics have no %s", want)
		}
	}
}
