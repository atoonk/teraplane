package memif

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"golang.org/x/sys/unix"
)

// pipeline is one independent memif-in → route → memif-out forwarder plus its
// own traffic source, all driven by a single pinned goroutine. Aggregating N of
// them across N cores measures how memif forwarding scales.
type pipeline struct {
	mp     *MultiPort
	dp     *dataplane.Dataplane
	pr0    *Peer
	pr1    *Peer
	frames [][]byte
	next   int
}

func buildPipeline(tb testing.TB, dir string, idx int) *pipeline {
	tb.Helper()
	s0 := filepath.Join(dir, fmt.Sprintf("p%d-0.sock", idx))
	s1 := filepath.Join(dir, fmt.Sprintf("p%d-1.sock", idx))
	p0, err := Open(Config{Name: "memif0", Socket: s0, ID: 0, Mode: ModeEthernet})
	if err != nil {
		tb.Fatal(err)
	}
	p1, err := Open(Config{Name: "memif1", Socket: s1, ID: 0, Mode: ModeEthernet})
	if err != nil {
		tb.Fatal(err)
	}
	mp := NewMultiPort(p0, p1)
	pr0, err := Connect(PeerConfig{Socket: s0, ID: 0, Mode: ModeEthernet, Log2RingSize: 11})
	if err != nil {
		tb.Fatal(err)
	}
	pr1, err := Connect(PeerConfig{Socket: s1, ID: 0, Mode: ModeEthernet, Log2RingSize: 11})
	if err != nil {
		tb.Fatal(err)
	}
	for i := 0; i < 400 && !(p0.Connected() && p1.Connected()); i++ {
		time.Sleep(time.Millisecond)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.Sink = mp
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 0x10})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 0x11})
	dp.AddNeighborStatic(1, 0x0a000202, [6]byte{2, 0, 0, 0, 0, 0x22})
	dp.AddRouteV4(0x14000000, 8, 0x0a000202, 1)
	return &pipeline{mp: mp, dp: dp, pr0: pr0, pr1: pr1, frames: genFrames(256, 0x14)}
}

func (p *pipeline) close() {
	p.pr0.Close()
	p.pr1.Close()
	p.mp.Close()
}

// step injects a batch of distinct flows, forwards them through the graph, and
// drains the output peer; returns packets actually forwarded out.
func (p *pipeline) step(batch int) int {
	for j := 0; j < batch; j++ {
		_ = p.pr0.Inject(p.frames[p.next&255])
		p.next++
	}
	p.dp.RunVector(p.mp, 64, 4096)
	return p.pr1.DrainCount()
}

// TestMemifScaling measures aggregate forwarding across N independent pipelines
// on N pinned cores — the empirical answer to "how fast can memif push?". Opt-in
// (heavy; spawns many sockets/goroutines): TERAPLANE_SCALE=1 go test -run TestMemifScaling -v
func TestMemifScaling(t *testing.T) {
	if os.Getenv("TERAPLANE_SCALE") == "" {
		t.Skip("set TERAPLANE_SCALE=1 to run the memif scaling study")
	}
	cores := runtime.NumCPU()
	dur := 2 * time.Second
	t.Logf("host has %d CPUs; each pipeline does gen+forward+drain on one core", cores)
	for _, P := range []int{1, 2, 4, 8, cores - 1} {
		if P < 1 || P > cores {
			continue
		}
		dir := t.TempDir()
		pipes := make([]*pipeline, P)
		for i := range pipes {
			pipes[i] = buildPipeline(t, dir, i)
		}
		var counts = make([]uint64, P)
		var wg sync.WaitGroup
		start := make(chan struct{})
		var stop atomic.Bool
		for i := 0; i < P; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				runtime.LockOSThread()
				var set unix.CPUSet
				set.Set(i % cores)
				_ = unix.SchedSetaffinity(0, &set)
				<-start
				var n uint64
				for !stop.Load() {
					for k := 0; k < 64; k++ { // amortize the stop check
						n += uint64(pipes[i].step(32))
					}
				}
				counts[i] = n
			}(i)
		}
		close(start)
		time.Sleep(dur)
		stop.Store(true)
		wg.Wait()
		var total uint64
		for _, c := range counts {
			total += c
		}
		mpps := float64(total) / dur.Seconds() / 1e6
		t.Logf("P=%-2d  aggregate %7.1f Mpps   per-core %5.1f Mpps", P, mpps, mpps/float64(P))
		for _, p := range pipes {
			p.close()
		}
	}
}
