package runner

// What a worker does when no packets arrive (`system worker-idle`).
//
// A DPDK or mlx5 queue has nothing that wakes a sleeping worker, so whatever
// arrives while its worker sleeps waits in the receive ring, and is lost once
// the ring is full: a ring of 1024 holds 128 us of traffic at 8 Mpps, and the
// shortest sleep poll(2) offers is a millisecond. A worker that owns such a
// queue therefore never sleeps. Every other worker sleeps as it always has.
//
// `worker-idle` is about those workers only. `auto` leaves the choice to the
// router and `poll` asks for polling, and today the router chooses polling, so
// they do the same. There are two because `auto` may later let the card wake
// the worker; `poll` will then still poll.
//
// The port set decides, because it knows its receive queues, and it says so by
// returning from Wait at once. The worker loop then comes round as it does
// under load, so commands, tunnel input, maintenance and a stop are served as
// they are there.

import (
	"cmp"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/pktio"
)

// idlePoller is a port set that goes without sleeping when it has a queue that
// must be polled: pktio's Port and MultiPort, and workerPort.
type idlePoller interface{ IdlePolls() bool }

var (
	_ idlePoller = (*pktio.Port)(nil)
	_ idlePoller = (*pktio.MultiPort)(nil)
	_ idlePoller = (*workerPort)(nil)
)

// idlePollTick is how often a worker that polls when idle expires neighbors.
// Their shortest timer is seconds.
const idlePollTick = 100 * time.Millisecond

// sleeperTick is the same for a worker that may sleep, if it turns that often.
// A tick walks the whole table, and this worker is to take little CPU when it
// has little to do.
const sleeperTick = time.Second

// sleeperTurn is how long a worker that may sleep goes on reading before it
// does what is done between turns, the wait of one read not counted.
var sleeperTurn = time.Millisecond

// moreReaps is how often a worker that may sleep calls ReapGleans beyond the once
// in every turn. Its turns may be long with little to do, and too few then to
// take out all routes that are due. Once in a millisecond is a small share of the
// time. At most 15 more: with the one of every turn and the one in a tick that
// is up to 272 routes of each family before the next read, so a full table is
// empty after some seconds, and the worker is kept from its queues for about a
// millisecond.
func moreReaps(turn time.Duration) int {
	return int(min(turn/time.Millisecond, 16)) - 1
}

// underTunnel is the port set below the tunnel wrapper, which hides what the
// set can do beyond ioPort.
func underTunnel(io ioPort) ioPort {
	if t, ok := io.(*tunnelIOPort); ok {
		return t.ioPort
	}
	return io
}

func idlePollerOf(io ioPort) idlePoller {
	p, _ := underTunnel(io).(idlePoller)
	return p
}

// idlePolls reports whether the worker never sleeps. Worker goroutine only.
func (w *Worker) idlePolls() bool { return w.idle != nil && w.idle.IdlePolls() }

// initWorkerIdle makes room beside the workers that will poll (goprocs.go) and
// logs what each will do. Before they start.
func (r *Runner) initWorkerIdle(cfg *config.Config) {
	n := 0
	polling := make([]bool, len(r.Workers))
	for i, w := range r.Workers {
		if polling[i] = w.idlePolls(); polling[i] {
			n++
		}
	}
	r.raiseProcs(n)
	r.logWorkerIdle(cfg, polling, hostCPULimits())
}

// SetWorkerIdle takes a new `system worker-idle`, live. Both settings have
// the workers do the same (see above), so all there is to do is to say it.
func (r *Runner) SetWorkerIdle(cfg *config.Config) {
	polling := make([]bool, len(r.Workers))
	r.ExecEach(func(i int, _ *dataplane.Dataplane) { polling[i] = r.Workers[i].idlePolls() })
	slog.Info("worker-idle changed", "setting", workerIdleSetting(cfg),
		"applies_to", "workers with a dpdk or mlx5 receive queue")
	r.logWorkerIdle(cfg, polling, hostCPULimits())
}

func workerIdleSetting(cfg *config.Config) string {
	return cmp.Or(cfg.System.WorkerIdle, config.WorkerIdleAuto)
}

// logWorkerIdle says what each worker does when it is idle, and why, and warns
// when those that keep their CPU busy leave none for anything else.
func (r *Runner) logWorkerIdle(cfg *config.Config, polling []bool, limits cpuLimits) {
	setting, why := workerIdleSetting(cfg), "it would lose packets on a dpdk or mlx5 queue while it slept"
	if setting != config.WorkerIdleAuto {
		why = "configured for dpdk and mlx5 queues"
	}
	n := 0
	var sleep []int
	for i, on := range polling {
		w := r.Workers[i]
		if !on {
			sleep = append(sleep, w.ID)
			continue
		}
		n++
		core := "unpinned"
		if c := w.placedOn(); c >= 0 {
			core = strconv.Itoa(c)
		}
		slog.Info("worker-idle: the worker polls and uses a whole CPU", "setting", setting, "why", why,
			"worker", w.ID, "core", core, "receive_queues", w.rxQueueNames())
	}
	if len(sleep) > 0 {
		slog.Info("worker-idle: workers sleep when no packets arrive",
			"why", "they have no dpdk or mlx5 receive queue, which is what worker-idle is about", "workers", sleep)
	}
	switch {
	case n == 0:
	case float64(n) >= limits.quota:
		// Once a quota is used up the kernel holds the whole process for the
		// rest of the period, which no thread slot can help with.
		slog.Warn("polling workers can use up this process's CPU quota: it can be throttled, delaying "+
			"packets and commits, which can drop BFD sessions with short timers; give it more CPU, or set fewer `queues`",
			"polling_workers", n, "quota_cpus", limits.quota)
	case float64(n) >= limits.available():
		slog.Warn("polling workers take every CPU this process may use: routing protocols and commits share them with "+
			"forwarding; set fewer `queues`, or give it more CPUs", "polling_workers", n, "cpus", limits.available())
	}
}

// rxQueueNames is every receive queue the worker owns, for the log.
func (w *Worker) rxQueueNames() []string {
	if len(w.queues) > 0 {
		return w.queues
	}
	name := func(p *pktio.Port) string { return config.QueueRef{Iface: p.Name(), Queue: p.Queue()}.String() }
	var out []string
	switch p := underTunnel(w.io).(type) {
	case *pktio.Port:
		out = append(out, name(p))
	case *pktio.MultiPort:
		for _, q := range p.RX {
			if q != nil && q.Receives() {
				out = append(out, name(q))
			}
		}
	}
	return out
}

// cpuLimits is what bounds the CPU this process may use.
type cpuLimits struct {
	cpus  int     // in its affinity mask
	procs int     // GOMAXPROCS, as Go or the operator chose it
	quota float64 // its cgroup's, +Inf for none
}

func hostCPULimits() cpuLimits {
	return cpuLimits{cpus: runtime.NumCPU(), procs: unraisedProcs(),
		quota: cgroupCPUs("/proc/self/cgroup", "/sys/fs/cgroup")}
}

// available is the least of them. GOMAXPROCS follows the quota by itself but
// never below 2, which hides a quota of one CPU.
func (l cpuLimits) available() float64 {
	return min(float64(l.cpus), float64(l.procs), l.quota)
}

// cgroupCPUs is the smallest CPU quota on the way from the process's cgroup v2
// up to the root, in CPUs, and +Inf when there is none or it cannot be read.
func cgroupCPUs(self, root string) float64 {
	least := math.Inf(1)
	b, _ := os.ReadFile(self)
	for _, line := range strings.Split(string(b), "\n") {
		dir, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		for dir = filepath.Clean("/" + dir); ; dir = filepath.Dir(dir) {
			b, _ := os.ReadFile(filepath.Join(root, dir, "cpu.max")) // "max 100000" or "150000 100000"
			if f := strings.Fields(string(b)); len(f) == 2 {
				quota, err1 := strconv.ParseFloat(f[0], 64)
				period, err2 := strconv.ParseFloat(f[1], 64)
				if err1 == nil && err2 == nil && period > 0 {
					least = min(least, quota/period)
				}
			}
			if dir == "/" {
				break
			}
		}
	}
	return least
}
