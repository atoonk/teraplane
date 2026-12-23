package runner

// Queue defaults: how many queues an interface runs when the config does not
// say. All of them, capped -- a router that is not told otherwise should use
// the hardware it has, and "queues N" is how an operator asks for less.
//
// This is decided here, at Start, and not in the config layer, because the
// answer comes from the NIC: the config layer must not probe hardware, or the
// same file would validate differently on two machines. The cost is that
// validation sees the file, where no count is written, and the planner's
// refusals (config.PlanQueues) can fire at Start for a width it never saw;
// resolveQueues keeps the defaults inside what the planner builds.

import (
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/atoonk/teraplane/internal/config"
)

// mlx5MaxQueues is the most queues this backend will open for a forwarder.
//
// It is arithmetic, not taste: the backend opens at most 64 send queues, and
// a device with receive queues and four or more transmit queues gets four
// rings each, so 16 queues is 64 send queues and 17 is refused at Open. Asking
// for every queue of a 48-queue card therefore fails outright, which is how
// this number was found.
//
// It also happens to be the width this tree measured as best on this very
// card under AF_XDP -- 16 queues reached line rate where 48 gave 92 Mpps
// (docs/RESULTS-PACKETIO-AFXDP.md). Two different reasons, one number.
const mlx5MaxQueues = 16

// maxDefaultQueues caps a defaulted width.
//
// It is arithmetic for mlx5 (mlx5MaxQueues: the backend opens at most 64
// send queues at four rings per transmit queue, so 17 is refused at Open) and
// a measurement for AF_XDP: on the 100G ConnectX-6 Dx this tree was measured
// on, 16 queues reached line rate where binding all 48 gave 92 Mpps
// (docs/RESULTS-PACKETIO-AFXDP.md) -- a worker is a goroutine that spins on
// its queue, so more queues than the box can run concurrently is worse than
// fewer. Two reasons, one number. An operator who has measured otherwise on
// other hardware writes `queues N`.
const maxDefaultQueues = mlx5MaxQueues

// resolveQueues fills in the queue count for every afxdp, mlx5 and dpdk
// interface that did not name one, and returns the names it changed. Every
// other driver has no queue concept (afpacket, memif) or has a guest
// deciding (vhost-user) and stays at one.
//
// The default is the NIC's receive queue count, capped at the processor
// count, at maxDefaultQueues, and at the plane's own worker ceiling. A
// defaulted width is a hardware fact, so it may be narrowed to fit
// (reconcileQueues); a written one is a promise and is not.
func resolveQueues(cfg *config.Config, ifNames []string) map[string]bool {
	defaulted := map[string]bool{}
	for _, name := range ifNames {
		ifc := cfg.Interfaces[name]
		if ifc == nil || ifc.Queues > 0 || (ifc.Driver != "afxdp" && ifc.Driver != "mlx5" && ifc.Driver != "dpdk") {
			continue
		}
		n := defaultQueues(name, ifc.Cores)
		ifc.Queues = n
		defaulted[name] = true
		if _, err := nicRxQueues(name); err != nil && ifc.Driver == "dpdk" && len(ifc.Cores) == 0 {
			// A dpdk port without a kernel netdev (vfio, a vdev) has no
			// sysfs queue directory to count, and the device's own ceiling
			// is only known once it is open. One queue is the honest
			// default; the log says how to ask for more.
			slog.Info("queues: no kernel netdev to count queues on, defaulting to 1",
				"interface", name, "driver", ifc.Driver, "override_with", "queues N in the interface block")
			continue
		}
		slog.Info("queues: taking every queue the NIC has", "interface", name,
			"driver", ifc.Driver, "queues", n, "override_with", "queues N in the interface block")
	}
	return defaulted
}

// defaultQueues is the width for an interface that names none. A `cores`
// list is a worker list, so it decides when present: pinning four cores and
// getting sixteen workers, twelve of them unpinned, is not what was asked.
func defaultQueues(name string, cores []int) int {
	if len(cores) > 0 {
		return clampShards(len(cores))
	}
	n, err := nicRxQueues(name)
	if err != nil || n < 1 {
		return 1
	}
	if cpus := runtime.NumCPU(); n > cpus {
		n = cpus
	}
	if n > maxDefaultQueues {
		n = maxDefaultQueues
	}
	return clampShards(n) // the plane's own [1,64] worker ceiling
}

// nicRxQueues counts the interface's receive queues the way the kernel
// presents them, without an ethtool ioctl: one directory per queue.
func nicRxQueues(name string) (int, error) {
	ents, err := os.ReadDir(filepath.Join("/sys/class/net", name, "queues"))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "rx-") {
			n++
		}
	}
	return n, nil
}

// QueuesDefaulted reports whether this runner took the queue count of the
// port name from the hardware, its configuration giving none. A count the
// configuration gives is a promise the runner keeps or fails on; one it took
// itself may be narrowed to fit (reconcileQueues).
func (r *Runner) QueuesDefaulted(name string) bool { return r.queuesDefaulted[name] }
