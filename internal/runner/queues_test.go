package runner

import (
	"bytes"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// TestDefaultQueues: how many queues an interface takes when its configuration
// does not say, by the NIC, the driver and the CPUs. A dpdk or mlx5 queue
// keeps a CPU busy, so those leave one.
func TestDefaultQueues(t *testing.T) {
	polling, sleeping := []string{"dpdk", "mlx5"}, []string{"afxdp"}
	for _, tc := range []struct {
		name    string
		drivers []string
		nic     int
		cores   []int
		cpus    int
		avail   float64
		want    int
	}{
		{"1 CPU", polling, 48, nil, 1, 1, 1},
		{"2 CPUs", polling, 48, nil, 2, 2, 1},
		{"4 CPUs", polling, 48, nil, 4, 4, 3},
		{"8 CPUs", polling, 48, nil, 8, 8, 7},
		{"16 CPUs", polling, 48, nil, 16, 16, 15},
		{"48 CPUs", polling, 48, nil, 48, 48, maxDefaultQueues},
		{"NIC with fewer queues than CPUs to spare", polling, 4, nil, 16, 16, 4},
		{"quota of half a CPU", polling, 48, nil, 16, 0.5, 1},
		{"quota of 1.5 CPUs", polling, 48, nil, 16, 1.5, 1},
		{"quota of 3.9 CPUs", polling, 48, nil, 16, 3.9, 2},
		{"queue count unknown", polling, 0, nil, 16, 16, 1},
		{"cores", polling, 48, []int{1, 2, 3, 4}, 4, 4, 4},
		{"4 CPUs", sleeping, 48, nil, 4, 4, 4},
		{"16 CPUs", sleeping, 48, nil, 16, 16, 16},
		{"quota of 1.5 CPUs", sleeping, 48, nil, 16, 1.5, 16},
		{"queue count unknown", sleeping, 0, nil, 16, 16, 1},
	} {
		for _, driver := range tc.drivers {
			if got := defaultQueues(driver, tc.nic, tc.cores, cpuLimits{cpus: tc.cpus, procs: tc.cpus, quota: tc.avail}); got != tc.want {
				t.Errorf("%s, %s: %d queues, want %d", driver, tc.name, got, tc.want)
			}
		}
	}
}

// TestDefaultQueuesLeaveACPU: with the defaults, the workers that poll leave a
// CPU, however many NICs there are and whatever else widens the plan. The
// queue plan decides which worker polls, so it is asked.
func TestDefaultQueuesLeaveACPU(t *testing.T) {
	const nicQueues = 48
	for _, tc := range []struct {
		name, ifaces string
		workers      func(def int) int // in the plan
		polling      func(def int) int // of those, with a dpdk or mlx5 queue
	}{
		{"one NIC and one that sleeps", `a0 { driver dpdk; } b0 { driver afpacket; }`,
			func(d int) int { return d }, func(d int) int { return d }},
		{"four NICs", `a0 { driver dpdk; } b0 { driver dpdk; } c0 { driver mlx5; } d0 { driver mlx5; }`,
			func(d int) int { return d }, func(d int) int { return d }},
		// What the operator writes is kept, and is the operator's to size.
		{"an explicit wider NIC", `a0 { driver dpdk; } b0 { driver mlx5; queues 16; }`,
			func(d int) int { return 16 }, func(d int) int { return 16 }},
		// The workers past the default only have an AF_XDP queue: they sleep.
		{"a wider AF_XDP interface", `a0 { driver dpdk; } b0 { driver afxdp; queues 16; } c0 { driver mlx5; }`,
			func(d int) int { return 16 }, func(d int) int { return d }},
	} {
		for _, cpus := range []int{1, 2, 4, 8, 16} {
			t.Run(fmt.Sprintf("%s/%d CPUs", tc.name, cpus), func(t *testing.T) {
				c, err := config.Parse("t", fmt.Sprintf(`interfaces { %s }`, tc.ifaces))
				if err != nil {
					t.Fatal(err)
				}
				for _, ifc := range c.Interfaces {
					if ifc.Queues == 0 && ifc.Driver != "afpacket" {
						ifc.Queues = defaultQueues(ifc.Driver, nicQueues, nil, cpuLimits{cpus: cpus, procs: cpus, quota: math.Inf(1)})
					}
				}
				plan, err := config.PlanQueues(c)
				if err != nil {
					t.Fatal(err)
				}
				polling := 0
				for _, w := range plan.Workers {
					for _, q := range w.RX {
						if d := c.Interfaces[q.Iface].Driver; d == "dpdk" || d == "mlx5" {
							polling++
							break
						}
					}
				}
				def := max(1, cpus-1)
				if len(plan.Workers) != tc.workers(def) || polling != tc.polling(def) {
					t.Errorf("%d workers of which %d poll, want %d and %d",
						len(plan.Workers), polling, tc.workers(def), tc.polling(def))
				}
			})
		}
	}
}

// TestResolveQueues: the count goes to the interfaces that name none, and the
// log says what was taken and why.
func TestResolveQueues(t *testing.T) {
	oldDir, oldLog := sysClassNet, slog.Default()
	t.Cleanup(func() { sysClassNet = oldDir; slog.SetDefault(oldLog) })
	eight := cpuLimits{cpus: 8, procs: 8, quota: math.Inf(1)}
	quota := cpuLimits{cpus: 8, procs: 2, quota: 1}
	for _, tc := range []struct {
		driver string
		nic    int
		queues int
		cores  []int
		limits cpuLimits
		want   int
		log    string // "" for no line
	}{
		{driver: "dpdk", nic: 1, limits: eight, want: 1, log: "taking every queue the NIC has"},
		{driver: "dpdk", nic: 7, limits: eight, want: 7, log: "taking every queue the NIC has"},
		{driver: "dpdk", nic: 100, limits: eight, want: 7, log: "to leave one free for routing protocols and commits|queues=7|cpus=8"},
		{driver: "mlx5", nic: 8, limits: eight, want: 7, log: "to leave one free for routing protocols and commits|queues=7|cpus=8"},
		{driver: "dpdk", nic: 8, limits: quota, want: 1, log: "no CPU to spare for more|cpus=1"},
		{driver: "afxdp", nic: 100, limits: eight, want: 8, log: "taking some of the queues the NIC has"},
		{driver: "afxdp", nic: 8, limits: eight, want: 8, log: "taking every queue the NIC has"},
		{driver: "mlx5", nic: 100, cores: []int{1, 2}, limits: eight, want: 2, log: "taking one for each of the interface's cores"},
		{driver: "mlx5", nic: 100, queues: 12, limits: eight, want: 12},
		{driver: "mlx5", nic: 0, limits: eight, want: 1, log: "no kernel netdev to count queues on"},
		{driver: "dpdk", nic: 0, limits: eight, want: 1, log: "no kernel netdev to count queues on"},
	} {
		t.Run(fmt.Sprintf("%s/%d/%d/%v", tc.driver, tc.nic, tc.queues, tc.cores), func(t *testing.T) {
			sysClassNet = t.TempDir()
			for q := range tc.nic {
				if err := os.MkdirAll(filepath.Join(sysClassNet, "eth0", "queues", fmt.Sprintf("rx-%d", q)), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			var log bytes.Buffer
			slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
			ifc := &config.Interface{Driver: tc.driver, Queues: tc.queues, Cores: tc.cores}
			defaulted := resolveQueues(&config.Config{Interfaces: map[string]*config.Interface{"eth0": ifc}}, []string{"eth0"}, tc.limits)
			r := &Runner{queuesDefaulted: defaulted}
			if ifc.Queues != tc.want || r.QueuesDefaulted("eth0") != (tc.queues == 0) || r.QueueCount("eth0", tc.queues) != tc.want {
				t.Errorf("%d queues, defaulted %v, shown as %d; want %d", ifc.Queues, r.QueuesDefaulted("eth0"),
					r.QueueCount("eth0", tc.queues), tc.want)
			}
			if (tc.log == "") != (log.Len() == 0) {
				t.Errorf("logged %q, want %q", log.String(), tc.log)
			}
			for _, part := range strings.Split(tc.log, "|") {
				if !strings.Contains(log.String(), part) {
					t.Errorf("logged %q, want %q in it", log.String(), part)
				}
			}
		})
	}
}
