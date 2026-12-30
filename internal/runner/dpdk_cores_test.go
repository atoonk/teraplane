//go:build linux && cgo && dpdk && amd64

package runner

import (
	"fmt"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"golang.org/x/sys/unix"
)

// The runner puts the workers on the CPUs of `cores`. packetio must not do it too: it
// goes by the order in which they come to a device, and that is another one on each.
func TestDpdkLeavesCoresToTheRunner(t *testing.T) {
	var may unix.CPUSet
	if err := unix.SchedGetaffinity(0, &may); err != nil {
		t.Fatal(err)
	}
	var cpus []int
	for c := range 1024 {
		if may.IsSet(c) {
			cpus = append(cpus, c)
		}
	}
	// Twice with cores, because the first device that opens changes the CPUs of a thread.
	for i, cores := range [][]int{nil, cpus[:1], cpus[len(cpus)-1:]} {
		name := fmt.Sprintf("net_null%d", 80+i)
		cfg := &config.Config{Interfaces: map[string]*config.Interface{
			name: {Driver: "dpdk", Cores: cores, DPDK: &config.DPDKConfig{Device: name}}}}
		cfg.System.DPDK = &config.DPDKSystemConfig{Hugepages: "off", MemoryMB: 256}
		r := &Runner{poolBufSize: 2048, PortMAC: map[string][6]byte{}}
		dev, err := r.openDpdkDevice(cfg, name, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		if got := dev.Info().Placement; got != "left to the scheduler" {
			t.Errorf("cores %v: packetio places the workers too: %q", cores, got)
		}
		dev.Close()
	}
	cfg := &config.Config{Interfaces: map[string]*config.Interface{"d": {Driver: "dpdk", Cores: []int{5000}}}}
	if _, err := (&Runner{poolBufSize: 2048}).openDpdkDevice(cfg, "d", 1, 1); err == nil || !strings.Contains(err.Error(), "cores:") {
		t.Errorf("for a worker on a CPU that is not there: %v", err)
	}
}
