package config

import "testing"

// TestDriverPolls: every driver in the queue table says whether its receive
// queues have to be polled. A new driver is added here with its answer.
func TestDriverPolls(t *testing.T) {
	want := map[string]bool{"afxdp": false, "mlx5": true, "dpdk": true, "vhostuser": false,
		"afpacket": false, "memif": false}
	for driver := range queueModels {
		polls, ok := want[driver]
		if !ok || DriverPolls(driver) != polls {
			t.Errorf("%s: polls %v, want %v (listed: %v)", driver, DriverPolls(driver), polls, ok)
		}
	}
	if DriverPolls("tailscale") {
		t.Error("a driver without queues polls")
	}
	vdev := &Interface{Driver: "dpdk", DPDK: &DPDKConfig{Device: "net_af_packet0,iface=a"}}
	if m := queueModelFor(vdev); m.txIndependent || !m.polls {
		t.Errorf("a virtual dpdk device: %+v, want a queue pair that is polled", m)
	}
}
