package config

import (
	"reflect"
	"strings"
	"testing"
)

func dpdkConfig(t *testing.T, body string) *Config {
	t.Helper()
	c, err := Parse("t", body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

// TestDpdkDriver covers what the config layer promises about driver dpdk.
// Hardware-free like TestMlx5Driver: none of these answers may depend on
// which machine runs the test or on whether the binary carries the backend.
func TestDpdkDriver(t *testing.T) {
	for _, tc := range []struct {
		name, body, wantErr string
	}{{
		name: "a kernel-named port is accepted without the backend compiled in",
		body: `system { hostname t; }
interfaces { eno2 { driver dpdk; address 10.0.0.1/24; } }
routing { table main { } }`,
	}, {
		name: "a PCI device with no mac is accepted (the PMD reports one)",
		body: `system { hostname t; }
interfaces { dp0 { driver dpdk; queues 4; dpdk { device 0000:01:00.0; } address 10.0.0.1/24; } }
routing { table main { } }`,
	}, {
		name: "a virtual device with hugepages off is accepted",
		body: `system { hostname t; dpdk { hugepages off; memory 256; } }
interfaces { dv0 { driver dpdk; dpdk { device "net_af_packet0,iface=veth1"; } address 10.0.0.1/24; } }
routing { table main { } }`,
	}, {
		name: "multi-queue is allowed up to the pinned-memory cap",
		body: `system { hostname t; }
interfaces { eno2 { driver dpdk; queues 32; address 10.0.0.1/24; } }
routing { table main { } }`,
	}, {
		name: "above the cap is refused at commit",
		body: `system { hostname t; }
interfaces { eno2 { driver dpdk; queues 33; address 10.0.0.1/24; } }
routing { table main { } }`,
		wantErr: "at most 32 queues",
	}, {
		name: "the unknown-driver message lists dpdk",
		body: `system { hostname t; }
interfaces { eno2 { driver dpdq; address 10.0.0.1/24; } }
routing { table main { } }`,
		wantErr: "dpdk",
	}, {
		name: "a dpdk block needs driver dpdk",
		body: `system { hostname t; }
interfaces { eno2 { driver afpacket; dpdk { device 0000:01:00.0; } address 10.0.0.1/24; } }
routing { table main { } }`,
		wantErr: "dpdk { } block requires driver dpdk",
	}, {
		name: "a device that is none of the three forms is refused",
		body: `system { hostname t; }
interfaces { eno2 { driver dpdk; dpdk { device "/dev/vfio/0"; } address 10.0.0.1/24; } }
routing { table main { } }`,
		wantErr: "is not a PCI address",
	}, {
		name: "hugepages off with a PCI device is refused",
		body: `system { hostname t; dpdk { hugepages off; } }
interfaces { dp0 { driver dpdk; dpdk { device 0000:01:00.0; } address 10.0.0.1/24; } }
routing { table main { } }`,
		wantErr: "needs hugepages for DMA",
	}, {
		name: "a PCI device cannot be a bond member",
		body: `system { hostname t; }
interfaces {
    dp0 { driver dpdk; dpdk { device 0000:01:00.0; } }
    dp1 { driver dpdk; dpdk { device 0000:01:00.1; } }
    bond0 { bond { member dp0; member dp1; } address 10.0.0.1/24; }
}
routing { table main { } }`,
		wantErr: "no kernel netdev",
	}, {
		name: "a kernel-named dpdk port can be a bond member",
		body: `system { hostname t; }
interfaces {
    eno2 { driver dpdk; }
    eno3 { driver dpdk; }
    bond0 { bond { member eno2; member eno3; } address 10.0.0.1/24; }
}
routing { table main { } }`,
	}, {
		name: "hugepages takes on or off",
		body: `system { hostname t; dpdk { hugepages maybe; } }
interfaces { eno2 { driver dpdk; address 10.0.0.1/24; } }
routing { table main { } }`,
		wantErr: "hugepages takes on or off",
	}} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.body)
			if err == nil {
				err = Validate(c)
			}
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("accepted, want an error mentioning %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

// TestDpdkRoundTrip pins that both dpdk blocks survive print -> parse, that
// the set/delete paths reach every field, and that a diff sees them: a field
// missed on any of those paths is silently lost on commit.
func TestDpdkRoundTrip(t *testing.T) {
	src := dpdkConfig(t, `system {
    hostname t;
    dpdk { hugepages off; memory 256; log-level "lib.eal:debug"; eal-args [ "--socket-mem" "1024" ]; }
}
interfaces {
    dv0 { driver dpdk; queues 2; mac 02:00:00:00:00:01; dpdk { device "net_af_packet0,iface=veth1"; devargs "blocksz=4096"; } address 10.0.0.1/24; }
}
routing { table main { } }`)
	if err := Validate(src); err != nil {
		t.Fatalf("validate: %v", err)
	}
	text := Print(src)
	back, err := Parse("printed", text)
	if err != nil {
		t.Fatalf("re-parse of printed config: %v\n%s", err, text)
	}
	if !reflect.DeepEqual(src.System.DPDK, back.System.DPDK) {
		t.Fatalf("system dpdk lost in print/parse:\n got %+v\nwant %+v\n%s", back.System.DPDK, src.System.DPDK, text)
	}
	if !reflect.DeepEqual(src.Interfaces["dv0"].DPDK, back.Interfaces["dv0"].DPDK) {
		t.Fatalf("interface dpdk lost in print/parse:\n got %+v\nwant %+v\n%s", back.Interfaces["dv0"].DPDK, src.Interfaces["dv0"].DPDK, text)
	}

	// The same shape built by set lines equals the parsed one.
	built := New()
	if err := ApplySetLines(built, `set system hostname t
set system dpdk hugepages off
set system dpdk memory 256
set system dpdk log-level lib.eal:debug
set system dpdk eal-args --socket-mem 1024
set interfaces dv0 driver dpdk
set interfaces dv0 queues 2
set interfaces dv0 mac 02:00:00:00:00:01
set interfaces dv0 dpdk device net_af_packet0,iface=veth1
set interfaces dv0 dpdk devargs blocksz=4096
set interfaces dv0 address 10.0.0.1/24`); err != nil {
		t.Fatalf("set lines: %v", err)
	}
	if !reflect.DeepEqual(built.System.DPDK, src.System.DPDK) {
		t.Fatalf("set system dpdk: got %+v want %+v", built.System.DPDK, src.System.DPDK)
	}
	if !reflect.DeepEqual(built.Interfaces["dv0"].DPDK, src.Interfaces["dv0"].DPDK) {
		t.Fatalf("set interfaces dpdk: got %+v want %+v", built.Interfaces["dv0"].DPDK, src.Interfaces["dv0"].DPDK)
	}

	// Every delete path reaches its field.
	for _, line := range []string{
		"delete system dpdk eal-args", "delete system dpdk log-level",
		"delete system dpdk memory", "delete system dpdk hugepages",
		"delete interfaces dv0 dpdk devargs",
	} {
		if err := ApplySet(built, line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if !reflect.DeepEqual(built.System.DPDK, &DPDKSystemConfig{}) {
		t.Fatalf("delete system dpdk <attr> left %+v", built.System.DPDK)
	}
	if got := built.Interfaces["dv0"].DPDK; got.DevArgs != "" || got.Device == "" {
		t.Fatalf("delete dpdk devargs left %+v", got)
	}
	if err := ApplySet(built, "delete interfaces dv0 dpdk"); err != nil || built.Interfaces["dv0"].DPDK != nil {
		t.Fatalf("delete interfaces dv0 dpdk: err=%v left %+v", err, built.Interfaces["dv0"].DPDK)
	}
	if err := ApplySet(built, "delete system dpdk"); err != nil || built.System.DPDK != nil {
		t.Fatalf("delete system dpdk: err=%v left %+v", err, built.System.DPDK)
	}

	// Diff: a device change is a port replace, a system dpdk change is a
	// restart-flagged change of its own kind.
	edited := src.Clone()
	edited.Interfaces["dv0"].DPDK.Device = "net_af_packet0,iface=veth2"
	edited.System.DPDK.MemoryMB = 512
	var sawPort, sawDPDK bool
	for _, ch := range Diff(src, edited) {
		switch ch.Kind {
		case KindPort:
			sawPort = true
			if !strings.Contains(ch.New, "veth2") {
				t.Errorf("port change summary %q does not name the new device", ch.New)
			}
		case KindDPDK:
			sawDPDK = true
			if !ch.PortRestart || ch.Verb != Modify || !strings.Contains(ch.New, "memory=512MB") {
				t.Errorf("system dpdk change = %+v, want a Modify port-restart naming memory=512MB", ch)
			}
		}
	}
	if !sawPort || !sawDPDK {
		t.Fatalf("diff missed a change: port=%v dpdk=%v", sawPort, sawDPDK)
	}
}

// TestDpdkDefaultQueuesCannotOutrunThePlanner is TestMlx5DefaultQueues... for
// dpdk: the width the runner defaults to must be one the planner builds.
func TestDpdkDefaultQueuesCannotOutrunThePlanner(t *testing.T) {
	c := dpdkConfig(t, `system { hostname t; }
interfaces {
    eno2 { driver dpdk; address 10.0.0.1/24; }
    dv0 { driver dpdk; dpdk { device "net_af_packet0,iface=veth1"; } address 10.0.1.1/24; }
}
routing { table main { } }`)
	c.Interfaces["eno2"].Queues = dpdkMaxQueues
	c.Interfaces["dv0"].Queues = 1
	plan, err := PlanQueues(c)
	if err != nil {
		t.Fatalf("the default the runner applies is refused by the planner: %v", err)
	}
	if len(plan.Workers) != dpdkMaxQueues {
		t.Fatalf("%d workers, want %d", len(plan.Workers), dpdkMaxQueues)
	}
	// The single-queue VIRTUAL device beside it is a queue-pair driver: it
	// opens one pair and shares its transmit queue, because a pair opened
	// for transmit alone is a receive queue the kernel fans packets into
	// and nobody sweeps (queueModelFor). A NIC (eno2) is txIndependent.
	for _, ip := range plan.Ifaces {
		if ip.Name == "dv0" && (ip.RxQueues != 1 || ip.TxQueues != 1) {
			t.Fatalf("dv0 rx %d tx %d, want rx 1 tx 1 (a vdev is queue pairs)", ip.RxQueues, ip.TxQueues)
		}
		if ip.Name == "eno2" && ip.TxQueues != dpdkMaxQueues {
			t.Fatalf("eno2 tx %d, want %d", ip.TxQueues, dpdkMaxQueues)
		}
	}
	if !plan.Shared[QueueRef{Iface: "dv0", Queue: 0}] {
		t.Fatalf("dv0's one transmit queue is reached by %d workers and must be shared", dpdkMaxQueues)
	}
	// The other way round -- a NIC narrower than a vdev -- the NIC opens a
	// transmit queue per worker and nothing is shared.
	c.Interfaces["eno2"].Queues, c.Interfaces["dv0"].Queues = 1, 4
	plan, err = PlanQueues(c)
	if err != nil {
		t.Fatalf("narrow NIC beside a 4-queue vdev: %v", err)
	}
	for _, ip := range plan.Ifaces {
		if ip.Name == "eno2" && (ip.RxQueues != 1 || ip.TxQueues != 4) {
			t.Fatalf("eno2 rx %d tx %d, want rx 1 tx 4", ip.RxQueues, ip.TxQueues)
		}
	}
	if len(plan.Shared) != 0 {
		t.Fatalf("shared queues %v, want none", plan.SharedQueues())
	}
	c.Interfaces["eno2"].Queues, c.Interfaces["dv0"].Queues = dpdkMaxQueues, 1
	// And a dpdk port beside an afpacket one is a shape the planner builds.
	c.Interfaces["dv0"].Driver = "afpacket"
	c.Interfaces["dv0"].DPDK = nil
	if _, err := PlanQueues(c); err != nil {
		t.Fatalf("dpdk beside afpacket refused: %v", err)
	}
}

// The refusal of a PCI dpdk bond member names the limit that is left: bond
// member I/O needs a kernel netdev. Its link is followed (the PMD is read),
// so the refusal does not say it cannot be watched.
func TestBondPCIDpdkMemberRefusalNamesTheLimit(t *testing.T) {
	c, err := Parse("t", `system { hostname t; }
interfaces {
    dp0 { driver dpdk; dpdk { device 0000:01:00.0; } }
    dp1 { driver dpdk; dpdk { device 0000:01:00.1; } }
    bond0 { bond { member dp0; member dp1; } address 10.0.0.1/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	err = Validate(c)
	if err == nil || !strings.Contains(err.Error(), "bond member I/O on a port without a kernel netdev is not supported") ||
		strings.Contains(err.Error(), "cannot be watched") {
		t.Fatalf("want the bond member I/O limit named, got %v", err)
	}
}
