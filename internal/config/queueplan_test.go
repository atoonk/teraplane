package config

import (
	"fmt"
	"strings"
	"testing"
)

func planConf(ifaces string) string {
	return `system { hostname t; }
bridge-domains { tenant { } }
interfaces {
` + ifaces + `}
routing { table main { } }`
}

// TestPlanQueuesSymmetric: equal widths, worker k owns queue k of EVERY
// interface, for RX and TX, and no TX queue is shared.
func TestPlanQueuesSymmetric(t *testing.T) {
	c, err := Parse("t", planConf(`
    eno2 { driver afxdp; queues 4; address 10.0.0.1/30; }
    ten0 { driver afxdp; queues 4; bridge-domain tenant; }
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanQueues(c.Effective())
	if err != nil {
		t.Fatalf("a symmetric config was refused: %v", err)
	}
	if plan == nil {
		t.Fatal("a symmetric two-interface config produced no plan")
	}
	if got := strings.Join(plan.Names(), ","); got != "eno2,ten0" {
		t.Errorf("Ifaces = %s, want sorted eno2,ten0 (the index is the dataplane port)", got)
	}
	if len(plan.Workers) != 4 {
		t.Fatalf("%d workers, want 4 (one per queue)", len(plan.Workers))
	}
	owners := map[QueueRef]int{}
	for k, w := range plan.Workers {
		if len(w.RX) != 2 || len(w.TX) != 2 {
			t.Errorf("worker %d: RX %v TX %v, want one queue of each interface in both", k, w.RX, w.TX)
		}
		for i, ref := range w.TX {
			if ref.Iface != plan.Ifaces[i].Name {
				t.Errorf("worker %d: TX[%d] is %s, want port %d = %s (MultiPort stamps ports by position)",
					k, i, ref, i, plan.Ifaces[i].Name)
			}
			if ref.Queue != k {
				t.Errorf("worker %d transmits on %s, want queue %d", k, ref, k)
			}
		}
		for _, ref := range w.RX {
			owners[ref]++
			if ref.Queue != k {
				t.Errorf("worker %d sweeps %s, want queue %d", k, ref, k)
			}
		}
		if w.Core != -1 {
			t.Errorf("worker %d: core %d with no `cores` configured, want -1", k, w.Core)
		}
	}
	if len(owners) != 8 {
		t.Errorf("%d distinct RX queues owned, want 8 (2 interfaces x 4 queues)", len(owners))
	}
	for ref, n := range owners {
		if n != 1 {
			t.Errorf("%s is swept by %d workers: the RX ring has more than one consumer", ref, n)
		}
	}
	if len(plan.Shared) != 0 {
		t.Errorf("Shared = %v, want none: worker k owns queue k of each interface exclusively", plan.Shared)
	}
}

// TestPlanQueuesNotThisTopology: the planner stays out of the way for every
// shape that has its own path.
func TestPlanQueuesNotThisTopology(t *testing.T) {
	for _, tc := range []struct{ name, ifaces string }{
		{"one interface, multi-queue (the existing path)",
			`    eno2 { driver afxdp; queues 4; address 10.0.0.1/30; }` + "\n"},
		{"two interfaces, queues 1 everywhere",
			`    eno2 { driver afxdp; address 10.0.0.1/30; }
    eno3 { driver afxdp; address 10.0.1.1/30; }` + "\n"},
		{"the vhost two-port bridge keeps its own branch",
			`    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } bridge-domain tenant; queues 4; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket /r/b.sock; } bridge-domain tenant; queues 4; }` + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", planConf(tc.ifaces))
			if err != nil {
				t.Fatal(err)
			}
			plan, err := PlanQueues(c.Effective())
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if plan != nil {
				t.Errorf("produced a plan for a shape that has its own path: %+v", plan)
			}
		})
	}
}

// TestPlanQueuesSharedTX: a TX-tied interface narrower than the widest one
// is not refused; its transmit queues are shared (txq = worker
// mod n_tx_queues), and the plan says which so the runner can lock them.
// This is the shape every unequal NIC mix has by default (all queues on
// both), and the shape the EVPN physical lab first asked for.
func TestPlanQueuesSharedTX(t *testing.T) {
	c, err := Parse("t", planConf(`
    eno2 { driver afxdp; queues 4; address 10.0.0.1/30; }
    ten0 { driver afxdp; bridge-domain tenant; }
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } bridge-domain tenant; queues 2; }
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanQueues(c.Effective())
	if err != nil {
		t.Fatalf("refused an unequal AF_XDP/vhost mix: %v", err)
	}
	if plan == nil {
		t.Fatal("no plan")
	}
	if len(plan.Workers) != 4 {
		t.Fatalf("%d workers, want 4 (the widest interface)", len(plan.Workers))
	}
	for _, ip := range plan.Ifaces {
		if ip.TxQueues != ip.RxQueues {
			t.Errorf("%s: tx %d rx %d; a TX-tied driver opens exactly its receive queues",
				ip.Name, ip.TxQueues, ip.RxQueues)
		}
	}
	// Worker k transmits on queue k mod T of each interface, and sweeps only
	// the queues it owns.
	// The narrow interfaces' receive queues are dealt round-robin (ten0:q0 to
	// worker 0, vm0:q0 to 1, vm0:q1 to 2), not all stacked on the low workers.
	wantTX := map[int][]int{0: {0, 0, 0}, 1: {1, 0, 1}, 2: {2, 0, 0}, 3: {3, 0, 1}}
	wantRX := map[int]int{0: 2, 1: 2, 2: 2, 3: 1}
	for k, w := range plan.Workers {
		if len(w.RX) != wantRX[k] {
			t.Errorf("worker %d sweeps %v, want %d queues", k, w.RX, wantRX[k])
		}
		for i, ref := range w.TX {
			if ref.Queue != wantTX[k][i] {
				t.Errorf("worker %d transmits on %s, want queue %d", k, ref, wantTX[k][i])
			}
		}
	}
	// Shared is exactly the queues with more than one transmitter: every
	// queue of the narrow interfaces, none of the wide one.
	got := strings.Join(plan.SharedQueues(), ",")
	if want := "ten0:q0,vm0:q0,vm0:q1"; got != want {
		t.Errorf("Shared = %s, want %s", got, want)
	}
	if verr := Validate(c.Effective()); verr != nil {
		t.Errorf("Validate refused a config the planner builds: %v", verr)
	}
}

// TestPlanQueuesMemifShared: a memif master beside a wider interface. Its one
// ring pair is the transmit queue of every worker -- the memif-beside-NIC
// shape for container and VRF chaining -- while its receive ring stays with
// worker 0. A width the driver cannot open (`queues 2` on memif) is still
// refused, by validation rather than the planner.
func TestPlanQueuesMemifShared(t *testing.T) {
	for _, wide := range []string{
		"eno2 { driver afxdp; queues 4; address 10.0.0.1/30; }",
		"eno2 { driver mlx5; queues 4; address 10.0.0.1/30; }",
	} {
		c, err := Parse("t", planConf("    "+wide+`
    m0 { driver memif; mac 02:00:00:00:00:01; memif { socket /r/m.sock; id 1; } address 10.0.1.1/30; }
`))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := PlanQueues(c.Effective())
		if err != nil {
			t.Fatalf("%s: refused memif beside a 4-queue interface: %v", wide, err)
		}
		if plan == nil || len(plan.Workers) != 4 {
			t.Fatalf("%s: no 4-worker plan: %+v", wide, plan)
		}
		if got := strings.Join(plan.SharedQueues(), ","); got != "m0:q0" {
			t.Errorf("%s: Shared = %q, want m0:q0", wide, got)
		}
		for k, w := range plan.Workers {
			var tx []string
			for _, ref := range w.TX {
				tx = append(tx, ref.String())
			}
			if want := fmt.Sprintf("eno2:q%d,m0:q0", k); strings.Join(tx, ",") != want {
				t.Errorf("worker %d transmits on %v, want %s", k, tx, want)
			}
			ownsMemif := false
			for _, ref := range w.RX {
				ownsMemif = ownsMemif || ref.Iface == "m0"
			}
			if ownsMemif != (k == 0) {
				t.Errorf("worker %d sweeps %v: memif's one receive ring belongs to worker 0", k, w.RX)
			}
		}
		if verr := Validate(c.Effective()); verr != nil {
			t.Errorf("%s: Validate refused a config the planner builds: %v", wide, verr)
		}
	}
}

// TestPlanQueuesMemifPerWorker: a memif with a ring pair per worker shares
// nothing. Worker k reads and writes ring k, unlocked, which is the point of
// memif queues: 32 workers sharing eight one-ring memifs spent 30% of their
// time waiting on the queue lock (Frankfurt pair, 2026-11-12). A memif
// narrower than the workers but wider than one is shared k mod N, and its
// rings are dealt out like a one-queue memif's.
func TestPlanQueuesMemifPerWorker(t *testing.T) {
	c, err := Parse("t", planConf(`    eno2 { driver dpdk; queues 4; address 10.0.0.1/30; dpdk { device 0000:c1:00.1; } }
    m0 { driver memif; queues 4; mac 02:00:00:00:00:01; memif { socket /r/m.sock; id 1; } address 10.0.1.1/30; }
    m1 { driver memif; queues 2; mac 02:00:00:00:00:02; memif { socket /r/n.sock; id 1; } address 10.0.2.1/30; }
`))
	if err != nil {
		t.Fatal(err)
	}
	if verr := Validate(c.Effective()); verr != nil {
		t.Fatalf("Validate: %v", verr)
	}
	plan, err := PlanQueues(c.Effective())
	if err != nil || plan == nil {
		t.Fatalf("PlanQueues: %v, %v", plan, err)
	}
	for q := 0; q < 4; q++ {
		if plan.Shared[QueueRef{Iface: "m0", Queue: q}] {
			t.Errorf("m0:q%d shared, want one worker per ring", q)
		}
	}
	for q := 0; q < 2; q++ {
		if !plan.Shared[QueueRef{Iface: "m1", Queue: q}] {
			t.Errorf("m1:q%d not shared: four workers transmit on two rings", q)
		}
	}
	for k, w := range plan.Workers {
		var rx, tx []string
		for _, ref := range w.RX {
			if ref.Iface == "m0" {
				rx = append(rx, ref.String())
			}
		}
		for _, ref := range w.TX {
			tx = append(tx, ref.String())
		}
		if want := fmt.Sprintf("m0:q%d", k); strings.Join(rx, ",") != want {
			t.Errorf("worker %d sweeps %v of m0, want %s", k, rx, want)
		}
		if want := fmt.Sprintf("eno2:q%d,m0:q%d,m1:q%d", k, k, k%2); strings.Join(tx, ",") != want {
			t.Errorf("worker %d transmits on %v, want %s", k, tx, want)
		}
	}
}

// TestPlanQueuesManyMemifsSpread: eight memifs beside a 16-queue NIC get
// eight different workers. Every one-queue interface used to land on worker
// 0, so the memif generators of a two-box chain shared one worker while
// fifteen idled and the generators were throttled to 0.5 Mpps each. The
// NIC's own queues stay worker k = queue k, and every receive ring still has
// exactly one consumer.
func TestPlanQueuesManyMemifsSpread(t *testing.T) {
	var b strings.Builder
	b.WriteString("    eno2 { driver afxdp; queues 16; address 10.0.0.1/30; }\n")
	for i := 0; i < 8; i++ {
		fmt.Fprintf(&b, "    g%d { driver memif; mac 02:00:00:00:01:0%d; memif { socket /r/g%d.sock; id 0; } address 10.1.%d.1/24; }\n", i, i, i, i)
	}
	c, err := Parse("t", planConf(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanQueues(c.Effective())
	if err != nil || plan == nil {
		t.Fatalf("plan %v err %v", plan, err)
	}
	if len(plan.Workers) != 16 {
		t.Fatalf("%d workers, want 16", len(plan.Workers))
	}
	memifWorker := map[string]int{}
	consumers := map[QueueRef]int{}
	for k, w := range plan.Workers {
		nic := 0
		for _, ref := range w.RX {
			consumers[ref]++
			if ref.Iface == "eno2" {
				nic++
				if ref.Queue != k {
					t.Errorf("worker %d sweeps %s: the NIC's queue k must stay on worker k", k, ref)
				}
				continue
			}
			if prev, ok := memifWorker[ref.Iface]; ok {
				t.Errorf("%s swept by workers %d and %d", ref.Iface, prev, k)
			}
			memifWorker[ref.Iface] = k
		}
		if nic != 1 {
			t.Errorf("worker %d sweeps %d NIC queues, want 1", k, nic)
		}
	}
	seen := map[int]string{}
	for m, k := range memifWorker {
		if other, ok := seen[k]; ok {
			t.Errorf("%s and %s are both on worker %d: one-queue interfaces must spread", m, other, k)
		}
		seen[k] = m
	}
	if len(memifWorker) != 8 {
		t.Errorf("%d memifs swept, want 8: %v", len(memifWorker), memifWorker)
	}
	for ref, n := range consumers {
		if n != 1 {
			t.Errorf("%s has %d consumers, want 1", ref, n)
		}
	}
	if verr := Validate(c.Effective()); verr != nil {
		t.Errorf("Validate refused: %v", verr)
	}
}

// TestPlanQueuesRefusals: each refusal names what to change.
func TestPlanQueuesRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, ifaces string
		want         []string
	}{
		{"differing core lists",
			`    eno2 { driver afxdp; queues 2; cores 2 3; address 10.0.0.1/30; }
    ten0 { driver afxdp; queues 2; cores 4 5; bridge-domain tenant; }` + "\n",
			[]string{"pins cores", "same `cores` list"}},
		{"cores on one interface only",
			`    eno2 { driver afxdp; queues 2; cores 2 3; address 10.0.0.1/30; }
    ten0 { driver afxdp; queues 2; bridge-domain tenant; }` + "\n",
			[]string{"pins cores"}},
		{"a vhost interface that missed the two-port shape",
			`    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } address 10.0.0.1/24; queues 4; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket /r/b.sock; } address 10.0.1.1/24; queues 4; }` + "\n",
			[]string{"two-port bridging"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", planConf(tc.ifaces))
			if err != nil {
				t.Fatal(err)
			}
			_, err = PlanQueues(c.Effective())
			if err == nil {
				t.Fatal("accepted")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the refusal does not mention %q: %v", w, err)
				}
			}
			// And Validate surfaces the same thing: the planner IS the rule.
			if verr := Validate(c.Effective()); verr == nil || !strings.Contains(verr.Error(), tc.want[0]) {
				t.Errorf("Validate did not surface the planner's refusal: %v", verr)
			}
		})
	}
}

// TestPlanQueuesCores: identical core lists are accepted and land per worker.
func TestPlanQueuesCores(t *testing.T) {
	c, err := Parse("t", planConf(`
    eno2 { driver afxdp; queues 2; cores 6 7; address 10.0.0.1/30; }
    ten0 { driver afxdp; queues 2; cores 6 7; bridge-domain tenant; }
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanQueues(c.Effective())
	if err != nil || plan == nil {
		t.Fatalf("plan %v err %v", plan, err)
	}
	if plan.Workers[0].Core != 6 || plan.Workers[1].Core != 7 {
		t.Errorf("cores %d,%d, want 6,7", plan.Workers[0].Core, plan.Workers[1].Core)
	}
}

// TestPlanQueuesVirtualNotCounted: a tunnel, loopback, tailscale or wireguard
// interface has no socket and must not make a one-interface config look like
// a two-interface one.
func TestPlanQueuesVirtualNotCounted(t *testing.T) {
	c, err := Parse("t", planConf(`
    eno2 { driver afxdp; queues 4; address 10.0.0.1/30; }
    gre0 { tunnel { source 10.0.0.1; destination 10.0.0.2; } }
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanQueues(c.Effective())
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if plan != nil {
		t.Errorf("a GRE tunnel was counted as a physical interface: %+v", plan)
	}
}

// TestPlanQueuesMixedDrivers: the router shape -- interfaces of different
// drivers and widths in one topology. A driver that opens transmit queues
// independently offers one per worker, so nothing is shared and nothing is
// refused; W is the widest interface.
func TestPlanQueuesMixedDrivers(t *testing.T) {
	c, err := Parse("t", planConf(`
    eno2 { driver mlx5; queues 16; address 10.0.0.1/30; }
    eno3 { driver mlx5; queues 4; address 10.0.1.1/30; }
    ten0 { driver afxdp; queues 16; bridge-domain tenant; }
    veth0 { driver afpacket; address 10.0.2.1/30; }
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanQueues(c.Effective())
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if plan == nil {
		t.Fatal("no plan for a mixed-driver multi-queue config")
	}
	if len(plan.Workers) != 16 {
		t.Fatalf("%d workers, want 16 (the widest interface)", len(plan.Workers))
	}
	want := map[string][2]int{"eno2": {16, 16}, "eno3": {4, 16}, "ten0": {16, 16}, "veth0": {1, 16}}
	for _, ip := range plan.Ifaces {
		w := want[ip.Name]
		if ip.RxQueues != w[0] || ip.TxQueues != w[1] {
			t.Errorf("%s: rx %d tx %d, want rx %d tx %d", ip.Name, ip.RxQueues, ip.TxQueues, w[0], w[1])
		}
	}
	// Worker 5 sweeps the two 16-queue interfaces only, and transmits on all four.
	w5 := plan.Workers[5]
	if got := len(w5.RX); got != 2 {
		t.Errorf("worker 5 sweeps %v, want exactly eno2:q5 and ten0:q5", w5.RX)
	}
	if got := len(w5.TX); got != 4 {
		t.Errorf("worker 5 reaches %v, want one transmit queue on every interface", w5.TX)
	}
	for _, ref := range w5.TX {
		if ref.Queue != 5 {
			t.Errorf("worker 5 transmits on %s, want queue 5 (its own on every port)", ref)
		}
	}
	// Worker 0 sweeps everything, including the single-queue veth.
	if got := len(plan.Workers[0].RX); got != 4 {
		t.Errorf("worker 0 sweeps %v, want a queue of every interface", plan.Workers[0].RX)
	}
	if len(plan.Shared) != 0 {
		t.Errorf("Shared = %v, want none", plan.Shared)
	}
	if verr := Validate(c.Effective()); verr != nil {
		t.Errorf("Validate refused the mixed-driver config: %v", verr)
	}
}

// TestPlanQueuesMixedSingleQueue: mixed drivers with one queue each is a plan
// too -- one worker -- because the single-driver path opens every interface
// under the first one's driver.
func TestPlanQueuesMixedSingleQueue(t *testing.T) {
	c, err := Parse("t", planConf(`
    eno2 { driver afxdp; address 10.0.0.1/30; }
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } bridge-domain tenant; }
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanQueues(c.Effective())
	if err != nil || plan == nil {
		t.Fatalf("plan %v err %v", plan, err)
	}
	if len(plan.Workers) != 1 || len(plan.Workers[0].RX) != 2 || len(plan.Workers[0].TX) != 2 {
		t.Errorf("want one worker owning both interfaces, got %+v", plan.Workers)
	}
}

// TestPlanQueuesMixedRefusals: what the mixed shape still refuses, each
// message naming the fix.
func TestPlanQueuesMixedRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, ifaces string
		want         []string
	}{
		{"more workers than mlx5 can transmit for",
			`    eno2 { driver mlx5; queues 16; address 10.0.0.1/30; }
    ten0 { driver afxdp; queues 32; bridge-domain tenant; }` + "\n",
			[]string{"at most 16 transmit queues", "lower ten0 to 16"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", planConf(tc.ifaces))
			if err != nil {
				t.Fatal(err)
			}
			_, err = PlanQueues(c.Effective())
			if err == nil {
				t.Fatal("accepted")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("the refusal does not mention %q: %v", w, err)
				}
			}
			if verr := Validate(c.Effective()); verr == nil || !strings.Contains(verr.Error(), tc.want[0]) {
				t.Errorf("Validate did not surface the planner's refusal: %v", verr)
			}
		})
	}
}

// TestPlanQueuesRotatedQueuesAreShared: a rotated interface's queue can be
// swept by a worker other than its one transmitter, and AF_XDP's receive path
// reaps transmit completions unless the queue is shared (afxdp.Port.ShareTX).
// Here c0 (3 queues beside a 4-queue eno2) is dealt after the memif b0, so
// c0:q1 is swept by worker 2 while only worker 1 transmits on it: it must be
// Shared, or the two race on its completion ring with no lock.
func TestPlanQueuesRotatedQueuesAreShared(t *testing.T) {
	c, err := Parse("t", planConf(`
    b0 { driver memif; mac 02:00:00:00:00:01; memif { socket /r/b.sock; id 0; } address 10.0.1.1/30; }
    c0 { driver afxdp; queues 3; bridge-domain tenant; }
    eno2 { driver afxdp; queues 4; address 10.0.0.1/30; }
`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanQueues(c.Effective())
	if err != nil || plan == nil {
		t.Fatalf("plan %v err %v", plan, err)
	}
	for k, w := range plan.Workers {
		for _, ref := range w.RX {
			if ref.Iface != "c0" {
				continue
			}
			tx := w.TX[1] // plan.Ifaces is sorted: b0, c0, eno2
			if tx.Iface != "c0" {
				t.Fatalf("TX order: %v", w.TX)
			}
			if tx.Queue != ref.Queue && !plan.Shared[ref] {
				t.Errorf("worker %d sweeps %s but transmits on %s, and %s is not Shared", k, ref, tx, ref)
			}
		}
	}
	for q := 0; q < 3; q++ {
		if ref := (QueueRef{Iface: "c0", Queue: q}); !plan.Shared[ref] {
			t.Errorf("%s is not Shared: a rotated interface's queues must all be", ref)
		}
	}
}
