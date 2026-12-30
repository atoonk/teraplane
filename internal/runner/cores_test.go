package runner

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"golang.org/x/sys/unix"
)

// onOwnThread runs f on a thread that ends with it, so that what f does to the thread's
// CPUs stays there.
func onOwnThread(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		f()
	}()
	<-done
}

// cpusOf is the CPUs a thread of this process has at first, in order.
func cpusOf(t *testing.T) (cpus []int) {
	t.Helper()
	var may unix.CPUSet
	var err error
	onOwnThread(func() { err = unix.SchedGetaffinity(0, &may) })
	if err != nil {
		t.Skipf("the CPUs of a thread cannot be read: %v", err)
	}
	for c := range 1024 {
		if may.IsSet(c) {
			cpus = append(cpus, c)
		}
	}
	return cpus
}

func TestWorkerRunsOnItsCore(t *testing.T) {
	var now unix.CPUSet
	cpus := cpusOf(t)
	last := cpus[len(cpus)-1] // the first is what a mistake gives
	w := newWorker(0, dataplane.NewForwarder(dataplane.Config{Routes: -1}), &spinIO{}, last)
	go w.run(64)
	asked := make(chan struct{})
	w.post(func(*dataplane.Dataplane) { _ = unix.SchedGetaffinity(0, &now); close(asked) })
	<-asked
	w.requestStop()
	<-w.done
	if now.Count() != 1 || !now.IsSet(last) || w.placedOn() != last {
		t.Errorf("a worker for CPU %d is on %v and says %d", last, now, w.placedOn())
	}
}

// A worker that cannot have its CPU goes on where it was, and does not claim to have it.
func TestWorkerWithoutItsCore(t *testing.T) {
	onOwnThread(func() {
		var before, now unix.CPUSet
		_ = unix.SchedGetaffinity(0, &before)
		for _, core := range []int{5000, -1} { // the machine has no such CPU, or none was asked for
			w := &Worker{core: core}
			w.place()
			_ = unix.SchedGetaffinity(0, &now)
			if now != before || w.placedOn() != -1 {
				t.Errorf("CPU %d: on %v, want %v; says %d", core, now, before, w.placedOn())
			}
		}
	})
	if err := checkCores([]int{5000}); err == nil {
		t.Error("no error for a CPU that is not there")
	}
	if err := checkCores(nil); err != nil {
		t.Error(err)
	}
}

// isolcpus and taskset leave a thread fewer CPUs than it may have.
func TestCoresOutsideTheMask(t *testing.T) {
	cpus := cpusOf(t)
	if len(cpus) < 2 {
		t.Skip("one CPU")
	}
	onOwnThread(func() {
		var one unix.CPUSet
		one.Set(cpus[0])
		if err := unix.SchedSetaffinity(0, &one); err != nil {
			t.Error(err)
		}
		if err := checkCores(cpus[1:]); err != nil {
			t.Error(err)
		}
	})
}

// From the configuration to the thread, for one worker with several ports and for one each queue.
func TestCoresOfARunningRouter(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (veth)")
	}
	for i := range 2 {
		a, b := fmt.Sprintf("cor%da", i), fmt.Sprintf("cor%db", i)
		_ = exec.Command("ip", "link", "del", a).Run()
		if out, err := exec.Command("ip", "link", "add", a, "numrxqueues", "2", "numtxqueues", "2", "type", "veth",
			"peer", "name", b, "numrxqueues", "2", "numtxqueues", "2").CombinedOutput(); err != nil {
			t.Skipf("no veth: %v: %s", err, out)
		}
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", a).Run() })
		_ = exec.Command("ip", "link", "set", a, "up").Run()
		_ = exec.Command("ip", "link", "set", b, "up").Run()
	}
	cpus := cpusOf(t)
	last, first := cpus[len(cpus)-1], cpus[0]
	for _, c := range []struct {
		driver, a, b string
		want         []int
	}{
		{"afpacket", "", fmt.Sprintf("cores %d;", last), []int{last}},
		{"afxdp", fmt.Sprintf("queues 2; cores %d %d;", last, first), fmt.Sprintf("queues 2; cores %d %d;", last, first), []int{last, first}},
	} {
		cfg, err := config.Parse("cores.conf", `system { hostname c; } interfaces {
			cor0a { driver `+c.driver+`; `+c.a+` address 10.221.0.1/24; }
			cor1a { driver `+c.driver+`; `+c.b+` address 10.221.1.1/24; } } routing { table main { } }`)
		if err != nil {
			t.Fatal(err)
		}
		if err := config.Validate(cfg); err != nil {
			t.Fatal(err)
		}
		r, err := Start(cfg, 64)
		if err != nil && c.driver == "afxdp" {
			t.Skipf("no AF_XDP: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		got := make([]unix.CPUSet, len(r.Workers))
		r.ExecEach(func(i int, _ *dataplane.Dataplane) { _ = unix.SchedGetaffinity(0, &got[i]) })
		if len(got) != len(c.want) {
			t.Fatalf("%d workers, want %d", len(got), len(c.want))
		}
		for i, s := range r.Stats() {
			if got[i].Count() != 1 || !got[i].IsSet(c.want[i]) || s.Core != c.want[i] {
				t.Errorf("%q and %q: worker %d is on %v and Stats says %d, want %d", c.a, c.b, i, got[i], s.Core, c.want[i])
			}
		}
		r.Stop()
	}
}

// One worker serves all of these, so a list on any of them is for it.
func TestCoreOfTheOnlyWorker(t *testing.T) {
	for _, c := range []struct {
		a, b []int
		want int
	}{{nil, nil, -1}, {[]int{6}, nil, 6}, {nil, []int{6}, 6}, {[]int{6}, []int{6}, 6}, {[]int{6}, []int{8}, 6}} {
		cfg := &config.Config{Interfaces: map[string]*config.Interface{"a": {Cores: c.a}, "b": {Cores: c.b}}}
		if got := onlyWorkerCore(cfg, []string{"a", "b"}); got != c.want {
			t.Errorf("cores %v and %v: on %d, want %d", c.a, c.b, got, c.want)
		}
	}
	if got := onlyWorkerCore(&config.Config{}, nil); got != -1 {
		t.Errorf("no interface: on %d", got)
	}
}
