package engine

// Regression (two-node k3s in VMs): restarting the daemon cut every running
// pod on the node off the network until the pod itself was recreated. The
// registry of hot-plugged ports lived in memory only, and the CNI plugin that
// filled it runs once per pod.

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// portRig replaces the three things the registry reaches outside the engine
// for: the machine's boot id, the kernel's interface table, and the runner's
// attach.
type portRig struct {
	t        *testing.T
	dir      string
	bootID   string
	ifaces   map[string]int
	attached map[string]runner.PortSpec // what the "runner" holds
	failName string                     // attach of this name fails
}

func newPortRig(t *testing.T) *portRig {
	t.Helper()
	r := &portRig{t: t, dir: t.TempDir(), bootID: "boot-1",
		ifaces: map[string]int{}, attached: map[string]runner.PortSpec{}}
	oldBoot, oldList, oldAttach, oldDetach := readBootID, listIfIndexes, attachPort, detachPort
	t.Cleanup(func() { readBootID, listIfIndexes, attachPort, detachPort = oldBoot, oldList, oldAttach, oldDetach })
	detachPort = func(_ *runner.Runner, name string) error {
		if _, ok := r.attached[name]; !ok {
			return errors.New("no such port")
		}
		delete(r.attached, name)
		return nil
	}
	readBootID = func() string { return r.bootID }
	listIfIndexes = func() (map[string]int, error) {
		out := map[string]int{}
		for k, v := range r.ifaces {
			out[k] = v
		}
		return out, nil
	}
	attachPort = func(_ *runner.Runner, name string, spec runner.PortSpec) (uint16, uint16, int, error) {
		idx, ok := r.ifaces[name]
		if !ok || name == r.failName {
			return 0, 0, 0, errors.New("attach failed")
		}
		r.attached[name] = spec
		return uint16(len(r.attached)), uint16(len(r.attached)), idx, nil
	}
	return r
}

// boot starts a daemon on the rig's state directory: a new engine, an empty
// runner.
func (r *portRig) boot() *Engine {
	r.t.Helper()
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }`)
	if err != nil {
		r.t.Fatal(err)
	}
	r.attached = map[string]runner.PortSpec{}
	e := New(cfg, &runner.Runner{}, "", r.dir)
	r.t.Cleanup(e.Close)
	return e
}

func (r *portRig) onDisk() []string {
	r.t.Helper()
	data, err := os.ReadFile(filepath.Join(r.dir, portsFileName))
	if err != nil {
		r.t.Fatalf("registry file: %v", err)
	}
	var f portsFile
	if err := json.Unmarshal(data, &f); err != nil {
		r.t.Fatalf("registry file: %v", err)
	}
	names := []string{}
	for _, p := range f.Ports {
		names = append(names, p.Name)
	}
	return names
}

func (r *portRig) attachedNames() []string {
	names := []string{}
	for n := range r.attached {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func podSpec(name, ip string) EphemeralPortSpec {
	return EphemeralPortSpec{Name: name, EndpointIP: netip.MustParseAddr(ip),
		Gateway: netip.MustParseAddr("169.254.1.1")}
}

func wantNames(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %v, want %v", what, got, want)
	}
}

// TestPortsComeBackAfterADaemonRestart is the failure itself.
func TestPortsComeBackAfterADaemonRestart(t *testing.T) {
	r := newPortRig(t)
	r.ifaces = map[string]int{"tpa": 11, "tpb": 12, "tap0": 13}
	e := r.boot()
	specs := []EphemeralPortSpec{podSpec("tpa", "10.42.0.5"), podSpec("tpb", "10.42.0.6"),
		{Name: "tap0", Addr: netip.MustParsePrefix("10.200.0.1/30"), NATInside: true}}
	for _, s := range specs {
		if _, err := e.AttachEphemeralPort(s); err != nil {
			t.Fatal(err)
		}
	}
	wantNames(t, "registry on disk", r.onDisk(), "tap0", "tpa", "tpb")

	e = r.boot() // the daemon restarts; the interfaces are still there
	if got := e.EphemeralPorts(); len(got) != 0 {
		t.Fatalf("ports attached before the restore ran: %v", got)
	}
	restored, dropped := e.RestoreEphemeralPorts(nil, nil)
	if restored != 3 || dropped != 0 {
		t.Fatalf("restored %d, dropped %d; want 3 and 0", restored, dropped)
	}
	wantNames(t, "attached on the runner", r.attachedNames(), "tap0", "tpa", "tpb")
	for _, s := range specs {
		want := s.toRunner()
		if got := r.attached[s.Name]; got != want {
			t.Errorf("%s came back as %+v, want %+v", s.Name, got, want)
		}
	}
	if got := len(e.EphemeralPorts()); got != 3 {
		t.Fatalf("engine lists %d ports, want 3", got)
	}
	wantNames(t, "registry on disk", r.onDisk(), "tap0", "tpa", "tpb")

	// The records were consumed: a second call attaches nothing twice.
	r.attached = map[string]runner.PortSpec{}
	if restored, dropped := e.RestoreEphemeralPorts(nil, nil); restored != 0 || dropped != 0 {
		t.Fatalf("second restore: restored %d, dropped %d; want nothing", restored, dropped)
	}
	wantNames(t, "attached by a second restore", r.attachedNames())
}

// TestRestoreSkipsWhatIsNoLongerTheSameInterface: a record is restored only
// onto the interface it was written for.
func TestRestoreSkipsWhatIsNoLongerTheSameInterface(t *testing.T) {
	r := newPortRig(t)
	r.ifaces = map[string]int{"same": 11, "gone": 12, "remade": 13, "broken": 14}
	e := r.boot()
	for i, n := range []string{"same", "gone", "remade", "broken"} {
		if _, err := e.AttachEphemeralPort(podSpec(n, netip.AddrFrom4([4]byte{10, 42, 0, byte(5 + i)}).String())); err != nil {
			t.Fatal(err)
		}
	}

	delete(r.ifaces, "gone") // its pod was deleted while the daemon was down
	r.ifaces["remade"] = 99  // deleted and created again: another pod's interface
	r.failName = "broken"    // still there, but the attach fails
	e = r.boot()
	restored, dropped := e.RestoreEphemeralPorts(nil, nil)
	if restored != 1 || dropped != 3 {
		t.Fatalf("restored %d, dropped %d; want 1 and 3", restored, dropped)
	}
	wantNames(t, "attached on the runner", r.attachedNames(), "same")
	wantNames(t, "registry on disk", r.onDisk(), "same")
}

// TestRestoreNothingAfterAReboot: every interface in a registry written
// before a reboot is gone, and an interface that now has one of its names
// and numbers belongs to something else.
func TestRestoreNothingAfterAReboot(t *testing.T) {
	for _, tc := range []struct{ name, bootID string }{
		{"another boot", "boot-2"},
		{"boot id unreadable", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newPortRig(t)
			r.ifaces = map[string]int{"tpa": 11}
			e := r.boot()
			if _, err := e.AttachEphemeralPort(podSpec("tpa", "10.42.0.5")); err != nil {
				t.Fatal(err)
			}
			r.bootID = tc.bootID
			e = r.boot()
			if restored, dropped := e.RestoreEphemeralPorts(nil, nil); restored != 0 || dropped != 0 {
				t.Fatalf("restored %d, dropped %d; want nothing", restored, dropped)
			}
			wantNames(t, "attached on the runner", r.attachedNames())
		})
	}
}

// TestRestoreNothingWithoutABootID: a registry that names no boot cannot be
// tied to this one, whoever wrote it.
func TestRestoreNothingWithoutABootID(t *testing.T) {
	r := newPortRig(t)
	r.ifaces = map[string]int{"tpa": 11}
	r.bootID = ""
	reg := `{"bootID":"","ports":[{"name":"tpa","ifIndex":11,"endpointIP":"10.42.0.5","gateway":"169.254.1.1"}]}`
	if err := os.WriteFile(filepath.Join(r.dir, portsFileName), []byte(reg), 0o644); err != nil {
		t.Fatal(err)
	}
	e := r.boot()
	if restored, dropped := e.RestoreEphemeralPorts(nil, nil); restored != 0 || dropped != 0 {
		t.Fatalf("restored %d, dropped %d; want nothing", restored, dropped)
	}
	wantNames(t, "attached on the runner", r.attachedNames())
}

// TestDetachedPortsStayDetached: a port detached while the daemon runs is
// gone from the registry at once, and a waiting record does not bring back a
// port its owner attached and detached again before the restore.
func TestDetachedPortsStayDetached(t *testing.T) {
	r := newPortRig(t)
	r.ifaces = map[string]int{"tpa": 11, "tpb": 12}
	e := r.boot()
	for _, s := range []EphemeralPortSpec{podSpec("tpa", "10.42.0.5"), podSpec("tpb", "10.42.0.6")} {
		if _, err := e.AttachEphemeralPort(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.DetachEphemeralPort("tpa"); err != nil {
		t.Fatal(err)
	}
	wantNames(t, "registry on disk after a detach", r.onDisk(), "tpb")

	e = r.boot()
	if _, err := e.AttachEphemeralPort(podSpec("tpb", "10.42.0.6")); err != nil {
		t.Fatal(err)
	}
	if err := e.DetachEphemeralPort("tpb"); err != nil {
		t.Fatal(err)
	}
	if restored, _ := e.RestoreEphemeralPorts(nil, nil); restored != 0 {
		t.Fatalf("restored %d ports; tpb was detached before the restore and must not come back", restored)
	}
	wantNames(t, "attached on the runner", r.attachedNames())
	wantNames(t, "registry on disk", r.onDisk())
}

// TestRestoreIgnoresADamagedRegistry: a file that is not a registry restores
// nothing and does not stop the daemon.
func TestRestoreIgnoresADamagedRegistry(t *testing.T) {
	r := newPortRig(t)
	r.ifaces = map[string]int{"tpa": 11}
	if err := os.WriteFile(filepath.Join(r.dir, portsFileName), []byte(`{"bootID":"boot-1","ports":[{"na`), 0o644); err != nil {
		t.Fatal(err)
	}
	e := r.boot()
	if restored, dropped := e.RestoreEphemeralPorts(nil, nil); restored != 0 || dropped != 0 {
		t.Fatalf("restored %d, dropped %d; want nothing", restored, dropped)
	}
	// and the daemon carries on recording
	if _, err := e.AttachEphemeralPort(podSpec("tpa", "10.42.0.5")); err != nil {
		t.Fatal(err)
	}
	wantNames(t, "registry on disk", r.onDisk(), "tpa")
}

// TestPortsChangedBeforeTheRestore: with Kubernetes the restore waits for the
// first sync, and the CNI plugin can add and delete pods in the meantime.
func TestPortsChangedBeforeTheRestore(t *testing.T) {
	r := newPortRig(t)
	r.ifaces = map[string]int{"keep": 11, "deleted": 12, "readded": 13}
	e := r.boot()
	for i, n := range []string{"keep", "deleted", "readded"} {
		if _, err := e.AttachEphemeralPort(podSpec(n, netip.AddrFrom4([4]byte{10, 42, 0, byte(5 + i)}).String())); err != nil {
			t.Fatal(err)
		}
	}

	e = r.boot()
	// A new pod starts: the records still waiting must survive the save.
	r.ifaces["new"] = 20
	if _, err := e.AttachEphemeralPort(podSpec("new", "10.42.0.9")); err != nil {
		t.Fatal(err)
	}
	wantNames(t, "registry on disk after an early attach", r.onDisk(), "deleted", "keep", "new", "readded")
	// A pod is deleted: its port must not come back.
	if err := e.DetachEphemeralPort("deleted"); err != nil {
		t.Fatalf("detach of a port waiting to be restored: %v", err)
	}
	// The plugin attaches one of the waiting ports itself.
	if _, err := e.AttachEphemeralPort(podSpec("readded", "10.42.0.7")); err != nil {
		t.Fatal(err)
	}
	wantNames(t, "attached before the restore", r.attachedNames(), "new", "readded")

	restored, dropped := e.RestoreEphemeralPorts(nil, nil)
	if restored != 1 || dropped != 0 {
		t.Fatalf("restored %d, dropped %d; want 1 and 0", restored, dropped)
	}
	wantNames(t, "attached on the runner", r.attachedNames(), "keep", "new", "readded")
	wantNames(t, "registry on disk", r.onDisk(), "keep", "new", "readded")
}

// TestAttachTwice: the same request again is answered as done; a different
// one under the same name is refused.
func TestAttachTwice(t *testing.T) {
	r := newPortRig(t)
	r.ifaces = map[string]int{"tpa": 11}
	e := r.boot()
	if _, err := e.AttachEphemeralPort(podSpec("tpa", "10.42.0.5")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AttachEphemeralPort(podSpec("tpa", "10.42.0.5")); err != nil {
		t.Fatalf("the same attach again: %v", err)
	}
	if _, err := e.AttachEphemeralPort(podSpec("tpa", "10.42.0.77")); err == nil {
		t.Fatal("a second port with the same name and another address was accepted")
	}
}

// TestRestoredPodPortsAreHeld: with a policy reconciler the pod ports come
// back held and are handed to it; a port that is not a pod's is not held.
func TestRestoredPodPortsAreHeld(t *testing.T) {
	r := newPortRig(t)
	r.ifaces = map[string]int{"tpa": 11, "tap0": 13}
	e := r.boot()
	for _, s := range []EphemeralPortSpec{podSpec("tpa", "10.42.0.5"),
		{Name: "tap0", Addr: netip.MustParsePrefix("10.200.0.1/30")}} {
		if _, err := e.AttachEphemeralPort(s); err != nil {
			t.Fatal(err)
		}
	}
	if r.attached["tpa"].Hold {
		t.Fatal("a port was held with no reconciler to open it")
	}

	e = r.boot()
	var handed []string
	e.RestoreEphemeralPorts(func(names []string) { handed = append(handed, names...) }, nil)
	if !r.attached["tpa"].Hold {
		t.Fatal("a restored pod port was attached open: it forwards with no NetworkPolicy until the first policy pass")
	}
	if r.attached["tap0"].Hold {
		t.Fatal("a port that is not a pod's was held; nothing would ever open it")
	}
	wantNames(t, "handed to the reconciler", handed, "tpa")
}

// TestAttachReportsOffloads: the CNI plugin keeps or turns off the veth's
// offloads by what the attach reply says, so the answer must be the port's
// own, on a first attach, on the same attach again, and in the list.
func TestAttachReportsOffloads(t *testing.T) {
	r := newPortRig(t)
	old := portOffloads
	t.Cleanup(func() { portOffloads = old })
	carries := map[string]bool{"tpa": true}
	portOffloads = func(_ *runner.Runner, name string) bool { return carries[name] }
	r.ifaces = map[string]int{"tpa": 11, "tpb": 12}
	e := r.boot()

	for name, ip := range map[string]string{"tpa": "10.42.0.5", "tpb": "10.42.0.6"} {
		want := carries[name]
		first, err := e.AttachEphemeralPort(podSpec(name, ip))
		if err != nil {
			t.Fatal(err)
		}
		if first.Offloads != want {
			t.Fatalf("%s: first attach says offloads %v, the port says %v", name, first.Offloads, want)
		}
		again, err := e.AttachEphemeralPort(podSpec(name, ip))
		if err != nil {
			t.Fatal(err)
		}
		if again.Offloads != want {
			t.Fatalf("%s: the same attach again says offloads %v, the port says %v", name, again.Offloads, want)
		}
	}
	listed := map[string]bool{}
	for _, p := range e.EphemeralPorts() {
		listed[p.Name] = p.Offloads
	}
	if len(listed) != 2 || !listed["tpa"] || listed["tpb"] {
		t.Fatalf("the list says %v, want tpa with offloads and tpb without", listed)
	}
}

// TestAttachReportsNoUDPSegmentation: on a kernel that drops a UDP
// segmentation super-frame on its way to a packet socket, a port that carries
// offloads says that it cannot take that one, in the attach reply, in the
// reply to the same attach again and in the list. A port without offloads has
// nothing to narrow, and neither has any port on a kernel that delivers them.
func TestAttachReportsNoUDPSegmentation(t *testing.T) {
	for _, kernelCarries := range []bool{false, true} {
		r := newPortRig(t)
		oldOff, oldUDP := portOffloads, packetUDPGSO
		t.Cleanup(func() { portOffloads, packetUDPGSO = oldOff, oldUDP })
		carries := map[string]bool{"tpa": true}
		portOffloads = func(_ *runner.Runner, name string) bool { return carries[name] }
		packetUDPGSO = func() bool { return kernelCarries }
		r.ifaces = map[string]int{"tpa": 11, "tpb": 12}
		e := r.boot()

		for name, ip := range map[string]string{"tpa": "10.42.0.5", "tpb": "10.42.0.6"} {
			want := carries[name] && !kernelCarries
			for _, pass := range []string{"first attach", "the same attach again"} {
				got, err := e.AttachEphemeralPort(podSpec(name, ip))
				if err != nil {
					t.Fatal(err)
				}
				if got.NoUDPSegmentation != want {
					t.Fatalf("kernel carries %v, %s, %s: noUDPSegmentation %v, want %v",
						kernelCarries, name, pass, got.NoUDPSegmentation, want)
				}
			}
		}
		for _, p := range e.EphemeralPorts() {
			if want := carries[p.Name] && !kernelCarries; p.NoUDPSegmentation != want {
				t.Fatalf("kernel carries %v: the list says noUDPSegmentation %v for %s, want %v",
					kernelCarries, p.NoUDPSegmentation, p.Name, want)
			}
		}
	}
}
