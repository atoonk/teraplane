package engine

// Hot-plugged ports across a daemon restart.
//
// A pod's port is asked for once, by the CNI plugin when the pod starts.
// Nothing asks again: kubelet calls the plugin on pod add and pod delete
// only. A daemon that came back with an empty registry therefore left every
// running pod on the node without a port until the pod itself was recreated.
//
// The registry is written to <state-dir>/ports.json on every attach and
// detach, and read back at boot. A record is restored only when it still
// describes the interface it was written for: the same machine boot (the
// kernel's boot id) and an interface of that name with the same ifindex. A
// reboot removes every veth, and an interface deleted and made again gets a
// new ifindex, so a stale record can never attach a port to another
// workload's interface.

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/runner"
)

const portsFileName = "ports.json"

// portRecord is one hot-plugged port as it is kept on disk.
type portRecord struct {
	Name       string `json:"name"`
	IfIndex    int    `json:"ifindex"`
	Gateway    string `json:"gateway,omitempty"`
	EndpointIP string `json:"endpointIP,omitempty"`
	Address    string `json:"address,omitempty"`
	NATInside  bool   `json:"natInside,omitempty"`
}

type portsFile struct {
	BootID string       `json:"bootID"`
	Ports  []portRecord `json:"ports"`
}

// Seams for tests.
var (
	readBootID = func() string {
		b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	// attachPort hot-plugs one port and reports the kernel ifindex it was
	// opened on.
	attachPort = func(run *runner.Runner, name string, spec runner.PortSpec) (port, ifID uint16, ifIndex int, err error) {
		if port, ifID, err = run.AttachPort(name, spec); err != nil {
			return 0, 0, 0, err
		}
		return port, ifID, run.PortIfIndex(port), nil
	}
	detachPort    = func(run *runner.Runner, name string) error { return run.DetachPort(name) }
	portOffloads  = func(run *runner.Runner, name string) bool { return run.PortOffloads(name) }
	packetUDPGSO  = afxdp.PacketSocketUDPGSO
	listIfIndexes = func() (map[string]int, error) {
		ifs, err := net.Interfaces()
		if err != nil {
			return nil, err
		}
		out := make(map[string]int, len(ifs))
		for _, i := range ifs {
			out[i.Name] = i.Index
		}
		return out, nil
	}
)

func recordOf(spec EphemeralPortSpec, ifIndex int) portRecord {
	r := portRecord{Name: spec.Name, IfIndex: ifIndex, NATInside: spec.NATInside}
	if spec.Gateway.IsValid() {
		r.Gateway = spec.Gateway.String()
	}
	if spec.EndpointIP.IsValid() {
		r.EndpointIP = spec.EndpointIP.String()
	}
	if spec.Addr.IsValid() {
		r.Address = spec.Addr.String()
	}
	return r
}

func (r portRecord) spec() (EphemeralPortSpec, error) {
	s := EphemeralPortSpec{Name: r.Name, NATInside: r.NATInside}
	var err error
	if r.Gateway != "" {
		if s.Gateway, err = netip.ParseAddr(r.Gateway); err != nil {
			return s, err
		}
	}
	if r.EndpointIP != "" {
		if s.EndpointIP, err = netip.ParseAddr(r.EndpointIP); err != nil {
			return s, err
		}
	}
	if r.Address != "" {
		if s.Addr, err = netip.ParsePrefix(r.Address); err != nil {
			return s, err
		}
	}
	return s, nil
}

// loadPortRecords reads the records a previous run of the daemon left, and
// returns them only if they were written during this boot of the machine.
// An unreadable boot id restores nothing: without it a record cannot be
// told from one written before a reboot.
func loadPortRecords(path, bootID string) map[string]portRecord {
	if path == "" || bootID == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Warn("hot-plugged ports: the saved registry could not be read, nothing is restored",
				"path", path, "err", err)
		}
		return nil
	}
	var f portsFile
	if err := json.Unmarshal(data, &f); err != nil {
		slog.Warn("hot-plugged ports: the saved registry is not valid, nothing is restored",
			"path", path, "err", err)
		return nil
	}
	if f.BootID != bootID {
		return nil // written before a reboot: every interface in it is gone
	}
	out := make(map[string]portRecord, len(f.Ports))
	for _, r := range f.Ports {
		if r.Name != "" && r.IfIndex > 0 {
			out[r.Name] = r
		}
	}
	return out
}

func (e *Engine) portsPath() string {
	if e.stateDir == "" {
		return ""
	}
	return filepath.Join(e.stateDir, portsFileName)
}

// savePortsLocked writes the registry: every attached port, and every record
// read at boot that has not been restored yet, so a port attached before the
// restore runs does not erase them. Caller holds e.mu. A failed write is
// logged and nothing else: the port itself is attached and forwarding.
func (e *Engine) savePortsLocked() {
	path := e.portsPath()
	if path == "" || e.ephBootID == "" {
		return
	}
	f := portsFile{BootID: e.ephBootID, Ports: []portRecord{}}
	for name, spec := range e.ephPorts {
		if idx := e.ephIfIndex[name]; idx > 0 {
			f.Ports = append(f.Ports, recordOf(spec, idx))
		}
	}
	for _, r := range e.ephPending {
		f.Ports = append(f.Ports, r)
	}
	sort.Slice(f.Ports, func(i, j int) bool { return f.Ports[i].Name < f.Ports[j].Name })
	data, err := json.MarshalIndent(f, "", " ")
	if err == nil {
		err = atomicWrite(path, append(data, '\n'), false)
	}
	if err != nil {
		slog.Warn("hot-plugged ports: the registry could not be saved; "+
			"a daemon restart will not bring these ports back", "path", path, "err", err)
	}
}

// RestoreEphemeralPorts re-attaches the hot-plugged ports a previous run of
// the daemon left behind, and returns how many came back and how many were
// dropped because their interface is gone or is no longer the same one.
//
// hold, when set, makes every restored endpoint port come back under a
// deny-all policy and is then handed their names: the caller is the policy
// reconciler, which replaces the hold with the pod's programs or lifts it on
// its next pass. Without it a restored pod would forward with no
// NetworkPolicy until that pass.
//
// Safe to call more than once: the records are consumed by the first call.
func (e *Engine) RestoreEphemeralPorts(hold func(names []string), log *slog.Logger) (restored, dropped int) {
	e.mu.Lock()
	pending := e.ephPending
	e.ephPending = nil
	run := e.run.Load()
	if len(pending) == 0 || run == nil {
		e.mu.Unlock()
		return 0, 0
	}
	live, err := listIfIndexes()
	if err != nil {
		live = nil // nothing can be verified, so nothing is restored
		if log != nil {
			log.Warn("hot-plugged ports: interfaces could not be listed, nothing is restored", "err", err)
		}
	}
	names := make([]string, 0, len(pending))
	for n := range pending {
		names = append(names, n)
	}
	sort.Strings(names)
	if e.ephPorts == nil {
		e.ephPorts = map[string]EphemeralPortSpec{}
	}
	if e.ephIfIndex == nil {
		e.ephIfIndex = map[string]int{}
	}
	var held []string
	for _, name := range names {
		rec := pending[name]
		why := ""
		spec, perr := rec.spec()
		switch idx, ok := live[name]; {
		case perr != nil:
			why = perr.Error()
		case !ok:
			why = "the interface is gone"
		case idx != rec.IfIndex:
			why = "an interface of that name exists but it is not the one the port was attached to"
		}
		if _, dup := e.ephPorts[name]; dup {
			continue // attached again by its owner while the restore was waiting
		}
		if why == "" {
			rs := spec.toRunner()
			rs.Hold = hold != nil && spec.EndpointIP.Is4()
			if _, _, _, aerr := attachPort(run, name, rs); aerr != nil {
				why = aerr.Error()
			} else {
				warnOffloadsStranded(run, name)
				e.ephPorts[name] = spec
				e.ephIfIndex[name] = rec.IfIndex
				if rs.Hold {
					held = append(held, name)
				}
				restored++
				continue
			}
		}
		dropped++
		if log != nil {
			log.Warn("hot-plugged port not restored", "port", name, "reason", why)
		}
	}
	e.savePortsLocked()
	e.mu.Unlock()
	if log != nil {
		log.Info("hot-plugged ports restored after a daemon restart", "restored", restored, "dropped", dropped)
	}
	if hold != nil {
		hold(held)
	} else {
		e.mu.Lock()
		e.kickNetpolLocked()
		e.mu.Unlock()
	}
	return restored, dropped
}

// warnOffloadsStranded says so when a port that was attached before comes
// back unable to carry the offloads its interface still has on. Nothing here
// can repair it: one end of the interface is in the workload's namespace.
func warnOffloadsStranded(run *runner.Runner, name string) {
	if run.PortOffloadsStranded(name) {
		slog.Warn("hot-plugged port reopened without checksum and segmentation offload, and its "+
			"interface still has them on: TCP and UDP through it arrive with bad checksums. "+
			"Recreate the workload, or turn the offloads off on both ends of the interface",
			"port", name, "fix", "ethtool -K "+name+" tx off  (and the same on its peer)")
	}
}

// heldPolicy is what a port attached with runner.PortSpec.Hold carries.
var heldPolicy = runner.EndpointPolicySpec{HasIngress: true, HasEgress: true}
