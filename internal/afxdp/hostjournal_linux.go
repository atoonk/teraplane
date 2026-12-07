package afxdp

// The host-settings journal: what a crash leaves behind.
//
// Three reconcilers change a NIC for as long as a port is bound -- the RX queue
// count (channels_linux.go), the receive VLAN offloads (vlanoffload_linux.go)
// and GRO under a generic port (lowergro_linux.go) -- and put it back when the
// last port closes. A SIGKILL skips that. The kernel keeps the change, and the
// next daemon read the leftover as the host's own setting: it took no hold
// because there was "nothing to change", so even its clean shutdown never put
// the NIC back. Worse, a restart wanting more queues than the crashed daemon
// narrowed to refused to boot ("has 1 rx queues but the config binds 2"),
// asking the operator to fix by hand what the previous run had done.
//
// So each change is written down before it is made: the device, its ifindex,
// the original value, and the process that made it. A clean restore deletes
// the entry. At startup, entries whose owner is gone are restored before any
// port opens, so every reconciler starts again from the host's real settings.
//
// The journal lives in /run, not the state dir: it must exist with
// `-state-dir ""` too, and /run is cleared on reboot, which is exactly when the
// kernel's ethtool settings reset. An entry whose device has a different
// ifindex now names a device that was deleted and recreated (a veth, a VLAN),
// which came back with its defaults, so it is dropped unread.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// journalDir is a var so tests can point it at a temp dir.
var journalDir = "/run/teraplane/host-settings"

// The kinds of change, one file each per device, so the reconcilers never
// share an entry and each restore deletes exactly its own.
const (
	jChannels = "channels"
	jVLAN     = "vlan-offload"
	jGRO      = "gro"
)

type journalEntry struct {
	Ifname     string   `json:"ifname"`
	Ifindex    int      `json:"ifindex"`
	Kind       string   `json:"kind"`
	PID        int      `json:"pid"`
	PIDStart   uint64   `json:"pid_start"`             // /proc/<pid>/stat starttime, against pid reuse
	Queues     int      `json:"rx_queues,omitempty"`   // channels: the count before narrowing
	FeaturesOn []string `json:"features_on,omitempty"` // offload kinds: what was on and was turned off
}

var (
	journalMu   sync.Mutex
	journalWarn sync.Once
)

func journalPath(ifname, kind string) string {
	return filepath.Join(journalDir, ifname+"."+kind+".json")
}

// journalRecord writes an entry before the change it describes is made. A
// failure is logged once and otherwise ignored: the journal only matters after
// a crash, and refusing to bind a port over it would turn a recovery aid into
// an outage.
func journalRecord(e journalEntry) {
	ifi, err := netInterfaceIndex(e.Ifname)
	if err != nil {
		return
	}
	e.Ifindex = ifi
	e.PID = os.Getpid()
	e.PIDStart, _ = procStart(e.PID)
	journalMu.Lock()
	defer journalMu.Unlock()
	if err := writeJournal(e); err != nil {
		journalWarn.Do(func() {
			slog.Warn("afxdp: could not record a NIC change in the host-settings journal; "+
				"if this daemon is killed, the change stays until restored by hand",
				"dir", journalDir, "err", err)
		})
	}
}

func writeJournal(e journalEntry) error {
	if err := os.MkdirAll(journalDir, 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	p := journalPath(e.Ifname, e.Kind)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// journalForget deletes the entry once its change has been put back.
func journalForget(ifname, kind string) {
	journalMu.Lock()
	defer journalMu.Unlock()
	_ = os.Remove(journalPath(ifname, kind))
}

// RecoverHostSettings puts back every NIC change a dead daemon left behind.
// Call it before opening any port. Entries owned by a live process (another
// daemon on other devices, or this one after a port restart) are left alone.
func RecoverHostSettings() {
	journalMu.Lock()
	defer journalMu.Unlock()
	names, err := filepath.Glob(filepath.Join(journalDir, "*.json"))
	if err != nil {
		return
	}
	for _, p := range names {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var e journalEntry
		if json.Unmarshal(b, &e) != nil || e.Ifname == "" {
			_ = os.Remove(p)
			continue
		}
		if ownerAlive(e.PID, e.PIDStart) {
			continue
		}
		if idx, err := netInterfaceIndex(e.Ifname); err != nil || idx != e.Ifindex {
			_ = os.Remove(p) // gone, or recreated with its defaults
			continue
		}
		if err := restoreEntry(e); err != nil {
			slog.Warn("afxdp: a previous daemon was killed with a NIC setting changed, and "+
				"putting it back failed", "iface", e.Ifname, "kind", e.Kind, "err", err,
				"fix", restoreHint(e))
		} else {
			slog.Warn("afxdp: restored a NIC setting a previous daemon left changed when it "+
				"was killed", "iface", e.Ifname, "kind", e.Kind, "pid", e.PID, "restored", describe(e))
		}
		_ = os.Remove(p)
	}
}

// restoreEntry and the hooks below are vars so the sweep's logic can be tested
// without a NIC.
var restoreEntry = func(e journalEntry) error {
	switch e.Kind {
	case jChannels:
		if e.Queues <= 0 {
			return nil
		}
		return setChannels(e.Ifname, e.Queues)
	case jVLAN, jGRO:
		if len(e.FeaturesOn) == 0 {
			return nil
		}
		_, all, err := getFeatures(e.Ifname)
		if err != nil {
			return err
		}
		return setFeatures(e.Ifname, e.FeaturesOn, all, true)
	}
	return fmt.Errorf("unknown journal kind %q", e.Kind)
}

var netInterfaceIndex = func(name string) (int, error) {
	b, err := os.ReadFile("/sys/class/net/" + name + "/ifindex")
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

func describe(e journalEntry) string {
	if e.Kind == jChannels {
		return fmt.Sprintf("rx queues %d", e.Queues)
	}
	return strings.Join(e.FeaturesOn, ",") + " on"
}

func restoreHint(e journalEntry) string {
	if e.Kind == jChannels {
		return fmt.Sprintf("ethtool -L %s combined %d", e.Ifname, e.Queues)
	}
	flags := make([]string, 0, len(e.FeaturesOn))
	for _, f := range e.FeaturesOn {
		if g, ok := groOffloadFlag[f]; ok {
			f = g
		}
		flags = append(flags, f+" on")
	}
	return "ethtool -K " + e.Ifname + " " + strings.Join(flags, " ")
}

// ownerAlive: the pid exists and is the same process (same start time), so a
// recycled pid does not keep a dead daemon's entry alive forever.
func ownerAlive(pid int, start uint64) bool {
	if pid <= 0 {
		return false
	}
	now, err := procStart(pid)
	if err != nil {
		return false
	}
	return start == 0 || now == start
}

// procStart is field 22 of /proc/<pid>/stat, counted after the command name,
// which is parenthesised and may itself contain spaces.
var procStart = func(pid int) (uint64, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, errors.New("malformed stat")
	}
	f := strings.Fields(s[i+1:])
	// f[0] is field 3 (state); starttime is field 22.
	if len(f) < 20 {
		return 0, errors.New("short stat")
	}
	return strconv.ParseUint(f[19], 10, 64)
}
