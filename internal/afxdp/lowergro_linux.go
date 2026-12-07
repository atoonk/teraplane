package afxdp

// Receive coalescing under a generic-mode port: in generic (SKB) XDP the
// program runs on an skb, after the device that owns the NAPI context has
// already had its chance to coalesce. The kernel knows that is wrong for the
// device the program is attached to and skips GRO there (netif_elide_gro is
// true while dev->xdp_prog is set), so a generic port on a plain NIC or veth is
// safe. What it does not do is look DOWN the stack. A kernel VLAN device
// (vlan.2154 on eno2), a macvlan or a bond member has no NAPI of its own: GRO
// runs on the lower device, which has no program, so a TCP stream arrives at
// the upper device's hook as 64 KB super-frames.
//
// An AF_XDP copy-mode socket cannot take one. The kernel drops any packet
// longer than a UMEM chunk on a socket bound without XDP_USE_SG and counts it
// in the socket's rx_dropped (__xsk_rcv), which is the `xsk: rx-dropped` line
// in `show interfaces`. TCP sees every coalesced burst vanish and collapses:
// 32 Mbit/s with 11k retransmits through a 10G X550 VLAN device, while UDP,
// which GRO leaves alone by default, stayed lossless at 800 Mbit/s. Multi-buffer
// would let the frame through, but only as a 64 KB IP packet that has to leave
// a 1500-byte port, so the right shape is the one native mode gets for free:
// one wire frame, one descriptor.
//
// So turn coalescing off on every device below a generic port, say so, and
// put it back when the last port using it closes -- the reconcile/restore
// pattern of vlanoffload_linux.go. LRO is in the list for completeness: the
// kernel already disables it down the stack when a generic program attaches
// (dev_disable_lro walks lower devices), but not rx-gro-hw, and not software
// GRO at all.
//
// Native mode needs none of this: the driver hands the program one receive
// descriptor before any skb exists, so there is nothing to coalesce. A VLAN
// device has no native XDP, which is why this is the shape a VLAN port on a
// real NIC always ends up in.

import (
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	xdp "github.com/atoonk/go-afxdp"
)

// groOffloadNames are the receive-coalescing features turned off on the
// devices under a generic-mode port. Named for the same reason as
// vlanOffloadNames: the bit positions are not ABI.
//
// These are the kernel's string-set names, which are NOT what `ethtool -k`
// prints: the string set says rx-gro and rx-lro, ethtool says
// generic-receive-offload and large-receive-offload. Matching on the ethtool
// spelling finds nothing and silently does nothing (the first draft of this
// file did exactly that, and the lab caught it).
var groOffloadNames = []string{"rx-gro", "rx-gro-hw", "rx-lro"}

// groOffloadFlag is the `ethtool -K` spelling of each.
var groOffloadFlag = map[string]string{
	"rx-gro":    "gro",
	"rx-gro-hw": "rx-gro-hw",
	"rx-lro":    "lro",
}

func groFlags(names []string) string {
	var b []string
	for _, n := range names {
		f, ok := groOffloadFlag[n]
		if !ok {
			f = n
		}
		b = append(b, f+" off")
	}
	return strings.Join(b, " ")
}

// decideGROOffloads is the per-device policy, pure so it can be tested
// without a NIC: what to turn off, and what is on but fixed.
func decideGROOffloads(have map[string]featureState) (turnOff, stuck []string) {
	for _, name := range groOffloadNames {
		st, known := have[name]
		if !known || !st.active {
			continue
		}
		if st.changeable {
			turnOff = append(turnOff, name)
		} else {
			stuck = append(stuck, name)
		}
	}
	return turnOff, stuck
}

// sysNet is /sys/class/net, a variable so a test can point it at a fake tree.
var sysNet = "/sys/class/net"

// lowerDevices returns every device below ifName (its lower_* links,
// recursively: a VLAN on a bond reaches the bond's members), nearest first,
// each once. stranded reports a device that names a lower link this network
// namespace cannot see (iflink != ifindex with no lower_* entry), which is a
// VLAN whose parent stayed in another namespace: its GRO cannot be reached.
func lowerDevices(ifName string) (lower []string, stranded bool) {
	seen := map[string]bool{ifName: true}
	queue := []string{ifName}
	for len(queue) > 0 {
		dev := queue[0]
		queue = queue[1:]
		ents, _ := filepath.Glob(filepath.Join(sysNet, dev, "lower_*"))
		sort.Strings(ents)
		if len(ents) == 0 && dev == ifName && namesHiddenLink(dev) {
			stranded = true
		}
		for _, e := range ents {
			name := strings.TrimPrefix(filepath.Base(e), "lower_")
			if name == "" || seen[name] {
				continue
			}
			seen[name] = true
			lower = append(lower, name)
			queue = append(queue, name)
		}
	}
	return lower, stranded
}

// namesHiddenLink reports a VLAN device whose iflink points at another
// ifindex. The caller asks only when there is no lower_* entry, so a true
// answer means the parent is outside this namespace; it only ever warns.
func namesHiddenLink(dev string) bool {
	read := func(f string) int {
		b, err := os.ReadFile(filepath.Join(sysNet, dev, f))
		if err != nil {
			return -1
		}
		n, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return -1
		}
		return n
	}
	idx, link := read("ifindex"), read("iflink")
	if idx <= 0 || link <= 0 || idx == link {
		return false
	}
	// A veth's iflink is its peer, which is not "below" it: a generic port on
	// a veth is the lab shape, and the kernel already elides GRO on it.
	if b, err := os.ReadFile(filepath.Join(sysNet, dev, "uevent")); err == nil &&
		strings.Contains(string(b), "DEVTYPE=vlan") {
		return true
	}
	return false
}

// groTuning is the set of lower-device changes one port holds. nil = none.
type groTuning struct {
	port  string
	holds []*groHold
}

// groHold is one lower device's change, shared by every port above it.
type groHold struct {
	ifname  string
	turned  []string
	allName []string
	n       int
}

var (
	groMu   sync.Mutex
	groRefs = map[string]*groHold{}
)

// reconcileLowerGRO turns off receive coalescing on every device below a
// port attached in generic mode, and returns a handle that restores it.
//
// It never fails the port. A port with coalescing still on below it forwards
// everything except coalesced TCP, which is slow, not wrong; refusing would
// take a working UDP or routing-protocol port down over a throughput problem.
// Every case it cannot fix is a Warn naming the command that does.
func reconcileLowerGRO(ifName, xdpMode string) *groTuning {
	if xdpMode != "generic" {
		return nil // native/hardware: the hook runs before any skb, so before GRO
	}
	lower, stranded := lowerDevices(ifName)
	if stranded {
		slog.Warn("afxdp: generic-mode port sits on a device this namespace cannot see; "+
			"if that device coalesces received TCP (GRO/LRO), the coalesced frames are "+
			"too large for an AF_XDP frame and are dropped (xsk rx-dropped)",
			"iface", ifName, "fix", "ethtool -K <lower device> gro off lro off, in its namespace")
	}
	if len(lower) == 0 {
		return nil
	}
	t := &groTuning{port: ifName}
	groMu.Lock()
	defer groMu.Unlock()
	for _, dev := range lower {
		// Checked before deciding there is nothing to do, for the reason
		// reconcileVlanOffloads gives: a second port above the same device
		// reads it as already off because the first port turned it off.
		if h, ok := groRefs[dev]; ok {
			h.n++
			t.holds = append(t.holds, h)
			continue
		}
		have, all, err := getFeatures(dev)
		if err != nil {
			slog.Warn("afxdp: could not read receive-coalescing state of the device under a "+
				"generic-mode port; if it coalesces TCP, those frames are dropped (xsk rx-dropped)",
				"iface", ifName, "lower", dev, "err", err,
				"check", "ethtool -k "+dev+" | grep -E 'receive-offload|gro'")
			continue
		}
		turnOff, stuck := decideGROOffloads(have)
		for _, name := range stuck {
			slog.Warn("afxdp: receive coalescing is on under a generic-mode port and cannot be "+
				"turned off; coalesced TCP will be dropped (xsk rx-dropped)",
				"iface", ifName, "lower", dev, "feature", name)
		}
		if len(turnOff) == 0 {
			continue
		}
		journalRecord(journalEntry{Ifname: dev, Kind: jGRO, FeaturesOn: turnOff})
		if err := setFeatures(dev, turnOff, all, false); err != nil {
			journalForget(dev, jGRO)
			slog.Warn("afxdp: could not turn off receive coalescing under a generic-mode port; "+
				"coalesced TCP frames are too large for an AF_XDP frame and are dropped "+
				"(xsk rx-dropped), which collapses TCP throughput",
				"iface", ifName, "lower", dev, "err", err,
				"fix", "ethtool -K "+dev+" "+groFlags(turnOff))
			continue
		}
		if after, _, err := getFeatures(dev); err == nil {
			for _, name := range turnOff {
				if after[name].active {
					slog.Warn("afxdp: asked the driver to disable receive coalescing and it "+
						"reports it still enabled", "iface", ifName, "lower", dev, "feature", name,
						"fix", "ethtool -K "+dev+" "+groFlags([]string{name}))
				}
			}
		}
		h := &groHold{ifname: dev, turned: turnOff, allName: all, n: 1}
		groRefs[dev] = h
		t.holds = append(t.holds, h)
		// The surprise for an operator is that a device the config never names
		// changed, and that host traffic on it now goes uncoalesced.
		slog.Warn("afxdp: disabled receive coalescing under a generic-mode port",
			"iface", ifName, "lower", dev, "off", strings.Join(turnOff, ","),
			"why", "generic XDP runs after the lower device's GRO, and a coalesced frame "+
				"is larger than an AF_XDP frame, so the kernel drops it (xsk rx-dropped)",
			"note", "restored on a clean shutdown; host traffic on "+dev+" is uncoalesced meanwhile")
	}
	if len(t.holds) == 0 {
		return nil
	}
	return t
}

// restore releases this port's holds; a device's features come back when the
// last port above it closes. Nil-safe and idempotent: holds are cleared, so a
// second Close does not release a reference a later port took out.
func (t *groTuning) restore() {
	if t == nil {
		return
	}
	groMu.Lock()
	defer groMu.Unlock()
	for _, h := range t.holds {
		if groRefs[h.ifname] != h {
			continue
		}
		if h.n--; h.n > 0 {
			continue
		}
		delete(groRefs, h.ifname)
		_ = setFeatures(h.ifname, h.turned, h.allName, true)
		journalForget(h.ifname, jGRO)
	}
	t.holds = nil
}

// attachedMode is the XDP mode the kernel actually granted. Auto mode falls
// back to generic without saying so, which is how a VLAN device configured
// without `generic` still ends up there; "generic" is also assumed when the
// read fails and the port asked for it.
func attachedMode(f *xdp.Fleet, askedGeneric bool) string {
	if info, err := f.Info(); err == nil && info.XDPMode != "unknown" {
		return info.XDPMode
	}
	if askedGeneric {
		return "generic"
	}
	return "unknown"
}
