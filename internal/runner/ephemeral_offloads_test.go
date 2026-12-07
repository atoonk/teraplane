//go:build linux

package runner

import (
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/config"
)

// The CNI plugin used to turn checksum and segmentation offload off on both
// ends of every pod's veth, because a port opened without the virtio-net
// header forwards a partial checksum as it reads it. A port opened with the
// header does not need that, and with the offloads off bulk TCP between pods
// ran at a fifth to a ninth of what it does with them on (two-node k3s in
// VMs). The plugin now asks the port, so the port has to answer truthfully in
// both modes. Root + veths needed.

func offloadsRig(t *testing.T, pfx string) *Runner {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (veth + AF_PACKET)")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	a, b, c, d := pfx+"A", pfx+"B", pfx+"C", pfx+"D"
	exec.Command("ip", "link", "del", a).Run() // stale from a crashed run
	exec.Command("ip", "link", "del", c).Run()
	ip("link", "add", a, "type", "veth", "peer", "name", b)
	t.Cleanup(func() { exec.Command("ip", "link", "del", a).Run() })
	ip("link", "add", c, "type", "veth", "peer", "name", d)
	t.Cleanup(func() { exec.Command("ip", "link", "del", c).Run() })
	for _, l := range []string{a, b, c, d} {
		ip("link", "set", l, "up")
	}
	cfg, err := config.Parse(pfx+".conf", `
system { hostname ephoff; }
interfaces { `+a+` { driver afpacket; address 10.202.0.1/24; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	r, err := Start(cfg, 64)
	if err != nil {
		t.Fatalf("runner start: %v", err)
	}
	t.Cleanup(r.Stop)
	return r
}

// vethTSO reads whether the interface still has TCP segmentation offload on.
func vethTSO(t *testing.T, name string) bool {
	t.Helper()
	seg, err := afxdp.NetdevTxSegmentation(name)
	if err != nil {
		t.Fatalf("read offloads of %s: %v", name, err)
	}
	return seg.TCPv4
}

func TestPortOffloadsOnTheDefaultPath(t *testing.T) {
	r := offloadsRig(t, "ephofy")
	if r.PortOffloads("ephofyC") {
		t.Fatal("a port that is not attached reports offloads")
	}
	if _, _, err := r.AttachPort("ephofyC", PortSpec{Addr: netip.MustParsePrefix("10.203.0.1/30")}); err != nil {
		t.Fatalf("AttachPort: %v", err)
	}
	if !vethTSO(t, "ephofyC") {
		t.Skip("this kernel's veth has no TSO by default: nothing to tell apart")
	}
	if !r.PortOffloads("ephofyC") {
		t.Fatal("the port was opened with the virtio-net header and reports no offloads: " +
			"the CNI plugin would turn the veth's offloads off and bulk TCP drops to a fifth")
	}
	if r.PortOffloadsStranded("ephofyC") {
		t.Fatal("a port that carries offloads is reported as stranded")
	}
	if err := r.DetachPort("ephofyC"); err != nil {
		t.Fatalf("DetachPort: %v", err)
	}
	if r.PortOffloads("ephofyC") || r.PortOffloadsStranded("ephofyC") {
		t.Fatal("a detached port still answers")
	}
}

func TestPortOffloadsOffWithoutTheVnetHeader(t *testing.T) {
	t.Setenv("TERAPLANE_AFPACKET_GSO", "0")
	r := offloadsRig(t, "ephofn")
	if _, _, err := r.AttachPort("ephofnC", PortSpec{Addr: netip.MustParsePrefix("10.204.0.1/30")}); err != nil {
		t.Fatalf("AttachPort: %v", err)
	}
	if r.PortOffloads("ephofnC") {
		t.Fatal("a port opened without the virtio-net header reports offloads: the CNI plugin " +
			"would leave the veth's offloads on and every TCP checksum would arrive unfinished")
	}
	if !vethTSO(t, "ephofnC") {
		t.Skip("this kernel's veth has no TSO by default: the stranded case cannot be made")
	}
	// What a daemon restarted in another mode finds: the interface still has
	// the offloads the first attach let it keep.
	if !r.PortOffloadsStranded("ephofnC") {
		t.Fatal("a port without offloads on an interface with TSO on is not reported as stranded")
	}
	// What the plugin does at a first attach in this mode.
	if out, err := exec.Command("ethtool", "-K", "ephofnC", "tx", "off").CombinedOutput(); err != nil {
		t.Fatalf("ethtool: %v: %s", err, out)
	}
	if r.PortOffloadsStranded("ephofnC") {
		t.Fatal("still reported as stranded after the interface's offloads were turned off")
	}
}

// A node has one hot-plugged port per pod, and the frame region is resident:
// at the depth of a configured port every pod cost the daemon 32 MiB for it.
// A hot-plugged port maps a quarter of that, and the knob still sizes both.
func TestHotplugPortMapsASmallerRegion(t *testing.T) {
	if gsoFramesSet {
		t.Skip("TERAPLANE_PKTIO_GSO_FRAMES is set: both kinds of port follow it")
	}
	r := offloadsRig(t, "ephofr")
	if _, _, err := r.AttachPort("ephofrC", PortSpec{Addr: netip.MustParsePrefix("10.205.0.1/30")}); err != nil {
		t.Fatalf("AttachPort: %v", err)
	}
	r.mapMu.RLock()
	ep := r.ephPorts["ephofrC"]
	r.mapMu.RUnlock()
	if ep == nil || ep.pp == nil {
		t.Skip("not on the packetio datapath")
	}
	if !ep.pp.MultiBufReceive() {
		t.Skip("the backend refused multi-buffer receive: the region is sized by the fallback")
	}
	if got := ep.pp.Frames(); got != hotplugGSOFramesDefault {
		t.Fatalf("a hot-plugged port maps %d frames, want %d: every pod on a node pays for the difference",
			got, hotplugGSOFramesDefault)
	}
	var configured int
	r.kdropsMu.Lock()
	for _, ps := range r.pktioPorts {
		for _, p := range ps {
			if p.Frames() > configured {
				configured = p.Frames()
			}
		}
	}
	r.kdropsMu.Unlock()
	if configured != gsoFrames {
		t.Fatalf("the configured port maps %d frames, want %d: the hot-plug depth leaked into it",
			configured, gsoFrames)
	}
}

func TestHotplugFramesFollowTheKnob(t *testing.T) {
	f, set := gsoFrames, gsoFramesSet
	t.Cleanup(func() { gsoFrames, gsoFramesSet = f, set })
	gsoFrames, gsoFramesSet = 8192, false
	if got := hotplugGSOFrames(); got != hotplugGSOFramesDefault {
		t.Fatalf("with the knob unset a hot-plugged port gets %d frames, want %d", got, hotplugGSOFramesDefault)
	}
	gsoFrames, gsoFramesSet = 1024, true
	if got := hotplugGSOFrames(); got != 1024 {
		t.Fatalf("with the knob at 1024 a hot-plugged port gets %d frames", got)
	}
	gsoFrames, gsoFramesSet = 16384, true
	if got := hotplugGSOFrames(); got != 16384 {
		t.Fatalf("with the knob at 16384 a hot-plugged port gets %d frames", got)
	}
}
