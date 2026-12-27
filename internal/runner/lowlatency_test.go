//go:build linux

package runner

import (
	"bytes"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/pktio"
)

// The low-latency receive ring exists for one number: a round trip between two
// hosts on either side of this router. On the block ring every crossing waits
// for a block to close, up to a millisecond each and four of them there and
// back. It is the default; TERAPLANE_AFPACKET_LOW_LATENCY=0 is the way back.
// Root, veths and two network namespaces needed.
//
//	ns1 10.207.0.2 ── <pfx>A (configured) ── router ── <pfx>C (hot-plugged) ── ns2 10.208.0.2

type llRig struct {
	r        *Runner
	ns1, ns2 string
	bootPort uint16
	plugPort uint16
}

func lowLatencyRig(t *testing.T, pfx string) *llRig {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (veth + netns + AF_PACKET)")
	}
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
	}
	a, b, c, d := pfx+"A", pfx+"B", pfx+"C", pfx+"D"
	ns1, ns2 := pfx+"n1", pfx+"n2"
	exec.Command("ip", "link", "del", a).Run() // stale from a crashed run
	exec.Command("ip", "link", "del", c).Run()
	exec.Command("ip", "netns", "del", ns1).Run()
	exec.Command("ip", "netns", "del", ns2).Run()
	run("ip", "netns", "add", ns1)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", ns1).Run() })
	run("ip", "netns", "add", ns2)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", ns2).Run() })
	run("ip", "link", "add", a, "type", "veth", "peer", "name", b)
	t.Cleanup(func() { exec.Command("ip", "link", "del", a).Run() })
	run("ip", "link", "add", c, "type", "veth", "peer", "name", d)
	t.Cleanup(func() { exec.Command("ip", "link", "del", c).Run() })
	run("ip", "link", "set", b, "netns", ns1)
	run("ip", "link", "set", d, "netns", ns2)
	run("ip", "link", "set", a, "up")
	run("ip", "link", "set", c, "up")
	for _, h := range []struct{ ns, dev, addr, gw string }{
		{ns1, b, "10.207.0.2/24", "10.207.0.1"},
		{ns2, d, "10.208.0.2/30", "10.208.0.1"},
	} {
		run("ip", "-n", h.ns, "link", "set", "lo", "up")
		run("ip", "-n", h.ns, "link", "set", h.dev, "up")
		run("ip", "-n", h.ns, "addr", "add", h.addr, "dev", h.dev)
		run("ip", "-n", h.ns, "route", "add", "default", "via", h.gw)
	}

	cfg, err := config.Parse(pfx+".conf", `
system { hostname `+pfx+`; }
interfaces { `+a+` { driver afpacket; address 10.207.0.1/24; } }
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
	plug, _, err := r.AttachPort(c, PortSpec{Addr: netip.MustParsePrefix("10.208.0.1/30")})
	if err != nil {
		t.Fatalf("AttachPort: %v", err)
	}
	return &llRig{r: r, ns1: ns1, ns2: ns2, bootPort: r.Ports[a], plugPort: plug}
}

// holds reads, on the worker, whether each port is on the low-latency ring
// with the hold armed, and the hold the set runs with.
func (g *llRig) holds(t *testing.T) (boot, plug bool, hold pktio.HoldConfig) {
	t.Helper()
	g.r.Exec(func(*dataplane.Dataplane) {
		mp := g.r.pktioMulti
		if mp == nil {
			return
		}
		hold = mp.Hold
		if p := mp.RX[g.bootPort]; p != nil {
			boot = p.Holds()
		}
		if p := mp.RX[g.plugPort]; p != nil {
			plug = p.Holds()
		}
	})
	return
}

var pingAvg = regexp.MustCompile(`= [0-9.]+/([0-9.]+)/`)

// pingAvgMs is the average round trip from ns1 to ns2 through the router.
func (g *llRig) pingAvgMs(t *testing.T) float64 {
	t.Helper()
	// Resolve neighbours and warm both directions before measuring.
	exec.Command("ip", "netns", "exec", g.ns1, "ping", "-c", "3", "-W", "2", "-q", "10.208.0.2").Run()
	out, err := exec.Command("ip", "netns", "exec", g.ns1,
		"ping", "-c", "50", "-i", "0.02", "-W", "2", "-q", "10.208.0.2").CombinedOutput()
	if err != nil {
		t.Fatalf("ping through the router: %v: %s", err, out)
	}
	m := pingAvg.FindSubmatch(out)
	if m == nil {
		t.Fatalf("no round-trip summary in ping's output: %s", out)
	}
	avg, err := strconv.ParseFloat(string(m[1]), 64)
	if err != nil {
		t.Fatalf("round-trip average %q: %v", m[1], err)
	}
	return avg
}

// lowLatencyOn asserts both ports are on the low-latency ring with the default
// hold and that a round trip shows it.
func lowLatencyOn(t *testing.T, g *llRig) {
	t.Helper()
	boot, plug, hold := g.holds(t)
	if !boot {
		t.Fatal("the configured port is not on the low-latency ring")
	}
	if !plug {
		t.Fatal("the hot-plugged port is not on the low-latency ring: on a Kubernetes node " +
			"that is every pod, and a pod-to-pod ping keeps its milliseconds")
	}
	if hold.Hold != pktio.DefaultHold.Hold || hold.Rate != pktio.DefaultHold.Rate {
		t.Fatalf("the receive hold is %+v, want the default %+v: without it this ring "+
			"forwards a flood packet by packet", hold, pktio.DefaultHold)
	}
	avg := g.pingAvgMs(t)
	t.Logf("round trip through the router, low-latency ring: %.3f ms", avg)
	// The block ring measures 2 to 4 ms here and this one about 0.05; one
	// millisecond tells them apart on a loaded machine.
	if avg >= 1.0 {
		t.Fatalf("round trip %.3f ms on the low-latency ring; the block ring's timer "+
			"is back in the path (it costs up to a millisecond per crossing)", avg)
	}
	if mm := g.r.RxRingMismatch(); len(mm) != 0 {
		t.Fatalf("packets from the socket queue did not match their ring slot: %v", mm)
	}
}

// With nothing set, every single-worker AF_PACKET port is on the low-latency
// ring. This is the test that fails if the default is ever turned back by
// accident: the round trip is asserted, not only the flag.
func TestLowLatencyRingIsTheDefault(t *testing.T) {
	t.Setenv("TERAPLANE_AFPACKET_LOW_LATENCY", "")
	lowLatencyOn(t, lowLatencyRig(t, "ephll"))
}

// An explicit 1 is the same as the default (and is what scripts written while
// the mode was opt-in still set).
func TestLowLatencyRingExplicitOn(t *testing.T) {
	t.Setenv("TERAPLANE_AFPACKET_LOW_LATENCY", "1")
	lowLatencyOn(t, lowLatencyRig(t, "ephl1"))
}

// 0 is the way back, and it is exactly what ran before the mode existed: no
// port holds, the set has no hold to apply, and the block ring's milliseconds
// are back in the round trip (which is how the test knows the ring really
// changed and not only the flag).
func TestLowLatencyRingOffSwitch(t *testing.T) {
	t.Setenv("TERAPLANE_AFPACKET_LOW_LATENCY", "0")
	g := lowLatencyRig(t, "ephld")
	boot, plug, hold := g.holds(t)
	if boot || plug {
		t.Fatalf("with the knob at 0 a port is on the low-latency ring (configured=%v hot-plugged=%v)", boot, plug)
	}
	if hold != (pktio.HoldConfig{}) {
		t.Fatalf("with the knob at 0 the set has a receive hold: %+v", hold)
	}
	start := time.Now()
	avg := g.pingAvgMs(t)
	t.Logf("round trip through the router, block ring: %.3f ms (50 pings in %v)", avg, time.Since(start).Round(time.Millisecond))
	// The block ring measures 1.7 to 4 ms here and the other 0.03.
	if avg < 0.5 {
		t.Fatalf("round trip %.3f ms with the knob at 0: that is the low-latency ring's figure, "+
			"so the off switch did not change the ring", avg)
	}
}

// Only 0 turns the mode off; 1 is the only value that counts as asked for.
func TestLowLatencyKnob(t *testing.T) {
	for _, c := range []struct {
		v         string
		on, asked bool
	}{{"", true, false}, {"1", true, true}, {"0", false, false}, {"true", true, false}} {
		t.Setenv("TERAPLANE_AFPACKET_LOW_LATENCY", c.v)
		if got := afpacketLowLatency(); got != c.on {
			t.Errorf("TERAPLANE_AFPACKET_LOW_LATENCY=%q: on=%v, want %v", c.v, got, c.on)
		}
		if got := afpacketLowLatencyAsked(); got != c.asked {
			t.Errorf("TERAPLANE_AFPACKET_LOW_LATENCY=%q: asked=%v, want %v", c.v, got, c.asked)
		}
	}
}

// mismatchDev is a packetio device whose receive queue reports a copy_mismatch
// count: the kernel that would produce one for real has not been found, so the
// path from that counter to the operator is driven from here.
type mismatchDev struct{ rx mismatchRx }

func (d *mismatchDev) Capabilities() packetio.Capabilities { return packetio.Capabilities{} }
func (d *mismatchDev) NumTxQueues() int                    { return 0 }
func (d *mismatchDev) NumRxQueues() int                    { return 1 }
func (d *mismatchDev) TxQueue(int) packetio.TxQueue        { return nil }
func (d *mismatchDev) RxQueue(int) packetio.RxQueue        { return &d.rx }
func (d *mismatchDev) Close() error                        { return nil }

type mismatchRx struct {
	n   atomic.Uint64
	err atomic.Pointer[error]
}

func (q *mismatchRx) Region() packetio.Region         { return nil }
func (q *mismatchRx) Fill(n int) int                  { return n }
func (q *mismatchRx) Poll(time.Duration) (int, error) { return 0, nil }
func (q *mismatchRx) Receive(int) []packetio.Desc     { return nil }
func (q *mismatchRx) Recycle([]packetio.Desc)         {}
func (q *mismatchRx) NumFreeFillSlots() int           { return 0 }
func (q *mismatchRx) NumReceived() int                { return 0 }
func (q *mismatchRx) NumFreeFrames() int              { return 0 }
func (q *mismatchRx) Close() error                    { return nil }
func (q *mismatchRx) Err() error {
	if e := q.err.Load(); e != nil {
		return *e
	}
	return nil
}
func (q *mismatchRx) Stats() (packetio.RxStats, error) {
	return packetio.RxStats{Backend: map[string]uint64{"copy_mismatch": q.n.Load()}}, nil
}

// A kernel that does not keep the ring and the socket queue in step shows as
// copy_mismatch, and the operator has to hear of it while the port runs: per
// port in RxRingMismatch (the API, the CLI and the metrics read that), in the
// log once a port and not once a second, and still counted after the port has
// gone, because a pod that showed the kernel misbehaving and then went away
// must not make the node read clean.
func TestRingMismatchIsReportedWhileRunning(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	warned := func() int { return strings.Count(log.String(), "did not match their ring slot") }

	dev := &mismatchDev{}
	r := &Runner{}
	r.trackPktioPort(3, pktio.NewPort("mm0", dev))
	if got := r.RxRingMismatch(); len(got) != 0 || warned() != 0 {
		t.Fatalf("a port at zero is reported: %v, %d warnings", got, warned())
	}
	dev.rx.n.Store(7)
	for i := 0; i < 3; i++ { // the sampler asks every second
		if got := r.RxRingMismatch(); got[3] != 7 || len(got) != 1 {
			t.Fatalf("RxRingMismatch() = %v, want map[3:7]", got)
		}
	}
	if warned() != 1 {
		t.Fatalf("%d warnings for one port over three readings, want exactly 1:\n%s", warned(), log.String())
	}
	if out := log.String(); !strings.Contains(out, "TERAPLANE_AFPACKET_LOW_LATENCY=0") || !strings.Contains(out, "interface=mm0") {
		t.Fatalf("the warning does not name the remedy and the interface:\n%s", out)
	}
	r.untrackPktioPort(3)
	if got := r.RxRingMismatch(); got[3] != 7 || len(got) != 1 {
		t.Fatalf("after the port detached RxRingMismatch() = %v, want map[3:7]", got)
	}
	// A port attached later on the same index adds to what the old one left.
	dev2 := &mismatchDev{}
	dev2.rx.n.Store(2)
	r.trackPktioPort(3, pktio.NewPort("mm1", dev2))
	if got := r.RxRingMismatch(); got[3] != 9 {
		t.Fatalf("with a second port on the index RxRingMismatch() = %v, want map[3:9]", got)
	}
	if warned() != 2 {
		t.Fatalf("%d warnings after a second port showed a mismatch, want 2", warned())
	}
}
