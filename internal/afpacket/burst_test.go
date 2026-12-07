package afpacket_test

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestBurstAbsorption isolates the question the 100G campaign could not answer
// from inside the router (docs/RESULTS-TAILSCALE-HEAD2HEAD.md round 17): can a
// recvmmsg-based AF_PACKET reader absorb a BURST?
//
// There, UDP paced at 100k pps crossed an afpacket router losslessly at every
// frame size, while TCP lost 26% of its full-size segments at a thousandth of
// that rate. The one property separating them is burstiness: TCP delivers a
// congestion window back-to-back at veth speed, then waits.
//
// This test sends N frames as fast as the kernel accepts them into one end of
// a veth pair and counts what a Handle.Read loop retrieves from the other,
// with no router, no forwarding and no TCP anywhere. Paced delivery is the
// control. If the burst arm loses packets the paced arm does not, the receive
// path is the problem and the TPACKET ring is the fix.
func TestBurstAbsorption(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()()
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", "teraburst").Run()
	run("link", "add", "teraburst", "type", "veth", "peer", "name", "teraburstp")
	defer exec.Command("ip", "link", "del", "teraburst").Run()
	for _, l := range []string{"teraburst", "teraburstp"} {
		run("link", "set", l, "up")
		exec.Command("ethtool", "-K", l, "tx", "off", "rx", "off", "gro", "off", "gso", "off", "tso", "off").Run()
	}

	rx, err := afpacket.Open("teraburst")
	if err != nil {
		t.Fatalf("open rx: %v", err)
	}
	defer rx.Close()
	tx, err := afpacket.Open("teraburstp")
	if err != nil {
		t.Fatalf("open tx: %v", err)
	}
	defer tx.Close()

	// A minimal well-formed frame; contents do not matter, only that the
	// kernel moves it across the veth and the reader sees it.
	frame := make([]byte, 1514)
	copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	frame[12], frame[13] = 0x08, 0x00
	frame[14] = 0x45

	// send pushes n frames out the tx socket using our own sendmmsg path,
	// in vectors of batch (batch=1 with a gap is the paced control).
	sdp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	send := func(n, batch int, gap time.Duration) {
		for sent := 0; sent < n; {
			f := sdp.GetFrame()
			for f.N < batch && sent < n {
				id, ok := sdp.Pool.Alloc()
				if !ok {
					break
				}
				buf := sdp.Pool.Data(id)
				copy(buf[dataplane.Headroom:], frame)
				sdp.Pool.Meta(id).Reset(uint16(dataplane.Headroom), uint16(len(frame)), 0)
				f.Buffers[f.N] = id
				f.N++
				sent++
			}
			tx.Write(sdp, f) // sendmmsg: the whole vector back to back
			sdp.PutFrame(f)
			if gap > 0 {
				time.Sleep(gap)
			}
		}
	}

	// drain reads for up to d, returning how many frames Handle.Read produced.
	drain := func(d time.Duration) int {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		got, deadline := 0, time.Now().Add(d)
		for time.Now().Before(deadline) {
			f := dp.GetFrame()
			n := rx.Read(dp, f, dataplane.MaxFrame)
			got += n
			for i := 0; i < f.N; i++ {
				dp.Pool.Free(f.Buffers[i])
			}
			dp.PutFrame(f)
		}
		return got
	}

	const n = 2000
	for _, tc := range []struct {
		name  string
		batch int
		gap   time.Duration
	}{
		{"paced, 1 frame per 20us (the shape UDP had)", 1, 20 * time.Microsecond},
		{"burst, full vectors back to back (the shape TCP has)", dataplane.MaxFrame, 0},
	} {
		drain(200 * time.Millisecond) // clear anything left over
		done := make(chan struct{})
		go func() { send(n, tc.batch, tc.gap); close(done) }()
		got := drain(3 * time.Second)
		<-done
		got += drain(300 * time.Millisecond) // stragglers
		loss := float64(n-got) / float64(n) * 100
		if got > n {
			loss = 0
		}
		t.Logf("%-46s sent %d, received %d (%.1f%% lost)", tc.name, n, got, loss)
		if loss > 5 {
			t.Errorf("%s: lost %.1f%% of a %d-frame burst — the receive path cannot absorb it", tc.name, loss, n)
		}
	}
}
