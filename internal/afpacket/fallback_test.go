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

// TestFallbackPathsForward exercises the two escape hatches that exist for
// kernels the fast path cannot use. They are the only reason the plain-ring
// and recvmmsg code still exists, so if they are not tested they are not
// justified: TERAPLANE_AFPACKET_GSO=0 drops offload passthrough (plain
// TPACKET_V3 ring), TERAPLANE_AFPACKET_RING=0 drops the ring entirely
// (recvmmsg).
//
// What each arm proves is narrow and worth stating: the socket opens in that
// mode, reports the mode it opened in, and still moves ordinary frames end to
// end. It does NOT exercise super-frames — offloads are turned off on the veth
// here, and a GSO arm needs a peer that emits TSO (the GRE synthetic-e2e
// scenario covers that end).
func TestFallbackPathsForward(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	for _, tc := range []struct {
		name, env string
	}{
		{"default (ring + offload passthrough)", ""},
		{"no offload passthrough", "AFPACKET_GSO"},
		{"no ring (recvmmsg)", "AFPACKET_RING"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv("TERAPLANE_"+tc.env, "0")
			}
			defer robustness.LockE2E()()
			run := func(args ...string) {
				t.Helper()
				if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
					t.Fatalf("ip %v: %v: %s", args, err, out)
				}
			}
			exec.Command("ip", "link", "del", "terafbA").Run() // stale from a crashed run
			run("link", "add", "terafbA", "type", "veth", "peer", "name", "terafbB")
			t.Cleanup(func() { exec.Command("ip", "link", "del", "terafbA").Run() })
			for _, l := range []string{"terafbA", "terafbB"} {
				run("link", "set", l, "up")
				exec.Command("ethtool", "-K", l, "tx", "off", "rx", "off",
					"gro", "off", "gso", "off", "tso", "off").Run()
			}

			rx, err := afpacket.Open("terafbA")
			if err != nil {
				t.Fatalf("open rx: %v", err)
			}
			defer rx.Close()
			tx, err := afpacket.Open("terafbB")
			if err != nil {
				t.Fatalf("open tx: %v", err)
			}
			defer tx.Close()

			if want := tc.env != "AFPACKET_GSO" && tc.env != "AFPACKET_RING"; rx.GSOEnabled() != want {
				t.Fatalf("GSOEnabled()=%v, want %v for %s", rx.GSOEnabled(), want, tc.name)
			}

			frame := make([]byte, 300)
			copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 1})
			copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 2})
			frame[12], frame[13] = 0x08, 0x00
			frame[14] = 0x45

			const n = 64
			sdp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
			f := sdp.GetFrame()
			for i := 0; i < n; i++ {
				id, ok := sdp.Pool.Alloc()
				if !ok {
					t.Fatal("pool exhausted")
				}
				copy(sdp.Pool.Data(id)[dataplane.Headroom:], frame)
				sdp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(frame)), 0)
				f.Buffers[f.N] = id
				f.N++
			}
			tx.Write(sdp, f)

			dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
			got, deadline := 0, time.Now().Add(2*time.Second)
			for got < n && time.Now().Before(deadline) {
				rf := dp.GetFrame()
				got += rx.Read(dp, rf, dataplane.MaxFrame)
				dp.Pool.FreeN(rf.Buffers[:rf.N])
				dp.PutFrame(rf)
			}
			if got < n {
				t.Fatalf("%s: received %d/%d frames", tc.name, got, n)
			}
		})
	}
}
