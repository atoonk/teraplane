package afxdp

import (
	"os"
	"testing"
)

func TestKernelAtLeast(t *testing.T) {
	for _, tc := range []struct {
		release string
		want    bool
	}{
		{"5.15.0-203-generic", false},
		{"6.1.0-56-amd64", false},
		{"6.2.0", true},
		{"6.8.0-117-generic", true},
		{"6.12.118+deb13-amd64", true},
		{"7.0.0-43-generic", true},
		{"5.14.0-741.el9_9.x86_64", false},
		{"6.10-rc3", true},
		{"", true},         // unreadable: taken to be new
		{"mainline", true}, // likewise
	} {
		if got := kernelAtLeast(tc.release, 6, 2); got != tc.want {
			t.Errorf("kernelAtLeast(%q, 6, 2) = %v, want %v", tc.release, got, tc.want)
		}
	}
}

// The probe gives an answer on a box where it can run, and on a kernel new
// enough to be sure of, the answer is yes.
func TestPacketSocketUDPGSOProbe(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs CAP_NET_RAW")
	}
	ok, err := probePacketUDPGSO()
	if err != nil {
		t.Fatalf("probe could not tell: %v", err)
	}
	rel := kernelRelease()
	t.Logf("kernel %s: UDP segmentation carried at a packet socket: %v", rel, ok)
	if kernelAtLeast(rel, 6, 2) && !ok {
		t.Fatalf("kernel %s is past 6.2 and the probe says no", rel)
	}
	if d := NetdevDriver("lo"); d != "" {
		t.Logf("lo driver %q", d)
	}
}
