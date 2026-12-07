package robustness

import (
	"os"
	"testing"
)

func TestSnapshotDetectsFDGrowth(t *testing.T) {
	base := Take()
	if base.OpenFDs < 0 {
		t.Skip("no /proc/self/fd (non-Linux)")
	}
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	after := Take()
	if d := after.Since(base); d.OpenFDs < 1 {
		t.Fatalf("opening a file did not register as fd growth: %s", d)
	}
	f.Close()
	closed := Take()
	if d := closed.Since(base); d.OpenFDs != 0 {
		t.Fatalf("fd not reclaimed after Close: %s", d)
	}
}

func TestSnapshotDetectsGoroutineGrowth(t *testing.T) {
	base := Take()
	block := make(chan struct{})
	started := make(chan struct{})
	go func() { close(started); <-block }()
	<-started
	after := Take()
	if d := after.Since(base); d.Goroutines < 1 {
		t.Fatalf("spawned goroutine not seen: %s", d)
	}
	if d := after.Since(base); !d.Leaked(0, 0) {
		t.Fatal("Leaked(0,0) should be true with a live extra goroutine")
	}
	close(block)
	done := Take()
	if d := done.Since(base); d.Leaked(0, 0) {
		t.Fatalf("goroutine not reclaimed after it returned: %s", d)
	}
}
