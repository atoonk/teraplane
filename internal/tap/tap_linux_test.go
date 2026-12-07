package tap

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestShutdownInterruptsAnIdleRead is the regression test for the EBUSY class:
// closing a tun fd does NOT unblock a blocked read on Linux, so an IDLE TAP --
// no FRR chatter, exactly the moment an operator reconfigures -- kept its name
// claimed through a Linux Control Plane rebuild and the reopen failed EBUSY,
// killing the whole control plane while the commit reported success.
//
// The contract now: Shutdown wakes a parked Read promptly, the reader exits,
// and only then does Close release the fds -- so the device name is genuinely
// free when the caller's waitLinksGone sees it gone.
func TestShutdownInterruptsAnIdleRead(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates a TAP")
	}
	tp, err := Open("teratap0")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer tp.Close()
	// The device stays DOWN and IPv6-disabled: an up interface emits router
	// solicitations and MLD reports, and any one of them wakes the reader and
	// makes this test pass with the wake mechanism deleted. Idle has to mean
	// idle -- it is the very case the bug lived in.
	if out, err := exec.Command("sysctl", "-qw", "net.ipv6.conf.teratap0.disable_ipv6=1").CombinedOutput(); err != nil {
		t.Logf("disable_ipv6: %v %s (continuing; the device is down anyway)", err, out)
	}

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 65536)
		for {
			if _, err := tp.Read(buf); err != nil {
				done <- err
				return
			}
		}
	}()

	// Let the reader park on the genuinely idle device: nothing is configured
	// on it, so no frame will ever arrive.
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	tp.Shutdown()
	select {
	case err := <-done:
		if err != ErrShutdown {
			t.Errorf("the reader exited with %v, want ErrShutdown", err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("the reader took %v to wake; a rebuild would still race the reopen", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not wake the parked reader: a rebuild's reopen would fail " +
			"EBUSY on every idle TAP, which is the outage this test exists to prevent")
	}

	// And the name must actually free once Close runs.
	tp.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if err := exec.Command("ip", "link", "show", "teratap0").Run(); err != nil {
			break // gone
		}
		if time.Now().After(deadline) {
			t.Fatal("the tun device still exists after Close with the reader exited")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestShutdownIsIdempotentAndOrderedWithWrite: a second Shutdown must not
// double-signal or panic, and Write after Shutdown refuses rather than writing
// into a device that is going away.
func TestShutdownIsIdempotentAndOrderedWithWrite(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates a TAP")
	}
	tp, err := Open("teratap1")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer tp.Close()
	tp.Shutdown()
	tp.Shutdown()
	if _, err := tp.Write(make([]byte, 60)); err != ErrShutdown {
		t.Errorf("Write after Shutdown returned %v, want ErrShutdown", err)
	}
	if _, err := tp.Read(make([]byte, 2048)); err != ErrShutdown {
		t.Errorf("Read after Shutdown returned %v, want ErrShutdown", err)
	}
}

// TestSetCarrier: the carrier of a TAP that is up can be taken away and given
// back, the 802.1Q device stacked on it follows, and a TAP that was shut down
// refuses (its fd is about to be closed).
func TestSetCarrier(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates a TAP")
	}
	tp, err := Open("teratap2")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer tp.Close()
	if out, err := exec.Command("sysctl", "-qw", "net.ipv6.conf.teratap2.disable_ipv6=1").CombinedOutput(); err != nil {
		t.Logf("disable_ipv6: %v %s", err, out)
	}
	if err := tp.Up(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ip", "link", "add", "link", "teratap2", "name", "teratap2.7", "type", "vlan", "id", "7").CombinedOutput(); err != nil {
		t.Fatalf("vlan device: %v %s", err, out)
	}
	if out, err := exec.Command("ip", "link", "set", "teratap2.7", "up").CombinedOutput(); err != nil {
		t.Fatalf("vlan device up: %v %s", err, out)
	}
	carrier := func(dev string) string {
		t.Helper()
		b, err := os.ReadFile("/sys/class/net/" + dev + "/carrier")
		if err != nil {
			t.Fatal(err)
		}
		return string(b[:1])
	}
	for _, step := range []struct {
		on   bool
		want string
	}{{false, "0"}, {true, "1"}, {false, "0"}} {
		if err := tp.SetCarrier(step.on); err != nil {
			t.Fatalf("SetCarrier(%v): %v", step.on, err)
		}
		for _, dev := range []string{"teratap2", "teratap2.7"} {
			deadline := time.Now().Add(time.Second) // the stacked device follows by a link event
			for carrier(dev) != step.want && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if got := carrier(dev); got != step.want {
				t.Errorf("after SetCarrier(%v): %s carrier %s, want %s", step.on, dev, got, step.want)
			}
		}
	}
	if !tp.IsUp() {
		t.Error("the TAP is no longer administratively up: carrier and admin state are separate")
	}
	tp.Shutdown()
	if err := tp.SetCarrier(true); err != ErrShutdown {
		t.Errorf("SetCarrier after Shutdown returned %v, want ErrShutdown", err)
	}
}
