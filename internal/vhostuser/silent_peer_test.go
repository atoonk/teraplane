package vhostuser

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestSilentFrontendDoesNotBlockTheListener: the accept loop serves each
// frontend inline on a blocking socket, the same shape memif had. A frontend
// that connects and then says nothing -- a QEMU that hung during start-up,
// say -- would hold the listener, so the next one cannot attach.
//
// Unlike memif this cannot be fixed with a blanket read timeout: vhost-user
// has no "connected" transition after which the peer is legitimately quiet,
// it is a message stream that is idle most of the time. Whatever the fix, the
// property to hold is this one.
func TestSilentFrontendDoesNotBlockTheListener(t *testing.T) {
	// Shortened on THIS server so the test does not sit out the production
	// bound; what is under test is that the stall ends.
	sock := filepath.Join(t.TempDir(), "vu.sock")
	s, err := Listen(Config{Socket: sock, FirstMessageTimeout: 250 * time.Millisecond})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	// A frontend that connects and never speaks.
	silent, err := dialStream(s.Socket())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer unix.Close(silent)
	time.Sleep(50 * time.Millisecond) // let the accept loop pick it up

	// A real frontend arriving after it. Connect exchanges messages, so if the
	// listener is stuck this never completes; run it with a deadline.
	done := make(chan error, 1)
	go func() {
		f, err := Connect(s.Socket(), FrontendConfig{})
		if f != nil {
			f.Close()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("the second frontend could not attach: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("a frontend that connected and said nothing is holding the accept " +
			"loop: the next one cannot attach, and nothing times the silent one out")
	}
}
