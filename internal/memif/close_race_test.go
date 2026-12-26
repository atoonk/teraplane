package memif

import (
	"path/filepath"
	"testing"
	"time"
)

// TestCloseWaitsForAcceptGoroutine: Close used to close the listener fd to
// "unblock acceptLoop" and return immediately, leaving that goroutine inside
// Accept on a descriptor number the kernel was free to hand out again. The
// next socket the process opened could be given the same number, and the dead
// port's goroutine would then accept the LIVE port's peer and serve it with
// the dead port's configuration -- a peer dialling a master with id 0 was
// refused with "interface id 0 does not match configured 7", the closed
// port's id.
//
// Reproducing the reuse directly is timing-dependent, so this opens and closes
// a master with a distinctive id many times over while a peer connects to a
// second, freshly opened master each round. Any round served by a stale
// goroutine fails the handshake with the wrong id.
func TestCloseWaitsForAcceptGoroutine(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 200; i++ {
		stale, err := Open(Config{Name: "stale", Socket: filepath.Join(dir, "stale.sock"),
			ID: 7, Mode: ModeEthernet})
		if err != nil {
			t.Fatalf("open stale master: %v", err)
		}
		if err := stale.Close(); err != nil {
			t.Fatalf("close stale master: %v", err)
		}
		live, err := Open(Config{Name: "live", Socket: filepath.Join(dir, "live.sock"),
			ID: 0, Mode: ModeEthernet})
		if err != nil {
			t.Fatalf("open live master: %v", err)
		}
		pr, err := Connect(PeerConfig{Socket: live.Socket(), ID: 0, Mode: ModeEthernet, Log2RingSize: 8})
		if err != nil {
			live.Close()
			t.Fatalf("round %d: peer refused by the live master: %v", i, err)
		}
		pr.Close()
		live.Close()
	}
}

// TestCloseWithPeerConnectedDoesNotHang: with a peer attached, the accept
// goroutine is parked in serve() on the control socket, waiting for a peer
// that has nothing more to say. Close has to end that wait itself -- waiting
// for the peer to leave first would mean an interface delete blocking on a
// remote process.
func TestCloseWithPeerConnectedDoesNotHang(t *testing.T) {
	p := openMaster(t, "memif0", 0)
	connectPeer(t, p.Socket(), 0)
	waitConnected(t, p)
	done := make(chan error, 1)
	go func() { done <- p.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close blocked with a peer connected")
	}
}
