package memif

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// dialPeer connects a peer the test closes itself (connectPeer registers a
// cleanup Close, and Peer.Close is not safe to call twice).
func dialPeer(t *testing.T, sock string) *Peer {
	t.Helper()
	pr, err := Connect(PeerConfig{Socket: sock, ID: 0, Mode: ModeEthernet, Log2RingSize: 8})
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	return pr
}

// waitLink polls LinkState until it reads up == want and returns the
// generation it read with it.
func waitLink(t *testing.T, p *Port, want bool) uint64 {
	t.Helper()
	deadline := time.Now().Add(connectDeadline)
	for time.Now().Before(deadline) {
		if up, gen := p.LinkState(); up == want {
			return gen
		}
		time.Sleep(time.Millisecond)
	}
	up, gen := p.LinkState()
	t.Fatalf("link never read up=%v (now up=%v gen=%d)", want, up, gen)
	return 0
}

// TestLinkStateFollowsThePeer: down with no peer, up at generation 1 once the
// handshake completes, down at the same generation when the peer leaves, and
// up at generation 2 when a peer comes back.
func TestLinkStateFollowsThePeer(t *testing.T) {
	p := openMaster(t, "ls0", 0)
	if up, gen := p.LinkState(); up || gen != 0 {
		t.Fatalf("no peer yet: up=%v gen=%d, want down at 0", up, gen)
	}
	pr := dialPeer(t, p.Socket())
	if gen := waitLink(t, p, true); gen != 1 {
		t.Fatalf("first connection: gen=%d, want 1", gen)
	}
	pr.Close()
	if gen := waitLink(t, p, false); gen != 1 {
		t.Fatalf("after the peer left: gen=%d, want 1 (a disconnect is no new generation)", gen)
	}
	pr = dialPeer(t, p.Socket())
	defer pr.Close()
	if gen := waitLink(t, p, true); gen != 2 {
		t.Fatalf("second connection: gen=%d, want 2", gen)
	}
}

// TestLinkStateGenerationShowsAMissedReconnect: a poller that reads up, misses
// a disconnect and a reconnect, and reads up again must see a different
// generation; it is the only evidence that the peer went away in between.
func TestLinkStateGenerationShowsAMissedReconnect(t *testing.T) {
	p := openMaster(t, "ls1", 0)
	pr := dialPeer(t, p.Socket())
	waitLink(t, p, true)
	up1, gen1 := p.LinkState()
	pr.Close()
	waitDisconnected(t, p)
	pr = dialPeer(t, p.Socket())
	defer pr.Close()
	waitConnected(t, p)
	waitLink(t, p, true)
	up2, gen2 := p.LinkState()
	if !up1 || !up2 {
		t.Fatalf("both polls should read up: %v %v", up1, up2)
	}
	if gen1 == gen2 {
		t.Fatalf("a disconnect and reconnect between two polls left gen at %d", gen1)
	}
}

// TestLinkStateDownAfterRecoveredPanic: the control goroutine panicking with a
// peer attached drops the connection; the link must say so rather than stay
// up on a connection nobody serves.
func TestLinkStateDownAfterRecoveredPanic(t *testing.T) {
	var fired atomic.Bool
	sock := filepath.Join(t.TempDir(), "lsp.sock")
	p, err := Open(Config{Name: "lsp", Socket: sock, Mode: ModeEthernet, onParked: func() {
		if fired.CompareAndSwap(false, true) {
			panic("test: control goroutine panic with a peer attached")
		}
	}})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer p.Close()
	pr := dialPeer(t, sock)
	defer pr.Close()
	deadline := time.Now().Add(connectDeadline)
	for p.Panics() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if p.Panics() != 1 {
		t.Fatalf("panics=%d, want 1", p.Panics())
	}
	if up, gen := p.LinkState(); up || gen != 1 {
		t.Fatalf("after the recovered panic: up=%v gen=%d, want down at 1", up, gen)
	}
}

// TestLinkStateDownOnClose: Close with a peer attached takes the link down,
// and LinkState stays callable (and down) after Close.
func TestLinkStateDownOnClose(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "lsc.sock")
	p, err := Open(Config{Name: "lsc", Socket: sock, Mode: ModeEthernet})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pr := dialPeer(t, sock)
	defer pr.Close()
	waitLink(t, p, true)
	if err := p.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if up, gen := p.LinkState(); up || gen != 1 {
		t.Fatalf("after Close: up=%v gen=%d, want down at 1", up, gen)
	}
	if v := p.link.Load(); v&1 != 0 {
		t.Fatalf("Close left the published word up (%#x)", v)
	}
}

// TestLinkStateConcurrentWithChurnAndClose hammers LinkState from several
// goroutines while peers connect and disconnect and the port is finally
// closed (run under -race). Every read must be a consistent pair: the
// generation never goes backwards, and an up read never carries generation 0.
func TestLinkStateConcurrentWithChurnAndClose(t *testing.T) {
	for round := 0; round < 3; round++ {
		sock := filepath.Join(t.TempDir(), "lsh.sock")
		p, err := Open(Config{Name: "lsh", Socket: sock, Mode: ModeEthernet})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		stop := make(chan struct{})
		var wg sync.WaitGroup
		var bad atomic.Value
		for r := 0; r < 4; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var last uint64
				for {
					select {
					case <-stop:
						return
					default:
					}
					up, gen := p.LinkState()
					if gen < last {
						bad.Store("generation went backwards")
					}
					if up && gen == 0 {
						bad.Store("up at generation 0")
					}
					last = gen
				}
			}()
		}
		for i := 0; i < 10; i++ {
			pr := dialPeer(t, sock)
			waitConnected(t, p)
			pr.Close()
			waitDisconnected(t, p)
		}
		pr := dialPeer(t, sock)
		waitConnected(t, p)
		_ = p.Close()
		if up, _ := p.LinkState(); up {
			t.Fatal("up after Close")
		}
		close(stop)
		wg.Wait()
		pr.Close()
		if v := bad.Load(); v != nil {
			t.Fatal(v)
		}
		if _, gen := p.LinkState(); gen != 11 {
			t.Fatalf("gen=%d after 11 connections, want 11", gen)
		}
	}
}

// TestLinkStateDownWhileCloseWaits: LinkState reads down from the moment
// Close starts, not only once the control goroutine has noticed. Here that
// goroutine is held inside the connection, so Close gives up waiting for it
// after its five seconds; the link must read down throughout, and the word
// Close leaves behind must be down even though the goroutine never wrote it.
func TestLinkStateDownWhileCloseWaits(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	sock := filepath.Join(t.TempDir(), "lsw.sock")
	p, err := Open(Config{Name: "lsw", Socket: sock, Mode: ModeEthernet, onParked: func() {
		close(entered)
		<-release
	}})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	pr := dialPeer(t, sock)
	defer pr.Close()
	<-entered
	if up, _ := p.LinkState(); !up {
		t.Fatal("link not up with the connection published")
	}
	closed := make(chan struct{})
	go func() { _ = p.Close(); close(closed) }()
	deadline := time.Now().Add(time.Second)
	for {
		if up, _ := p.LinkState(); !up {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("link still up a second into Close")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-closed:
		t.Fatal("Close returned while the control goroutine was held (the test is not exercising the wait)")
	default:
	}
	<-closed
	if v := p.link.Load(); v&1 != 0 {
		t.Fatalf("Close left the published word up (%#x)", v)
	}
	close(release)
}
