package memif

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// logged collects what the package logs for the length of a test.
type logged struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logged) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// faults is how many lines report a peer's memory gone, for this interface.
func (l *logged) faults(name string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range strings.Split(l.b.String(), "\n") {
		if strings.Contains(line, "shared memory became inaccessible") && strings.Contains(line, "interface="+name+" ") {
			n++
		}
	}
	return n
}

func captureLog(t *testing.T) *logged {
	t.Helper()
	l := &logged{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(l, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return l
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(connectDeadline)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// waitGen waits for the link to be up in generation gen.
func waitGen(t *testing.T, p *Port, gen uint64) {
	t.Helper()
	eventually(t, "the link up in the next generation", func() bool {
		up, g := p.LinkState()
		return up && g == gen
	})
}

// roundTrip sends one frame through the master and back over the peer.
func roundTrip(t *testing.T, p *Port, pr *Peer) {
	t.Helper()
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	want := tagged(1)
	if err := pr.Inject(want); err != nil {
		t.Fatal(err)
	}
	f := dp.GetFrame()
	if n := p.Read(dp, f, 16); n != 1 {
		t.Fatalf("read %d frames, want 1", n)
	}
	p.Write(dp, f)
	if got := pr.RecvAll(1, connectDeadline); len(got) != 1 || !bytes.Equal(got[0], want) {
		t.Fatalf("got %d frames back, want the one sent", len(got))
	}
}

// TestFaultRetiresItsConnection: a fault drops the connection it happened on.
// The peer sees its control socket close, the link falls once, and the next
// peer is served.
func TestFaultRetiresItsConnection(t *testing.T) {
	log := captureLog(t)
	p := openMaster(t, "m0", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 1)
	c := p.conn.Load()
	p.connFaulted(c)
	if c.acquire(0) {
		t.Fatal("a batch entered a connection that faulted")
	}
	if _, _, err := pr.mc.recv(); err == nil {
		t.Fatal("the peer's control socket is still open")
	}
	waitDisconnected(t, p)
	if up, gen := p.LinkState(); up || gen != 1 {
		t.Fatalf("link up=%v gen=%d, want down in generation 1", up, gen)
	}
	pr2 := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 2)
	roundTrip(t, p, pr2)
	if n := p.PeerFaults(); n != 1 {
		t.Errorf("PeerFaults = %d, want 1", n)
	}
	if n := log.faults("m0"); n != 1 {
		t.Errorf("%d log lines, want 1", n)
	}
}

// TestLateFaultSparesTheNextPeer: a worker that finds the fault after its
// connection was replaced reports the old one. The next peer, whose control
// socket will usually have been given the same descriptor number, stays.
func TestLateFaultSparesTheNextPeer(t *testing.T) {
	log := captureLog(t)
	p := openMaster(t, "m0", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 1)
	old := p.conn.Load()
	if !old.acquire(3) { // the worker, about to be delayed
		t.Fatal("acquire")
	}
	pr.Close()
	waitDisconnected(t, p)
	pr2 := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 2)

	p.connFaulted(old)
	old.release(3)

	time.Sleep(50 * time.Millisecond) // long enough for a shutdown to be noticed
	if up, gen := p.LinkState(); !up || gen != 2 {
		t.Fatalf("the next peer's link: up=%v gen=%d, want up in generation 2", up, gen)
	}
	roundTrip(t, p, pr2)
	if n := p.PeerFaults(); n != 1 {
		t.Errorf("PeerFaults = %d, want 1", n)
	}
	eventually(t, "the late fault is logged", func() bool { return log.faults("m0") == 1 })
}

// TestFaultsWhileClosing: several workers find the fault at once, while the
// control goroutine is in its receive and Close runs. One count, one line, no
// deadlock.
func TestFaultsWhileClosing(t *testing.T) {
	log := captureLog(t)
	for round := 0; round < 100; round++ {
		p := openMaster(t, "m0", 0)
		connectPeer(t, p.Socket(), 0)
		waitGen(t, p, 1)
		c := p.conn.Load()
		var wg sync.WaitGroup
		start := make(chan struct{})
		for w := 1; w <= 4; w++ {
			if !c.acquire(w) {
				t.Fatal("acquire")
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.release(w)
				<-start
				p.connFaulted(c)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			p.Close()
		}()
		close(start)
		wg.Wait()
		if n := p.PeerFaults(); n != 1 {
			t.Fatalf("round %d: PeerFaults = %d, want 1", round, n)
		}
		if n := log.faults("m0"); n != round+1 {
			t.Fatalf("round %d: %d log lines in all, want %d", round, n, round+1)
		}
		if n := p.Panics(); n != 0 {
			t.Fatalf("round %d: %d panics", round, n)
		}
	}
}

// TestAcceptedWhileClosing: Close runs between the moment a peer is accepted
// and the moment its socket is registered. The peer is not served, Close does
// not wait for it, and every descriptor is closed.
func TestAcceptedWhileClosing(t *testing.T) {
	accepted, proceed := make(chan struct{}), make(chan struct{})
	p, err := Open(Config{Name: "m0", Socket: filepath.Join(sockDir(t), "m.sock"), Mode: ModeEthernet,
		onAccept: func() { close(accepted); <-proceed }})
	if err != nil {
		t.Fatal(err)
	}
	lfd := p.lfd
	refused := make(chan error, 1)
	go func() {
		pr, err := Connect(PeerConfig{Socket: p.Socket(), Mode: ModeEthernet})
		if err == nil {
			pr.Close()
		}
		refused <- err
	}()
	<-accepted
	closed := make(chan struct{})
	start := time.Now()
	go func() { defer close(closed); _ = p.Close() }()
	eventually(t, "Close has started", p.closed.Load)
	time.Sleep(20 * time.Millisecond) // and looked for a socket to shut down
	close(proceed)
	<-closed
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Close took %v: it waited for the peer", d)
	}
	select {
	case <-p.acceptDone:
	default:
		t.Error("the accept goroutine is still there")
	}
	if err := <-refused; err == nil {
		t.Error("the peer was served")
	}
	if _, err := unix.FcntlInt(uintptr(lfd), unix.F_GETFD, 0); err == nil {
		t.Error("Close gave up on the listener and left it open")
	}
	if up, gen := p.LinkState(); up || gen != 0 || p.Connected() {
		t.Errorf("link up=%v gen=%d connected=%v, want never up", up, gen, p.Connected())
	}
}

// TestFaultWhilePublishing: a worker that sees the connection the moment it is
// published faults in it. The link is up by the time the connection is given
// up, so it goes down once and does not come up after it.
func TestFaultWhilePublishing(t *testing.T) {
	var p *Port
	link := make(chan uint64, 1)
	ready := make(chan struct{})
	p, err := Open(Config{Name: "m0", Socket: filepath.Join(sockDir(t), "m.sock"), Mode: ModeEthernet,
		onPublish: func(c *conn) {
			<-ready
			if p.conn.Load() != c {
				t.Error("not visible to a worker yet: the test shows nothing")
			}
			go func() {
				p.connFaulted(c)
				link <- p.link.Load()
			}()
			time.Sleep(20 * time.Millisecond) // time for it, if nothing holds it back
		}})
	if err != nil {
		t.Fatal(err)
	}
	close(ready)
	defer p.Close()
	connectPeer(t, p.Socket(), 0)
	if v := <-link; v>>1 != 1 {
		t.Errorf("the connection was given up in generation %d, before its link came up", v>>1)
	}
	waitDisconnected(t, p)
	if up, gen := p.LinkState(); up || gen != 1 || p.PeerFaults() != 1 {
		t.Errorf("up=%v gen=%d faults=%d, want down, 1 and 1", up, gen, p.PeerFaults())
	}
}
