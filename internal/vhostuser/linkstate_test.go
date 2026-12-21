package vhostuser

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// waitLink polls LinkState until it reads up == want and returns the
// generation it read with it. The frontend's setters are sent without a
// reply, so the backend applies them some time after send returns.
func waitLink(t *testing.T, s *Server, want bool) uint64 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if up, gen := s.LinkState(); up == want {
			return gen
		}
		time.Sleep(time.Millisecond)
	}
	up, gen := s.LinkState()
	t.Fatalf("link never read up=%v (now up=%v gen=%d)", want, up, gen)
	return 0
}

func listenWith(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.Socket = filepath.Join(t.TempDir(), "vu.sock")
	s, err := Listen(cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// TestLinkStateFollowsQueuePairZero: down with no frontend, up at generation
// 1 when queue pair 0 is ready, down at the same generation when the guest
// stops one of its rings with GET_VRING_BASE (the device stays published:
// Connected still reads true), and up at generation 2 when the ring is set
// up and started again.
func TestLinkStateFollowsQueuePairZero(t *testing.T) {
	s := serve(t)
	if up, gen := s.LinkState(); up || gen != 0 {
		t.Fatalf("no frontend: up=%v gen=%d, want down at 0", up, gen)
	}
	f := connect(t, s)
	if gen := waitLink(t, s, true); gen != 1 {
		t.Fatalf("first ready: gen=%d, want 1", gen)
	}
	if _, err := f.call(reqGetVringBase, vringState(txVring(0), 0)); err != nil {
		t.Fatalf("GET_VRING_BASE: %v", err)
	}
	if gen := waitLink(t, s, false); gen != 1 {
		t.Fatalf("after GET_VRING_BASE: gen=%d, want 1", gen)
	}
	if !s.Connected() {
		t.Fatal("the device was retracted; this test wants the stopped-but-published case")
	}
	if err := f.setupVring(txVring(0)); err != nil {
		t.Fatalf("restart ring: %v", err)
	}
	if gen := waitLink(t, s, true); gen != 2 {
		t.Fatalf("ring restarted: gen=%d, want 2", gen)
	}
}

// TestLinkStateDownOnRingDisable: SET_VRING_ENABLE 0 on either ring of queue
// pair 0 takes the link down with the device still published, and enabling
// it again brings the link up in a new generation.
func TestLinkStateDownOnRingDisable(t *testing.T) {
	for _, ring := range []int{rxVring(0), txVring(0)} {
		s := serve(t)
		f := connect(t, s)
		waitLink(t, s, true)
		if err := f.send(reqSetVringEnable, vringState(ring, 0), nil); err != nil {
			t.Fatalf("disable ring %d: %v", ring, err)
		}
		if gen := waitLink(t, s, false); gen != 1 {
			t.Fatalf("ring %d disabled: gen=%d, want 1", ring, gen)
		}
		if !s.Connected() || s.Rejects() != 0 {
			t.Fatalf("ring %d: connected=%v rejects=%d", ring, s.Connected(), s.Rejects())
		}
		if err := f.send(reqSetVringEnable, vringState(ring, 1), nil); err != nil {
			t.Fatalf("enable ring %d: %v", ring, err)
		}
		if gen := waitLink(t, s, true); gen != 2 {
			t.Fatalf("ring %d enabled again: gen=%d, want 2", ring, gen)
		}
	}
}

// TestLinkStateDownOnDisconnectAndNewGeneration: the frontend leaving takes
// the link down; a new frontend brings it up in a new generation, so a
// poller that read up before the disconnect and up after the reconnect,
// and saw nothing in between, still sees the change.
func TestLinkStateDownOnDisconnectAndNewGeneration(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	waitLink(t, s, true)
	up1, gen1 := s.LinkState()
	f.Close()
	if gen := waitLink(t, s, false); gen != gen1 {
		t.Fatalf("disconnect: gen=%d, want %d", gen, gen1)
	}
	connect(t, s)
	waitLink(t, s, true)
	up2, gen2 := s.LinkState()
	if !up1 || !up2 || gen1 == gen2 {
		t.Fatalf("polls (up=%v gen=%d) and (up=%v gen=%d): a reconnect must change gen", up1, gen1, up2, gen2)
	}
}

// TestLinkStateDownWhenConnectionDropped: a live change the backend refuses
// drops the connection, and the link with it.
func TestLinkStateDownWhenConnectionDropped(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	waitLink(t, s, true)
	_ = f.send(reqSetMemTable, f.memTablePayload(0x100000), []int{dupFd(f.memfd)})
	if gen := waitLink(t, s, false); gen != 1 {
		t.Fatalf("dropped: gen=%d, want 1", gen)
	}
	if s.Rejects() == 0 {
		t.Fatal("the change was not refused; the test is not exercising a dropped connection")
	}
}

// TestLinkStateAcrossDeviceReset: a guest resetting its device stops every
// ring (down), renegotiates on the same connection, and comes back up on the
// fresh device in a new generation.
func TestLinkStateAcrossDeviceReset(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	d1 := waitReady(t, s)
	for v := 0; v < f.nv(); v++ {
		if _, err := f.call(reqGetVringBase, vringState(v, 0)); err != nil {
			t.Fatalf("GET_VRING_BASE %d: %v", v, err)
		}
	}
	if gen := waitLink(t, s, false); gen != 1 {
		t.Fatalf("rings stopped: gen=%d, want 1", gen)
	}
	f.features = backendFeatures &^ (1 << featVirtioNetCsum)
	if err := f.send(reqSetFeatures, u64le(f.features), nil); err != nil {
		t.Fatalf("SET_FEATURES: %v", err)
	}
	if err := f.sendMemTable(); err != nil {
		t.Fatalf("mem table: %v", err)
	}
	for v := 0; v < f.nv(); v++ {
		if err := f.setupVring(v); err != nil {
			t.Fatalf("vring %d: %v", v, err)
		}
	}
	waitNewDevice(t, s, d1)
	if gen := waitLink(t, s, true); gen != 2 {
		t.Fatalf("renegotiated: gen=%d, want 2", gen)
	}
}

// TestLinkStateDownAfterRecoveredPanic: the control goroutine panicking with
// the device live drops the frontend; the link must fall with it.
func TestLinkStateDownAfterRecoveredPanic(t *testing.T) {
	var fired atomic.Bool
	s := listenWith(t, Config{afterMessage: func(r request) {
		if r == reqGetQueueNum && fired.CompareAndSwap(false, true) {
			panic("test: control goroutine panic with the device live")
		}
	}})
	f := connect(t, s)
	waitLink(t, s, true)
	_, _ = f.call(reqGetQueueNum, nil)
	deadline := time.Now().Add(5 * time.Second)
	for s.Panics() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if s.Panics() != 1 {
		t.Fatalf("panics=%d, want 1", s.Panics())
	}
	if up, gen := s.LinkState(); up || gen != 1 {
		t.Fatalf("after the recovered panic: up=%v gen=%d, want down at 1", up, gen)
	}
}

// TestLinkStateDownOnClose: Close with a guest attached leaves the link down,
// and LinkState stays callable afterwards.
func TestLinkStateDownOnClose(t *testing.T) {
	s := serve(t)
	connect(t, s)
	waitLink(t, s, true)
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if up, gen := s.LinkState(); up || gen != 1 {
		t.Fatalf("after Close: up=%v gen=%d, want down at 1", up, gen)
	}
	if v := s.link.Load(); v&1 != 0 {
		t.Fatalf("Close left the published word up (%#x)", v)
	}
}

// TestLinkStateDownWhileCloseWaits: LinkState reads down from the moment
// Close starts, while Close is still waiting for the control goroutine (held
// here inside a message), not only once that goroutine has retired the
// device.
func TestLinkStateDownWhileCloseWaits(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	s := listenWith(t, Config{afterMessage: func(r request) {
		if r == reqGetQueueNum {
			once.Do(func() { close(entered); <-release })
		}
	}})
	f := connect(t, s)
	waitLink(t, s, true)
	_ = f.send(reqGetQueueNum, nil, nil)
	<-entered
	if up, _ := s.LinkState(); !up {
		t.Fatal("link not up with the device live")
	}
	closed := make(chan struct{})
	go func() { _ = s.Close(); close(closed) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if up, _ := s.LinkState(); !up {
			break
		}
		if time.Now().After(deadline) {
			close(release)
			t.Fatal("link still up while Close waits for the control goroutine")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-closed:
		t.Fatal("Close returned while the control goroutine was held (the test is not exercising the wait)")
	default:
	}
	close(release)
	<-closed
	if v := s.link.Load(); v&1 != 0 {
		t.Fatalf("the published word is up after Close (%#x)", v)
	}
}

// TestLinkStateMultiqueueIsQueuePairZero pins the multiqueue contract: the
// link is queue pair 0. Pair 0 stopped while pair 1 keeps running is down;
// pair 1 stopped while pair 0 runs is up.
func TestLinkStateMultiqueueIsQueuePairZero(t *testing.T) {
	t.Run("qp0 stopped, qp1 active", func(t *testing.T) {
		s := serve(t)
		f, err := Connect(s.Socket(), FrontendConfig{QueuePairs: 2})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		t.Cleanup(f.Close)
		waitQueuePairReady(t, s, 1)
		waitLink(t, s, true)
		if _, err := f.call(reqGetVringBase, vringState(rxVring(0), 0)); err != nil {
			t.Fatalf("GET_VRING_BASE: %v", err)
		}
		waitLink(t, s, false)
		if !s.QueuePairReady(1) {
			t.Fatal("queue pair 1 stopped too; the test wants it running")
		}
	})
	t.Run("qp1 stopped, qp0 active", func(t *testing.T) {
		s := serve(t)
		f, err := Connect(s.Socket(), FrontendConfig{QueuePairs: 2})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		t.Cleanup(f.Close)
		waitQueuePairReady(t, s, 1)
		waitLink(t, s, true)
		for _, v := range []int{rxVring(1), txVring(1)} {
			if _, err := f.call(reqGetVringBase, vringState(v, 0)); err != nil {
				t.Fatalf("GET_VRING_BASE %d: %v", v, err)
			}
		}
		// GET_VRING_BASE is answered inside the handler, before the link
		// is recomputed; one more round trip orders this read after it.
		if _, err := f.call(reqGetQueueNum, nil); err != nil {
			t.Fatalf("GET_QUEUE_NUM: %v", err)
		}
		if s.QueuePairReady(1) {
			t.Fatal("queue pair 1 still ready")
		}
		if up, gen := s.LinkState(); !up || gen != 1 {
			t.Fatalf("qp1 stopped: up=%v gen=%d, want up at 1", up, gen)
		}
	})
}

// TestLinkStateConcurrentWithChurnAndClose hammers LinkState and
// QueuePairReady from several goroutines while guests connect, stop rings,
// disconnect, and the server is finally closed (run under -race). Every read
// is a consistent pair: the generation never goes backwards, and an up read
// never carries generation 0.
func TestLinkStateConcurrentWithChurnAndClose(t *testing.T) {
	for round := 0; round < 3; round++ {
		sock := filepath.Join(t.TempDir(), "vh.sock")
		s, err := Listen(Config{Socket: sock})
		if err != nil {
			t.Fatalf("listen: %v", err)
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
					up, gen := s.LinkState()
					_ = s.QueuePairReady(0)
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
		for i := 0; i < 8; i++ {
			f, err := Connect(sock, FrontendConfig{})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			waitLink(t, s, true)
			if i%2 == 1 {
				_, _ = f.call(reqGetVringBase, vringState(txVring(0), 0))
				waitLink(t, s, false)
				_ = f.setupVring(txVring(0))
				waitLink(t, s, true)
			}
			f.Close()
			waitLink(t, s, false)
		}
		f, err := Connect(sock, FrontendConfig{})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		waitLink(t, s, true)
		_ = s.Close()
		if up, _ := s.LinkState(); up {
			t.Fatal("up after Close")
		}
		close(stop)
		wg.Wait()
		f.Close()
		if v := bad.Load(); v != nil {
			t.Fatal(v)
		}
		// 8 connections, 4 ring restarts, 1 final connection.
		if _, gen := s.LinkState(); gen != 13 {
			t.Fatalf("gen=%d, want 13", gen)
		}
	}
}
