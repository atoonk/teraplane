package vhostuser

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

// faults is how many lines report guest memory gone, for this interface.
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

func serveNamed(t *testing.T, name string) *Server {
	t.Helper()
	s, err := Listen(Config{Name: name, Socket: filepath.Join(t.TempDir(), "vu.sock")})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// waitGen waits for the link to be up in generation gen.
func waitGen(t *testing.T, s *Server, gen uint64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		up, g := s.LinkState()
		if up && g == gen {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("link up=%v gen=%d, want up in generation %d", up, g, gen)
		}
		time.Sleep(time.Millisecond)
	}
}

// resetDevice makes the frontend reset its device and negotiate again on the
// same connection, and returns the device that succeeds old. table sends the
// memory table, f.sendMemTable for the frontend's own memory.
func resetDevice(t *testing.T, s *Server, f *Frontend, old *device, table func() error) *device {
	t.Helper()
	for v := 0; v < f.nv(); v++ {
		if _, err := f.call(reqGetVringBase, vringState(v, 0)); err != nil {
			t.Fatalf("GET_VRING_BASE %d: %v", v, err)
		}
	}
	f.features ^= 1 << featVirtioNetCsum
	if err := f.send(reqSetFeatures, u64le(f.features), nil); err != nil {
		t.Fatalf("SET_FEATURES: %v", err)
	}
	if err := table(); err != nil {
		t.Fatalf("mem table: %v", err)
	}
	for v := 0; v < f.nv(); v++ {
		f.cur[v] = vcur{}
		l := f.lay[v]
		clear(f.region[l.availOff : l.availOff+4+int(f.num)*2+2])
		clear(f.region[l.usedOff : l.usedOff+4+int(f.num)*8+2])
		if err := f.setupVring(v); err != nil {
			t.Fatalf("vring %d: %v", v, err)
		}
	}
	for qp := 0; qp < f.pairs; qp++ {
		f.prepostRX(rxVring(qp))
	}
	return waitNewDevice(t, s, old)
}

// forwards sends one frame from the guest through the server.
func forwards(t *testing.T, d *device, f *Frontend) {
	t.Helper()
	w := ethFrame(0x55, 128)
	if err := f.Inject(w); err != nil {
		t.Fatal(err)
	}
	got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1)
	if len(got) != 1 || !bytes.Equal(got[0], w) {
		t.Fatalf("got %d frames, want the one sent", len(got))
	}
}

// TestFaultRetiresItsDevice: a fault drops the connection it happened on. The
// frontend sees its socket close, the link falls once, and the next frontend
// is served.
func TestFaultRetiresItsDevice(t *testing.T) {
	log := captureLog(t)
	s := serveNamed(t, "vm0")
	f := connect(t, s)
	waitGen(t, s, 1)
	d := s.Device()
	s.deviceFaulted(d)
	if d.acquire(0) {
		t.Fatal("a batch entered a device that faulted")
	}
	if _, _, _, err := f.mc.recv(); err == nil {
		t.Fatal("the frontend's socket is still open")
	}
	waitGone(t, s)
	if up, gen := s.LinkState(); up || gen != 1 {
		t.Fatalf("link up=%v gen=%d, want down in generation 1", up, gen)
	}
	f2 := connect(t, s)
	waitGen(t, s, 2)
	forwards(t, s.Device(), f2)
	if n := s.PeerFaults(); n != 1 {
		t.Errorf("PeerFaults = %d, want 1", n)
	}
	if n := log.faults("vm0"); n != 1 {
		t.Errorf("%d log lines, want 1", n)
	}
}

// TestLateFaultSparesTheNextFrontend: a worker that finds the fault after its
// device was replaced reports the old one. The next frontend, whose socket
// will usually have been given the same descriptor number, stays.
func TestLateFaultSparesTheNextFrontend(t *testing.T) {
	log := captureLog(t)
	s := serveNamed(t, "vm0")
	f := connect(t, s)
	waitGen(t, s, 1)
	old := s.Device()
	if !old.acquire(3) { // the worker, about to be delayed
		t.Fatal("acquire")
	}
	f.Close()
	waitGone(t, s)
	f2 := connect(t, s)
	waitGen(t, s, 2)

	s.deviceFaulted(old)
	old.release(3)

	time.Sleep(50 * time.Millisecond) // long enough for a shutdown to be noticed
	if up, gen := s.LinkState(); !up || gen != 2 {
		t.Fatalf("the next frontend's link: up=%v gen=%d, want up in generation 2", up, gen)
	}
	forwards(t, s.Device(), f2)
	if n := s.PeerFaults(); n != 1 {
		t.Errorf("PeerFaults = %d, want 1", n)
	}
	deadline := time.Now().Add(5 * time.Second)
	for log.faults("vm0") != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("%d log lines, want 1", log.faults("vm0"))
		}
		time.Sleep(time.Millisecond)
	}
}

// TestLateFaultSparesTheSuccessor: a guest reset replaces the device and
// keeps the socket, so the socket alone does not say whose fault it is. A
// fault in the old device leaves its successor connected.
func TestLateFaultSparesTheSuccessor(t *testing.T) {
	s := serveNamed(t, "vm0")
	f := connect(t, s)
	waitGen(t, s, 1)
	old := s.Device()
	if !old.acquire(3) {
		t.Fatal("acquire")
	}
	nd := resetDevice(t, s, f, old, f.sendMemTable)
	waitGen(t, s, 2)

	s.deviceFaulted(old)
	old.release(3)

	time.Sleep(50 * time.Millisecond)
	if up, gen := s.LinkState(); !up || gen != 2 {
		t.Fatalf("the successor's link: up=%v gen=%d, want up in generation 2", up, gen)
	}
	forwards(t, nd, f)
	if n := s.PeerFaults(); n != 1 {
		t.Errorf("PeerFaults = %d, want 1", n)
	}
}

// TestFaultedDeviceStaysDown: messages that were queued on the socket when the
// device faulted neither publish it again, nor bring its link up, nor give it
// a successor.
func TestFaultedDeviceStaysDown(t *testing.T) {
	t.Run("rings running", func(t *testing.T) { faultedStaysDown(t, false) })
	// The guest stopped its rings before the fault: nothing in the reset
	// that follows needs an answer, which the closed connection would refuse.
	t.Run("rings stopped", func(t *testing.T) { faultedStaysDown(t, true) })
}

func faultedStaysDown(t *testing.T, stopped bool) {
	hold, held := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s := listenWith(t, Config{Name: "vm0", afterPublish: func(r request) {
		if r == reqNetSetMTU { // sent below, with the device live
			once.Do(func() { close(held); <-hold })
		}
	}})
	f := connect(t, s)
	waitGen(t, s, 1)
	d := s.Device()
	stop := func() {
		for _, v := range []int{0, 1} {
			_ = f.send(reqGetVringBase, vringState(v, 0), nil)
		}
	}
	if stopped {
		stop()
	}
	if err := f.send(reqNetSetMTU, u64le(1500), nil); err != nil {
		t.Fatal(err)
	}
	<-held
	// Queued behind the message the control goroutine is held in: a stop and
	// start of the rings, and a whole reset.
	if !stopped {
		stop()
		for _, v := range []int{0, 1} {
			_ = f.setupVring(v)
		}
		stop()
	}
	_ = f.send(reqSetFeatures, u64le(f.features^1<<featVirtioNetCsum), nil)
	_ = f.sendMemTable()
	for _, v := range []int{0, 1} {
		_ = f.setupVring(v)
	}
	s.deviceFaulted(d)
	close(hold)
	waitGone(t, s)
	time.Sleep(50 * time.Millisecond)
	if up, gen := s.LinkState(); up || gen != 1 || s.Connected() {
		t.Fatalf("link up=%v gen=%d connected=%v, want down, never up again after generation 1", up, gen, s.Connected())
	}
	f2 := connect(t, s)
	waitGen(t, s, 2)
	forwards(t, s.Device(), f2)
}

// TestFaultsWhileClosing: several workers find the fault at once, while the
// control goroutine is in its receive and Close runs. One count, one line, no
// deadlock.
func TestFaultsWhileClosing(t *testing.T) {
	log := captureLog(t)
	for round := 0; round < 100; round++ {
		s := serveNamed(t, "vm0")
		connect(t, s)
		waitGen(t, s, 1)
		d := s.Device()
		var wg sync.WaitGroup
		start := make(chan struct{})
		for w := 1; w <= 4; w++ {
			if !d.acquire(w) {
				t.Fatal("acquire")
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer d.release(w)
				<-start
				s.deviceFaulted(d)
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			s.Close()
		}()
		close(start)
		wg.Wait()
		if n := s.PeerFaults(); n != 1 {
			t.Fatalf("round %d: PeerFaults = %d, want 1", round, n)
		}
		if n := log.faults("vm0"); n != round+1 {
			t.Fatalf("round %d: %d log lines in all, want %d", round, n, round+1)
		}
		if n := s.Panics(); n != 0 {
			t.Fatalf("round %d: %d panics", round, n)
		}
	}
}

// TestFaultBeforePublishing: the guest stops its rings and starts them again,
// and a worker faults after the message that makes the device ready is handled
// and before the link is brought up for it. The link stays down, in the
// generation it had.
func TestFaultBeforePublishing(t *testing.T) {
	var restarting atomic.Bool
	enables := 0
	handled, proceed := make(chan struct{}), make(chan struct{})
	s := listenWith(t, Config{Name: "vm0", beforePublish: func(r request) {
		if r == reqSetVringEnable && restarting.Load() {
			if enables++; enables == 2 { // both rings: the device is ready again
				close(handled)
				<-proceed
			}
		}
	}})
	f := connect(t, s)
	waitGen(t, s, 1)
	d := s.Device()
	restarting.Store(true)
	for _, v := range []int{0, 1} {
		if _, err := f.call(reqGetVringBase, vringState(v, 0)); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []int{0, 1} {
		if err := f.setupVring(v); err != nil {
			t.Fatal(err)
		}
	}
	<-handled
	if up, _ := s.LinkState(); up || !d.ready() {
		t.Fatalf("up=%v ready=%v: not the state the test is for", up, d.ready())
	}
	s.deviceFaulted(d)
	close(proceed)
	waitGone(t, s)
	time.Sleep(50 * time.Millisecond)
	if up, gen := s.LinkState(); up || gen != 1 || s.PeerFaults() != 1 {
		t.Fatalf("up=%v gen=%d faults=%d, want down in generation 1 and 1", up, gen, s.PeerFaults())
	}
	f2 := connect(t, s)
	waitGen(t, s, 2)
	forwards(t, s.Device(), f2)
}
