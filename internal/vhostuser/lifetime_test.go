package vhostuser

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/robustness"
)

// Tests of what is left when a device is retired: nothing, as soon as no
// worker is inside it, whether or not another frontend ever comes.

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// lines is how many lines of the log have all of want.
func (l *logged) lines(want ...string) (n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
next:
	for _, line := range strings.Split(l.b.String(), "\n") {
		for _, w := range want {
			if line == "" || !strings.Contains(line, w) {
				continue next
			}
		}
		n++
	}
	return n
}

// holding waits until this process has maps mappings of peers' memory, both
// sides' counted, and reports how many descriptors it has open then.
func holding(t *testing.T, what string, maps int) (fds int) {
	t.Helper()
	eventually(t, what, func() bool {
		n := 0
		fds, n = openThings(t, "memfd:")
		return n == maps
	})
	return fds
}

// leftAs waits until fds descriptors are open and maps mappings are there.
func leftAs(t *testing.T, what string, fds, maps int) {
	t.Helper()
	var f, m int
	deadline := time.Now().Add(10 * time.Second)
	for f, m = openThings(t, "memfd:"); f != fds || m != maps; f, m = openThings(t, "memfd:") {
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d descriptors and %d mappings, want %d and %d", what, f, m, fds, maps)
		}
		time.Sleep(time.Millisecond)
	}
}

// listening checks that the interface still takes frontends.
func listening(t *testing.T, s *Server, gen uint64) {
	t.Helper()
	f := connect(t, s)
	waitGen(t, s, gen)
	forwards(t, s.Device(), f)
	f.Close()
	waitGone(t, s)
}

// TestNothingLeftWithoutASuccessor: a frontend leaves and no other comes. Its
// memory and descriptors are released all the same, however it left.
func TestNothingLeftWithoutASuccessor(t *testing.T) {
	for name, leave := range map[string]func(f *Frontend){
		"disconnect": func(f *Frontend) { f.Close() },
		"a message that breaks the protocol": func(f *Frontend) {
			_ = f.send(reqSetVringNum, vringState(0, 3), nil) // not a power of two
			_, _, _, _ = f.mc.recv()                          // the server closes
			f.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := serveNamed(t, "vm0")
			fds, maps := openThings(t, "memfd:")
			f := connect(t, s)
			waitGen(t, s, 1)
			leave(f)
			leftAs(t, name, fds, maps)
			listening(t, s, 2)
		})
	}
	t.Run("in the handshake", func(t *testing.T) {
		mapped := make(chan struct{})
		var once sync.Once
		s := listenWith(t, Config{Name: "vm0", beforePublish: func(r request) {
			if r == reqSetMemTable {
				once.Do(func() { close(mapped) })
			}
		}})
		fds, maps := openThings(t, "memfd:")
		sock, err := dialStream(s.Socket())
		if err != nil {
			t.Fatal(err)
		}
		f := &Frontend{mc: &msgConn{fd: sock}, num: 256, hdrLen: hdrLenFor(backendFeatures), features: backendFeatures, pairs: 1}
		if err := f.alloc(FrontendConfig{BufSize: 2048, RxBufSize: 2048}); err != nil {
			t.Fatal(err)
		}
		_ = f.send(reqSetFeatures, u64le(f.features), nil)
		_ = f.sendMemTable()
		<-mapped
		f.Close()
		leftAs(t, "in the handshake", fds, maps)
		listening(t, s, 1)
	})
}

// TestHeldAcrossAReconnect: a worker is still inside a device whose frontend
// left. The next one connects and passes traffic meanwhile. The old memory
// stays mapped until the worker leaves, and no longer.
func TestHeldAcrossAReconnect(t *testing.T) {
	s := serveNamed(t, "vm0")
	fds, maps := openThings(t, "memfd:")
	f := connect(t, s)
	waitGen(t, s, 1)
	d := s.Device()
	if !d.acquire(3) {
		t.Fatal("acquire")
	}
	f.Close()
	waitGone(t, s)
	if d.acquire(4) {
		t.Error("a worker entered a device that was retired")
	}
	f2 := connect(t, s)
	waitGen(t, s, 2)
	forwards(t, s.Device(), f2)
	holding(t, "both devices mapped", maps+3) // the old one here, the new one at both ends
	_ = d.vrings[txVring(0)].availIdx()       // the worker, still reading
	d.release(3)
	holding(t, "the old device is released while the new one lives", maps+2)
	forwards(t, s.Device(), f2)
	f2.Close()
	leftAs(t, "both gone", fds, maps)
}

// TestHeldAcrossAReset: the same with a guest that resets its device on the
// same connection. The connection belongs to the new device all along.
func TestHeldAcrossAReset(t *testing.T) {
	s := serveNamed(t, "vm0")
	fds, maps := openThings(t, "memfd:")
	f := connect(t, s)
	waitGen(t, s, 1)
	old := s.Device()
	before := holding(t, "one device", maps+2)
	if !old.acquire(3) {
		t.Fatal("acquire")
	}
	nd := resetDevice(t, s, f, old, f.sendMemTable)
	waitGen(t, s, 2)
	if old.acquire(4) {
		t.Error("a worker entered a device that was replaced")
	}
	forwards(t, nd, f)
	holding(t, "both devices mapped", maps+3)
	_ = old.vrings[txVring(0)].availIdx() // the worker, still reading
	old.release(3)
	leftAs(t, "the old device is released while the new one lives", before, maps+2)
	forwards(t, nd, f)
	if up, gen := s.LinkState(); !up || gen != 2 {
		t.Errorf("link up=%v gen=%d, want up in generation 2", up, gen)
	}
	f.Close()
	leftAs(t, "both gone", fds, maps)
}

// TestFaultLoggedWhileHeld: one worker found the fault and another is still
// inside. The log does not wait for that one.
func TestFaultLoggedWhileHeld(t *testing.T) {
	log := captureLog(t)
	s := serveNamed(t, "vm0")
	connect(t, s)
	waitGen(t, s, 1)
	d := s.Device()
	if !d.acquire(3) {
		t.Fatal("acquire")
	}
	defer d.release(3)
	s.deviceFaulted(d)
	gone(t, s, log, 1)
}

// TestHeldPastTheWarning: a worker stays inside for longer than a batch can
// take. That is said once, nothing is unmapped under it, and the device is
// released when it leaves, also when the server was closed in between.
func TestHeldPastTheWarning(t *testing.T) {
	for _, closing := range []bool{false, true} {
		t.Run(fmt.Sprint("closing=", closing), func(t *testing.T) {
			log := captureLog(t)
			fds, maps := openThings(t, "memfd:")
			s := serveNamed(t, "vm0")
			lis, _ := openThings(t, "memfd:")
			f := connect(t, s)
			waitGen(t, s, 1)
			d := s.Device()
			if !d.acquire(3) {
				t.Fatal("acquire")
			}
			if closing {
				start := time.Now()
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if e := time.Since(start); e > 4*time.Second {
					t.Errorf("Close took %v", e)
				}
				lis = fds
			}
			f.Close()
			stuck := func() int { return log.lines("still inside a retired device", "interface=vm0 ") }
			eventually(t, "the warning", func() bool { return stuck() == 1 })
			time.Sleep(600 * time.Millisecond) // some more looks
			if n := stuck(); n != 1 {
				t.Errorf("%d warnings, want 1", n)
			}
			_ = d.vrings[txVring(0)].availIdx() // the worker, still reading
			d.release(3)
			leftAs(t, "the worker left", lis, maps)
		})
	}
}

// TestCloseDrains: Close runs with a worker still in its batch, and returns
// when that is over, with everything released.
func TestCloseDrains(t *testing.T) {
	log := captureLog(t)
	fds, maps := openThings(t, "memfd:")
	s := serveNamed(t, "vm0")
	f := connect(t, s)
	waitGen(t, s, 1)
	d := s.Device()
	if !d.acquire(3) {
		t.Fatal("acquire")
	}
	time.AfterFunc(100*time.Millisecond, func() { d.release(3) })
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if d.refsHeld() != 0 {
		t.Fatal("Close did not wait for the batch")
	}
	if _, n := openThings(t, "memfd:"); n != maps+1 { // the frontend's own
		t.Errorf("%d mappings after Close, want %d", n, maps+1)
	}
	f.Close()
	leftAs(t, "closed", fds, maps)
	if n := log.lines("vhost-user"); n != 0 {
		t.Errorf("Close logged %d lines, want none", n)
	}
}

// TestPanicsLeaveNothing: the control goroutine panics with a device live,
// three times, and three times more with the device that followed a guest
// reset. Each time what the connection has by then is cleaned up as after any
// other end, and the interface goes on.
func TestPanicsLeaveNothing(t *testing.T) {
	for _, reset := range []bool{false, true} {
		t.Run(fmt.Sprint("reset=", reset), func(t *testing.T) {
			s := listenWith(t, Config{Name: "vm0", afterPublish: func(r request) {
				if r == reqGetQueueNum { // sent below, with the device live
					panic("test: with a device live")
				}
			}})
			fds, maps := openThings(t, "memfd:")
			gen := uint64(0)
			for i := 1; i <= 3; i++ {
				f := connect(t, s)
				gen++
				waitGen(t, s, gen)
				if reset {
					resetDevice(t, s, f, s.Device(), f.sendMemTable)
					gen++
					waitGen(t, s, gen)
				}
				_, _ = f.call(reqGetQueueNum, nil)
				eventually(t, "the panic", func() bool { return s.Panics() == uint64(i) })
				if up, g := s.LinkState(); up || s.Connected() || g != gen {
					t.Errorf("panic %d counted: up=%v gen=%d connected=%v", i, up, g, s.Connected())
				}
				f.Close()
			}
			leftAs(t, "three panics", fds, maps)
			listening(t, s, gen+1)
		})
	}
}

// otherSocket puts a socket that is not the driver's at descriptor number num,
// and returns a check that nobody shut it down. It returns nil when the number
// cannot be had: a blocked accept reserves the number of the next peer.
func otherSocket(t *testing.T, num int) (alive func() bool) {
	t.Helper()
	sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	keep := sp[1]
	switch num {
	case sp[0]:
	case sp[1]:
		keep = sp[0]
	default:
		err := unix.Dup3(sp[0], num, unix.O_CLOEXEC)
		unix.Close(sp[0])
		if err != nil {
			unix.Close(sp[1])
			return nil
		}
	}
	t.Cleanup(func() { unix.Close(num); unix.Close(keep) })
	return func() bool {
		_, err := unix.SendmsgN(num, []byte{1}, nil, nil, unix.MSG_NOSIGNAL)
		return err == nil
	}
}

// TestReusedDescriptorNumber: the frontend left, and the number its socket had
// is another socket of this process. Neither a late fault in the old device
// nor Close shuts that one down.
func TestReusedDescriptorNumber(t *testing.T) {
	eventually(t, "the number could be reused", func() bool { return reusedNumber(t) })
}

func reusedNumber(t *testing.T) (tried bool) {
	s := serveNamed(t, "vm0")
	defer s.Close()
	f := connect(t, s)
	waitGen(t, s, 1)
	d := s.Device()
	num := d.mc.fd
	if !d.acquire(3) {
		t.Fatal("acquire")
	}
	f.Close()
	eventually(t, "the socket is closed", func() bool {
		_, err := unix.FcntlInt(uintptr(num), unix.F_GETFD, 0)
		return err != nil
	})
	alive := otherSocket(t, num)
	if alive == nil {
		d.release(3)
		return false
	}
	s.deviceFaulted(d)
	if !alive() {
		t.Error("a late fault shut down a socket that is not the frontend's")
	}
	d.release(3)
	s.Close()
	if !alive() {
		t.Error("Close shut down a socket that is not the frontend's")
	}
	return true
}

// TestFaultWhilePublishing: a worker that sees the device the moment it is
// published faults in it. The link is up by the time the device is given up,
// so it goes down once and does not come up after it.
func TestFaultWhilePublishing(t *testing.T) {
	var s *Server
	var once sync.Once
	link, ready := make(chan uint64, 1), make(chan struct{})
	s = listenWith(t, Config{Name: "vm0", whilePublishing: func(d *device) {
		once.Do(func() {
			<-ready
			if s.Device() != d {
				t.Error("not visible to a worker yet: the test shows nothing")
			}
			go func() {
				s.deviceFaulted(d)
				link <- s.link.Load()
			}()
			time.Sleep(20 * time.Millisecond) // time for it, if nothing holds it back
		})
	}})
	close(ready)
	f, err := Connect(s.Socket(), FrontendConfig{})
	if err == nil { // the server can drop it before its last message
		defer f.Close()
	}
	if v := <-link; v>>1 != 1 {
		t.Errorf("the device was given up in generation %d, before its link came up", v>>1)
	}
	waitGone(t, s)
	eventually(t, "the link is down", func() bool { up, _ := s.LinkState(); return !up })
	if _, gen := s.LinkState(); gen != 1 || s.PeerFaults() != 1 {
		t.Errorf("gen=%d faults=%d, want 1 and 1", gen, s.PeerFaults())
	}
}

// TestOutOfDescriptors: the process has no descriptor for the next frontend
// for a while. The interface takes frontends again afterwards.
func TestOutOfDescriptors(t *testing.T) {
	log := captureLog(t)
	s := serveNamed(t, "vm0")
	f := connect(t, s)
	waitGen(t, s, 1)
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	restore := func() { once.Do(func() { _ = unix.Setrlimit(unix.RLIMIT_NOFILE, &lim) }) }
	defer restore()
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 0, Max: lim.Max}); err != nil {
		t.Skip("cannot lower the descriptor limit: ", err)
	}
	f.Close()
	eventually(t, "the failure is logged", func() bool {
		return log.lines("vhost-user: cannot accept a peer", "interface=vm0 ", "socket="+s.Socket()) == 1
	})
	time.Sleep(200 * time.Millisecond) // a few more attempts
	restore()
	listening(t, s, 2)
	if n := log.lines("cannot accept a peer"); n != 1 {
		t.Errorf("%d lines for one outage, want 1", n)
	}
	if n := log.lines("vhost-user: accepting peers again", "interface=vm0 "); n != 1 {
		t.Errorf("%d lines for the recovery, want 1", n)
	}
}

// TestFaultLogLimit: a frontend that keeps coming back without its memory is
// logged once a minute, and counted every time.
func TestFaultLogLimit(t *testing.T) {
	log := captureLog(t)
	s := serveNamed(t, "vm0")
	now := time.Unix(1000, 0)
	s.faultLog.Now = func() time.Time { return now }
	lose := func(n int) {
		var wg sync.WaitGroup
		for range n {
			wg.Go(func() {
				d := newDevice(nil)
				s.deviceFaulted(d)
				s.logFault(d)
				s.logFault(d)
			})
		}
		wg.Wait()
	}
	lose(1000)
	if n := log.faults("vm0"); n != 1 || log.lines("suppressed=0 ") != 1 {
		t.Fatalf("%d lines for 1000 faults, want 1", n)
	}
	now = now.Add(time.Minute)
	lose(1)
	if n := log.faults("vm0"); n != 2 || log.lines("suppressed=999 total=1001") != 1 {
		t.Fatalf("a minute later: %d lines in all, want 2, the second with suppressed=999 and total=1001", n)
	}
	if n := s.PeerFaults(); n != 1001 {
		t.Errorf("PeerFaults = %d, want 1001", n)
	}
}

// TestHugepageRestart: there are hugepages for one instance of the guest. It
// restarts, and has to get them back from the router.
func TestHugepageRestart(t *testing.T) {
	const size = 4 << 20
	open, release, err := robustness.HugePool(size)
	if err != nil {
		t.Skip("no hugepage pool: ", err)
	}
	defer release()
	s := serveNamed(t, "vm0")
	cfg := FrontendConfig{RingSize: 512, backing: open}
	for i := 1; i <= 5; i++ {
		var f *Frontend
		eventually(t, "the restarted guest gets its memory", func() bool {
			var err error
			f, err = Connect(s.Socket(), cfg)
			return err == nil
		})
		waitGen(t, s, uint64(i))
		forwards(t, s.Device(), f)
		if len(f.region) != size {
			t.Fatalf("the guest uses %d bytes, so two fit in the pool", len(f.region))
		}
		f.Close()
	}
}

// TestTxFaultAfterSuperFrame: a super-frame was sent and counted, then the
// memory goes away among the ordinary frames, which here take several guest
// buffers each, so that one of them is published before the fault. The
// super-frame is not counted again for it.
func TestTxFaultAfterSuperFrame(t *testing.T) {
	log := captureLog(t)
	s := serveNamed(t, "vm0")
	f := connectUnsealed(t, s, FrontendConfig{RxBufSize: 1024})
	waitGen(t, s, 1)
	dp := debugDP(1)
	ids := []dataplane.BufferID{superBuf(t, dp, 9000)}
	for i := 0; i < 4; i++ {
		ids = append(ids, plainBuf(t, dp, bigFrame(1500, i)))
	}
	bytes := dp.Pool.Total(ids[0])
	// Whole: the super-frame's buffers, two for the first ordinary frame and
	// one of the second's two.
	whole := (bytes+f.hdrLen+1023)/1024 + 3
	if err := f.Truncate(splitBuffer(f, rxVring(0), whole, 0)); err != nil {
		t.Fatal(err)
	}
	p := s.QueuePort(0)
	p.writeIDs(dp, ids)
	full(t, dp)
	if g := p.GSOStats(); g.PassObjects != 1 || g.PassBytes != uint64(bytes) {
		t.Errorf("%d super-frames of %d bytes counted, want 1 of %d", g.PassObjects, g.PassBytes, bytes)
	}
	if n := p.TxDrops(); n != 3 {
		t.Errorf("TxDrops = %d, want the 3 frames the guest was not given", n)
	}
	gone(t, s, log, 1)
}
