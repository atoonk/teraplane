package memif

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/robustness"
)

// Tests of what is left when a connection ends: nothing, as soon as no worker
// is inside it, whether or not another peer ever comes.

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
	deadline := time.Now().Add(connectDeadline)
	for f, m = openThings(t, "memfd:"); f != fds || m != maps; f, m = openThings(t, "memfd:") {
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d descriptors and %d mappings, want %d and %d", what, f, m, fds, maps)
		}
		time.Sleep(time.Millisecond)
	}
}

// listening checks that the interface still takes peers.
func listening(t *testing.T, p *Port, gen uint64) {
	t.Helper()
	pr := connectPeer(t, p.Socket(), p.cfg.ID)
	waitGen(t, p, gen)
	roundTrip(t, p, pr)
	pr.Close()
	waitDisconnected(t, p)
}

// TestNothingLeftWithoutASuccessor: a peer leaves and no other comes. Its
// memory and descriptors are released all the same, however it left.
func TestNothingLeftWithoutASuccessor(t *testing.T) {
	for name, leave := range map[string]func(pr *Peer){
		"disconnect": func(pr *Peer) { pr.Close() },
		"a message that breaks the protocol": func(pr *Peer) {
			_ = pr.mc.send([]byte{1}, -1)
			_, _, _ = pr.mc.recv() // the master closes
			pr.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := openMaster(t, "m0", 0)
			fds, maps := openThings(t, "memfd:")
			pr := connectPeer(t, p.Socket(), 0)
			waitGen(t, p, 1)
			leave(pr)
			leftAs(t, name, fds, maps)
			listening(t, p, 2)
		})
	}
	t.Run("in the handshake", func(t *testing.T) {
		p := openInitMaster(t, "", 0)
		fds, maps := openThings(t, "memfd:")
		s := dialRaw(t, p.Socket())
		for _, r := range s.do("", "init", "add-region", "add-ring-s2m", "add-ring-m2s") {
			if r.err != nil || r.typ != MsgAck {
				t.Fatalf("%v", r)
			}
		}
		s.close()
		leftAs(t, "in the handshake", fds, maps)
		listening(t, p, 1)
	})
}

// TestHeldAcrossAReconnect: a worker is still inside a connection whose peer
// left. The next peer connects and passes traffic meanwhile. The old memory
// stays mapped until the worker leaves, and no longer.
func TestHeldAcrossAReconnect(t *testing.T) {
	p := openMaster(t, "m0", 0)
	fds, maps := openThings(t, "memfd:")
	pr := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 1)
	c := p.conn.Load()
	if !c.acquire(3) {
		t.Fatal("acquire")
	}
	pr.Close()
	waitDisconnected(t, p)
	if c.acquire(4) {
		t.Error("a worker entered a connection that ended")
	}
	pr2 := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 2)
	roundTrip(t, p, pr2)
	holding(t, "both connections mapped", maps+3) // the old one here, the new one at both ends
	if got := c.rxRings[0].cookie(); got != Cookie {
		t.Errorf("cookie %#x in the memory a worker holds", got)
	}
	c.release(3)
	holding(t, "the old connection is released while the new one lives", maps+2)
	roundTrip(t, p, pr2)
	pr2.Close()
	leftAs(t, "both gone", fds, maps)
}

// TestFaultLoggedWhileHeld: one worker found the fault and another is still
// inside. The log does not wait for that one.
func TestFaultLoggedWhileHeld(t *testing.T) {
	log := captureLog(t)
	p := openMaster(t, "m0", 0)
	connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 1)
	c := p.conn.Load()
	if !c.acquire(3) {
		t.Fatal("acquire")
	}
	defer c.release(3)
	p.connFaulted(c)
	gone(t, p, log, 1)
}

// TestHeldPastTheWarning: a worker stays inside for longer than a batch can
// take. That is said once, nothing is unmapped under it, and the connection is
// released when it leaves, also when the port was closed in between.
func TestHeldPastTheWarning(t *testing.T) {
	for _, closing := range []bool{false, true} {
		t.Run(fmt.Sprint("closing=", closing), func(t *testing.T) {
			log := captureLog(t)
			fds, maps := openThings(t, "memfd:")
			p := openMaster(t, "m0", 0)
			lis, _ := openThings(t, "memfd:")
			pr := connectPeer(t, p.Socket(), 0)
			waitGen(t, p, 1)
			c := p.conn.Load()
			if !c.acquire(3) {
				t.Fatal("acquire")
			}
			if closing {
				start := time.Now()
				if err := p.Close(); err != nil {
					t.Fatal(err)
				}
				if d := time.Since(start); d > 4*time.Second {
					t.Errorf("Close took %v", d)
				}
				lis = fds
			}
			pr.Close()
			stuck := func() int { return log.lines("still inside a connection that ended", "interface=m0 ") }
			eventually(t, "the warning", func() bool { return stuck() == 1 })
			time.Sleep(600 * time.Millisecond) // some more looks
			if n := stuck(); n != 1 {
				t.Errorf("%d warnings, want 1", n)
			}
			if got := c.rxRings[0].cookie(); got != Cookie {
				t.Errorf("cookie %#x in the memory a worker holds", got)
			}
			c.release(3)
			leftAs(t, "the worker left", lis, maps)
		})
	}
}

// TestCloseDrains: Close runs with a worker still in its batch, and returns
// when that is over, with everything released.
func TestCloseDrains(t *testing.T) {
	log := captureLog(t)
	fds, maps := openThings(t, "memfd:")
	p := openMaster(t, "m0", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 1)
	c := p.conn.Load()
	if !c.acquire(3) {
		t.Fatal("acquire")
	}
	time.AfterFunc(100*time.Millisecond, func() { c.release(3) })
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if c.refsHeld() != 0 {
		t.Fatal("Close did not wait for the batch")
	}
	if _, n := openThings(t, "memfd:"); n != maps+1 { // the peer's own
		t.Errorf("%d mappings after Close, want %d", n, maps+1)
	}
	pr.Close()
	leftAs(t, "closed", fds, maps)
	if err := openMaster(t, "idle", 0).Close(); err != nil { // one that is in accept
		t.Fatal(err)
	}
	if n := log.lines("memif"); n != 0 {
		t.Errorf("Close logged %d lines, want none", n)
	}
	alive := otherSocket(t, p.lfd)
	if err := p.Close(); err != nil { // a second one is nothing
		t.Fatal(err)
	}
	if !alive() {
		t.Error("the second Close shut down a socket that is not the listener")
	}
}

// TestPanicsLeaveNothing: the control goroutine panics with a peer attached,
// three times. Each time the connection is cleaned up like any other, and the
// interface goes on.
func TestPanicsLeaveNothing(t *testing.T) {
	left := 3
	p, err := Open(Config{Name: "m0", Socket: filepath.Join(sockDir(t), "m.sock"), Mode: ModeEthernet,
		onParked: func() {
			if left--; left >= 0 {
				panic("test: with a peer attached")
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	fds, maps := openThings(t, "memfd:")
	for i := 1; i <= 3; i++ {
		pr, err := Connect(PeerConfig{Socket: p.Socket(), Mode: ModeEthernet, Log2RingSize: 8})
		if err != nil {
			t.Fatal(err)
		}
		eventually(t, "the panic", func() bool { return p.Panics() == uint64(i) })
		if up, gen := p.LinkState(); up || p.Connected() || gen != uint64(i) {
			t.Errorf("panic %d counted: up=%v gen=%d connected=%v", i, up, gen, p.Connected())
		}
		pr.Close()
	}
	leftAs(t, "three panics", fds, maps)
	listening(t, p, 4)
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

// TestReusedDescriptorNumber: the peer left, and the number its control socket
// had is another socket of this process. Neither a late fault in the old
// connection nor Close shuts that one down.
func TestReusedDescriptorNumber(t *testing.T) {
	eventually(t, "the number could be reused", func() bool { return reusedNumber(t) })
}

func reusedNumber(t *testing.T) (tried bool) {
	p := openMaster(t, "m0", 0)
	defer p.Close()
	pr := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 1)
	c := p.conn.Load()
	p.ctlMu.Lock()
	num := p.ctlFd
	p.ctlMu.Unlock()
	if !c.acquire(3) {
		t.Fatal("acquire")
	}
	pr.Close()
	eventually(t, "the control socket is closed", func() bool {
		_, err := unix.FcntlInt(uintptr(num), unix.F_GETFD, 0)
		return err != nil
	})
	alive := otherSocket(t, num)
	if alive == nil {
		c.release(3)
		return false
	}
	p.connFaulted(c)
	if !alive() {
		t.Error("a late fault shut down a socket that is not the peer's")
	}
	c.release(3)
	p.Close()
	if !alive() {
		t.Error("Close shut down a socket that is not the peer's")
	}
	return true
}

// TestOutOfDescriptors: the process has no descriptor for the next peer for a
// while. The interface takes peers again afterwards.
func TestOutOfDescriptors(t *testing.T) {
	log := captureLog(t)
	p := openMaster(t, "m0", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 1)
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
	pr.Close()
	eventually(t, "the failure is logged", func() bool {
		return log.lines("memif: cannot accept a peer", "interface=m0 ", "socket="+p.Socket()) == 1
	})
	time.Sleep(200 * time.Millisecond) // a few more attempts
	restore()
	listening(t, p, 2)
	if n := log.lines("cannot accept a peer"); n != 1 {
		t.Errorf("%d lines for one outage, want 1", n)
	}
	if n := log.lines("memif: accepting peers again", "interface=m0 "); n != 1 {
		t.Errorf("%d lines for the recovery, want 1", n)
	}
}

// TestFaultLogLimit: a peer that keeps coming back without its memory is
// logged once a minute, and counted every time.
func TestFaultLogLimit(t *testing.T) {
	log := captureLog(t)
	p := openMaster(t, "m0", 0)
	now := time.Unix(1000, 0)
	p.faultLog.Now = func() time.Time { return now }
	lose := func(n int) {
		var wg sync.WaitGroup
		for range n {
			wg.Go(func() {
				c := &conn{}
				p.connFaulted(c)
				p.logFault(c)
				p.logFault(c)
			})
		}
		wg.Wait()
	}
	lose(1000)
	if n := log.faults("m0"); n != 1 || log.lines("suppressed=0 ") != 1 {
		t.Fatalf("%d lines for 1000 faults, want 1", n)
	}
	now = now.Add(time.Minute)
	lose(1)
	if n := log.faults("m0"); n != 2 || log.lines("suppressed=999 total=1001") != 1 {
		t.Fatalf("a minute later: %d lines in all, want 2, the second with suppressed=999 and total=1001", n)
	}
	if n := p.PeerFaults(); n != 1001 {
		t.Errorf("PeerFaults = %d, want 1001", n)
	}
}

// TestHugepageRestart: there are hugepages for one instance of the peer. It
// restarts, and has to get them back from the router.
func TestHugepageRestart(t *testing.T) {
	const size = 4 << 20
	open, release, err := robustness.HugePool(size)
	if err != nil {
		t.Skip("no hugepage pool: ", err)
	}
	defer release()
	p := openMaster(t, "m0", 0)
	cfg := PeerConfig{Socket: p.Socket(), Mode: ModeEthernet, Log2RingSize: 9, backing: open}
	for i := 1; i <= 5; i++ {
		var pr *Peer
		eventually(t, "the restarted peer gets its memory", func() bool {
			var err error
			pr, err = Connect(cfg)
			return err == nil
		})
		waitGen(t, p, uint64(i))
		roundTrip(t, p, pr)
		if len(pr.region) != size {
			t.Fatalf("the peer uses %d bytes, so two fit in the pool", len(pr.region))
		}
		pr.Close()
	}
}

// TestQueueReadCountsItsOwn: Read returns what it added to a frame that had
// packets in it.
func TestQueueReadCountsItsOwn(t *testing.T) {
	p := openMasterQueues(t, "mq", 2)
	pr := connectPeerQueues(t, p.Socket(), 2)
	waitGen(t, p, 1)
	if n := pr.TxBurstSteered(3, func(int) int { return 1 }, func(_ int, b []byte) int { return copy(b, bigFrame(100, 1)) }); n != 3 {
		t.Fatalf("sent %d", n)
	}
	if p.Queue(0).Pending() {
		t.Error("queue 0 has work: the frames are on ring 1")
	}
	if !p.Queue(1).Pending() {
		t.Error("queue 1 has no work: the frames are on its ring")
	}
	dp := debugDP(1)
	f := dp.GetFrame()
	for i, id := range txBatch(t, dp, 2, 60) { // from another port
		f.Buffers[i] = id
		f.N++
	}
	if n := p.Queue(0).Read(dp, f, 16); n != 0 || f.N != 2 {
		t.Errorf("queue 0: Read = %d with %d in the frame, want 0 and 2", n, f.N)
	}
	if n := p.Queue(1).Read(dp, f, 16); n != 3 || f.N != 5 {
		t.Errorf("queue 1: Read = %d with %d in the frame, want 3 and 5", n, f.N)
	}
	for i := 2; i < f.N; i++ {
		if id := f.Buffers[i]; !bytes.Equal(dp.Pool.Bytes(id, dp.Pool.Meta(id)), bigFrame(100, 1)) {
			t.Errorf("packet %d is not one of those sent", i)
		}
	}
	dp.Pool.FreeN(f.Buffers[:f.N])
	full(t, dp)
}
