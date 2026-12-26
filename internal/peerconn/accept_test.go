package peerconn

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

type logged struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logged) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logged) lines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Split(strings.TrimSuffix(l.b.String(), "\n"), "\n")
}

func captureLog(t *testing.T) *logged {
	t.Helper()
	l := &logged{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(l, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return l
}

// scripted is an Acceptor whose accept fails with errs in turn and then
// returns descriptor 7. calls has when each accept was.
func scripted(errs ...error) (a *Acceptor, calls *[]time.Time) {
	a = NewAcceptor(-1, "drv", "m0", "/run/m0.sock")
	calls = new([]time.Time)
	a.accept = func() (int, error) {
		*calls = append(*calls, time.Now())
		if n := len(*calls); n <= len(errs) {
			return -1, errs[n-1]
		}
		return 7, nil
	}
	return a, calls
}

// TestAcceptGoesOn: a failure that can pass does not end the listener. It is
// logged when it starts and when it is over.
func TestAcceptGoesOn(t *testing.T) {
	for _, err := range []error{unix.EMFILE, unix.ENFILE, unix.ENOMEM, unix.ENOBUFS, unix.EAGAIN, unix.EPERM} {
		log := captureLog(t)
		a, calls := scripted(err, err, err, err)
		fd, ok := a.Next()
		if fd != 7 || !ok {
			t.Fatalf("%v: Next = %d, %v", err, fd, ok)
		}
		wait := acceptBackoffMin
		for i := 1; i < len(*calls); i++ {
			if d := (*calls)[i].Sub((*calls)[i-1]); d < wait {
				t.Errorf("%v: try %d came after %v, want %v or more", err, i, d, wait)
			}
			wait *= 2
		}
		l := log.lines()
		if len(l) != 2 || !strings.Contains(l[0], "level=WARN") || !strings.Contains(l[0], err.Error()) ||
			!strings.Contains(l[1], "accepting peers again") || !strings.Contains(l[1], "failed=4") {
			t.Fatalf("%v: log:\n%s", err, strings.Join(l, "\n"))
		}
		for _, s := range l {
			if !strings.Contains(s, "drv: ") || !strings.Contains(s, "interface=m0 ") || !strings.Contains(s, "socket=/run/m0.sock") {
				t.Errorf("%v: does not say whose it is: %s", err, s)
			}
		}
	}
}

// TestAcceptBackoff: the waits double from 10 ms and stay at a second.
func TestAcceptBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		errs := make([]error, 10)
		for i := range errs {
			errs[i] = unix.EMFILE
		}
		a, calls := scripted(errs...)
		a.Next()
		for i, ms := range []int{10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000} {
			if d := (*calls)[i+1].Sub((*calls)[i]); d != time.Duration(ms)*time.Millisecond {
				t.Errorf("wait %d is %v, want %d ms", i, d, ms)
			}
		}
	})
}

// TestAcceptAtOnce: an interrupted accept and a peer that left before it was
// accepted are nobody's failure.
func TestAcceptAtOnce(t *testing.T) {
	log := captureLog(t)
	errs := make([]error, 100)
	for i := range errs {
		errs[i] = []error{unix.EINTR, unix.ECONNABORTED}[i%2]
	}
	a, _ := scripted(errs...)
	start := time.Now()
	if fd, ok := a.Next(); fd != 7 || !ok {
		t.Fatalf("Next = %d, %v", fd, ok)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
	if l := log.lines(); l[0] != "" {
		t.Errorf("logged: %v", l)
	}
}

// TestAcceptBackoffStartsOver: after a peer was accepted the next failure is
// tried again quickly.
func TestAcceptBackoffStartsOver(t *testing.T) {
	a, calls := scripted(unix.EMFILE, unix.EMFILE, unix.EMFILE, unix.EMFILE, unix.EMFILE)
	a.Next()
	*calls = (*calls)[:4] // one failure left
	start := time.Now()
	a.Next()
	if d := time.Since(start); d > 150*time.Millisecond { // it had got to 160 ms
		t.Errorf("the first wait of a new outage was %v", d)
	}
}

// TestAcceptOutagesAreLimited: failures that come and go do not log a pair of
// lines each time.
func TestAcceptOutagesAreLimited(t *testing.T) {
	log := captureLog(t)
	a, calls := scripted(unix.EMFILE)
	now := time.Unix(1000, 0)
	a.limit.Now = func() time.Time { return now }
	outage := func() {
		*calls = nil
		if _, ok := a.Next(); !ok {
			t.Fatal("gave up")
		}
	}
	for range 10 {
		outage()
	}
	if l := log.lines(); len(l) != 2 {
		t.Fatalf("%d lines, want 2:\n%s", len(l), strings.Join(l, "\n"))
	}
	now = now.Add(time.Minute)
	outage()
	if l := log.lines(); len(l) != 4 || !strings.Contains(l[2], "suppressed=9") {
		t.Fatalf("a minute later:\n%s", strings.Join(l, "\n"))
	}
}

// TestAcceptBrokenListener: an error no retry can cure ends the listener after
// one try, and says so.
func TestAcceptBrokenListener(t *testing.T) {
	for _, err := range []error{unix.EBADF, unix.ENOTSOCK, unix.EINVAL} {
		log := captureLog(t)
		a, calls := scripted(err)
		if _, ok := a.Next(); ok || len(*calls) != 1 {
			t.Errorf("%v: ok=%v after %d tries", err, ok, len(*calls))
		}
		if l := log.lines(); len(l) != 1 || !strings.Contains(l[0], "level=ERROR") || !strings.Contains(l[0], "interface=m0 ") {
			t.Errorf("%v: log %v", err, l)
		}
	}
}

// TestAcceptStop: Stop ends a backoff at once, however long it has become,
// and what a stopped listener returns is no error. It can be called again.
func TestAcceptStop(t *testing.T) {
	log := captureLog(t)
	a := NewAcceptor(-1, "drv", "m0", "s")
	tries := make(chan struct{}, 100)
	a.accept = func() (int, error) { tries <- struct{}{}; return -1, unix.EMFILE }
	done := make(chan time.Time)
	go func() {
		if _, ok := a.Next(); ok {
			t.Error("accepted")
		}
		done <- time.Now()
	}()
	for range 8 { // 10 ms doubled seven times is over the limit of a second
		<-tries
	}
	time.Sleep(10 * time.Millisecond)
	start := time.Now()
	a.Stop()
	if d := (<-done).Sub(start); d > 500*time.Millisecond {
		t.Errorf("Stop took %v", d)
	}
	a.Stop()
	before := len(log.lines())
	a.accept = func() (int, error) { return -1, unix.EINVAL } // the listener was shut down
	if _, ok := a.Next(); ok {
		t.Error("accepted after Stop")
	}
	if n := len(log.lines()); n != before {
		t.Error("the end of a stopped listener was logged")
	}
}
