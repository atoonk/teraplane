package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dhcp"
	"github.com/atoonk/teraplane/internal/runner"
)

// The file the DHCP leases are kept in across a restart of the daemon, and
// what writes it.

var svNow = time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)

// svRec is a lease of eth0, obtained a minute before svNow, for an hour.
func svRec(addr string) runner.DHCPRecord {
	return runner.DHCPRecord{If: config.LogicalIf{Device: "eth0"}, MAC: [6]byte{2, 0, 0, 0, 0, 1}, Lease: dhcp.Lease{
		Addr: netip.MustParsePrefix(addr), Router: netip.MustParseAddr("192.0.2.1"), Server: netip.MustParseAddr("192.0.2.254"),
		Duration: time.Hour, T1: 30 * time.Minute, T2: 52*time.Minute + 30*time.Second, Since: svNow.Add(-time.Minute)}}
}

// svLog notes what is logged, by level and text.
type svLog struct {
	mu   sync.Mutex
	recs []slog.Record
}

func (h *svLog) Enabled(context.Context, slog.Level) bool { return true }
func (h *svLog) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.recs = append(h.recs, r)
	h.mu.Unlock()
	return nil
}
func (h *svLog) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *svLog) WithGroup(string) slog.Handler      { return h }
func (h *svLog) count(l slog.Level, sub string) (n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.recs {
		if r.Level == l && strings.Contains(r.Message, sub) {
			n++
		}
	}
	return n
}
func svCapture(t *testing.T) *svLog {
	t.Helper()
	h, old := &svLog{}, slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })
	return h
}

// The format of version 1 is fixed here: a daemon that wrote it reads it.
func TestDHCPFileGolden(t *testing.T) {
	r := svRec("192.0.2.10/24")
	r.If.VLAN, r.ClientID = 100, "\x01\x02\xff"
	got := string(encodeDHCPLeases([]runner.DHCPRecord{r}, svNow))
	want := `{
 "version": 1,
 "leases": [
  {
   "interface": "eth0",
   "vlan": 100,
   "mac": "02:00:00:00:00:01",
   "clientID": "0102ff",
   "address": "192.0.2.10/24",
   "router": "192.0.2.1",
   "server": "192.0.2.254",
   "obtained": "2026-01-01T00:00:00Z",
   "renew": "2026-01-01T00:30:00Z",
   "rebind": "2026-01-01T00:52:30Z",
   "expires": "2026-01-01T01:00:00Z"
  }
 ]
}
`
	if got != want {
		t.Fatalf("the file is\n%s\nwant\n%s", got, want)
	}
	if got := string(encodeDHCPLeases(nil, svNow)); got != "{\n \"version\": 1,\n \"leases\": []\n}\n" {
		t.Fatalf("no lease: %q", got)
	}
}

func svLoad(t *testing.T, text string, now time.Time) []runner.DHCPRecord {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, dhcpFileName), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadDHCPLeases(dir, now)
}

func TestDHCPFileRoundTrip(t *testing.T) {
	full := svRec("192.0.2.10/24")
	full.If.VLAN, full.ClientID = 100, "\x01\x02\xff"
	noRouter := svRec("198.51.100.6/30")
	noRouter.If.Device, noRouter.Lease.Router = "eth1", netip.Addr{}
	forever := svRec("203.0.113.5/24")
	forever.If.Device = "bond0"
	forever.Lease.Duration, forever.Lease.T1, forever.Lease.T2 = 0xffffffff*time.Second, 0, 0
	in := []runner.DHCPRecord{full, noRouter, forever}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, dhcpFileName), encodeDHCPLeases(in, svNow), 0o600); err != nil {
		t.Fatal(err)
	}
	out := LoadDHCPLeases(dir, svNow)
	if len(out) != 3 {
		t.Fatalf("read %d leases: %+v", len(out), out)
	}
	for i := range in {
		if out[i] != in[i] {
			t.Errorf("lease %d: read %+v, wrote %+v", i, out[i], in[i])
		}
	}
}

// Nothing in the file is a reason not to start: what cannot be read is a
// warning (none for no file at all) and no lease.
func TestLoadDHCPLeasesTolerates(t *testing.T) {
	big := `{"version": 1, "leases": [` + strings.Repeat(" ", dhcpFileMax) + `]}`
	for _, c := range []struct {
		name, text string
		warns      int
	}{
		{"empty", "", 1},
		{"truncated", `{"version": 1, "leases": [{"interface"`, 1},
		{"not json", "lease 192.0.2.10", 1},
		{"a newer version", `{"version": 2, "leases": [{"interface": "eth0"}]}`, 1},
		{"no version", `{"leases": []}`, 1},
		{"too big", big, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := svCapture(t)
			if got := svLoad(t, c.text, svNow); len(got) != 0 {
				t.Fatalf("read %+v", got)
			}
			if n := h.count(slog.LevelWarn, dhcpFileName); n != c.warns {
				t.Fatalf("%d warnings, want %d", n, c.warns)
			}
		})
	}
	t.Run("no file", func(t *testing.T) {
		h := svCapture(t)
		if got := LoadDHCPLeases(t.TempDir(), svNow); len(got) != 0 || len(h.recs) != 0 {
			t.Fatalf("read %+v, logged %d", got, len(h.recs))
		}
	})
	t.Run("a directory", func(t *testing.T) {
		h := svCapture(t)
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, dhcpFileName), 0o700); err != nil {
			t.Fatal(err)
		}
		if got := LoadDHCPLeases(dir, svNow); len(got) != 0 || h.count(slog.LevelWarn, dhcpFileName) != 1 {
			t.Fatalf("read %+v, %d warnings", got, h.count(slog.LevelWarn, dhcpFileName))
		}
	})
	t.Run("no state directory", func(t *testing.T) {
		if got := LoadDHCPLeases("", svNow); len(got) != 0 {
			t.Fatal(got)
		}
	})
	t.Run("a field it does not know", func(t *testing.T) {
		text := strings.Replace(string(encodeDHCPLeases([]runner.DHCPRecord{svRec("192.0.2.10/24")}, svNow)), `"mac"`, `"future": [1, 2], "mac"`, 1)
		if got := svLoad(t, text, svNow); len(got) != 1 {
			t.Fatalf("read %+v", got)
		}
	})
}

// One entry that cannot be used is skipped, with a warning, and the others
// are read.
func TestLoadDHCPLeasesSkipsBadEntries(t *testing.T) {
	good := string(bytes.TrimSpace(encodeDHCPLeases([]runner.DHCPRecord{svRec("192.0.2.10/24")}, svNow)))
	entry := func(mod func(string) string) string {
		g := strings.TrimSuffix(strings.TrimPrefix(good, "{\n \"version\": 1,\n \"leases\": ["), "\n ]\n}")
		return mod(g)
	}
	for _, c := range []struct{ name, from, to string }{
		{"an IPv6 address", `"192.0.2.10/24"`, `"2001:db8::1/64"`},
		{"a /0", `"192.0.2.10/24"`, `"192.0.2.10/0"`},
		{"0.0.0.0", `"192.0.2.10/24"`, `"0.0.0.0/24"`},
		{"loopback", `"192.0.2.10/24"`, `"127.0.0.1/8"`},
		{"multicast", `"192.0.2.10/24"`, `"224.0.0.1/24"`},
		{"not an address", `"192.0.2.10/24"`, `"nonsense"`},
		{"a bad MAC", `"02:00:00:00:00:01"`, `"02:00"`},
		{"a bad router", `"192.0.2.1"`, `"192.0.2.x"`},
		{"a bad client identifier", `"0102ff"`, `"zz"`},
		{"expiring before it began", `"2026-01-01T01:00:00Z"`, `"2025-12-31T00:00:00Z"`},
		{"no interface", `"interface": "eth0"`, `"interface": ""`},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := svCapture(t)
			r := svRec("192.0.2.10/24")
			r.ClientID = "\x01\x02\xff"
			g := strings.TrimSuffix(strings.TrimPrefix(string(encodeDHCPLeases([]runner.DHCPRecord{r}, svNow)), "{\n \"version\": 1,\n \"leases\": ["), "\n ]\n}\n")
			bad := strings.Replace(g, c.from, c.to, 1)
			if bad == g {
				t.Fatalf("%q is not in %s", c.from, g)
			}
			second := strings.Replace(g, `"eth0"`, `"eth1"`, 1)
			got := svLoad(t, "{\"version\": 1, \"leases\": ["+bad+","+second+"\n ]}", svNow)
			if len(got) != 1 || got[0].If.Device != "eth1" {
				t.Fatalf("read %+v, want the second entry only", got)
			}
			if h.count(slog.LevelWarn, dhcpFileName) != 1 {
				t.Fatalf("%d warnings, want 1", h.count(slog.LevelWarn, dhcpFileName))
			}
		})
	}
	_ = entry
	t.Run("an interface twice", func(t *testing.T) {
		h := svCapture(t)
		a, b := svRec("192.0.2.10/24"), svRec("192.0.2.20/24")
		got := svLoad(t, string(encodeDHCPLeases([]runner.DHCPRecord{a, b}, svNow)), svNow)
		if len(got) != 1 || got[0].Lease.Addr != a.Lease.Addr || h.count(slog.LevelWarn, dhcpFileName) != 1 {
			t.Fatalf("read %+v", got)
		}
	})
}

// The wall clock is what the file is dated by, and may have moved while the
// daemon was down: a lease that ran out is not read, one from the future is.
func TestLoadDHCPLeasesClock(t *testing.T) {
	text := string(encodeDHCPLeases([]runner.DHCPRecord{svRec("192.0.2.10/24")}, svNow)) // runs out at 01:00:00
	if got := svLoad(t, text, time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)); len(got) != 0 {
		t.Fatalf("a lease that has just run out: %+v", got)
	}
	if got := svLoad(t, text, time.Date(2026, 1, 1, 0, 59, 59, 0, time.UTC)); len(got) != 1 {
		t.Fatal("a lease with a second to go was not read")
	}
	if got := svLoad(t, text, svNow.Add(-24*time.Hour)); len(got) != 1 {
		t.Fatal("a lease dated in the future was not read: a machine with no clock starts in the past")
	}
	r := svRec("192.0.2.10/24")
	r.Lease.Duration, r.Lease.T1, r.Lease.T2 = 0xffffffff*time.Second, 0, 0
	if got := svLoad(t, string(encodeDHCPLeases([]runner.DHCPRecord{r}, svNow)), svNow.Add(1000*24*time.Hour)); len(got) != 1 {
		t.Fatal("an infinite lease ran out")
	}
}

// The instants are the wall clock's reading now less the time the lease has
// run (the monotonic one, when there is one): a clock set after the lease was
// obtained does not leave them where it was. A step of the clock cannot be
// made in a test; this holds the arithmetic.
func TestDHCPFileInstantsFromElapsedTime(t *testing.T) {
	since := time.Now()
	r := svRec("192.0.2.10/24")
	r.Lease.Since = since
	now := since.Add(10 * time.Minute)
	text := string(encodeDHCPLeases([]runner.DHCPRecord{r}, now))
	obtained := now.Add(-10 * time.Minute).UTC().Truncate(time.Second).Format(time.RFC3339)
	expires := now.Add(50 * time.Minute).UTC().Truncate(time.Second).Format(time.RFC3339)
	if !strings.Contains(text, `"obtained": "`+obtained+`"`) || !strings.Contains(text, `"expires": "`+expires+`"`) {
		t.Fatalf("want obtained %s and expires %s in %s", obtained, expires, text)
	}
}

// fakeWrite is the disk, for the saver: what it was given, and what it fails with.
type fakeWrite struct {
	mu     sync.Mutex
	writes [][]byte
	errs   []error // taken one a write, none left is success
	block  chan struct{}
	wrote  chan struct{}
}

func newFakeWrite() *fakeWrite { return &fakeWrite{wrote: make(chan struct{}, 64)} }

func (f *fakeWrite) write(path string, data []byte, private bool) error {
	if !private {
		return errors.New("a lease file must be private")
	}
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var err error
	if len(f.errs) > 0 {
		err, f.errs = f.errs[0], f.errs[1:]
	}
	if err == nil {
		f.writes = append(f.writes, append([]byte(nil), data...))
	}
	f.wrote <- struct{}{}
	return err
}

func (f *fakeWrite) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.writes)
}

func (f *fakeWrite) latest() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.writes) == 0 {
		return ""
	}
	return string(f.writes[len(f.writes)-1])
}

// waitWrite waits for the saver to try a write, which fails or not.
func (f *fakeWrite) waitWrite(t *testing.T) {
	t.Helper()
	select {
	case <-f.wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("no write")
	}
}

// fakeAfter is the saver's timer: each wait is noted and fires when the test says.
type fakeAfter struct {
	mu    sync.Mutex
	waits []time.Duration
	chans []chan time.Time
	fast  map[time.Duration]bool // waits that fire at once
}

func (a *fakeAfter) after(d time.Duration) <-chan time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.waits = append(a.waits, d)
	ch := make(chan time.Time, 1)
	a.chans = append(a.chans, ch)
	if a.fast[d] {
		ch <- time.Now()
	}
	return ch
}

// fire ends the n-th wait (from 0), once the saver has begun it.
func (a *fakeAfter) fire(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		a.mu.Lock()
		if len(a.chans) > n {
			a.chans[n] <- time.Now()
			a.mu.Unlock()
			return
		}
		a.mu.Unlock()
	}
	t.Fatalf("the saver did not wait %d times", n+1)
}

func (a *fakeAfter) durations() []time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]time.Duration(nil), a.waits...)
}

func svSaver(w *fakeWrite, a *fakeAfter) *dhcpSaver {
	s := newDHCPSaver(filepath.Join(os.TempDir(), "never-written-dhcp-leases.json"))
	s.write, s.after, s.now = w.write, a.after, func() time.Time { return svNow }
	return s
}

// The first change is written at once; others within dhcpSaveEvery wait for
// it and are written as one, with the last word.
func TestDHCPSaverWritesOnce(t *testing.T) {
	w, a := newFakeWrite(), &fakeAfter{}
	s := svSaver(w, a)
	s.changed([]runner.DHCPRecord{svRec("192.0.2.10/24")})
	w.waitWrite(t)
	s.changed([]runner.DHCPRecord{svRec("192.0.2.20/24")})
	s.changed([]runner.DHCPRecord{svRec("192.0.2.30/24")})
	time.Sleep(20 * time.Millisecond)
	if w.count() != 1 || !strings.Contains(w.latest(), "192.0.2.10/24") {
		t.Fatalf("%d writes before the wait ends, last %s", w.count(), w.latest())
	}
	a.fire(t, 0)
	w.waitWrite(t)
	if w.count() != 2 || !strings.Contains(w.latest(), "192.0.2.30/24") {
		t.Fatalf("%d writes, last %s", w.count(), w.latest())
	}
	if d := a.durations(); d[0] != dhcpSaveEvery {
		t.Fatalf("waits %v", d)
	}
	// A change that leaves what is on disk as it is writes nothing.
	s.changed([]runner.DHCPRecord{svRec("192.0.2.30/24")})
	a.fire(t, 1)
	time.Sleep(20 * time.Millisecond)
	if w.count() != 2 {
		t.Fatalf("%d writes for a list that was on disk", w.count())
	}
}

// With no lease and no file there is nothing to write; with a file left by an
// earlier run and no lease, the file is emptied, not left to bring an address
// back that was given up.
func TestDHCPSaverNothingToWrite(t *testing.T) {
	w, a := newFakeWrite(), &fakeAfter{}
	s := svSaver(w, a)
	s.changed(nil)
	time.Sleep(30 * time.Millisecond)
	if w.count() != 0 || len(w.wrote) != 0 {
		t.Fatal("a file was written for no lease")
	}
	path := filepath.Join(t.TempDir(), dhcpFileName)
	if err := os.WriteFile(path, encodeDHCPLeases([]runner.DHCPRecord{svRec("192.0.2.10/24")}, svNow), 0o600); err != nil {
		t.Fatal(err)
	}
	s = newDHCPSaver(path)
	s.write, s.after, s.now = w.write, a.after, func() time.Time { return svNow }
	s.changed(nil)
	w.waitWrite(t)
	if !strings.Contains(w.latest(), `"leases": []`) {
		t.Fatalf("the stale file was left: %s", w.latest())
	}
}

// A write that fails is said once, tried again after 10 s and then 20, 40,
// ... up to five minutes, and said again when it works.
func TestDHCPSaverRetries(t *testing.T) {
	h := svCapture(t)
	w, a := newFakeWrite(), &fakeAfter{}
	for range 8 {
		w.errs = append(w.errs, syscall.ENOSPC)
	}
	s := svSaver(w, a)
	s.changed([]runner.DHCPRecord{svRec("192.0.2.10/24")})
	w.waitWrite(t)
	for i := range 8 {
		a.fire(t, i)
		w.waitWrite(t)
	}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second,
		300 * time.Second, 300 * time.Second, 300 * time.Second}
	got := a.durations()
	for i, d := range want {
		if got[i] != d {
			t.Fatalf("waits %v, want %v", got, want)
		}
	}
	if n := h.count(slog.LevelWarn, "could not be saved"); n != 1 {
		t.Fatalf("%d warnings for 8 failures, want 1", n)
	}
	if w.count() != 1 || !strings.Contains(w.latest(), "192.0.2.10/24") {
		t.Fatalf("%d writes: the ninth try did not work", w.count())
	}
	if h.count(slog.LevelInfo, "saved again") != 1 {
		t.Fatal("no line when it works again")
	}
}

// At a stop: written if it is not, and true only if it is on disk.
func TestDHCPSaverLast(t *testing.T) {
	recs := []runner.DHCPRecord{svRec("192.0.2.10/24")}
	t.Run("written", func(t *testing.T) {
		w, a := newFakeWrite(), &fakeAfter{}
		s := svSaver(w, a)
		if !s.last(recs) || !strings.Contains(w.latest(), "192.0.2.10/24") {
			t.Fatalf("last false, or nothing written: %q", w.latest())
		}
	})
	t.Run("already on disk", func(t *testing.T) {
		// A real file: the stop looks at the disk, not at what was written
		// before, and writes nothing over what it finds.
		path := filepath.Join(t.TempDir(), dhcpFileName)
		s := newDHCPSaver(path)
		s.now = func() time.Time { return svNow }
		s.changed(recs)
		var before os.FileInfo
		for end := time.Now().Add(5 * time.Second); before == nil && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			before, _ = os.Stat(path)
		}
		if before == nil {
			t.Fatal("no file")
		}
		time.Sleep(20 * time.Millisecond)
		if !s.last(recs) {
			t.Fatal("last false")
		}
		if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
			t.Fatalf("the file was written over: %v %v", after, err)
		}
	})
	t.Run("a refusal", func(t *testing.T) {
		w, a := newFakeWrite(), &fakeAfter{}
		w.errs = []error{syscall.EROFS}
		s := svSaver(w, a)
		if s.last(recs) {
			t.Fatal("last says kept when the disk refused")
		}
	})
	t.Run("while a retry waits", func(t *testing.T) {
		w, a := newFakeWrite(), &fakeAfter{}
		w.errs = []error{syscall.ENOSPC}
		s := svSaver(w, a)
		s.changed(recs)
		w.waitWrite(t)
		if !s.last(recs) || w.count() != 1 {
			t.Fatalf("the disk works again and last says it was not kept (%d writes)", w.count())
		}
	})
}

// A disk that does not answer does not hold a stop: after dhcpSaveLast the
// lease is given back.
func TestDHCPSaverLastTimesOut(t *testing.T) {
	w, a := newFakeWrite(), &fakeAfter{fast: map[time.Duration]bool{dhcpSaveLast: true}}
	w.block = make(chan struct{})
	defer close(w.block)
	s := svSaver(w, a)
	start := time.Now()
	if s.last([]runner.DHCPRecord{svRec("192.0.2.10/24")}) {
		t.Fatal("last says kept with a disk that never answered")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("last waited for the disk")
	}
	if d := a.durations(); len(d) != 1 || d[0] != dhcpSaveLast {
		t.Fatalf("waits %v, want one of %v", d, dhcpSaveLast)
	}
}

// The inversion of the rule that a stop keeps its leases is this switch
// alone: with it false, last says nothing was kept, and takes the file away,
// so that the next start does not ask for, or use, what was given back.
func TestDHCPKeepOnStopSwitch(t *testing.T) {
	was := dhcpKeepOnStop
	defer func() { dhcpKeepOnStop = was }()
	path := filepath.Join(t.TempDir(), dhcpFileName)
	if err := os.WriteFile(path, encodeDHCPLeases([]runner.DHCPRecord{svRec("192.0.2.10/24")}, svNow), 0o600); err != nil {
		t.Fatal(err)
	}
	w, a := newFakeWrite(), &fakeAfter{}
	s := newDHCPSaver(path)
	s.write, s.after, s.now = w.write, a.after, func() time.Time { return svNow }
	dhcpKeepOnStop = false
	if s.last([]runner.DHCPRecord{svRec("192.0.2.10/24")}) || w.count() != 0 || len(w.wrote) != 0 {
		t.Fatal("last kept, or wrote, with the switch off")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file of a stop that gives its leases back is still there: %v", err)
	}
	s = svSaver(w, a)
	dhcpKeepOnStop = true
	if !s.last([]runner.DHCPRecord{svRec("192.0.2.10/24")}) || w.count() != 1 {
		t.Fatal("last did not keep with the switch on")
	}
}

// What a write after the stop's last word would put back is not written.
func TestDHCPSaverNoWriteAfterLast(t *testing.T) {
	w, a := newFakeWrite(), &fakeAfter{}
	s := svSaver(w, a)
	s.fmu.Lock() // the stop is on the disk
	s.changed([]runner.DHCPRecord{svRec("192.0.2.10/24")})
	time.Sleep(30 * time.Millisecond) // the loop has its list and waits for the disk
	s.close()
	s.fmu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if w.count() != 0 {
		t.Fatalf("%d writes after the last word", w.count())
	}
}

// A file that was taken away by hand is written again at the stop: the leases
// are kept only when they are on disk.
func TestDHCPSaverLastWritesAMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), dhcpFileName)
	recs := []runner.DHCPRecord{svRec("192.0.2.10/24")}
	s := newDHCPSaver(path)
	s.now = func() time.Time { return svNow }
	s.changed(recs)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			break
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !s.last(recs) {
		t.Fatal("not kept")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the stop says kept and there is no file: %v", err)
	}
}

// A file of a newer version is not written over: it is put aside, once, with
// a warning, so that going back to a newer daemon finds it.
func TestDHCPSaverKeepsAFileOfANewerVersion(t *testing.T) {
	h := svCapture(t)
	dir := t.TempDir()
	path := filepath.Join(dir, dhcpFileName)
	newer := `{"version": 2, "leases": [{"interface": "eth0", "future": true}]}`
	if err := os.WriteFile(path, []byte(newer), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newDHCPSaver(path)
	s.now = func() time.Time { return svNow }
	if !s.last([]runner.DHCPRecord{svRec("192.0.2.10/24")}) {
		t.Fatal("not kept")
	}
	got, err := os.ReadFile(path + ".v2")
	if err != nil || string(got) != newer {
		t.Fatalf("the newer file: %q %v", got, err)
	}
	if rec := LoadDHCPLeases(dir, svNow); len(rec) != 1 {
		t.Fatalf("the file now: %+v", rec)
	}
	if h.count(slog.LevelWarn, "newer version") != 1 {
		t.Fatalf("%d warnings", h.count(slog.LevelWarn, "newer version"))
	}
}

// BenchmarkDHCPSave256 is what the saver does off the lock for 256 leases:
// the file, and the write (temp file, fsync, rename) on the local disk.
func BenchmarkDHCPSave256(b *testing.B) {
	recs := make([]runner.DHCPRecord, 256)
	for i := range recs {
		r := svRec(fmt.Sprintf("10.%d.%d.5/24", i>>8, i&255))
		r.If.Device = fmt.Sprintf("p%03d", i)
		recs[i] = r
	}
	path := filepath.Join(b.TempDir(), dhcpFileName)
	b.Run("encode", func(b *testing.B) {
		for range b.N {
			encodeDHCPLeases(recs, svNow)
		}
	})
	b.Run("write", func(b *testing.B) {
		data := encodeDHCPLeases(recs, svNow)
		b.SetBytes(int64(len(data)))
		for range b.N {
			if err := atomicWrite(path, data, true); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// An irb unit is numbered up to 65535 (a VLAN is not), and its lease is kept
// like any other.
func TestDHCPFileIRBUnitAbove4094(t *testing.T) {
	r := svRec("192.0.2.10/24")
	r.If = config.LogicalIf{Device: config.IRBDevice, VLAN: 5000}
	got := svLoad(t, string(encodeDHCPLeases([]runner.DHCPRecord{r}, svNow)), svNow)
	if len(got) != 1 || got[0] != r {
		t.Fatalf("read %+v, wrote %+v", got, r)
	}
	v := svRec("192.0.2.10/24")
	v.If.VLAN = 5000
	if got := svLoad(t, string(encodeDHCPLeases([]runner.DHCPRecord{v}, svNow)), svNow); len(got) != 0 {
		t.Fatalf("a VLAN 5000 was read: %+v", got)
	}
}

// What an ACK would not give is not read either, and what an ACK would
// give leniently is: no router at 0.0.0.0.
func TestLoadDHCPLeasesValues(t *testing.T) {
	text := func(r runner.DHCPRecord) string { return string(encodeDHCPLeases([]runner.DHCPRecord{r}, svNow)) }
	for _, c := range []struct {
		name string
		edit func(*runner.DHCPRecord)
	}{
		{"link-local address", func(r *runner.DHCPRecord) { r.Lease.Addr = netip.MustParsePrefix("169.254.1.1/16") }},
		{"broadcast address", func(r *runner.DHCPRecord) { r.Lease.Addr = netip.MustParsePrefix("255.255.255.255/32") }},
		{"class E address", func(r *runner.DHCPRecord) { r.Lease.Addr = netip.MustParsePrefix("240.0.0.1/4") }},
		{"the network address", func(r *runner.DHCPRecord) { r.Lease.Addr = netip.MustParsePrefix("192.0.2.0/24") }},
		{"the broadcast address of the subnet", func(r *runner.DHCPRecord) { r.Lease.Addr = netip.MustParsePrefix("192.0.2.255/24") }},
		{"an unspecified server", func(r *runner.DHCPRecord) { r.Lease.Server = netip.IPv4Unspecified() }},
		{"a multicast server", func(r *runner.DHCPRecord) { r.Lease.Server = netip.MustParseAddr("224.0.0.1") }},
		{"no server", func(r *runner.DHCPRecord) { r.Lease.Server = netip.Addr{} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := svCapture(t)
			r := svRec("192.0.2.10/24")
			c.edit(&r)
			if got := svLoad(t, text(r), svNow); len(got) != 0 || h.count(slog.LevelWarn, dhcpFileName) != 1 {
				t.Fatalf("read %+v, %d warnings", got, h.count(slog.LevelWarn, dhcpFileName))
			}
		})
	}
	t.Run("router 0.0.0.0 is no router", func(t *testing.T) {
		r := svRec("192.0.2.10/24")
		r.Lease.Router = netip.IPv4Unspecified()
		got := svLoad(t, text(r), svNow)
		if len(got) != 1 || got[0].Lease.Router.IsValid() {
			t.Fatalf("read %+v", got)
		}
	})
	t.Run("a /31 and a /32 are addresses", func(t *testing.T) {
		for _, a := range []string{"192.0.2.0/31", "192.0.2.1/31", "192.0.2.7/32"} {
			if got := svLoad(t, text(svRec(a)), svNow); len(got) != 1 {
				t.Errorf("%s: read %+v", a, got)
			}
		}
	})
}

// A file that is not a plain file is no reason to wait: a FIFO where it
// should be is a warning, and the daemon starts.
func TestLoadDHCPLeasesFIFO(t *testing.T) {
	h := svCapture(t)
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, dhcpFileName), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan []runner.DHCPRecord, 1)
	go func() { done <- LoadDHCPLeases(dir, svNow) }()
	select {
	case got := <-done:
		if len(got) != 0 || h.count(slog.LevelWarn, dhcpFileName) != 1 {
			t.Fatalf("read %+v, %d warnings", got, h.count(slog.LevelWarn, dhcpFileName))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the load waits for a FIFO")
	}
}

// The saver does not read more of the file than the loader does.
func TestDHCPSaverReadsAtMostTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), dhcpFileName)
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), 3*dhcpFileMax), 0o600); err != nil {
		t.Fatal(err)
	}
	w, a := newFakeWrite(), &fakeAfter{}
	s := newDHCPSaver(path)
	s.write, s.after, s.now = w.write, a.after, func() time.Time { return svNow }
	s.load()
	if len(s.onDisk) > dhcpFileMax+1 {
		t.Fatalf("read %d bytes", len(s.onDisk))
	}
	s.changed([]runner.DHCPRecord{svRec("192.0.2.10/24")})
	w.waitWrite(t)
	if !strings.Contains(w.latest(), "192.0.2.10/24") {
		t.Fatal("the lease was not written over a file that is too big")
	}
}

// At a stop the lease is given back when the disk refused it, and the older
// copy of it that is on disk goes too: the next start does not ask for, or
// use, a lease the server has been told is over.
func TestDHCPSaverLastRemovesTheOlderCopy(t *testing.T) {
	older := encodeDHCPLeases([]runner.DHCPRecord{svRec("192.0.2.10/24")}, svNow)
	t.Run("a refusal", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), dhcpFileName)
		if err := os.WriteFile(path, older, 0o600); err != nil {
			t.Fatal(err)
		}
		w, a := newFakeWrite(), &fakeAfter{}
		w.errs = []error{syscall.ENOSPC}
		s := newDHCPSaver(path)
		s.write, s.after, s.now = w.write, a.after, func() time.Time { return svNow }
		if s.last([]runner.DHCPRecord{svRec("192.0.2.20/24")}) {
			t.Fatal("kept")
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the older copy is still there: %v", err)
		}
	})
	t.Run("a disk that answers late", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), dhcpFileName)
		block := make(chan struct{})
		a := &fakeAfter{fast: map[time.Duration]bool{dhcpSaveLast: true}}
		s := newDHCPSaver(path)
		s.write = func(p string, d []byte, private bool) error { <-block; return atomicWrite(p, d, private) }
		s.after, s.now = a.after, func() time.Time { return svNow }
		if s.last([]runner.DHCPRecord{svRec("192.0.2.20/24")}) {
			t.Fatal("kept")
		}
		close(block) // the write ends after the stop gave the lease back
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
				time.Sleep(50 * time.Millisecond)
				if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
					return
				}
			}
		}
		t.Fatal("the late write left a lease on disk that the stop gave back")
	})
}

// A term that no server gives (an expiry thousands of years away, which
// would be read as the infinite lease or overflow a duration) is a bad entry.
func TestLoadDHCPLeasesAbsurdTerm(t *testing.T) {
	good := string(encodeDHCPLeases([]runner.DHCPRecord{svRec("192.0.2.10/24")}, svNow))
	for _, exp := range []string{"9999-01-01T00:00:00Z", "2200-01-01T00:00:00Z"} {
		h := svCapture(t)
		text := strings.Replace(good, `"expires": "2026-01-01T01:00:00Z"`, `"expires": "`+exp+`"`, 1)
		if got := svLoad(t, text, svNow); len(got) != 0 || h.count(slog.LevelWarn, dhcpFileName) != 1 {
			t.Fatalf("expires %s: read %+v, %d warnings", exp, got, h.count(slog.LevelWarn, dhcpFileName))
		}
	}
}
