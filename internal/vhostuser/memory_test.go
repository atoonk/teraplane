package vhostuser

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/robustness"
)

// The translator is the security choke point: it must map only spans that lie
// wholly within a mapped region and reject everything else (out of range,
// spanning a boundary, zero length, or wrapping uint64).
func TestTranslateBounds(t *testing.T) {
	mt := &memTable{regions: []memRegion{
		{gpa: 0x1000, hva: 0x50000, size: 0x1000, mem: make([]byte, 0x1000)},
		{gpa: 0x8000, hva: 0x90000, size: 0x2000, mem: make([]byte, 0x2000)},
	}}
	ok := func(name string, got []byte, valid, want bool, wantLen int) {
		if valid != want {
			t.Fatalf("%s: valid=%v, want %v", name, valid, want)
		}
		if valid && len(got) != wantLen {
			t.Fatalf("%s: len %d, want %d", name, len(got), wantLen)
		}
	}
	// GPA
	g, v := mt.translateGPA(0x1000, 0x100)
	ok("gpa-in-range", g, v, true, 0x100)
	g, v = mt.translateGPA(0x1f00, 0x100) // ends exactly at region end
	ok("gpa-at-end", g, v, true, 0x100)
	_, v = mt.translateGPA(0x1f00, 0x200) // spans past region end
	ok("gpa-span-past", nil, v, false, 0)
	_, v = mt.translateGPA(0x3000, 0x10) // between regions
	ok("gpa-gap", nil, v, false, 0)
	_, v = mt.translateGPA(0x1000, 0) // zero length
	ok("gpa-zero-len", nil, v, false, 0)
	_, v = mt.translateGPA(^uint64(0)-4, 0x10) // wraps
	ok("gpa-wrap", nil, v, false, 0)
	g, v = mt.translateGPA(0x9000, 0x1000) // second region
	ok("gpa-region2", g, v, true, 0x1000)
	// HVA
	_, v = mt.translateHVA(0x50000, 0x1001) // one past region
	ok("hva-past", nil, v, false, 0)
	g, v = mt.translateHVA(0x50000, 0x1000)
	ok("hva-full", g, v, true, 0x1000)
}

// A translated slice must alias the region's memory (a write is visible), and
// must never extend past it.
func TestTranslateAliases(t *testing.T) {
	mt := &memTable{regions: []memRegion{{gpa: 0, hva: 0, size: 64, mem: make([]byte, 64)}}}
	s, ok := mt.translateGPA(8, 4)
	if !ok {
		t.Fatal("translate failed")
	}
	s[0] = 0xab
	if mt.regions[0].mem[8] != 0xab {
		t.Fatal("translated slice does not alias the region")
	}
	if cap(s) > 4 && &s[0] == &mt.regions[0].mem[8] && len(s) != 4 {
		t.Fatalf("slice len %d, want 4", len(s))
	}
}

func waitDisconnected(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if up, _ := s.LinkState(); !up && !s.Connected() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("frontend never disconnected")
}

// Repeated connect/forward/disconnect must not leak fds, mmaps, or goroutines —
// a device is released when its frontend leaves.
func TestReconnectChurnNoLeak(t *testing.T) {
	s := serve(t)
	// warm up one cycle so first-time allocations don't count.
	f, err := Connect(s.Socket(), FrontendConfig{})
	if err != nil {
		t.Fatalf("warmup connect: %v", err)
	}
	waitReady(t, s)
	f.Close()
	waitDisconnected(t, s)

	base := robustness.Take()
	for i := 0; i < 40; i++ {
		f, err := Connect(s.Socket(), FrontendConfig{})
		if err != nil {
			t.Fatalf("cycle %d connect: %v", i, err)
		}
		d := waitReady(t, s)
		_ = f.Inject(ethFrame(byte(i), 256))
		drainRx(d, 8)
		f.Close()
		waitDisconnected(t, s)
	}
	if d := robustness.Take().Since(base); d.Leaked(0, 0) {
		t.Fatalf("reconnect churn leaked: %s (retired devices / eventfds / mmaps not reclaimed)", d)
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
}
