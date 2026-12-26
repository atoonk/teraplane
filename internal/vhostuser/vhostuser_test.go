package vhostuser

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"
)

// --- shared helpers ---

func serve(t *testing.T) *Server {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "vu.sock")
	s, err := Listen(Config{Socket: sock})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func connect(t *testing.T, s *Server) *Frontend {
	t.Helper()
	f, err := Connect(s.Socket(), FrontendConfig{})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	return f
}

// waitReady blocks until the backend has published a ready device.
func waitReady(t *testing.T, s *Server) *device {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if d := s.Device(); d != nil {
			return d
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("backend device never became ready")
	return nil
}

// waitNewDevice blocks until the backend has published a device other than
// old. After a guest reset the old device stays published until the fresh one
// is ready (the dataplane must always have one to poll), and the frontend's
// messages are sent without waiting for a reply, so waitReady straight after
// the last of them can still see the old device.
func waitNewDevice(t *testing.T, s *Server, old *device) *device {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if d := s.Device(); d != nil && d != old {
			return d
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the backend never published a new device: the reset was not renegotiated")
	return nil
}

// drainRx collects up to max frames the backend received from the guest.
func drainRx(d *device, max int) [][]byte {
	var got [][]byte
	if !d.acquire(0) {
		return nil
	}
	defer d.release(0)
	d.receiveQueue(0, max, nil, func(fr []byte, _ gsoMeta) bool {
		got = append(got, append([]byte(nil), fr...))
		return true
	}, nil)
	return got
}

// pushTx hands frames to the backend to deliver to the guest.
func pushTx(d *device, frames [][]byte) int {
	if !d.acquire(0) {
		return 0
	}
	defer d.release(0)
	i := 0
	sent, _ := d.transmitQueue(0, func() ([]byte, bool) {
		if i < len(frames) {
			f := frames[i]
			i++
			return f, true
		}
		return nil, false
	})
	return sent
}

func ethFrame(tag byte, n int) []byte {
	f := make([]byte, n)
	for i := range f {
		f[i] = tag ^ byte(i)
	}
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, tag})
	return f
}

// --- the round trip: guest->backend and backend->guest ---

func TestRoundTrip(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	d := waitReady(t, s)

	// guest transmits three frames; the backend must receive them intact,
	// virtio-net header stripped.
	want := [][]byte{ethFrame(1, 64), ethFrame(2, 500), ethFrame(3, 1514)}
	for _, w := range want {
		if err := f.Inject(w); err != nil {
			t.Fatalf("inject: %v", err)
		}
	}
	got := waitFrames(t, func() [][]byte { return drainRx(d, 16) }, len(want))
	if len(got) != len(want) {
		t.Fatalf("backend received %d frames, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Fatalf("frame %d mismatch: got %d bytes, want %d", i, len(got[i]), len(want[i]))
		}
	}

	// backend transmits back to the guest.
	reply := [][]byte{ethFrame(9, 100), ethFrame(8, 1000)}
	if n := pushTx(d, reply); n != len(reply) {
		t.Fatalf("backend transmitted %d, want %d", n, len(reply))
	}
	rgot := f.Recv(time.Now().Add(2 * time.Second))
	if len(rgot) != len(reply) {
		t.Fatalf("guest received %d frames, want %d", len(rgot), len(reply))
	}
	for i := range reply {
		if !bytes.Equal(rgot[i], reply[i]) {
			t.Fatalf("reply %d mismatch", i)
		}
	}
	if s.Panics() != 0 {
		t.Fatalf("backend recovered %d panics", s.Panics())
	}
}

// waitFrames retries a drain until it yields at least want frames or times out —
// the backend processes the frontend's messages asynchronously.
func waitFrames(t *testing.T, drain func() [][]byte, want int) [][]byte {
	t.Helper()
	var all [][]byte
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		all = append(all, drain()...)
		if len(all) >= want {
			return all
		}
		time.Sleep(time.Millisecond)
	}
	return all
}
