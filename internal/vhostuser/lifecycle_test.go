package vhostuser

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// waitGone blocks until the backend has dropped the connection (Device() nil).
// The link goes down a moment after the device is withdrawn.
func waitGone(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if up, _ := s.LinkState(); !up && s.Device() == nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("connection was not dropped")
}

// memTablePayload builds a SET_MEM_TABLE payload for one region at the given gpa.
func (f *Frontend) memTablePayload(gpa uint64) []byte {
	p := make([]byte, 8+32)
	le.PutUint32(p[0:4], 1)
	le.PutUint64(p[8:16], gpa)
	le.PutUint64(p[16:24], uint64(len(f.region)))
	le.PutUint64(p[24:32], f.base)
	return p
}

// TestRejectLiveConfigChanges: once the device is live, a message that would
// CHANGE worker-visible configuration is refused and the connection dropped —
// never applied under a running worker. Each case uses its own connection.
func TestRejectLiveConfigChanges(t *testing.T) {
	cases := map[string]func(f *Frontend){
		// a DIFFERENT feature word (drop CSUM) would change hdrLen/csumRX under a worker.
		"features-changed": func(f *Frontend) {
			_ = f.send(reqSetFeatures, u64le(backendFeatures&^(1<<featVirtioNetCsum)), nil)
		},
		"proto-feats-changed": func(f *Frontend) { _ = f.send(reqSetProtocolFeatures, u64le(0), nil) },
		// a DIFFERENT memory layout (new gpa) would unmap guest RAM under a worker.
		"mem-table-changed": func(f *Frontend) { _ = f.send(reqSetMemTable, f.memTablePayload(0x40000000), []int{f.memfd}) },
		"vring-addr-q0":     func(f *Frontend) { _ = f.send(reqSetVringAddr, make([]byte, 40), nil) },
		"vring-num-q0":      func(f *Frontend) { _ = f.send(reqSetVringNum, vringState(0, 256), nil) },
		"vring-base-q0":     func(f *Frontend) { _ = f.send(reqSetVringBase, vringState(0, 0), nil) },
	}
	for name, hostile := range cases {
		t.Run(name, func(t *testing.T) {
			s := serve(t)
			f := connect(t, s)
			waitReady(t, s)
			hostile(f)
			waitGone(t, s)
			if s.Rejects() == 0 {
				t.Fatalf("%s: not counted as a rejection", name)
			}
			if s.Panics() != 0 {
				t.Fatalf("%s: panics=%d", name, s.Panics())
			}
		})
	}
}

// TestAcceptIdempotentResends: real QEMU re-sends the SAME SET_FEATURES /
// SET_MEM_TABLE (and SET_OWNER) while initializing each queue pair's vhost_dev
// over one connection. These are no-ops and must be ACCEPTED — the connection
// stays up and nothing is counted as a rejection.
func TestAcceptIdempotentResends(t *testing.T) {
	resend := map[string]func(f *Frontend){
		"features-same":    func(f *Frontend) { _ = f.send(reqSetFeatures, u64le(backendFeatures), nil) },
		"proto-feats-same": func(f *Frontend) { _ = f.send(reqSetProtocolFeatures, u64le(backendProtocolFeatures), nil) },
		"mem-table-same":   func(f *Frontend) { _ = f.sendMemTable() },
		"set-owner":        func(f *Frontend) { _ = f.send(reqSetOwner, nil, nil) },
	}
	for name, again := range resend {
		t.Run(name, func(t *testing.T) {
			s := serve(t)
			f := connect(t, s)
			d := waitReady(t, s)
			again(f)
			time.Sleep(50 * time.Millisecond)
			if !s.Connected() {
				t.Fatalf("%s: idempotent re-send dropped the connection", name)
			}
			if s.Rejects() != 0 {
				t.Fatalf("%s: idempotent re-send counted as a rejection (%d)", name, s.Rejects())
			}
			// the datapath still works after the re-send.
			if err := f.Inject(ethFrame(0x5a, 128)); err != nil {
				t.Fatalf("inject: %v", err)
			}
			if got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1); len(got) < 1 {
				t.Fatalf("%s: datapath broken after re-send", name)
			}
			if s.Panics() != 0 {
				t.Fatalf("%s: panics=%d", name, s.Panics())
			}
		})
	}
}

// TestQuiesceAllowedAfterLive: GET_VRING_BASE (the standard stop) is NOT a
// rejected transition — it clears the ring atomically so the frontend can quiesce
// a live ring. The connection stays up and nothing is counted as a rejection.
func TestQuiesceAllowedAfterLive(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	waitReady(t, s)
	if err := f.send(reqGetVringBase, vringState(txVring(0), 0), nil); err != nil {
		t.Fatalf("send: %v", err)
	}
	// give the control goroutine a moment; the connection must remain up.
	time.Sleep(50 * time.Millisecond)
	if !s.Connected() {
		t.Fatal("GET_VRING_BASE dropped the connection (should quiesce, not reject)")
	}
	if s.Rejects() != 0 {
		t.Fatalf("GET_VRING_BASE counted as a rejection (%d)", s.Rejects())
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
}

// TestWorkerSafeDuringHostileMemTable is the race oracle (run under -race): a
// worker drains/transmits on the live device while a hostile frontend fires a
// post-publish SET_MEM_TABLE. Before the guard this unmapped guest RAM under the
// worker (SIGBUS) and raced d.mem/d.hdrLen; now it is rejected before any mutation
// and the worker runs to a clean stop.
func TestWorkerSafeDuringHostileMemTable(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	waitReady(t, s)

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if dev := s.Device(); dev != nil && dev.acquire(1) {
				dev.receiveQueue(0, 16, nil, func([]byte, gsoMeta) bool { return true }, nil)
				dev.transmitQueue(0, func() ([]byte, bool) { return nil, false })
				dev.release(1)
			}
		}
	}()

	for i := 0; i < 40; i++ {
		_ = f.Inject(ethFrame(byte(i), 300))
	}
	// A CHANGED memory layout post-publish must be rejected, not unmapped under the worker.
	_ = f.send(reqSetMemTable, f.memTablePayload(0x40000000), []int{f.memfd})

	waitGone(t, s)
	close(stop)
	<-done
	if s.Rejects() == 0 {
		t.Fatal("hostile SET_MEM_TABLE was not rejected")
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
}

// TestReconnectAfterRejection: after a live-mutation drop, a fresh connection
// completes a clean handshake and forwards again — the retire path leaves no
// wedged state.
func TestReconnectAfterRejection(t *testing.T) {
	s := serve(t)
	f1 := connect(t, s)
	waitReady(t, s)
	_ = f1.send(reqSetMemTable, f1.memTablePayload(0x40000000), []int{f1.memfd}) // changed -> rejected -> drop
	waitGone(t, s)
	f1.Close()

	f2 := connect(t, s)
	d := waitReady(t, s)
	if err := f2.Inject(ethFrame(0x7a, 128)); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1); len(got) < 1 {
		t.Fatal("reconnected frontend cannot forward")
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
}

// TestNoFdVringCallAccepted: SET_VRING_CALL with the "no fd" bit (0x100) is how
// QEMU tells a backend the guest polls (a DPDK guest). Its index is the low 8
// bits; read as a u32 it named ring 257, was refused as out of range, and the
// connection dropped, so a DPDK guest could not attach without QEMU reconnect.
func TestNoFdVringCallAccepted(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	d := waitReady(t, s)
	if err := f.send(reqSetVringCall, u64le(0x100|1), nil); err != nil {
		t.Fatalf("send: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if !s.Connected() || s.Rejects() != 0 || s.Panics() != 0 {
		t.Fatalf("no-fd SET_VRING_CALL: connected=%v rejects=%d panics=%d", s.Connected(), s.Rejects(), s.Panics())
	}
	if fd := d.vrings[1].callfd.Load(); fd != -1 {
		t.Fatalf("ring 1 callfd %d, want -1 (no fd: the guest polls)", fd)
	}
	if err := f.Inject(ethFrame(0x3c, 128)); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1); len(got) < 1 {
		t.Fatal("datapath broken after a no-fd SET_VRING_CALL")
	}
}

// TestResetRenegotiatesOnSameConnection: a guest that stops every ring
// (GET_VRING_BASE) and negotiates different features is resetting its device,
// as when its kernel virtio-net driver hands over to DPDK. The backend retires
// the old device and continues the SAME connection on a fresh one; it used to
// drop the connection ("SET_FEATURES after go-live"), which left the VM with
// no network unless QEMU had been started with reconnect=1.
func TestResetRenegotiatesOnSameConnection(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	d1 := waitReady(t, s)
	for v := 0; v < f.nv(); v++ {
		if _, err := f.call(reqGetVringBase, vringState(v, 0)); err != nil {
			t.Fatalf("GET_VRING_BASE %d: %v", v, err)
		}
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
	for qp := 0; qp < f.pairs; qp++ {
		f.prepostRX(rxVring(qp))
	}
	d2 := waitNewDevice(t, s, d1)
	if d2.features != f.features || d2.csumRX {
		t.Fatalf("new device features %#x csumRX=%v, want %#x without CSUM", d2.features, d2.csumRX, f.features)
	}
	if s.Rejects() != 0 || s.Panics() != 0 {
		t.Fatalf("rejects=%d panics=%d", s.Rejects(), s.Panics())
	}
	if err := f.Inject(ethFrame(0x4d, 128)); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if got := waitFrames(t, func() [][]byte { return drainRx(d2, 8) }, 1); len(got) < 1 {
		t.Fatal("renegotiated device cannot forward")
	}
}

// TestFeatureChangeWhileRingsActiveStillRefused: the reset path opens only
// when every ring is stopped; a feature change under a running ring is still a
// change under a worker, refused and dropped as before.
func TestFeatureChangeWhileRingsActiveStillRefused(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	waitReady(t, s)
	if _, err := f.call(reqGetVringBase, vringState(0, 0)); err != nil { // stop only ring 0
		t.Fatalf("GET_VRING_BASE: %v", err)
	}
	_ = f.send(reqSetFeatures, u64le(backendFeatures&^(1<<featVirtioNetCsum)), nil)
	waitGone(t, s)
	if s.Rejects() == 0 {
		t.Fatal("not counted as a rejection")
	}
}

// TestQEMUResetSequence replays what QEMU sends when a guest's driver resets
// the device (kernel virtio-net handing over to DPDK testpmd), captured on the
// Frankfurt pair: GET_VRING_BASE on every ring, SET_VRING_ENABLE 1 on every
// ring, then the new driver's SET_FEATURES, memory table and ring addresses,
// with no further enable. Two things used to go wrong. The enable revived each
// stopped ring at the old driver's addresses (a worker writing into freed
// guest descriptors), and the feature change was then refused as "after
// go-live", dropping the connection and the VM's network with it.
func TestQEMUResetSequence(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	d1 := waitReady(t, s)
	for v := 0; v < f.nv(); v++ {
		if _, err := f.call(reqGetVringBase, vringState(v, 0)); err != nil {
			t.Fatalf("GET_VRING_BASE %d: %v", v, err)
		}
	}
	for v := 0; v < f.nv(); v++ {
		if err := f.send(reqSetVringEnable, vringState(v, 1), nil); err != nil {
			t.Fatalf("SET_VRING_ENABLE %d: %v", v, err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	for v := 0; v < f.nv(); v++ {
		if d1.vrings[v].active.Load() {
			t.Fatalf("ring %d is active again at the old driver's addresses after a bare enable", v)
		}
	}
	f.features = backendFeatures &^ (1 << featVirtioNetCsum)
	if err := f.send(reqSetFeatures, u64le(f.features), nil); err != nil {
		t.Fatalf("SET_FEATURES: %v", err)
	}
	if err := f.sendMemTable(); err != nil {
		t.Fatalf("mem table: %v", err)
	}
	for v := 0; v < f.nv(); v++ {
		l := f.lay[v]
		f.send(reqSetVringNum, vringState(v, int(f.num)), nil)
		addr := make([]byte, 40)
		le.PutUint32(addr[0:4], uint32(v))
		le.PutUint64(addr[8:16], f.base+uint64(l.descOff))
		le.PutUint64(addr[16:24], f.base+uint64(l.usedOff))
		le.PutUint64(addr[24:32], f.base+uint64(l.availOff))
		f.send(reqSetVringAddr, addr, nil)
		f.send(reqSetVringBase, vringState(v, 0), nil)
		kick, _ := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		f.send(reqSetVringKick, u64le(uint64(v)), []int{kick})
		f.kickFDs[v] = kick
		f.send(reqSetVringCall, u64le(0x100|uint64(v)), nil) // a polling guest: no fd
	}
	for qp := 0; qp < f.pairs; qp++ {
		f.prepostRX(rxVring(qp))
	}
	d2 := waitNewDevice(t, s, d1)
	if d2.features != f.features {
		t.Fatalf("renegotiated device features %#x, want %#x", d2.features, f.features)
	}
	if s.Rejects() != 0 || s.Panics() != 0 || !s.Connected() {
		t.Fatalf("rejects=%d panics=%d connected=%v", s.Rejects(), s.Panics(), s.Connected())
	}
	if err := f.Inject(ethFrame(0x6e, 128)); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if got := waitFrames(t, func() [][]byte { return drainRx(d2, 8) }, 1); len(got) < 1 {
		t.Fatal("the reset device cannot forward")
	}
}
