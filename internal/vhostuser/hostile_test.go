package vhostuser

// The frontend (QEMU) and everything it puts in guest memory are UNTRUSTED. These
// tests drive malformed protocol messages, invalid memory regions, out-of-range
// and looping descriptors, bad ring indices, truncated headers, and mid-traffic
// disconnects, and assert the backend rejects each cleanly: no crash, no
// recovered panic (Panics()==0 — the root checks reject it, not just the
// backstop), no out-of-bounds access, and the server survives to serve the next
// frontend.

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/shmguard"
	"golang.org/x/sys/unix"
)

// --- raw control channel (to send hand-crafted protocol messages) ---

func rawDial(t *testing.T, s *Server) *msgConn {
	t.Helper()
	fd, err := dialStream(s.Socket())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return &msgConn{fd: fd}
}

func (mc *msgConn) sendMsg(req request, flags uint32, payload []byte, fds []int) {
	h := encodeHeader(header{req: req, flags: flags, size: uint32(len(payload))})
	_ = mc.sendRaw(append(h, payload...), fds)
}

// expectDropped asserts the backend closed the connection (our next recv sees
// EOF/error) and did not panic, then verifies the server still serves.
func expectDropped(t *testing.T, s *Server, mc *msgConn) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	_ = unix.SetNonblock(mc.fd, false)
	dropped := false
	for time.Now().Before(deadline) {
		if _, _, _, err := mc.recv(); err != nil {
			dropped = true
			break
		}
	}
	mc.close()
	if !dropped {
		t.Fatal("backend did not drop the hostile connection")
	}
	settle()
	if s.Panics() != 0 {
		t.Fatalf("backend recovered %d panic(s) — a hostile input should reject cleanly", s.Panics())
	}
	roundTripOnce(t, s) // the accept loop must still work
}

func settle() { time.Sleep(20 * time.Millisecond) }

// roundTripOnce connects a well-behaved frontend and forwards one frame each
// way, proving the server is alive and correct.
func roundTripOnce(t *testing.T, s *Server) {
	t.Helper()
	f, err := Connect(s.Socket(), FrontendConfig{})
	if err != nil {
		t.Fatalf("post-hostile connect: %v", err)
	}
	defer f.Close()
	d := waitReady(t, s)
	w := ethFrame(0x55, 128)
	_ = f.Inject(w)
	got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1)
	if len(got) != 1 {
		t.Fatalf("server not forwarding after hostile input (got %d frames)", len(got))
	}
}

// --- malformed protocol messages ---

func TestHostileProtocolMessages(t *testing.T) {
	cases := []struct {
		name    string
		req     request
		flags   uint32
		payload []byte
	}{
		{"unknown-request", request(9999), flagVersion1, nil},
		{"bad-version", reqSetOwner, 0 /*version 0*/, nil},
		{"short-set-features", reqSetFeatures, flagVersion1, []byte{1, 2, 3}}, // needs 8
		{"short-vring-num", reqSetVringNum, flagVersion1, []byte{0, 0, 0, 0}}, // needs 8
		{"vring-index-oob", reqSetVringNum, flagVersion1, append(u32le(99), u32le(256)...)},
		{"oversized-size", reqSetOwner, flagVersion1, make([]byte, maxPayload+1)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := serve(t)
			mc := rawDial(t, s)
			if c.name == "oversized-size" {
				// craft a header claiming a huge size but send no body — the
				// backend must reject on the size guard, not hang or allocate.
				h := encodeHeader(header{req: c.req, flags: c.flags, size: maxPayload + 1})
				_ = mc.sendRaw(h, nil)
			} else {
				mc.sendMsg(c.req, c.flags, c.payload, nil)
			}
			expectDropped(t, s, mc)
		})
	}
}

// truncated header (fewer than 12 bytes) then close.
func TestHostileTruncatedHeader(t *testing.T) {
	s := serve(t)
	mc := rawDial(t, s)
	_ = mc.sendRaw([]byte{1, 2, 3}, nil) // 3-byte "header"
	mc.close()
	settle()
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
	roundTripOnce(t, s)
}

// --- invalid memory regions ---

func TestHostileMemTable(t *testing.T) {
	mkMem := func(nregions uint32, gpa, size, hva, off uint64, fd int) ([]byte, []int) {
		p := make([]byte, 8+32)
		le.PutUint32(p[0:4], nregions)
		le.PutUint64(p[8:16], gpa)
		le.PutUint64(p[16:24], size)
		le.PutUint64(p[24:32], hva)
		le.PutUint64(p[32:40], off)
		var fds []int
		if fd >= 0 {
			fds = []int{fd}
		}
		return p, fds
	}
	smallFd := func(t *testing.T, size int) int {
		fd, _ := unix.MemfdCreate("hostile", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		unix.Ftruncate(fd, int64(size))
		if err := shmguard.Seal(fd); err != nil {
			unix.Close(fd)
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		return fd
	}

	t.Run("size-zero", func(t *testing.T) {
		s := serve(t)
		mc := rawDial(t, s)
		p, fds := mkMem(1, 0, 0 /*size 0*/, 0x1000, 0, dupFd(smallFd(t, 4096)))
		mc.sendMsg(reqSetMemTable, flagVersion1, p, fds)
		expectDropped(t, s, mc)
	})
	t.Run("size-exceeds-fd", func(t *testing.T) {
		s := serve(t)
		mc := rawDial(t, s)
		p, fds := mkMem(1, 0, 1<<20 /*1MB claim*/, 0x1000, 0, dupFd(smallFd(t, 4096)))
		mc.sendMsg(reqSetMemTable, flagVersion1, p, fds)
		expectDropped(t, s, mc)
	})
	t.Run("too-many-regions", func(t *testing.T) {
		s := serve(t)
		mc := rawDial(t, s)
		p := make([]byte, 8)
		le.PutUint32(p[0:4], maxRegions+1)
		mc.sendMsg(reqSetMemTable, flagVersion1, p, nil)
		expectDropped(t, s, mc)
	})
	t.Run("region-fd-mismatch", func(t *testing.T) {
		s := serve(t)
		mc := rawDial(t, s)
		p, _ := mkMem(1, 0, 4096, 0x1000, 0, -1) // claims 1 region, sends 0 fds
		mc.sendMsg(reqSetMemTable, flagVersion1, p, nil)
		expectDropped(t, s, mc)
	})
	t.Run("address-overflow", func(t *testing.T) {
		s := serve(t)
		mc := rawDial(t, s)
		p, fds := mkMem(1, ^uint64(0)-100 /*gpa near max*/, 4096, 0x1000, 0, dupFd(smallFd(t, 4096)))
		mc.sendMsg(reqSetMemTable, flagVersion1, p, fds)
		expectDropped(t, s, mc)
	})
}

func dupFd(fd int) int { n, _ := unix.Dup(fd); return n }

// --- out-of-range / looping / truncated descriptors (valid handshake first) ---

// hostileTXDesc posts a guest-TX descriptor with caller-chosen fields, bypassing
// the safe Inject.
func (f *Frontend) hostileTXDesc(gpa uint64, ln uint32, flags, next uint16) {
	v := txVring(0)
	l := f.lay[v]
	c := &f.cur[v]
	slot := int(c.slot % f.num)
	c.slot++
	f.setDesc(l, slot, gpa, ln, flags, next)
	le.PutUint16(f.region[l.availOff+4+int(c.avail%f.num)*2:], uint16(slot))
	c.avail++
	storeU16(f.region[l.availOff+2:], c.avail)
}

// hostileLoop posts a self-referential descriptor chain (NEXT -> same slot).
func (f *Frontend) hostileLoop() {
	v := txVring(0)
	l := f.lay[v]
	c := &f.cur[v]
	slot := int(c.slot % f.num)
	c.slot++
	f.setDesc(l, slot, f.bufGPA(v, slot), uint32(f.bufSize), descNext, uint16(slot))
	le.PutUint16(f.region[l.availOff+4+int(c.avail%f.num)*2:], uint16(slot))
	c.avail++
	storeU16(f.region[l.availOff+2:], c.avail)
}

// forceAvailIdx sets the guest-TX avail.idx to an arbitrary value.
func (f *Frontend) forceAvailIdx(v uint16) {
	storeU16(f.region[f.lay[txVring(0)].availOff+2:], v)
}

func TestHostileDescriptors(t *testing.T) {
	cases := map[string]func(f *Frontend){
		"gpa-out-of-range": func(f *Frontend) { f.hostileTXDesc(1<<40, 64, 0, 0) },
		"len-huge":         func(f *Frontend) { f.hostileTXDesc(f.bufGPA(txVring(0), 0), 1<<30, 0, 0) },
		"gpa-overflow":     func(f *Frontend) { f.hostileTXDesc(^uint64(0)-10, 64, 0, 0) },
		"indirect-refused": func(f *Frontend) { f.hostileTXDesc(f.bufGPA(txVring(0), 0), 64, descIndirect, 0) },
		"loop-chain":       func(f *Frontend) { f.hostileLoop() },
		"bogus-avail-idx":  func(f *Frontend) { f.forceAvailIdx(60000) },
		"head-index-past-num": func(f *Frontend) {
			v := txVring(0)
			l := f.lay[v]
			c := &f.cur[v]
			le.PutUint16(f.region[l.availOff+4+int(c.avail%f.num)*2:], 9999) // head >= num at the cursor slot
			c.avail++
			storeU16(f.region[l.availOff+2:], c.avail)
		},
	}
	for name, corrupt := range cases {
		t.Run(name, func(t *testing.T) {
			s := serve(t)
			f := connect(t, s)
			d := waitReady(t, s)
			corrupt(f)
			// draining must not crash / OOB; the hostile chain is dropped.
			var count int
			done := make(chan struct{})
			go func() {
				count = len(drainRx(d, 64))
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("receive hung on hostile descriptors")
			}
			_ = count
			if s.Panics() != 0 {
				t.Fatalf("panics=%d on %s", s.Panics(), name)
			}
			// a subsequent VALID frame must still forward.
			w := ethFrame(0x33, 200)
			_ = f.Inject(w)
			if got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1); len(got) < 1 {
				t.Fatal("backend stopped forwarding after a hostile descriptor")
			}
		})
	}
}

func TestTruncatedVirtioHeader(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	d := waitReady(t, s)
	// a descriptor shorter than the virtio-net header — no frame, must be dropped.
	f.hostileTXDesc(f.bufGPA(txVring(0), 0), 4 /*< hdrLen*/, 0, 0)
	got := drainRx(d, 8)
	if len(got) != 0 {
		t.Fatalf("truncated-header buffer yielded %d frames, want 0", len(got))
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
}

// --- disconnect during activity ---

func TestDisconnectDuringActivity(t *testing.T) {
	s := serve(t)
	for i := 0; i < 20; i++ {
		f, err := Connect(s.Socket(), FrontendConfig{})
		if err != nil {
			t.Fatalf("connect %d: %v", i, err)
		}
		waitReady(t, s)
		_ = f.Inject(ethFrame(byte(i), 300))
		f.Close() // disconnect mid-traffic (frame may or may not be drained)
		// the backend must handle the abrupt close and be ready for the next.
		deadline := time.Now().Add(time.Second)
		for s.Connected() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d after 20 disconnect cycles", s.Panics())
	}
	roundTripOnce(t, s)
}
