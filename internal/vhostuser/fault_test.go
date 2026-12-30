package vhostuser

import (
	"bytes"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/shmguard/shmtest"
)

// Tests of a guest whose memory goes away: the frontend truncates the file,
// and the backend's next access to a page that is gone faults.

func connectUnsealed(t *testing.T, s *Server, cfg FrontendConfig) *Frontend {
	t.Helper()
	cfg.Unsealed = true
	f, err := Connect(s.Socket(), cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	return f
}

func debugDP(worker int) *dataplane.Dataplane {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1, PoolSize: 1024})
	dp.Pool.EnableDebug()
	dp.SetWorkerID(worker)
	return dp
}

func bigFrame(n, seq int) []byte { return bytes.Repeat([]byte{byte(seq + 1)}, n) }

func plainBuf(t *testing.T, dp *dataplane.Dataplane, b []byte) dataplane.BufferID {
	t.Helper()
	id, ok := dp.Pool.Alloc()
	if !ok {
		t.Fatal("pool empty")
	}
	copy(dp.Pool.Data(id)[dataplane.Headroom:], b)
	dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(b)), 0)
	return id
}

func superBuf(t *testing.T, dp *dataplane.Dataplane, payload int) dataplane.BufferID {
	t.Helper()
	b, hdrLen, csumStart := buildTCP4(payload, 0x1000, tcpFlagACK)
	id, ok := dp.Pool.AllocChainFrom(b)
	if !ok {
		t.Fatal("pool empty")
	}
	dp.Pool.Meta(id).GSOType = virtioNetHdrGSOTCPV4
	dp.Pool.SetGSO(id, virtioNetHdrFNeedsCsum, 1448, hdrLen, csumStart, 16)
	return id
}

// pageSize is what a file can be cut at.
var pageSize = os.Getpagesize()

// splitBuffer moves ring v's buffers so that a page begins n bytes into slot
// k's, whatever the page size, and returns where: a file cut there keeps k
// buffers whole. It comes before anything is written to the buffers.
func splitBuffer(f *Frontend, v, k, n int) (cut int64) {
	at := int(f.bufGPA(v, k)) + n
	page := (at + pageSize - 1) &^ (pageSize - 1)
	f.lay[v].bufOff += page - at
	if v%2 == 0 { // the guest's receive ring: its buffers are posted already
		for s := 0; s < int(f.num); s++ {
			f.setDesc(f.lay[v], s, f.bufGPA(v, s), uint32(f.rxBufSize), descWrite, 0)
		}
	}
	return int64(page)
}

// gone waits for the device to be retired, and checks that it was one fault,
// said once, that nothing panicked and that the link fell once.
func gone(t *testing.T, s *Server, log *logged, gen uint64) {
	t.Helper()
	waitGone(t, s)
	deadline := time.Now().Add(5 * time.Second)
	for log.faults(s.cfg.Name) != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := log.faults(s.cfg.Name); n != 1 {
		t.Errorf("%d log lines, want 1", n)
	}
	if n := s.PeerFaults(); n != 1 {
		t.Errorf("PeerFaults = %d, want 1", n)
	}
	if n := s.Panics(); n != 0 {
		t.Errorf("Panics = %d, want 0", n)
	}
	if up, g := s.LinkState(); up || g != gen {
		t.Errorf("link up=%v gen=%d, want down in generation %d", up, g, gen)
	}
}

func full(t *testing.T, dp *dataplane.Dataplane) {
	t.Helper()
	if n, want := dp.Pool.NumFree(), dp.Pool.Cap(); n != want {
		t.Errorf("pool has %d of %d buffers free", n, want)
	}
}

func armed() bool {
	v := debug.SetPanicOnFault(true)
	debug.SetPanicOnFault(v)
	return v
}

// TestRxFaultKeepsWhatWasDelivered: two interfaces fill one frame and the
// second one's memory goes away part way through its batch. The packets of
// the first and the completed packets of the second are in the frame, whole
// and once each.
func TestRxFaultKeepsWhatWasDelivered(t *testing.T) {
	const ln, whole = 1500, 9
	log := captureLog(t)
	a, b := serveNamed(t, "a"), serveNamed(t, "b")
	fa, fb := connect(t, a), connectUnsealed(t, b, FrontendConfig{})
	waitGen(t, a, 1)
	waitGen(t, b, 1)
	cut := splitBuffer(fb, txVring(0), whole, 1000)
	for i := 0; i < 5; i++ {
		if err := fa.Inject(bigFrame(ln, 100+i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 20; i++ {
		if err := fb.Inject(bigFrame(ln, i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := fb.Truncate(cut); err != nil {
		t.Fatal(err)
	}
	dp := debugDP(1)
	mp := NewMultiPort(a.QueuePort(0), b.QueuePort(0))
	f := dp.GetFrame()
	if n := mp.Read(dp, f, 64); n != 5+whole || f.N != n {
		t.Fatalf("Read = %d with %d in the frame, want 5 + %d", n, f.N, whole)
	}
	for i := 0; i < f.N; i++ {
		want, from := bigFrame(ln, 100+i), uint16(0)
		if i >= 5 {
			want, from = bigFrame(ln, i-5), 1
		}
		m := dp.Pool.Meta(f.Buffers[i])
		if !bytes.Equal(dp.Pool.Bytes(f.Buffers[i], m), want) || m.InputIf != from {
			t.Fatalf("packet %d is not the one sent (from %d)", i, m.InputIf)
		}
	}
	if used := dp.Pool.Cap() - dp.Pool.NumFree(); used != f.N {
		t.Fatalf("%d buffers in use, %d in the frame", used, f.N)
	}
	dp.Pool.FreeN(f.Buffers[:f.N]) // a buffer in there twice panics
	full(t, dp)
	if armed() {
		t.Error("the worker is left armed")
	}
	gone(t, b, log, 1)
	if up, _ := a.LinkState(); !up || a.PeerFaults() != 0 {
		t.Error("the other interface was touched")
	}
}

// TestRxFaultInSuperFrame: guest memory goes away while a super-frame is
// copied from it into a chain, with the head and at least one tail allocated.
// The frame before it is delivered and the partial chain is freed. The
// gathered path, which a fragmented header takes, has no chain yet.
func TestRxFaultInSuperFrame(t *testing.T) {
	defer SetGSOPassthrough(SetGSOPassthrough(true))
	for _, gathered := range []bool{false, true} {
		log := captureLog(t)
		s := serveNamed(t, "vm0")
		f := connectUnsealed(t, s, FrontendConfig{BufSize: 1 << 16})
		waitGen(t, s, 1)
		slot := 1 // the one the super-frame's data is in
		if gathered {
			slot = 2
		}
		cut := splitBuffer(f, txVring(0), slot, 8000)
		if err := f.Inject(bigFrame(100, 1)); err != nil {
			t.Fatal(err)
		}
		super, hdrLen, csumStart := buildTCP4(9000, 0x1000, tcpFlagACK)
		if gathered {
			injectSplitGSO(f, super, 1448, hdrLen, csumStart, 6)
		} else if err := f.InjectQGSO(0, super, virtioNetHdrGSOTCPV4, 1448, hdrLen, csumStart); err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(cut); err != nil {
			t.Fatal(err)
		}
		dp := debugDP(1)
		fr := dp.GetFrame()
		if n := s.QueuePort(0).Read(dp, fr, 64); n != 1 || fr.N != 1 {
			t.Fatalf("gathered=%v: Read = %d, want the one ordinary frame", gathered, n)
		}
		if used := dp.Pool.Cap() - dp.Pool.NumFree(); used != 1 {
			t.Fatalf("gathered=%v: %d buffers in use, want 1", gathered, used)
		}
		dp.Pool.FreeN(fr.Buffers[:fr.N])
		full(t, dp)
		gone(t, s, log, 1)
		s.Close()
	}
}

// TestTxFaultMixedBatch: a batch of ordinary frames and super-frames, with
// the guest's memory gone at different points of it. Every head is freed once
// with its chain, and every frame the guest was not shown is a drop.
func TestTxFaultMixedBatch(t *testing.T) {
	// One ordinary frame, a super-frame, four, a super-frame, one. A super-frame
	// takes five of the guest's 2 KiB buffers: that is buffer 0, 1-5, 6-9, 10-14
	// and 15. Ordinary frames that follow each other are shown to it together.
	for name, tc := range map[string]struct {
		buffers int // how many of the guest's receive buffers stay
		pass    uint64
		drops   uint64
	}{
		"everything but the ring":          {0, 0, 8},
		"at the start of the first":        {1, 0, 7},
		"in the first super-frame":         {3, 0, 7},
		"in the ordinary frames":           {8, 1, 6},
		"at the start of the second":       {10, 1, 2},
		"in the second super-frame":        {12, 1, 2},
		"in the ordinary frame at the end": {15, 2, 1},
		"nothing the batch gets to":        {200, 2, 0},
	} {
		t.Run(name, func(t *testing.T) {
			log := captureLog(t)
			s := serveNamed(t, "vm0")
			f := connectUnsealed(t, s, FrontendConfig{})
			waitGen(t, s, 1)
			dp := debugDP(1)
			ids := make([]dataplane.BufferID, 0, 8)
			for i := 0; i < 8; i++ {
				if i == 1 || i == 6 {
					ids = append(ids, superBuf(t, dp, 9000))
				} else {
					ids = append(ids, plainBuf(t, dp, bigFrame(1500, i)))
				}
			}
			want := append([]dataplane.BufferID(nil), ids...)
			if err := f.Truncate(splitBuffer(f, rxVring(0), tc.buffers, 0)); err != nil {
				t.Fatal(err)
			}
			p := s.QueuePort(0)
			p.writeIDs(dp, ids)
			for i := range ids {
				if ids[i] != want[i] {
					t.Errorf("the caller's slice was changed at %d", i)
				}
			}
			full(t, dp)
			if got := p.GSOStats().PassObjects; got != tc.pass {
				t.Errorf("%d super-frames passed, want %d", got, tc.pass)
			}
			if got := p.TxDrops(); got != tc.drops {
				t.Errorf("TxDrops = %d, want %d", got, tc.drops)
			}
			if armed() {
				t.Error("the worker is left armed")
			}
			if tc.drops > 0 {
				gone(t, s, log, 1)
			} else if !s.Connected() || s.PeerFaults() != 0 {
				t.Error("disconnected with no fault")
			}
		})
	}
}

// TestTxFaultAfterPublishing: the page that is gone is the one with the
// guest's used_event, read to decide on a notification once the used index is
// published. The guest has the frames, so they are not drops, a super-frame
// among them counts as passed, and they are freed like any that were sent.
func TestTxFaultAfterPublishing(t *testing.T) {
	for _, super := range []bool{false, true} {
		log := captureLog(t)
		s := serveNamed(t, "vm0")
		f := connectUnsealed(t, s, FrontendConfig{})
		waitGen(t, s, 1)
		// The receive ring's avail ring over the last page boundary of the
		// memory: its index and first entries before it, used_event after.
		cut := len(f.region)&^(pageSize-1) - pageSize
		rx := rxVring(0)
		f.lay[rx].availOff = cut - 512
		d := resetDevice(t, s, f, s.Device(), f.sendMemTable)
		waitGen(t, s, 2)
		if !d.eventIdx {
			t.Fatal("no EVENT_IDX: the used_event is not read")
		}
		if err := f.Truncate(int64(cut)); err != nil {
			t.Fatal(err)
		}
		dp := debugDP(1)
		var ids []dataplane.BufferID
		passed := uint64(0) // bytes of super-frames
		if super {
			ids = append(ids, superBuf(t, dp, 9000))
			passed = uint64(dp.Pool.Total(ids[0]))
		} else {
			for i := 0; i < 4; i++ {
				ids = append(ids, plainBuf(t, dp, bigFrame(1500, i)))
			}
		}
		p := s.QueuePort(0)
		p.writeIDs(dp, ids)
		full(t, dp)
		if n := loadU16(f.region[f.lay[rx].usedOff+2:]); n < 4 {
			t.Fatalf("super=%v: used index %d: the frames were not published", super, n)
		}
		if n := p.TxDrops(); n != 0 {
			t.Errorf("super=%v: %d drops for frames the guest was given", super, n)
		}
		want := uint64(0)
		if super {
			want = 1
		}
		if g := p.GSOStats(); g.PassObjects != want || g.PassBytes != passed {
			t.Errorf("super=%v: %d super-frames of %d bytes counted, want %d of %d", super, g.PassObjects, g.PassBytes, want, passed)
		}
		gone(t, s, log, 2)
		s.Close()
	}
}

// TestSecondaryRegionFault: guest memory in two regions, the second mapped at
// an offset into its file. The rings are in the first one; the fault is in
// the second one's buffers.
func TestSecondaryRegionFault(t *testing.T) {
	const gpa2 = uint64(1) << 32
	off, size := 3*pageSize, 16*pageSize
	log := captureLog(t)
	s := serveNamed(t, "vm0")
	f := connectUnsealed(t, s, FrontendConfig{})
	waitGen(t, s, 1)
	fd2, err := unix.MemfdCreate("second", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd2)
	if err := unix.Ftruncate(fd2, int64(off+size)); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 0, 512)
	frame = append(frame, make([]byte, f.hdrLen)...)
	frame = append(frame, bigFrame(400, 4)...)
	for i := 0; i < 4; i++ { // one frame a page
		if _, err := unix.Pwrite(fd2, frame, int64(off+i*pageSize)); err != nil {
			t.Fatal(err)
		}
	}
	d := resetDevice(t, s, f, s.Device(), func() error {
		p := make([]byte, 8+2*32)
		le.PutUint32(p[0:4], 2)
		le.PutUint64(p[16:24], uint64(len(f.region)))
		le.PutUint64(p[24:32], f.base)
		le.PutUint64(p[40:48], gpa2)
		le.PutUint64(p[48:56], uint64(size))
		le.PutUint64(p[56:64], 0x10000) // an address in the frontend no ring uses
		le.PutUint64(p[64:72], uint64(off))
		return f.send(reqSetMemTable, p, []int{f.memfd, fd2})
	})
	waitGen(t, s, 2)
	if len(d.mem.regions) != 2 {
		t.Fatalf("%d regions", len(d.mem.regions))
	}
	tx := txVring(0)
	l := f.lay[tx]
	for i := 0; i < 4; i++ {
		f.setDesc(l, i, gpa2+uint64(i*pageSize), uint32(len(frame)), 0, 0)
		le.PutUint16(f.region[l.availOff+4+i*2:], uint16(i))
	}
	if err := unix.Ftruncate(fd2, int64(off+2*pageSize)); err != nil { // two of the four stay
		t.Fatal(err)
	}
	storeU16(f.region[l.availOff+2:], 4)
	dp := debugDP(1)
	fr := dp.GetFrame()
	if n := s.QueuePort(0).Read(dp, fr, 64); n != 2 {
		t.Fatalf("Read = %d, want the 2 whose pages are there", n)
	}
	for i := 0; i < fr.N; i++ {
		if !bytes.Equal(dp.Pool.Bytes(fr.Buffers[i], dp.Pool.Meta(fr.Buffers[i])), bigFrame(400, 4)) {
			t.Errorf("frame %d is not the one sent", i)
		}
	}
	dp.Pool.FreeN(fr.Buffers[:fr.N])
	full(t, dp)
	gone(t, s, log, 2)
}

// TestDelayedWorkerFaultsInTheOldDevice: a worker is delayed inside a device
// while the guest resets it, with new memory, on the same connection. The old
// memory goes away and the worker resumes in it. The new device, on that same
// socket, goes on.
func TestDelayedWorkerFaultsInTheOldDevice(t *testing.T) {
	s := serveNamed(t, "vm0")
	f := connectUnsealed(t, s, FrontendConfig{})
	waitGen(t, s, 1)
	old := s.Device()
	if !old.acquire(1) {
		t.Fatal("acquire")
	}
	oldFd, oldRegion := f.memfd, f.region
	defer unix.Close(oldFd)
	defer unix.Munmap(oldRegion)
	if err := f.alloc(FrontendConfig{BufSize: 2048, RxBufSize: 2048}); err != nil {
		t.Fatal(err)
	}
	nd := resetDevice(t, s, f, old, f.sendMemTable)
	waitGen(t, s, 2)
	if err := unix.Ftruncate(oldFd, 0); err != nil {
		t.Fatal(err)
	}
	// Its rings were stopped before the reset, which a worker that had
	// passed that check does not see.
	for _, v := range old.vrings[:2] {
		v.active.Store(true)
	}
	dp := debugDP(1)
	p := s.QueuePort(0)
	fr := dp.GetFrame()
	p.receive(dp, old, fr, 32)
	if fr.N != 0 || s.PeerFaults() != 1 {
		t.Fatalf("%d frames, %d faults, want none and 1", fr.N, s.PeerFaults())
	}
	if left := p.transmit(dp, old, []dataplane.BufferID{plainBuf(t, dp, bigFrame(100, 1))}); left != 1 {
		t.Errorf("transmit left %d, want 1", left)
	}
	old.release(1)
	full(t, dp)
	time.Sleep(50 * time.Millisecond)
	if up, gen := s.LinkState(); !up || gen != 2 || s.Device() != nd {
		t.Fatalf("the successor: up=%v gen=%d", up, gen)
	}
	forwards(t, nd, f)
	if n := s.PeerFaults(); n != 1 {
		t.Errorf("PeerFaults = %d, want 1", n)
	}
}

// TestArmWaitFault: a worker going to sleep finds the memory gone while it
// arms the guest's kick.
func TestArmWaitFault(t *testing.T) {
	log := captureLog(t)
	s := serveNamed(t, "vm0")
	f := connectUnsealed(t, s, FrontendConfig{})
	waitGen(t, s, 1)
	if err := f.Truncate(0); err != nil {
		t.Fatal(err)
	}
	p := s.QueuePort(0)
	for i := 0; i < 3; i++ {
		if !p.ArmWait() {
			t.Fatal("work is pending on memory that is gone")
		}
		p.WaitFDs(nil)
	}
	if armed() {
		t.Error("the worker is left armed")
	}
	gone(t, s, log, 1)
}

// TestOtherPanicsAreNotTheGuests: a panic that is not a fault in the device's
// own memory, a fault at another address included, comes out of the driver
// and is not counted as the guest's. The buffers are back all the same, and
// the device's reference is released.
func TestOtherPanicsAreNotTheGuests(t *testing.T) {
	s := serveNamed(t, "vm0")
	f := connect(t, s)
	waitGen(t, s, 1)
	d := s.Device()
	fd, err := unix.MemfdCreate("other", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	_ = unix.Ftruncate(fd, 1<<16)
	elsewhere, err := unix.Mmap(fd, 0, 1<<16, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(elsewhere)
	_ = unix.Ftruncate(fd, 0)

	dp := debugDP(1)
	p := s.QueuePort(0)
	must := func(what string, f func()) {
		t.Helper()
		defer func() {
			t.Helper()
			if recover() == nil {
				t.Errorf("%s: the panic was swallowed", what)
			}
			if armed() {
				t.Errorf("%s: left armed", what)
			}
			if n := d.refsHeld(); n != 0 {
				t.Errorf("%s: %d references held", what, n)
			}
		}()
		f()
	}
	tx, rx := d.vrings[txVring(0)], d.vrings[rxVring(0)]
	ta, ra := tx.avail, rx.avail
	batch := func() []dataplane.BufferID {
		return []dataplane.BufferID{plainBuf(t, dp, bigFrame(100, 1)), superBuf(t, dp, 9000)}
	}
	for what, m := range map[string][]byte{"memory that is not the guest's": elsewhere, "an index out of range": nil} {
		tx.avail, rx.avail = m, m
		must("receive: "+what, func() { p.Read(dp, dp.GetFrame(), 16) })
		must("arm: "+what, func() { p.ArmWait() })
		must("transmit: "+what, func() { p.writeIDs(dp, batch()) })
	}
	tx.avail, rx.avail = ta, ra
	full(t, dp)
	if n := s.PeerFaults(); n != 0 {
		t.Errorf("PeerFaults = %d, want 0", n)
	}
	if up, _ := s.LinkState(); !up || !s.Connected() {
		t.Error("the guest was disconnected for it")
	}
	forwards(t, d, f)
}

// feed keeps the guest sending ordinary, chained and super-frames, and
// taking what it is sent, until its own memory is gone, which on this side
// faults as well.
func feed(g *shmtest.Gate, f *Frontend, stop *atomic.Bool) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() { _ = recover() }()
	super, hdrLen, csumStart := buildTCP4(9000, 0x1000, tcpFlagACK)
	small, sh, sc := buildTCP4(4000, 0x1000, tcpFlagACK)
	for i := 0; !stop.Load(); i++ {
		g.Use(func() {
			for qp := 0; qp < f.pairs; qp++ {
				v := txVring(qp)
				used := loadU16(f.region[f.lay[v].usedOff+2:])
				if int(f.cur[v].avail-used) < int(f.num)/2 {
					_ = f.InjectQ(qp, bigFrame(1500, i))
					_ = f.InjectQGSO(qp, super, virtioNetHdrGSOTCPV4, 1448, hdrLen, csumStart)
					if qp == 0 {
						injectSplitGSO(f, small, 1448, sh, sc, 6)
					}
				}
				f.RecvQ(qp, time.Time{})
			}
		})
	}
}

func openThings(t *testing.T, mapping string) (fds, maps int) {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc/self/fd")
	}
	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents), strings.Count(string(b), mapping)
}

// TestTruncateUnderTraffic: workers forward between the guest's rings while
// it truncates its memory, a hundred guests in a row. Each time one device is
// lost, no buffer is lost or freed twice, and no descriptor or mapping stays.
func TestTruncateUnderTraffic(t *testing.T) {
	huge := hugepageBacking(t)
	for name, tc := range map[string]struct {
		pairs, rounds int
		passthrough   bool
		backing       func() (int, error)
	}{
		"segmented":     {1, 100, false, nil},
		"passthrough":   {1, 100, true, nil},
		"two queues":    {2, 100, true, nil},
		"hugepages":     {1, 20, true, huge},
		"ordinary file": {1, 20, true, func() (int, error) { return openRegularFile(t) }},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "hugepages" && huge == nil {
				t.Skip("no free hugepages")
			}
			defer SetGSOPassthrough(SetGSOPassthrough(tc.passthrough))
			mapping := "memfd:"
			if name == "ordinary file" {
				mapping = "/ram"
			}
			fds0, maps0 := openThings(t, mapping)
			s := serveNamed(t, "vm0")
			var g shmtest.Gate
			var stop atomic.Bool
			var wg sync.WaitGroup
			var moved atomic.Uint64
			dps := make([]*dataplane.Dataplane, tc.pairs)
			for q := range dps {
				dp := debugDP(q)
				dps[q] = dp
				wg.Add(1)
				go func() {
					defer wg.Done()
					p := s.QueuePort(q)
					f := &dataplane.Frame{}
					for !stop.Load() {
						g.Use(func() {
							f.N = 0
							if n := p.Read(dp, f, 32); n > 0 {
								moved.Add(uint64(n))
								p.Write(dp, f)
							} else {
								p.ArmWait()
							}
						})
					}
				}()
			}
			for r := 1; r <= tc.rounds; r++ {
				f, err := Connect(s.Socket(), FrontendConfig{QueuePairs: tc.pairs, RingSize: 64,
					BufSize: 1 << 14, RxBufSize: 2048, Unsealed: true, backing: tc.backing})
				if err != nil {
					t.Fatalf("round %d: %v", r, err)
				}
				waitGen(t, s, uint64(r))
				before := moved.Load()
				var quit atomic.Bool
				fed := make(chan struct{})
				go func() { defer close(fed); feed(&g, f, &quit) }()
				wait := func(what string, ok func() bool) {
					t.Helper()
					deadline := time.Now().Add(10 * time.Second)
					for !ok() {
						if time.Now().After(deadline) {
							t.Fatalf("round %d: never happened: %s", r, what)
						}
						time.Sleep(50 * time.Microsecond)
					}
				}
				wait("traffic flows", func() bool { return moved.Load() > before+64 })
				g.Take(func() { err = f.Truncate(0) })
				if err != nil {
					t.Fatal(err)
				}
				wait("the fault is found", func() bool { return s.PeerFaults() == uint64(r) })
				wait("the link is down", func() bool { up, _ := s.LinkState(); return !up })
				quit.Store(true)
				<-fed
				f.Close()
			}
			stop.Store(true)
			wg.Wait()
			s.Close()
			for q, dp := range dps {
				if dp.Pool.NumFree() != dp.Pool.Cap() {
					t.Errorf("queue %d: %d of %d buffers free", q, dp.Pool.NumFree(), dp.Pool.Cap())
				}
			}
			if n := s.PeerFaults(); n != uint64(tc.rounds) {
				t.Errorf("PeerFaults = %d, want %d", n, tc.rounds)
			}
			if _, gen := s.LinkState(); gen != uint64(tc.rounds) || s.Panics() != 0 {
				t.Errorf("gen=%d panics=%d, want %d and 0", gen, s.Panics(), tc.rounds)
			}
			fds, maps := openThings(t, mapping)
			if fds > fds0 || maps > maps0 {
				t.Errorf("descriptors %d -> %d, mappings %d -> %d", fds0, fds, maps0, maps)
			}
		})
	}
}
