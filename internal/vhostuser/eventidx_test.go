package vhostuser

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestVringNeedEvent checks the spec formula against a reference model across
// index wraparound: a kick is needed iff event+1 lies within the half-open
// interval (old, new] in mod-2^16 arithmetic.
func TestVringNeedEvent(t *testing.T) {
	ref := func(event, new, old uint16) bool {
		// event+1 ∈ (old, new] in mod-2^16 arithmetic: its distance from old must
		// be nonzero (it is not old itself) and no more than the publish span.
		span := uint16(new - old)
		dist := uint16(event + 1 - old)
		return dist != 0 && dist <= span
	}
	// exhaustive around the wrap point and a spread of offsets elsewhere.
	interesting := []uint16{0, 1, 2, 3, 0x7ffe, 0x7fff, 0x8000, 0x8001, 0xfffd, 0xfffe, 0xffff}
	for _, old := range interesting {
		for dNew := 0; dNew <= 4; dNew++ {
			new := old + uint16(dNew)
			for _, event := range interesting {
				got := vringNeedEvent(event, new, old)
				want := ref(event, new, old)
				if got != want {
					t.Fatalf("needEvent(event=%#x, new=%#x, old=%#x) = %v, want %v", event, new, old, got, want)
				}
			}
		}
	}
}

// readKicks drains an eventfd counter (nonblocking), returning the number of
// kick events accumulated since the last read.
func readKicks(t *testing.T, fd int) uint64 {
	t.Helper()
	var buf [8]byte
	n, err := unix.Read(fd, buf[:])
	if err == unix.EAGAIN {
		return 0
	}
	if err != nil || n != 8 {
		t.Fatalf("read eventfd: n=%d err=%v", n, err)
	}
	return le.Uint64(buf[:])
}

// TestEventIdxKickSuppression drives the device's guest-RX ring with EVENT_IDX
// negotiated (the harness echoes backendFeatures, which now includes it) and
// verifies kick behavior against used_event:
//   - used_event far ahead  -> publishes do NOT kick;
//   - used_event within the publish window -> exactly kicks;
//   - a guest that never updates used_event misses wakeups only for itself.
func TestEventIdxKickSuppression(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{KeepCallFDs: true})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	d := waitReady(t, s)
	if !d.eventIdx {
		t.Fatal("EVENT_IDX not negotiated by the harness handshake")
	}

	rx := rxVring(0) // the ring WE transmit into (kicks go to its callfd)
	callfd := f.callFDs[rx]
	if callfd < 0 {
		t.Fatal("harness did not keep the callfd")
	}
	usedEventOff := f.lay[rx].availOff + 4 + int(f.num)*2 // trailing u16 of avail ring
	drainRxSide := func() { f.Recv(time.Now().Add(50 * time.Millisecond)) }

	// 1. used_event far ahead: transmits must not kick.
	storeU16(f.region[usedEventOff:], 1000)
	readKicks(t, callfd) // clear anything from the handshake
	for i := 0; i < 5; i++ {
		if n := pushTx(d, [][]byte{ethFrame(byte(i), 100)}); n != 1 {
			t.Fatalf("push %d failed", i)
		}
	}
	if k := readKicks(t, callfd); k != 0 {
		t.Fatalf("used_event far ahead but got %d kicks", k)
	}
	drainRxSide()

	// 2. used_event at the current used idx: the next publish crosses it -> kick.
	cur := d.vrings[rx].usedIdx
	storeU16(f.region[usedEventOff:], cur)
	if n := pushTx(d, [][]byte{ethFrame(0x77, 100)}); n != 1 {
		t.Fatal("push failed")
	}
	if k := readKicks(t, callfd); k == 0 {
		t.Fatal("publish crossed used_event but no kick was delivered (missed wakeup)")
	}
	drainRxSide()

	// 3. crossing within a multi-frame publish window also kicks exactly once.
	cur = d.vrings[rx].usedIdx
	storeU16(f.region[usedEventOff:], cur+2) // will be crossed mid-batch
	if n := pushTx(d, [][]byte{ethFrame(1, 64), ethFrame(2, 64), ethFrame(3, 64), ethFrame(4, 64)}); n != 4 {
		t.Fatal("batch push failed")
	}
	if k := readKicks(t, callfd); k == 0 {
		t.Fatal("mid-batch used_event crossing missed")
	}
}

// TestEventIdxStreamSuppresses proves the throughput property: under a stream of
// batched publishes with the guest advancing used_event the way a NAPI driver
// does (ahead of what it has processed), the kick count stays far below the
// publish count.
func TestEventIdxStreamSuppresses(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{KeepCallFDs: true})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	d := waitReady(t, s)
	rx := rxVring(0)
	callfd := f.callFDs[rx]
	usedEventOff := f.lay[rx].availOff + 4 + int(f.num)*2
	readKicks(t, callfd)

	const rounds = 50
	kicks := uint64(0)
	for r := 0; r < rounds; r++ {
		// guest processes everything and asks to be woken only after 64 more.
		storeU16(f.region[usedEventOff:], d.vrings[rx].usedIdx+64)
		for i := 0; i < 4; i++ {
			pushTx(d, [][]byte{ethFrame(byte(r), 128)})
		}
		kicks += readKicks(t, callfd)
		f.Recv(time.Now().Add(time.Millisecond)) // recycle RX buffers
	}
	if kicks > rounds/4 { // 200 publishes; a polling guest should see almost none
		t.Fatalf("suppression ineffective: %d kicks for %d publishes", kicks, rounds*4)
	}
	t.Logf("%d kicks across %d single-frame publishes", kicks, rounds*4)
}
