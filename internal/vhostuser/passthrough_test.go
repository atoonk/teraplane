package vhostuser

import (
	"bytes"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// readOne polls a Port until it delivers one frame (or times out).
func readOne(t *testing.T, p *Port, dp *dataplane.Dataplane, f *dataplane.Frame) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p.Read(dp, f, dataplane.MaxFrame) > 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("Port.Read produced nothing")
}

// TestPassthroughOwnershipForward loops a super-frame through one Port
// (Read builds a chain, Write emits it and frees it) and asserts the pool
// returns to full — no leak, no double free — and the peer gets it intact.
func TestPassthroughOwnershipForward(t *testing.T) {
	defer SetGSOPassthrough(SetGSOPassthrough(true))
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{BufSize: 1 << 16})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	waitReady(t, s)
	p := s.QueuePort(0)
	dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(256, 2048)}
	full := dp.Pool.NumFree()

	super, hdrLen, csumStart := buildTCP4(4000, 0x1000, tcpFlagACK)
	if err := f.InjectQGSO(0, super, virtioNetHdrGSOTCPV4, 1448, hdrLen, csumStart); err != nil {
		t.Fatalf("inject: %v", err)
	}

	var fr dataplane.Frame
	readOne(t, p, dp, &fr)
	if fr.N != 1 {
		t.Fatalf("read %d frames, want 1 (super-frame not delivered whole)", fr.N)
	}
	head := fr.Buffers[0]
	if dp.Pool.Meta(head).GSOType == 0 {
		t.Fatal("delivered frame is not marked GSO (no chain built)")
	}
	if got, want := full-dp.Pool.NumFree(), dp.Pool.ChainCapacity(len(super)); got != want {
		t.Fatalf("chain used %d buffers, want %d", got, want)
	}

	p.Write(dp, &fr) // forwards to the guest RX ring and frees the chain
	if dp.Pool.NumFree() != full {
		t.Fatalf("buffer leak after passthrough forward: free=%d, want %d", dp.Pool.NumFree(), full)
	}
	if p.GSOStats().PassObjects != 1 {
		t.Fatalf("PassObjects=%d, want 1", p.GSOStats().PassObjects)
	}
	rgot := f.Recv(time.Now().Add(2 * time.Second))
	if len(rgot) != 1 || !bytes.Equal(rgot[0], super) {
		t.Fatalf("peer received %d frames (want 1 intact)", len(rgot))
	}
}

// TestPassthroughMultiBuffer forces MRG_RXBUF num_buffers > 1: the peer posts
// small (2 KiB) RX buffers, so a delivered super-frame spans several and must be
// written across them (this is what a real guest does). The harness merges them
// back; the received frame must equal the original.
func TestPassthroughMultiBuffer(t *testing.T) {
	defer SetGSOPassthrough(SetGSOPassthrough(true))
	s := serve(t)
	// big TX buffer to inject one large super-frame; small RX buffers to force spanning.
	f, err := Connect(s.Socket(), FrontendConfig{BufSize: 1 << 16, RxBufSize: 2048})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	waitReady(t, s)
	p := s.QueuePort(0)
	dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(256, 2048)}
	full := dp.Pool.NumFree()

	super, hdrLen, csumStart := buildTCP4(9000, 0x3000, tcpFlagACK) // ~5 RX buffers
	if err := f.InjectQGSO(0, super, virtioNetHdrGSOTCPV4, 1448, hdrLen, csumStart); err != nil {
		t.Fatalf("inject: %v", err)
	}
	var fr dataplane.Frame
	readOne(t, p, dp, &fr)
	p.Write(dp, &fr)
	if dp.Pool.NumFree() != full {
		t.Fatalf("leak after multi-buffer passthrough: free=%d, want %d", dp.Pool.NumFree(), full)
	}
	rgot := f.Recv(time.Now().Add(2 * time.Second))
	if len(rgot) != 1 {
		t.Fatalf("peer got %d frames, want 1 merged", len(rgot))
	}
	if !bytes.Equal(rgot[0], super) {
		t.Fatalf("multi-buffer frame mismatch: got %d bytes, want %d", len(rgot[0]), len(super))
	}
}

// injectSplitGSO posts a GSO super-frame split across TWO chained TX descriptors
// with the split at splitAt bytes — splitAt < 12 fragments the virtio-net header
// itself, which the direct RX path must decline (falling back to gather).
func injectSplitGSO(f *Frontend, frame []byte, mss, hdrLen, csumStart, splitAt int) {
	v := txVring(0)
	l := f.lay[v]
	c := &f.cur[v]
	slotA := int(c.slot % f.num)
	slotB := int((c.slot + 1) % f.num)
	c.slot += 2
	// full [virtio hdr | frame] image, then split across the two slot buffers.
	full := make([]byte, netHdrLenMerge+len(frame))
	full[hdrFlagsOff] = virtioNetHdrFNeedsCsum
	full[hdrGSOTypeOff] = virtioNetHdrGSOTCPV4
	le.PutUint16(full[hdrGSOSizeOff:], uint16(mss))
	le.PutUint16(full[hdrHdrLenOff:], uint16(hdrLen))
	le.PutUint16(full[hdrCsumStart:], uint16(csumStart))
	le.PutUint16(full[hdrCsumOffset:], 16)
	copy(full[netHdrLenMerge:], frame)
	copy(f.bufBytes(v, slotA), full[:splitAt])
	copy(f.bufBytes(v, slotB), full[splitAt:])
	f.setDesc(l, slotA, f.bufGPA(v, slotA), uint32(splitAt), descNext, uint16(slotB))
	f.setDesc(l, slotB, f.bufGPA(v, slotB), uint32(len(full)-splitAt), 0, 0)
	le.PutUint16(f.region[l.availOff+4+int(c.avail%f.num)*2:], uint16(slotA))
	c.avail++
	storeU16(f.region[l.availOff+2:], c.avail)
}

// TestPassthroughFragmentedHeaderFallsBack: a super-frame whose virtio-net header
// (or replicated L2/L3/L4 headers) is split across descriptors cannot take the
// direct path; it must fall back to the gather path and STILL be delivered
// intact as a chain — same result, no partial reads, no leak.
func TestPassthroughFragmentedHeaderFallsBack(t *testing.T) {
	defer SetGSOPassthrough(SetGSOPassthrough(true))
	for _, splitAt := range []int{6, 11, 12, 40} { // mid-virtio-hdr, mid-eth-hdr, clean splits
		s := serve(t)
		fe, err := Connect(s.Socket(), FrontendConfig{BufSize: 1 << 16})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		waitReady(t, s)
		p := s.QueuePort(0)
		dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(256, 2048)}
		full := dp.Pool.NumFree()

		super, hdrLen, csumStart := buildTCP4(4000, 0x7000, tcpFlagACK)
		injectSplitGSO(fe, super, 1448, hdrLen, csumStart, splitAt)

		var fr dataplane.Frame
		readOne(t, p, dp, &fr)
		if fr.N != 1 || dp.Pool.Meta(fr.Buffers[0]).GSOType == 0 {
			t.Fatalf("splitAt=%d: super-frame not delivered as one GSO chain", splitAt)
		}
		got := make([]byte, dp.Pool.Total(fr.Buffers[0]))
		dp.Pool.ChainInto(fr.Buffers[0], got)
		if !bytes.Equal(got, super) {
			t.Fatalf("splitAt=%d: content mismatch (%d vs %d bytes)", splitAt, len(got), len(super))
		}
		dp.Pool.FreeChain(fr.Buffers[0])
		if dp.Pool.NumFree() != full {
			t.Fatalf("splitAt=%d: leak", splitAt)
		}
		fe.Close()
		s.Close()
	}
}

// TestPassthroughOwnershipDropOnDisconnect: if the peer disconnects between Read
// and Write, Write must free the chain (chain-aware) and count a drop — no leak.
func TestPassthroughOwnershipDropOnDisconnect(t *testing.T) {
	defer SetGSOPassthrough(SetGSOPassthrough(true))
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{BufSize: 1 << 16})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	waitReady(t, s)
	p := s.QueuePort(0)
	dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(256, 2048)}
	full := dp.Pool.NumFree()

	super, hdrLen, csumStart := buildTCP4(6000, 0x2000, tcpFlagACK)
	if err := f.InjectQGSO(0, super, virtioNetHdrGSOTCPV4, 1448, hdrLen, csumStart); err != nil {
		t.Fatalf("inject: %v", err)
	}
	var fr dataplane.Frame
	readOne(t, p, dp, &fr)
	if dp.Pool.NumFree() == full {
		t.Fatal("chain not allocated")
	}

	f.Close()        // peer disconnects
	waitGone(t, s)   // server retracts the device
	p.Write(dp, &fr) // must free the chain (device gone)
	if dp.Pool.NumFree() != full {
		t.Fatalf("buffer leak after drop-on-disconnect: free=%d, want %d", dp.Pool.NumFree(), full)
	}
	if p.GSOStats().DropIncompatible == 0 {
		t.Fatal("disconnected-peer drop not counted")
	}
}

// TestPassthroughDropFreesChain covers the drop node: a passed-through super-frame
// routed to drop (via dropFn -> FreeChainN) leaks nothing.
func TestPassthroughDropFreesChain(t *testing.T) {
	dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(64, 2048)}
	full := dp.Pool.NumFree()
	head, ok := dp.Pool.AllocChainFrom(make([]byte, 5000)) // 3 buffers
	if !ok {
		t.Fatal("alloc")
	}
	dp.Pool.Meta(head).GSOType = virtioNetHdrGSOTCPV4
	dp.Pool.FreeChainN([]dataplane.BufferID{head})
	if dp.Pool.NumFree() != full {
		t.Fatalf("chain leak: free=%d, want %d", dp.Pool.NumFree(), full)
	}
}

// TestPassthroughKeepsOrder: ordinary frames and super-frames of one batch, which
// can be of one flow, reach the guest in the order in which they were sent.
func TestPassthroughKeepsOrder(t *testing.T) {
	defer SetGSOPassthrough(SetGSOPassthrough(true))
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{BufSize: 1 << 16})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	waitReady(t, s)
	p := s.QueuePort(0)
	dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(256, 2048)}
	full := dp.Pool.NumFree()

	var all dataplane.Frame
	var want [][]byte
	for i, super := range []bool{false, true, false, false, true, true, false} {
		var pkt []byte
		if super {
			var hdrLen, csumStart int
			pkt, hdrLen, csumStart = buildTCP4(4000+i, 0x1000, tcpFlagACK)
			err = f.InjectQGSO(0, pkt, virtioNetHdrGSOTCPV4, 1448, hdrLen, csumStart)
		} else {
			pkt = ethFrame(byte(i), 100+i)
			err = f.InjectQ(0, pkt)
		}
		if err != nil {
			t.Fatal(err)
		}
		var one dataplane.Frame
		readOne(t, p, dp, &one)
		all.Buffers[all.N] = one.Buffers[0]
		all.N++
		want = append(want, pkt)
	}
	p.Write(dp, &all)
	var got [][]byte
	for end := time.Now().Add(2 * time.Second); len(got) < len(want) && time.Now().Before(end); {
		got = append(got, f.Recv(end)...)
	}
	if len(got) != len(want) {
		t.Fatalf("the guest got %d frames of %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Errorf("frame %d has %d bytes, want the one of %d", i, len(got[i]), len(want[i]))
		}
	}
	if n := dp.Pool.NumFree(); n != full || p.GSOStats().PassObjects != 3 {
		t.Errorf("%d of %d buffers are free, %d super-frames counted", n, full, p.GSOStats().PassObjects)
	}
}
