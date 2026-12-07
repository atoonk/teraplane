//go:build linux

package afpacket

import (
	"bytes"
	"encoding/binary"
	"syscall"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// gsoTxHandle returns a VNET_HDR-mode Handle whose fd is one end of a unix
// datagram socketpair, plus the read end. sendmmsg works on a unix datagram
// socket, so the test can read back the exact bytes writeIDsGSO handed the
// kernel — including the 10-byte virtio header it builds from the chain's GSO
// descriptor, which nothing else asserts (TestVirtioHdrMarshal only checks a
// hand-filled struct's byte order).
func gsoTxHandle(t *testing.T) (*Handle, int) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("socketpair: %v", err)
	}
	t.Cleanup(func() { syscall.Close(fds[0]); syscall.Close(fds[1]) })

	h := &Handle{fd: fds[0], vnetHdr: true, Port: 1}
	h.txHdrs = make([][10]byte, dataplane.MaxFrame)
	h.txIovG = make([]syscall.Iovec, dataplane.MaxFrame*gsoMaxIov)
	for i := range h.txMsgs { // each message owns gsoMaxIov iovec slots
		h.txMsgs[i].hdr.Iov = &h.txIovG[i*gsoMaxIov]
	}
	return h, fds[1]
}

// TestGSOTxWritesDescriptorHeader: the virtio header on the wire must carry the
// chain's GSO descriptor, and the packet bytes must follow it intact across the
// whole chain (not just the head).
func TestGSOTxWritesDescriptorHeader(t *testing.T) {
	h, rfd := gsoTxHandle(t)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	pool := dp.Pool

	frame := tsoFrame(4000) // spans several buffers
	head, ok := pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("AllocChainFrom")
	}
	pool.Meta(head).GSOType = 1 // VIRTIO_NET_HDR_GSO_TCPV4
	pool.SetGSO(head, VirtioNeedsCsum, 1400, 54, 34, 16)

	h.writeIDsGSO(dp, []dataplane.BufferID{head})

	if h.TxPackets != 1 {
		t.Fatalf("TxPackets = %d, want 1 (TxLastErrno %d)", h.TxPackets, h.TxLastErrno)
	}
	got := make([]byte, VirtioHdrLen+len(frame)+64)
	n, err := syscall.Read(rfd, got)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	got = got[:n]
	if want := VirtioHdrLen + len(frame); n != want {
		t.Fatalf("sent %d bytes, want %d (virtio header + whole chain)", n, want)
	}
	vh := got[:VirtioHdrLen]
	if vh[0] != VirtioNeedsCsum || vh[1] != 1 {
		t.Errorf("flags/gso_type = %d/%d, want %d/1", vh[0], vh[1], VirtioNeedsCsum)
	}
	for _, c := range []struct {
		name string
		off  int
		want uint16
	}{{"hdr_len", 2, 54}, {"gso_size", 4, 1400}, {"csum_start", 6, 34}, {"csum_offset", 8, 16}} {
		if v := binary.LittleEndian.Uint16(vh[c.off : c.off+2]); v != c.want {
			t.Errorf("%s = %d, want %d", c.name, v, c.want)
		}
	}
	if !bytes.Equal(got[VirtioHdrLen:], frame) {
		t.Error("packet bytes differ: the chain was not walked correctly")
	}
}

// TestGSOTxPlainFrameSendsZeroHeader: a non-GSO buffer on a VNET_HDR socket
// still needs its 10-byte header, all zeroes, or the kernel eats the first ten
// bytes of the packet.
func TestGSOTxPlainFrameSendsZeroHeader(t *testing.T) {
	h, rfd := gsoTxHandle(t)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	pool := dp.Pool

	frame := tsoFrame(100)
	id, _ := pool.Alloc()
	copy(pool.Data(id)[dataplane.Headroom:], frame)
	pool.Meta(id).Reset(dataplane.Headroom, uint16(len(frame)), 0)

	h.writeIDsGSO(dp, []dataplane.BufferID{id})

	got := make([]byte, 4096)
	n, err := syscall.Read(rfd, got)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if n != VirtioHdrLen+len(frame) {
		t.Fatalf("sent %d bytes, want %d", n, VirtioHdrLen+len(frame))
	}
	if !bytes.Equal(got[:VirtioHdrLen], make([]byte, VirtioHdrLen)) {
		t.Errorf("virtio header = %x, want all zeroes for a plain frame", got[:VirtioHdrLen])
	}
	if !bytes.Equal(got[VirtioHdrLen:n], frame) {
		t.Error("packet bytes corrupted")
	}
}

// TestGSOTxDropsOverBudgetChain: a chain deeper than the iovec budget must be
// dropped whole and counted, never truncated to the iovecs that fit. Nothing
// may reach the socket.
func TestGSOTxDropsOverBudgetChain(t *testing.T) {
	h, rfd := gsoTxHandle(t)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	pool := dp.Pool

	// gsoMaxIov is 34 (1 header + 33 buffers); a 2048-byte pool geometry needs
	// more than 33 buffers for anything past ~66 KB.
	head, ok := pool.AllocChainFrom(make([]byte, 100000))
	if !ok {
		t.Skip("pool too small to build an over-budget chain")
	}
	pool.Meta(head).GSOType = 1
	pool.SetGSO(head, VirtioNeedsCsum, 1400, 54, 34, 16)

	h.writeIDsGSO(dp, []dataplane.BufferID{head})

	if h.TxDrops != 1 {
		t.Errorf("TxDrops = %d, want 1", h.TxDrops)
	}
	if h.TxPackets != 0 {
		t.Errorf("TxPackets = %d, want 0 (a truncated chain must not reach the wire)", h.TxPackets)
	}
	// Nothing queued on the socket: a non-blocking read must find it empty.
	if err := syscall.SetNonblock(rfd, true); err != nil {
		t.Fatalf("setnonblock: %v", err)
	}
	if n, err := syscall.Read(rfd, make([]byte, 4096)); err == nil {
		t.Errorf("socket carried %d bytes; nothing should have been sent", n)
	}
}

// TestGSOTxSkipsUnsendableWithoutLosingTheBatch: round 2's fix. An unsendable
// message used to be sent as a degenerate zero-length one, which the kernel
// rejects — and the fatal-errno branch then abandons every remaining message in
// the batch. The good frame behind it must still go out, exactly once.
func TestGSOTxSkipsUnsendableWithoutLosingTheBatch(t *testing.T) {
	h, rfd := gsoTxHandle(t)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	pool := dp.Pool

	bad, ok := pool.AllocChainFrom(make([]byte, 100000)) // over the iovec budget
	if !ok {
		t.Skip("pool too small to build an over-budget chain")
	}
	pool.Meta(bad).GSOType = 1
	pool.SetGSO(bad, VirtioNeedsCsum, 1400, 54, 34, 16)

	frame := tsoFrame(200)
	good, _ := pool.Alloc()
	copy(pool.Data(good)[dataplane.Headroom:], frame)
	pool.Meta(good).Reset(dataplane.Headroom, uint16(len(frame)), 0)

	h.writeIDsGSO(dp, []dataplane.BufferID{bad, good})

	if h.TxDrops != 1 {
		t.Errorf("TxDrops = %d, want 1 (counted once, not once per site)", h.TxDrops)
	}
	if h.TxPackets != 1 {
		t.Errorf("TxPackets = %d, want 1: the good frame behind the bad one was lost", h.TxPackets)
	}
	got := make([]byte, 4096)
	n, err := syscall.Read(rfd, got)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !bytes.Equal(got[VirtioHdrLen:n], frame) {
		t.Error("the frame that reached the socket is not the good one")
	}
}

// TestGSOTxBoundedWhenSocketNeverDrains: the transmit loop must not retry
// forever. A socket whose buffer is full and never read returns EAGAIN on every
// attempt; the old loop `continue`d on that, pinning the worker at 100% CPU
// inside sendmmsg. Because the worker never returns to poll its mailbox, the
// whole control plane goes silent: show interfaces, show counters and every
// config commit hang while status (which needs no worker) still answers. That
// is how synthetic-e2e 356 first showed up.
//
// The batch is expected to be LOST here — that is the point. Losing a batch and
// counting it beats wedging the router.
func TestGSOTxBoundedWhenSocketNeverDrains(t *testing.T) {
	h, rfd := gsoTxHandle(t)
	// Non-blocking with a tiny send buffer, and nothing ever reads rfd: once it
	// fills, every sendmmsg returns EAGAIN.
	if err := syscall.SetNonblock(h.fd, true); err != nil {
		t.Fatalf("setnonblock: %v", err)
	}
	syscall.SetsockoptInt(h.fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 2048)
	syscall.SetsockoptInt(rfd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 2048)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	pool := dp.Pool
	frame := tsoFrame(1200)

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Enough batches to overrun any socket buffer several times over.
		for i := 0; i < 64; i++ {
			var ids []dataplane.BufferID
			for j := 0; j < 32; j++ {
				id, ok := pool.Alloc()
				if !ok {
					break
				}
				copy(pool.Data(id)[dataplane.Headroom:], frame)
				pool.Meta(id).Reset(dataplane.Headroom, uint16(len(frame)), 0)
				ids = append(ids, id)
			}
			if len(ids) == 0 {
				break
			}
			h.writeIDsGSO(dp, ids)
		}
	}()

	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("transmit did not return: the retry loop is unbounded, which wedges " +
			"the worker and with it the entire control plane")
	}
	if h.TxDrops == 0 {
		t.Error("a socket that never drains produced no TxDrops; the loss is invisible")
	}
}
