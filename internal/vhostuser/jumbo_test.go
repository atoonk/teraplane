package vhostuser

import (
	"bytes"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// jumboFrame is a 9000-byte plain (non-GSO) Ethernet frame with a
// recognisable payload.
func jumboFrame(n int) []byte {
	f := ethFrame(0x7a, n)
	for i := 14; i < n; i++ {
		f[i] = byte(i*7 + 3)
	}
	return f
}

// pushFrames hands plain frames to the port from a jumbo-tier pool, the way
// the graph does: one pool buffer each.
func pushFrames(t *testing.T, p *Port, dp *dataplane.Dataplane, frames ...[]byte) {
	t.Helper()
	var fr dataplane.Frame
	for _, b := range frames {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool empty")
		}
		buf := dp.Pool.Data(id)[dataplane.Headroom:]
		copy(buf, b)
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(b)), 0)
		fr.Buffers[fr.N] = id
		fr.N++
	}
	p.Write(dp, &fr)
}

// A 9000-byte plain frame to a guest whose RX buffers are a page each (what
// a mergeable-buffer Linux guest posts) is delivered whole across several
// buffers, in order with the ordinary frames around it, and nothing leaks.
func TestJumboToMergeableGuest(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{BufSize: 1 << 16, RxBufSize: 2048})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	waitReady(t, s)
	p := s.QueuePort(0)
	dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(64, 9344)}
	full := dp.Pool.NumFree()

	small1, big, small2 := ethFrame(1, 64), jumboFrame(9000), ethFrame(2, 64)
	pushFrames(t, p, dp, small1, big, small2)
	if dp.Pool.NumFree() != full {
		t.Fatalf("leak: free=%d, want %d", dp.Pool.NumFree(), full)
	}
	var got [][]byte
	deadline := time.Now().Add(2 * time.Second)
	for len(got) < 3 && time.Now().Before(deadline) {
		got = append(got, f.Recv(time.Now().Add(100*time.Millisecond))...)
	}
	if len(got) != 3 {
		t.Fatalf("guest got %d frames, want 3 (txDrops %d, txOversize %d)", len(got), p.TxDrops(), p.TxOversize())
	}
	for i, want := range [][]byte{small1, big, small2} {
		if !bytes.Equal(got[i], want) {
			t.Fatalf("frame %d: got %d bytes, want %d (or content differs)", i, len(got[i]), len(want))
		}
	}
	if p.TxDrops() != 0 || p.TxOversize() != 0 {
		t.Fatalf("txDrops %d txOversize %d, want 0", p.TxDrops(), p.TxOversize())
	}
}

// Without MRG_RXBUF a frame has exactly one guest buffer to land in; one that
// does not fit is dropped and counted as oversize -- not truncated, and the
// frames around it still arrive.
func TestJumboToGuestWithoutMergeIsCountedOversize(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{BufSize: 2048, NoMrgRxBuf: true})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	d := waitReady(t, s)
	if d.hdrLen != netHdrLen {
		t.Fatalf("hdrLen %d, want the 10-byte header of a non-mergeable guest", d.hdrLen)
	}
	p := s.QueuePort(0)
	dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(64, 9344)}
	full := dp.Pool.NumFree()

	small1, big, small2 := ethFrame(1, 64), jumboFrame(9000), ethFrame(2, 64)
	pushFrames(t, p, dp, small1, big, small2)
	if dp.Pool.NumFree() != full {
		t.Fatalf("leak: free=%d, want %d", dp.Pool.NumFree(), full)
	}
	var got [][]byte
	deadline := time.Now().Add(2 * time.Second)
	for len(got) < 2 && time.Now().Before(deadline) {
		got = append(got, f.Recv(time.Now().Add(100*time.Millisecond))...)
	}
	if len(got) != 2 || !bytes.Equal(got[0], small1) || !bytes.Equal(got[1], small2) {
		t.Fatalf("guest got %d frames, want the two small ones in order", len(got))
	}
	if p.TxOversize() != 1 {
		t.Fatalf("txOversize %d, want 1", p.TxOversize())
	}
	if p.TxDrops() != 0 {
		t.Fatalf("txDrops %d, want 0: an oversize frame is not a ring-full drop", p.TxDrops())
	}
}

// The backend offers VIRTIO_NET_F_MTU and the NET_MTU protocol feature, so
// a frontend's `host_mtu=` reaches the guest, and the NET_SET_MTU it then
// sends is recorded (reporting only) rather than dropped on the floor.
func TestGuestMTUIsOfferedAndRecorded(t *testing.T) {
	if backendFeatures&(1<<featVirtioNetMTU) == 0 {
		t.Fatal("VIRTIO_NET_F_MTU is not offered")
	}
	if backendProtocolFeatures&(1<<protoNetMTU) == 0 {
		t.Fatal("VHOST_USER_PROTOCOL_F_NET_MTU is not offered")
	}
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{HostMTU: 9000})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	waitReady(t, s)
	deadline := time.Now().Add(2 * time.Second)
	for s.GuestMTU() != 9000 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := s.GuestMTU(); got != 9000 {
		t.Fatalf("GuestMTU = %d, want 9000", got)
	}
	// A frontend that never sends one reads as 0, not a stale value.
	f.Close()
	s2 := serve(t)
	f2, err := Connect(s2.Socket(), FrontendConfig{})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f2.Close)
	waitReady(t, s2)
	if got := s2.GuestMTU(); got != 0 {
		t.Fatalf("GuestMTU without NET_SET_MTU = %d, want 0", got)
	}
}

// A merged jumbo consumes several avail entries at once. The plain frames
// after it in the same batch must stop when the guest's posted buffers run
// out -- not carry on into entries the guest has not posted yet (which are
// buffers it is still reading). Ring of 16 page-sized buffers: three jumbos
// take 15, the first small frame takes the 16th, the two behind it are
// ring-full drops. After the guest recycles, delivery resumes intact.
func TestMergedJumboBatchStopsAtRingEnd(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{RingSize: 16, BufSize: 1 << 16, RxBufSize: 2048})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	waitReady(t, s)
	p := s.QueuePort(0)
	dp := &dataplane.Dataplane{Pool: dataplane.NewBufferPool(64, 9344)}

	big := jumboFrame(9000)
	s1, s2, s3 := ethFrame(1, 64), ethFrame(2, 64), ethFrame(3, 64)
	pushFrames(t, p, dp, big, big, big, s1, s2, s3)
	var got [][]byte
	deadline := time.Now().Add(2 * time.Second)
	for len(got) < 4 && time.Now().Before(deadline) {
		got = append(got, f.Recv(time.Now().Add(100*time.Millisecond))...)
	}
	// One more poll: anything beyond four came from an entry the guest never posted.
	got = append(got, f.Recv(time.Now().Add(100*time.Millisecond))...)
	if len(got) != 4 {
		t.Fatalf("guest got %d frames, want 4 (txDrops %d, txOversize %d)", len(got), p.TxDrops(), p.TxOversize())
	}
	for i, want := range [][]byte{big, big, big, s1} {
		if !bytes.Equal(got[i], want) {
			t.Fatalf("frame %d: %d bytes, want %d (or content differs)", i, len(got[i]), len(want))
		}
	}
	if p.TxDrops() != 2 || p.TxOversize() != 0 {
		t.Fatalf("txDrops %d txOversize %d, want 2 ring-full drops and no oversize", p.TxDrops(), p.TxOversize())
	}
	// The guest recycled everything above; a fresh jumbo and a small frame land whole.
	pushFrames(t, p, dp, big, s2)
	got = nil
	deadline = time.Now().Add(2 * time.Second)
	for len(got) < 2 && time.Now().Before(deadline) {
		got = append(got, f.Recv(time.Now().Add(100*time.Millisecond))...)
	}
	if len(got) != 2 || !bytes.Equal(got[0], big) || !bytes.Equal(got[1], s2) {
		t.Fatalf("after recycle: got %d frames, want the jumbo and the small frame intact", len(got))
	}
	if s.Rejects() != 0 {
		t.Fatalf("rejects %d, want 0", s.Rejects())
	}
}
