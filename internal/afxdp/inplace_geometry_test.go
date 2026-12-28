package afxdp

import (
	"slices"
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// framesRegion is a UMEM of n frames.
type framesRegion struct {
	packetio.Region // nil: what is not here is not expected
	mem             []byte
	frame           int
}

func (r *framesRegion) Bytes() []byte  { return r.mem }
func (r *framesRegion) FrameSize() int { return r.frame }
func (r *framesRegion) NumFrames() int { return len(r.mem) / r.frame }

// inplaceRx delivers what is in next, and notes what comes back.
type inplaceRx struct {
	packetio.RxQueue
	next, recycled []packetio.Desc
}

func (q *inplaceRx) NumFreeFillSlots() int { return 0 }
func (q *inplaceRx) Recycle(d []packetio.Desc) {
	q.recycled = append(q.recycled, d...)
}
func (q *inplaceRx) Receive(max int) []packetio.Desc {
	d := q.next[:min(max, len(q.next))]
	q.next = q.next[len(d):]
	return d
}

// inplaceTx has the frames in spare for packets of the graph's own, and takes as many
// packets as there are in room.
type inplaceTx struct {
	allocTx
	spare, sent []packetio.Desc
	room        int
}

func (q *inplaceTx) Alloc(n int) []packetio.Desc {
	d := q.spare[:min(n, len(q.spare))]
	q.spare = q.spare[len(d):]
	return d
}
func (q *inplaceTx) Transmit(d []packetio.Desc) int {
	n := min(q.room, len(d))
	q.sent, q.room = append(q.sent, d[:n]...), q.room-n
	return n
}

// TestUmemPoolGeometry: a frame is a buffer, all of it.
func TestUmemPoolGeometry(t *testing.T) {
	const frame, n = 4096, 5
	mem := make([]byte, n*frame)
	pool := (&Port{reg: &framesRegion{mem: mem, frame: frame}}).UmemPool()
	if pool.Cap() != n || pool.Capacity() != frame || pool.Stride() != frame {
		t.Fatalf("%d buffers of %d bytes, %d apart; want %d of %d, end to end", pool.Cap(), pool.Capacity(), pool.Stride(), n, frame)
	}
	for id := range dataplane.BufferID(n) {
		if b := pool.Data(id); len(b) != frame || &b[0] != &mem[int(id)*frame] {
			t.Errorf("buffer %d is not frame %d", id, id)
		}
	}
}

// TestInPlaceFindsItsFrames: wherever a buffer becomes an address or an address a buffer,
// the distance between them counts and not what one holds. Only for where a packet may
// begin it is the other way round. A socket's pool has both equal, so here is one that has
// not, and its debugging knows whose each buffer is.
func TestInPlaceFindsItsFrames(t *testing.T) {
	const capacity, stride, frames = 2048, 4160, 1200
	pool, err := dataplane.NewExternalPool(make([]byte, frames*stride), capacity, stride)
	if err != nil {
		t.Fatal(err)
	}
	pool.EnableDebug()
	at := func(id, off int) packetio.Desc { return packetio.Desc{Addr: uint64(id*stride + off), Len: 100} }
	rx, tx := &inplaceRx{}, &inplaceTx{}
	p := &Port{rxq: rx, txq: tx, zcPool: pool, zcScr: make([]packetio.Desc, 0, 512)}
	dp := &dataplane.Dataplane{Pool: pool}

	// The reserve for the graph's own packets: frames of the socket become free buffers.
	for i := range zcAllocReserve {
		tx.spare = append(tx.spare, at(frames-1-i, 0))
	}
	var f dataplane.Frame
	p.readBatch(dp, &f, 64)
	if pool.NumFree() != zcAllocReserve {
		t.Fatalf("%d buffers in the reserve, want %d", pool.NumFree(), zcAllocReserve)
	}
	reserve := make([]dataplane.BufferID, zcAllocReserve)
	pool.AllocN(reserve)
	slices.Sort(reserve)
	for i, id := range reserve {
		if int(id) != frames-zcAllocReserve+i {
			t.Fatalf("buffer %d of the reserve is %d, want %d", i, id, frames-zcAllocReserve+i)
		}
	}
	pool.FreeN(reserve)

	// Receive: the first frame, some in between and the last that is not in the reserve.
	got := []int{0, 1, 2, 499, 500, 777, frames - zcAllocReserve - 1}
	for _, id := range got {
		rx.next = append(rx.next, at(id, 256))
	}
	if n := p.readBatch(dp, &f, 64); n != len(got) {
		t.Fatalf("%d packets, want %d", n, len(got))
	}
	ids := f.Buffers[:f.N]
	for i, id := range ids {
		if m := pool.Meta(id); int(id) != got[i] || m.DataOff != 256 || m.Length != 100 {
			t.Errorf("packet %d is in buffer %d, %d bytes at %d; want 100 at 256 in %d", i, id, m.Length, m.DataOff, got[i])
		}
	}

	// Send: one packet begins behind its buffer, one just fits, and the ring takes four.
	pool.Meta(ids[1]).Reset(capacity, 0, 0)
	pool.Meta(ids[2]).DataOff = capacity - 100
	tx.room = 4
	p.writeIDs(dp, ids)
	want := []packetio.Desc{at(0, 256), at(2, capacity-100), at(499, 256), at(500, 256)}
	if !slices.Equal(tx.sent, want) {
		t.Errorf("sent %v, want %v", tx.sent, want)
	}
	if p.TxBadOff != 1 || p.TxPackets != 4 || p.TxDropped != 3 {
		t.Errorf("%d behind their buffer, %d sent, %d dropped; want 1, 4 and 3", p.TxBadOff, p.TxPackets, p.TxDropped)
	}
	for i, id := range ids {
		if pool.Owned(id) {
			t.Errorf("packet %d still has buffer %d", i, id)
		}
	}

	// What was dropped goes back to the socket.
	p.readBatch(dp, &dataplane.Frame{}, 64)
	back := []packetio.Desc{{Addr: 1 * stride}, {Addr: 777 * stride}, {Addr: (frames - zcAllocReserve - 1) * stride}}
	slices.SortFunc(rx.recycled, func(a, b packetio.Desc) int { return int(a.Addr) - int(b.Addr) })
	if !slices.Equal(rx.recycled, back) {
		t.Errorf("recycled %v, want %v", rx.recycled, back)
	}
}
