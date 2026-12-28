//go:build linux && cgo && dpdk && amd64

package pktio

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/packetio"
	"github.com/atoonk/packetio/dpdk"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestEveryCountWithDPDK receives with a real DPDK queue, in turns of every size that ends
// in less than a driver's group of 8, and sends what came. The packets are in a file, and
// go to another. Both ways to receive take turns.
func TestEveryCountWithDPDK(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	var asks []int
	for range 40 {
		for n := 1; n <= 7; n++ {
			asks = append(asks, n, 32+n)
		}
	}
	total := 0
	for _, n := range asks {
		total += n
	}
	file := binary.LittleEndian.AppendUint32(nil, 0xa1b2c3d4)
	for _, v := range []uint32{2 | 4<<16, 0, 0, 65535, 1} { // version, zone, accuracy, longest, Ethernet
		file = binary.LittleEndian.AppendUint32(file, v)
	}
	var sent [][]byte
	for i := range total {
		b := make([]byte, 60+i*37%1440)
		for k := range b {
			b[k] = byte(i>>8 + i*(k+1))
		}
		sent = append(sent, b)
		for _, v := range []int{0, 0, len(b), len(b)} {
			file = binary.LittleEndian.AppendUint32(file, uint32(v))
		}
		file = append(file, b...)
	}
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in.pcap"), filepath.Join(dir, "out.pcap")
	if err := os.WriteFile(in, file, 0o600); err != nil {
		t.Fatal(err)
	}
	dev, err := dpdk.Open("net_pcap0,rx_pcap="+in+",tx_pcap="+out, dpdk.WithoutHugePages(256), dpdk.WithRxQueues(1), dpdk.WithTxQueues(1))
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	p := NewPort("pcap", dev)
	if p.into == nil || p.from == nil {
		t.Fatal("the queues do not copy by themselves")
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 1, Outputs: 1})
	pool, check := spacedPool(t, 1000, 4160)
	defer check()
	dp.Pool = pool
	dp.Pool.EnableDebug()
	next := 0
	for turn, want := range asks {
		f := &dataplane.Frame{}
		into := turn%5 != 4
		for tries := 0; f.N < want && tries < 100; tries++ {
			if into {
				p.readInto(dp, f, want-f.N)
			} else {
				p.readBurst(dp, f, want-f.N)
			}
		}
		if f.N != want {
			t.Fatalf("turn %d: %d packets, want %d", turn, f.N, want)
		}
		for _, id := range f.Buffers[:f.N] {
			if got := dp.Pool.Bytes(id, dp.Pool.Meta(id)); !bytes.Equal(got, sent[next]) {
				t.Fatalf("turn %d, %d packets, into %v: packet %d is %d bytes and not the %d that were sent", turn, want, into, next, len(got), len(sent[next]))
			}
			next++
		}
		p.writeIDs(dp, f.Buffers[:f.N])
	}
	if p.RxPackets != uint64(total) || p.TxPackets != uint64(total) || p.TxDropped != 0 || p.TxErrors != 0 || dp.Pool.NumFree() != 1000 {
		t.Errorf("%d received, %d sent, %d dropped, %d errors, %d buffers free; want %d, %d, 0, 0 and 1000",
			p.RxPackets, p.TxPackets, p.TxDropped, p.TxErrors, dp.Pool.NumFree(), total, total)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	back, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	back = back[24:]
	for i, want := range sent {
		if len(back) < 16+len(want) || !bytes.Equal(back[16:][:len(want)], want) || int(binary.LittleEndian.Uint32(back[8:])) != len(want) {
			t.Fatalf("packet %d of %d went out changed", i, total)
		}
		back = back[16+len(want):]
	}
	if len(back) != 0 {
		t.Errorf("%d bytes behind the last packet", len(back))
	}
}

// intoTurns counts what a queue received with ReceiveInto.
type intoTurns struct {
	packetio.BatchReceiver
	packets int
}

func (q *intoTurns) ReceiveInto(mem []byte, into []packetio.Desc) (int, int, error) {
	n, tooLong, err := q.BatchReceiver.ReceiveInto(mem, into)
	q.packets += n
	return n, tooLong, err
}

// TestReadBatchTakesTurnsWithDPDK sends packets back and forth between a port and another
// program's device, here in the same process. A virtual driver gives all that is waiting,
// and a port then stays with Receive. This one has rings of 32, so it never gives more,
// just as the drivers of real cards that ReceiveInto is for.
func TestReadBatchTakesTurnsWithDPDK(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	socket := filepath.Join(t.TempDir(), "memif")
	open := func(name string) (packetio.Device, error) {
		return dpdk.Open(name+",id=0,rsize=5,socket-abstract=no,socket="+socket,
			dpdk.WithoutHugePages(256), dpdk.WithRxQueues(1), dpdk.WithTxQueues(1))
	}
	// Both at once, because Open waits some seconds for the other end. The server's
	// socket has to be there first.
	var dev packetio.Device
	var err error
	opened := make(chan struct{})
	go func() {
		defer close(opened)
		dev, err = open("net_memif0,role=server")
	}()
	for range 1000 {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // from its name to listening
	peer, peerErr := open("net_memif1,role=client")
	<-opened
	defer dev.Close() // nothing for one that did not open
	defer peer.Close()
	if err != nil || peerErr != nil {
		t.Fatal(err, peerErr)
	}
	p := NewPort("memif", dev)
	if p.into == nil {
		t.Fatal("the queue does not copy by itself")
	}
	count := &intoTurns{BatchReceiver: p.into}
	p.into = count
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 1, Outputs: 1})
	pool, check := spacedPool(t, 1000, 4160)
	defer check()
	dp.Pool = pool
	dp.Pool.EnableDebug()

	packet := func(number int, b []byte) int {
		b = b[:60+number*37%1440]
		for k := range b {
			b[k] = byte(number>>8 + number*(k+1))
		}
		return len(b)
	}
	want := make([]byte, 2048)
	sent, came, back := 0, 0, 0
	receive := func() {
		q := peer.RxQueue(0)
		q.Fill(q.NumFreeFillSlots())
		descs := q.Receive(64)
		for _, d := range descs {
			if !bytes.Equal(q.Region().Frame(d), want[:packet(back, want)]) {
				t.Fatalf("packet %d came back as %d other bytes", back, d.Len)
			}
			back++
		}
		q.Recycle(descs)
	}
	deadline := time.Now().Add(20 * time.Second)
	for turn := 0; back < 20000; {
		if time.Now().After(deadline) {
			t.Fatalf("%d packets sent, %d received, %d came back", sent, came, back)
		}
		if back == sent { // the rings are empty: the next few
			n := []int{32, 32, 32, 31, 20, 17, 16, 15, 32, 32, 5, 32, 1}[turn%13]
			got, err := peer.TxQueue(0).SendFunc(n, func(i int, b []byte) int { return packet(sent+i, b) })
			if err != nil {
				t.Fatal(err)
			}
			if got == 0 {
				time.Sleep(time.Millisecond) // not connected yet
				continue
			}
			sent, turn = sent+got, turn+1
		}
		// Now too, because memif gives a sender room only when the receiver asks for packets.
		receive()
		f := &dataplane.Frame{}
		if p.intoLeft == 0 { // with a ring of 32 the port never sees that more wait
			p.intoLeft = recheckTurns
		}
		p.readBatch(dp, f, dataplane.MaxFrame)
		for _, id := range f.Buffers[:f.N] {
			if got := dp.Pool.Bytes(id, dp.Pool.Meta(id)); !bytes.Equal(got, want[:packet(came, want)]) {
				t.Fatalf("packet %d came as %d other bytes", came, len(got))
			}
			came++
		}
		p.writeIDs(dp, f.Buffers[:f.N])
		receive()
	}
	// The first 32 packets never do, and neither does a turn after a small one.
	if ordinary := sent - count.packets; ordinary > sent/2 || ordinary < 1000 {
		t.Errorf("%d of %d packets came with ReceiveInto, want most of them and not all", count.packets, sent)
	}
	if p.RxPackets != uint64(sent) || p.TxPackets != uint64(sent) || p.TxDropped != 0 || p.TxErrors != 0 || dp.Pool.NumFree() != 1000 {
		t.Errorf("%d received, %d sent, %d dropped, %d errors, %d buffers free; want %d, %[6]d, 0, 0 and 1000",
			p.RxPackets, p.TxPackets, p.TxDropped, p.TxErrors, dp.Pool.NumFree(), sent)
	}
	t.Logf("%d of %d packets came with ReceiveInto", count.packets, sent)
}

// TestEmptyPacketEndsABatchWithDPDK: a packet of no bytes ends a batch either way, and what
// is behind it is dropped. Only TransmitFrom calls it an error.
func TestEmptyPacketEndsABatchWithDPDK(t *testing.T) {
	dev, err := dpdk.Open("net_null0", dpdk.WithoutHugePages(256), dpdk.WithRxQueues(1), dpdk.WithTxQueues(1))
	if err != nil {
		t.Skip(err)
	}
	defer dev.Close()
	for _, batch := range []bool{true, false} {
		p := NewPort("null", dev)
		if p.from == nil {
			t.Fatal("the queue does not copy by itself")
		}
		errs := uint64(1)
		if !batch {
			p.from, errs = nil, 0
		}
		dp := dataplane.NewForwarder(dataplane.Config{Routes: 1, Outputs: 1})
		dp.Pool = dataplane.NewBufferPool(100, 2048)
		dp.Pool.EnableDebug()
		ids := make([]dataplane.BufferID, 10)
		dp.Pool.AllocN(ids)
		for i, id := range ids {
			dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(60*min(1, max(i-4, 4-i))), 1)
		}
		p.writeIDs(dp, ids)
		if p.TxPackets != 4 || p.TxDropped != 6 || p.TxErrors != errs || dp.Pool.NumFree() != 100 {
			t.Errorf("TransmitFrom %v: sent %d, dropped %d, %d errors, %d buffers free; want 4, 6, %d and 100",
				batch, p.TxPackets, p.TxDropped, p.TxErrors, dp.Pool.NumFree(), errs)
		}
	}
}
