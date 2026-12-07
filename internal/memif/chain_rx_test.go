package memif

import (
	"bytes"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// injectChain enqueues one packet split across two descriptors, the way a peer
// that chains buffers (VPP does, for anything larger than one buffer) puts a
// jumbo frame on the ring: the first descriptor carries descFlagNext.
func injectChain(t *testing.T, p *Peer, parts ...[]byte) {
	t.Helper()
	if inflight := p.q[0].s2mHead - p.q[0].s2m.loadTail(); int(inflight)+len(parts) > p.ringSize {
		t.Fatal("s2m ring too small for the chain")
	}
	for i, part := range parts {
		slot := p.q[0].s2mHead
		off := int(p.q[0].s2m.descOffset(slot))
		n := len(part)
		if n > p.bufSize {
			t.Fatalf("part %d does not fit one buffer", i)
		}
		copy(p.region[off:off+n], part)
		p.q[0].s2m.setDescLength(slot, uint32(n))
		flags := uint16(0)
		if i < len(parts)-1 {
			flags = descFlagNext
		}
		p.q[0].s2m.setDescFlags(slot, flags)
		p.q[0].s2mHead++
	}
	p.q[0].s2m.storeHeadFlags(p.q[0].s2mHead, 0) // release: publish the whole chain at once
}

// TestChainedReceiveReassembles: a packet delivered as a descriptor chain must
// come back as the concatenation of its parts.
//
// The chain path had never been exercised -- descFlagNext is read in exactly
// one place in the tree and written nowhere -- and it does not walk the chain:
// the slot it reads from is fixed before the loop while the cursor advances, so
// every link re-reads the FIRST descriptor.
func TestChainedReceiveReassembles(t *testing.T) {
	p := openMaster(t, "memif0", 7)
	pr := connectPeer(t, p.Socket(), 7)
	waitConnected(t, p)

	head := v4Frame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 9},
		0x0a000001, 0x0a000002, 64)
	tail := bytes.Repeat([]byte{0xAB}, 64)
	want := append(append([]byte{}, head...), tail...)

	injectChain(t, pr, head, tail)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	f := dp.GetFrame()
	n := p.Read(dp, f, 16)
	if n != 1 {
		t.Fatalf("Read = %d, want 1 packet from a two-descriptor chain", n)
	}
	got := dp.Pool.Bytes(f.Buffers[0], dp.Pool.Meta(f.Buffers[0]))
	if !bytes.Equal(got, want) {
		t.Errorf("a chained packet was reassembled wrong.\n got (%d bytes) %x\nwant (%d bytes) %x",
			len(got), got, len(want), want)
	}
}

// TestChainedReceiveDoesNotSwallowTheNextPacket: a chain must consume exactly
// its own descriptors. Re-reading one descriptor while advancing the cursor
// eats everything up to the ring head, so the packet queued behind a chained
// one disappears.
func TestChainedReceiveDoesNotSwallowTheNextPacket(t *testing.T) {
	p := openMaster(t, "memif0", 7)
	pr := connectPeer(t, p.Socket(), 7)
	waitConnected(t, p)

	a := v4Frame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 9},
		0x0a000001, 0x0a000002, 64)
	b := bytes.Repeat([]byte{0xCD}, 32)
	standalone := v4Frame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 9},
		0x0a000003, 0x0a000004, 32)

	injectChain(t, pr, a, b)
	if err := pr.Inject(standalone); err != nil {
		t.Fatal(err)
	}

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	f := dp.GetFrame()
	n := p.Read(dp, f, 16)
	if n != 2 {
		t.Fatalf("Read = %d, want 2 (one chained packet and one ordinary one); "+
			"the chain consumed descriptors that were not part of it", n)
	}
	got := dp.Pool.Bytes(f.Buffers[1], dp.Pool.Meta(f.Buffers[1]))
	if !bytes.Equal(got, standalone) {
		t.Errorf("the packet behind the chain came back wrong:\n got %x\nwant %x",
			got, standalone)
	}
}

// TestOversizeWriteIsNotTruncatedSilently: a packet larger than the negotiated
// buffer is clamped to the buffer size and sent anyway, so the peer receives a
// truncated frame presented as a whole one.
//
// Reachable from configuration: memif's buffer-size and the interface MTU are
// independent and nothing validates one against the other, so
// `memif { buffer-size 2048; } mtu 9000;` puts cut-off packets on the wire.
// A drop is a counter an operator can see; a truncation is corruption.
func TestOversizeWriteIsNotTruncatedSilently(t *testing.T) {
	sock := t.TempDir() + "/small.sock"
	p, err := Open(Config{Name: "memif0", Socket: sock, ID: 7,
		Mode: ModeEthernet, BufferSize: 512})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	pr, err := Connect(PeerConfig{Socket: sock, ID: 7, Mode: ModeEthernet,
		Log2RingSize: 8, BufferSize: 512})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pr.Close() })
	waitConnected(t, p)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	big := make([]byte, 1400)
	for i := range big {
		big[i] = byte(i)
	}
	id, ok := dp.Pool.Alloc()
	if !ok {
		t.Fatal("alloc")
	}
	copy(dp.Pool.Data(id)[dataplane.Headroom:], big)
	dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(big)), 0)
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1

	before := p.TxDrops()
	p.Write(dp, f)

	got := pr.RecvAll(1, 500*time.Millisecond)
	if len(got) == 0 {
		if p.TxDrops() == before {
			t.Error("the oversize packet was neither delivered nor counted as a drop")
		}
		return // dropped and counted: the honest outcome
	}
	if len(got[0]) != len(big) {
		t.Errorf("the peer received %d bytes of a %d-byte packet, with nothing "+
			"counted as a drop (%d): a cut-off frame was presented as a whole one",
			len(got[0]), len(big), p.TxDrops()-before)
	}
}
