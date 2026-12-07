package memif

import (
	"testing"
	"time"
)

// A consumed M2S descriptor must go back to the master as a FULL-CAPACITY
// buffer. The master writes a frame into a donated buffer and rewrites
// desc.length to the frame length; on the way back the slave has to restore it
// (libmemif's memif_refill_queue does the same). Skipping the restore is
// silent and slow-acting: the master reads desc.length as "how much room is
// there", so every slot that once carried a short frame shrinks permanently,
// and a later oversized frame gets chained across two descriptors instead of
// filling one. Against a real VPP master that showed up as steady loss with
// exactly 2x that many corrupt packets, thousands of packets after the
// descriptor was poisoned. These tests pin the invariant on all three consume
// paths.
//
// The tests drive the ring the way the master does (write a short descriptor,
// publish the tail) rather than standing up a master port, so they assert the
// slave's contract directly.

const shortFrame = 64 // a frame far smaller than the buffer capacity

// publishShortFrame writes a short "received" frame into slot and publishes it,
// exactly as a master does when it forwards a small packet to the slave.
func publishShortFrame(p *Peer, slot uint16) {
	off := p.q[0].m2s.descOffset(slot) // keep the donated buffer's own offset
	p.q[0].m2s.setDesc(slot, 0, off, shortFrame, 0)
	p.q[0].m2s.storeTail(slot + 1)
}

// assertRestored fails unless the descriptor is back to full capacity with no
// leftover flags (a stale CHAIN bit would mis-link the next frame).
func assertRestored(t *testing.T, p *Peer, slot uint16, path string) {
	t.Helper()
	if got := p.q[0].m2s.descLength(slot); got != uint32(p.bufSize) {
		t.Fatalf("%s: descriptor %d re-donated with length %d, want capacity %d "+
			"(the master will only write that many bytes into it from now on)",
			path, slot, got, p.bufSize)
	}
	if got := p.q[0].m2s.descFlags(slot); got != 0 {
		t.Fatalf("%s: descriptor %d re-donated with flags %#x, want 0", path, slot, got)
	}
}

func TestRecvRestoresDescriptorCapacity(t *testing.T) {
	port := openMaster(t, "redonate-recv", 0)
	pr := connectPeer(t, port.Socket(), 0)
	waitConnected(t, port)
	defer pr.Close()

	slot := pr.q[0].m2sTailSeen
	publishShortFrame(pr, slot)

	got := pr.Recv(time.Now().Add(time.Second))
	if len(got) != 1 || len(got[0]) != shortFrame {
		t.Fatalf("Recv returned %d frames (want 1 of %d bytes)", len(got), shortFrame)
	}
	assertRestored(t, pr, slot, "Recv")
}

func TestRxBurstRestoresDescriptorCapacity(t *testing.T) {
	port := openMaster(t, "redonate-burst", 0)
	pr := connectPeer(t, port.Socket(), 0)
	waitConnected(t, port)
	defer pr.Close()

	slot := pr.q[0].m2sTailSeen
	publishShortFrame(pr, slot)

	n := pr.RxBurst(func(payload []byte) {
		if len(payload) != shortFrame {
			t.Errorf("RxBurst payload %d bytes, want %d", len(payload), shortFrame)
		}
	})
	if n != 1 {
		t.Fatalf("RxBurst consumed %d frames, want 1", n)
	}
	assertRestored(t, pr, slot, "RxBurst")
}

func TestDrainCountRestoresDescriptorCapacity(t *testing.T) {
	port := openMaster(t, "redonate-drain", 0)
	pr := connectPeer(t, port.Socket(), 0)
	waitConnected(t, port)
	defer pr.Close()

	slot := pr.q[0].m2sTailSeen
	publishShortFrame(pr, slot)

	if n := pr.DrainCount(); n != 1 {
		t.Fatalf("DrainCount drained %d frames, want 1", n)
	}
	assertRestored(t, pr, slot, "DrainCount")
}

// Consuming many short frames must not shrink the ring: every slot the master
// gets back is full capacity, however many laps it has been through. This is
// the regression that produced real loss against VPP, where the poisoned slots
// accumulated one per short frame until a chain-crossing packet corrupted.
func TestRepeatedShortFramesKeepFullCapacity(t *testing.T) {
	port := openMaster(t, "redonate-laps", 0)
	pr := connectPeer(t, port.Socket(), 0)
	waitConnected(t, port)
	defer pr.Close()

	for i := 0; i < 3*pr.ringSize; i++ {
		slot := pr.q[0].m2sTailSeen
		publishShortFrame(pr, slot)
		if n := pr.RxBurst(func([]byte) {}); n != 1 {
			t.Fatalf("lap %d: RxBurst consumed %d, want 1", i, n)
		}
		assertRestored(t, pr, slot, "repeated")
	}
}
