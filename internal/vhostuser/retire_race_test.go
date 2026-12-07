package vhostuser

import (
	"testing"
	"time"
)

// TestDeviceCloseWaitsForInFlightBatch: the retire path used to unmap a
// device one reconnect cycle after retiring it, on the argument that any
// worker holding it "finished its batch long before". That is a statement
// about time, not ordering, and -race caught close() nilling mem while
// receiveQueue was reading it. A worker now holds a reference for the batch
// and close waits for it, so this asserts the wait actually happens.
func TestDeviceCloseWaitsForInFlightBatch(t *testing.T) {
	d := newDevice(nil)
	if !d.acquire(0) {
		t.Fatal("could not acquire a fresh device")
	}
	closed := make(chan struct{})
	go func() { d.close(); close(closed) }()

	select {
	case <-closed:
		t.Fatal("close finished while a batch was still inside the device")
	case <-time.After(50 * time.Millisecond):
	}
	// A worker arriving after the retirement must be turned away rather than
	// join a device that is on its way out.
	if d.acquire(0) {
		d.release(0)
		t.Error("a new batch was let into a closing device")
	}
	d.release(0)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not finish after the batch left")
	}
	if d.mem != nil {
		t.Error("close returned without unmapping")
	}
}

// TestDeviceCloseGivesUpRatherThanUnmapUnderAWorker: a wedged worker must not
// cost a SIGSEGV. close leaves the mapping alone and says so.
func TestDeviceCloseGivesUpRatherThanUnmapUnderAWorker(t *testing.T) {
	d := newDevice(nil)
	d.mem = &memTable{}
	if !d.acquire(0) {
		t.Fatal("could not acquire")
	}
	defer d.release(0)
	start := time.Now()
	d.close()
	if el := time.Since(start); el < 500*time.Millisecond {
		t.Errorf("close gave up after %s without waiting", el)
	}
	if d.mem == nil {
		t.Error("close unmapped memory a worker was still inside")
	}
}
