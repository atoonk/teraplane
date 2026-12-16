package engine

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
)

// The pump is the only owner of its wire socket: it keeps it for as long as it
// can still send, and closes it when it returns. A stop used to close the
// socket and clear the Engine's pointer to it from another goroutine, and a
// pump that was still sending a session's last packets then took the daemon
// down with a nil dereference at shutdown (seen once in a full lab sweep, in
// lab 327).
func TestHostPumpOwnsItsSocket(t *testing.T) {
	gtx, err := afpacket.OpenVirtioTx()
	if err != nil {
		t.Skipf("needs CAP_NET_RAW: %v", err)
	}
	frame := make([]byte, 60)
	if err := gtx.Send(1, afpacket.VirtioHdr{}, frame); err != nil {
		gtx.Close()
		t.Skipf("cannot send on loopback: %v", err)
	}

	out := make(chan hostPkt, 64)
	done := make(chan struct{})
	for i := 0; i < cap(out); i++ {
		out <- hostPkt{ip: []byte{0x45}} // too short to send: counted and dropped
	}
	exited := make(chan struct{})
	go func() {
		(&Engine{}).hostPump(out, done, make(chan struct{}), gtx)
		close(exited)
	}()
	close(done)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the pump did not return after its stop channel closed")
	}
	if err := gtx.Send(1, afpacket.VirtioHdr{}, frame); err == nil {
		t.Fatal("the pump returned without closing its socket")
	}
}
