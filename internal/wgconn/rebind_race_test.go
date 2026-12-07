package wgconn

import (
	"net/netip"
	"sync"
	"testing"
)

// concurrentDP is a Dataplane whose QueueUDPBatch is safe to call from many
// goroutines, so the only thing a race detector can complain about is the
// bind's own state.
type concurrentDP struct {
	mu   sync.Mutex
	sent int
}

func (d *concurrentDP) ClaimUDPPort(uint16, func([]byte, uint32, uint16, uint32, int))      {}
func (d *concurrentDP) ClaimUDPPort6(uint16, func([]byte, [16]byte, uint16, [16]byte, int)) {}
func (d *concurrentDP) QueueUDP(src, dst netip.AddrPort, payload []byte) error {
	return d.QueueUDPBatch(src, dst, [][]byte{payload})
}
func (d *concurrentDP) QueueUDPBatch(_, _ netip.AddrPort, p [][]byte) error {
	d.mu.Lock()
	d.sent += len(p)
	d.mu.Unlock()
	return nil
}

// TestSendDuringRebind: a port-restart commit re-attaches a running WireGuard
// device to the new runner while the device keeps sending. Send reads b.DP
// without the lock that Rebind writes it under, so the transmit path and the
// commit path touch the same interface value with nothing ordering them.
//
// An interface value is two words. A reader that catches the write half-done
// gets a type from one dataplane and a pointer from another.
func TestSendDuringRebind(t *testing.T) {
	b := &Bind{DP: &concurrentDP{}, Addr4: bindAddr4, RxShards: 1}
	if _, _, err := b.Open(51820); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })

	ep := &Endpoint{AP: netip.MustParseAddrPort("192.0.2.9:51820")}
	stop := make(chan struct{})
	var wg sync.WaitGroup

	// The device's transmit goroutines.
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := [][]byte{make([]byte, 64)}
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = b.Send(buf, ep, 0)
			}
		}()
	}

	// The control plane, re-attaching after port restarts.
	for range 200 {
		b.Rebind(&concurrentDP{})
	}
	close(stop)
	wg.Wait()
}
