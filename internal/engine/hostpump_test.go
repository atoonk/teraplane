package engine

import (
	"testing"
	"time"
)

// The pump sends what is queued when it is told to stop, and what the stack
// queues just after: a session's closing packets. It used to return at once
// with packets still in the queue.
func TestHostPumpSendsTheClosingPackets(t *testing.T) {
	out := make(chan hostPkt, 16)
	done, pumped := make(chan struct{}), make(chan struct{})
	for i := 0; i < 3; i++ {
		out <- hostPkt{ip: []byte{byte(i)}}
	}
	close(done) // stopped before it sent anything
	go func() {
		time.Sleep(hostDrainIdle / 5)
		out <- hostPkt{ip: []byte{3}} // the FIN the stack queues after the stop
	}()
	var got []byte
	start := time.Now()
	go pumpHostPkts(out, done, pumped, func(p hostPkt) { got = append(got, p.ip[0]) }, func() {})
	select {
	case <-pumped:
	case <-time.After(5 * time.Second):
		t.Fatal("the pump did not stop")
	}
	if string(got) != "\x00\x01\x02\x03" {
		t.Errorf("sent %v, want all four packets in order", got)
	}
	if d := time.Since(start); d > hostDrainMax {
		t.Errorf("took %v to stop", d)
	}
}

// A stack that never goes quiet does not hold the shutdown.
func TestHostPumpStopsUnderLoad(t *testing.T) {
	out := make(chan hostPkt, 16)
	done, pumped, quit := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(quit)
	go func() {
		for {
			select {
			case out <- hostPkt{}:
			case <-quit:
				return
			}
		}
	}()
	close(done)
	go pumpHostPkts(out, done, pumped, func(hostPkt) { time.Sleep(time.Millisecond) }, func() {})
	select {
	case <-pumped:
	case <-time.After(hostDrainMax + 2*time.Second):
		t.Fatal("the pump did not stop")
	}
}
