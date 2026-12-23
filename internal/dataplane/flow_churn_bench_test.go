package dataplane

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Short connections by several workers at once, while the expiry removes the
// ones before: a conversation is opened, answered, reset, and gone a few
// seconds of table time later. Run it with -cpu 4 or more. ns/op is wall time per
// conversation, over all workers together. It fails if
// the table fills, because then it measures refusals.
func BenchmarkFlowChurn(b *testing.B) {
	const base = int64(1_000_000)
	const perSec = 4096 // conversations per second of the table's clock
	ft := newFlowTable(1<<18, base)
	ft.setTimeouts(flowTimeouts{tcpTransitory: 2, tcpClosed: 2})
	var ops atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the control plane's sweep
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if ft.sweepControlPlane(base+ops.Load()/perSec) == 0 {
				time.Sleep(50 * time.Microsecond)
			}
		}
	}()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := ops.Add(1)
			now := uint32(n / perSec)
			k := makeSessKey(flowProtoTCP, 0x0a000000+uint32(n>>12), 0x0b000001, uint16(n), 443, 0)
			ft.create(k, 0, now, tcpFlagSYN, true)
			if idx, rev, sh, ok := ft.lookup(k.reversed()); ok {
				f := ft.at(idx)
				ft.touch(f, idx, now, 40, rev)
				closed := ft.trackTCP(f, tcpFlagRST, rev)
				ft.release(sh)
				if closed {
					ft.expedite(idx, now, k)
				}
			}
			if n%64 == 0 { // the workers' own, often enough to keep up
				ft.sweepBudget(base + int64(now))
			}
		}
	})
	b.StopTimer()
	close(stop)
	wg.Wait()
	if n := ft.full.Load(); n != 0 {
		b.Fatalf("%d of %d refused for room: the expiry does not keep up", n, b.N)
	}
	b.ReportMetric(float64(ft.active()), "live")
	if v := ft.Verify(); len(v) != 0 {
		b.Fatalf("flow table: %+v", v[0])
	}
}
