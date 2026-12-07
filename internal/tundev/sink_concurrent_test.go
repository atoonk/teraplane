package tundev

// The runner creates one tunnelSplitSink PER WORKER (runner.wrapSink) but
// SetTunnelSink installs the SAME dev.Sink() -- one *Sink over one *Device --
// into every worker's splitter. So with multi-queue AF_XDP, N worker goroutines
// call Sink.Write on one Device concurrently.
//
// That used to race: the batch was built in d.wbuf/d.lbuf, fields on the shared
// Device, so two workers appended into one backing array and each could ship the
// other's packet list -- which on the fast path decides WHICH PEER a packet is
// encrypted for. Scratch is now per worker (Device.scratch). This test is the
// regression guard and is only meaningful under -race.

import (
	"sync"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// frameFor builds a one-packet frame on its own dataplane, like a worker's tx
// node hands to the sink.
func frameFor(t *testing.T, dp *dataplane.Dataplane, dst byte, n int) *dataplane.Frame {
	t.Helper()
	f := dp.GetFrame()
	for i := 0; i < n; i++ {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool exhausted")
		}
		const l2 = 14
		pkt := mkIPv4([4]byte{10, 0, 0, dst}, [4]byte{100, 64, 0, dst}, 40)
		buf := dp.Pool.Data(id)
		copy(buf[dataplane.Headroom+l2:], pkt)
		m := dp.Pool.Meta(id)
		m.Reset(dataplane.Headroom, uint16(l2+len(pkt)), 0)
		m.L3Off = l2
		f.Buffers[f.N] = id
		f.N++
	}
	return f
}

// Two workers, two dataplanes, ONE Device -- exactly the production topology.
// Run with -race.
func TestSinkWriteFromMultipleWorkers(t *testing.T) {
	d, err := New(Config{Name: "ts-test", Inject: func(pkts [][]byte) {}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	sink := d.Sink()

	// Drain concurrently, exactly as wireguard-go does, and validate every
	// packet the device hands out. A clobbered slice header shows up here as a
	// packet whose destination byte is not the one its length says it should
	// be, or as a short/garbage read.
	var dmu sync.Mutex
	bad, seen := 0, 0
	stop := make(chan struct{})
	var drain sync.WaitGroup
	drain.Add(1)
	go func() {
		defer drain.Done()
		bufs := make([][]byte, 16)
		for i := range bufs {
			bufs[i] = make([]byte, maxFrame)
		}
		sizes := make([]int, 16)
		for {
			n, err := d.Read(bufs, sizes, 0)
			if err != nil {
				return
			}
			dmu.Lock()
			for i := 0; i < n; i++ {
				seen++
				p := bufs[i][:sizes[i]]
				// Every packet a worker builds is a 40-byte IPv4 packet whose
				// src and dst last octet are the SAME worker id in 1..workers.
				if len(p) < 20 || p[0]>>4 != 4 || p[15] != p[19] || p[19] < 1 || p[19] > 4 {
					bad++
				}
			}
			dmu.Unlock()
			if n == 0 {
				select {
				case <-stop:
					return
				default:
				}
			}
		}
	}()

	const workers = 4
	const iters = 200
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
			dp.SetWorkerID(w) // the runner gives every worker a distinct id
			for i := 0; i < iters; i++ {
				sink.Write(dp, frameFor(t, dp, byte(w+1), 8))
			}
		}(w)
	}
	wg.Wait()
	close(stop)
	d.Close()
	drain.Wait()

	dmu.Lock()
	defer dmu.Unlock()
	t.Logf("drained %d packets, %d malformed; device txDrops=%d", seen, bad, d.Stats().TxDrops)
	if bad > 0 {
		t.Errorf("%d of %d packets were CORRUPT (slice headers clobbered across workers)", bad, seen)
	}
}
