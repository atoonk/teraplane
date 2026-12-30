package runner

import (
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/pktio"
)

// fullDev is a device whose receive queue always gives 32 packets.
type fullDev struct {
	idleDev
	mem fullRegion
}

type fullRegion []byte

func (r fullRegion) Bytes() []byte                   { return r }
func (r fullRegion) Frame(d packetio.Desc) []byte    { return r[:d.Len] }
func (r fullRegion) Writable(d packetio.Desc) []byte { return r }
func (r fullRegion) FrameSize() int                  { return len(r) }
func (r fullRegion) NumFrames() int                  { return 1 }

func (d *fullDev) RxQueue(int) packetio.RxQueue { return &fullRx{idleRx{d: &d.idleDev}, d} }

type fullRx struct {
	idleRx
	dev *fullDev
}

func (q *fullRx) Region() packetio.Region { return q.dev.mem }
func (q *fullRx) Recycle([]packetio.Desc) {}
func (q *fullRx) Receive(max int) []packetio.Desc {
	q.d.looks.Add(1)
	d := make([]packetio.Desc, min(max, 32))
	for i := range d {
		d[i].Len = 60
	}
	return d
}

// ReceiveInto makes it a queue that a port watches, to see how its driver receives.
func (q *fullIntoRx) ReceiveInto([]byte, []packetio.Desc) (int, int, error) { return 0, 0, nil }

type fullIntoRx struct{ fullRx }

type fullIntoDev struct{ fullDev }

func (d *fullIntoDev) RxQueue(int) packetio.RxQueue {
	return &fullIntoRx{fullRx{idleRx{d: &d.idleDev}, &d.fullDev}}
}

// TestOnlyTheLastPortLooks: a worker with more than four receive queues asks a queue twice
// only when no other comes after it in that sweep. Each is last in its turn.
func TestOnlyTheLastPortLooks(t *testing.T) {
	const ports = 5
	var rx []queueMember
	var devs []*fullIntoDev
	for range ports {
		d := &fullIntoDev{fullDev{idleDev{caps: nicCaps}, make(fullRegion, 2048)}}
		devs, rx = append(devs, d), append(rx, pktioMember{pktio.NewPort("full", d)})
	}
	wp := newWorkerPort(rx, rx)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 1, Outputs: 1})
	wp.Sweep(dp, dp.GetFrame(), dataplane.MaxFrame)
	for i, d := range devs {
		want := int64(1)
		if i == ports-1 {
			want = 2
		}
		if n := d.looks.Load(); n != want {
			t.Errorf("port %d was asked %d times in the first sweep, want %d", i, n, want)
		}
	}
}

// TestWorkerPortReceiveCalls: a worker with up to four receive queues, of
// whatever drivers, asks a full NIC twice a turn, one with more asks once.
func TestWorkerPortReceiveCalls(t *testing.T) {
	quiet := func() queueMember { return pktioTestMember(socketCaps, false) }
	for _, tc := range []struct {
		name        string
		full, quiet int
		calls       int64
	}{
		{"one port", 1, 0, 2},
		{"four full ports", 4, 0, 2},
		{"a full port and three quiet ones", 1, 3, 2},
		{"five full ports", 5, 0, 1},
		{"a full port and four quiet ones", 1, 4, 1},
	} {
		var rx []queueMember
		var devs []*fullDev
		for range tc.full {
			d := &fullDev{idleDev{caps: nicCaps}, make(fullRegion, 2048)}
			devs, rx = append(devs, d), append(rx, pktioMember{pktio.NewPort("full", d)})
		}
		for range tc.quiet {
			rx = append(rx, quiet())
		}
		// The other ports it only transmits on do not count.
		wp := newWorkerPort(append([]queueMember{quiet(), quiet(), quiet(), quiet()}, rx...), rx)
		dp := dataplane.NewForwarder(dataplane.Config{Routes: 1, Outputs: 1})
		wp.Sweep(dp, dp.GetFrame(), dataplane.MaxFrame)
		for i, d := range devs {
			if n := d.looks.Load(); n != tc.calls {
				t.Errorf("%s: port %d was asked %d times, want %d", tc.name, i, n, tc.calls)
			}
		}
	}
}
