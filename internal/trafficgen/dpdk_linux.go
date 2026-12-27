//go:build linux && cgo && dpdk && amd64

package trafficgen

import (
	"fmt"

	pktdpdk "github.com/atoonk/packetio/dpdk"
)

// DPDKFleet drives a DPDK port's transmit queues, one goroutine each, for a
// generator on a card the kernel does not own (a vfio-bound port) or one whose
// kernel driver has no usable AF_XDP path. The device is a PCI address or a
// kernel interface name, as `driver dpdk` takes it.
type DPDKFleet struct {
	dev *pktdpdk.Device
	txs []*dpdkTx
}

// OpenDPDKFleet opens the device with queues transmit queues. One receive
// queue is opened too, because a port with none cannot be configured on
// every PMD; the generator never reads it.
func OpenDPDKFleet(device string, queues int, affinity bool) (*DPDKFleet, error) {
	opts := []pktdpdk.Option{
		pktdpdk.WithTxQueues(queues),
		pktdpdk.WithRxQueues(1),
		pktdpdk.WithFrames(queues * 8192),
	}
	if !affinity {
		opts = append(opts, pktdpdk.WithoutAffinity())
	}
	dev, err := pktdpdk.Open(device, opts...)
	if err != nil {
		return nil, fmt.Errorf("dpdk: %w", err)
	}
	f := &DPDKFleet{dev: dev}
	for i := 0; i < dev.NumTxQueues(); i++ {
		f.txs = append(f.txs, &dpdkTx{q: dev.Tx(i)})
	}
	return f, nil
}

// MAC is the port's own address, which a vfio-bound port cannot be asked for
// through the kernel.
func (f *DPDKFleet) MAC() [6]byte { return f.dev.Info().MAC }

// Driver names the poll-mode driver the port opened with.
func (f *DPDKFleet) Driver() string { return f.dev.Info().Driver }

func (f *DPDKFleet) NumQueues() int { return len(f.txs) }

// PinnedCPUs reports where each queue's goroutine landed (-1 = unpinned).
func (f *DPDKFleet) PinnedCPUs() []int {
	cpus := make([]int, len(f.txs))
	for i, t := range f.txs {
		cpus[i] = t.q.PinnedCPU()
	}
	return cpus
}

func (f *DPDKFleet) TxBackends() []TxBackend {
	out := make([]TxBackend, len(f.txs))
	for i, t := range f.txs {
		out[i] = t
	}
	return out
}

func (f *DPDKFleet) Close() error { return f.dev.Close() }

type dpdkTx struct{ q *pktdpdk.TxQueue }

// SendBatch copies each frame into the port's own memory and transmits the
// batch; the backend pins the goroutine on first use.
func (t *dpdkTx) SendBatch(frames [][]byte) (int, error) {
	n, err := t.q.SendFunc(len(frames), func(i int, frame []byte) int {
		return copy(frame, frames[i])
	})
	if n == 0 && err == nil {
		err = t.q.Err() // a queue that has failed takes nothing, like a full one
	}
	return n, err
}

func (t *dpdkTx) Close() error { return nil }
