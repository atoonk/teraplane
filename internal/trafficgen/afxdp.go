package trafficgen

import (
	"fmt"
	"time"

	xdp "github.com/atoonk/go-afxdp"
)

// AFXDPFleet is one XDP program bound to N NIC queues (one AF_XDP socket per
// queue). Each socket is exposed as a single TxBackend/RxBackend so N generators
// or sinks can drive the queues in parallel (via MultiGen / MultiSink) for
// zero-copy, kernel-bypass line rate. A generator fleet is transmit-only
// (MatchNone, so it steals no RX from the kernel); a sink fleet receives
// (MatchAll + receive-heavy).
//
// AF_XDP needs a physical NIC with XDP driver support (native/ZC on veth is not
// available), root, and — for the sink — the frames RSS-spread across the bound
// queues (the generator's per-queue FlowBase arranges that).
type AFXDPFleet struct {
	fleet *xdp.Fleet
}

// OpenAFXDPFleet attaches an XDP program to ifName binding `queues` NIC queues
// (0 = all). rx selects sink mode over transmit-only; zeroCopy requires native
// zero-copy. It blocks until the link is back up after the attach — attaching
// bounces the link, up to ~10s with zero-copy on some drivers — and errors if it
// doesn't within 20s. Print a heads-up before calling: the pause is silent.
//
// affinity hands the transmit workers to go-afxdp's auto-placement, which on
// the first send locks each one to an OS thread and seats it on its queue's
// interrupt CPU. That is the right arrangement for a worker that only drives
// the socket, and the wrong one for this generator, which builds every packet
// in userspace first: sharing one logical CPU with the queue's interrupt it
// managed 2.4 Mpps per queue — 38.9 Mpps from sixteen queues on a 100G
// ConnectX-6 Dx, and less as further queues landed on SMT siblings — where the
// same binary left to the scheduler offered 114-120 Mpps for twice the CPU.
// So it is off by default here (`teractl traffic gen -affinity` opts back in),
// and this is transmit only: a sink is placed NEXT to its interrupts rather
// than on them, which is what the library measured as right for receive.
// Measured by rig-tests/sao-genab.sh, 2026-09-08.
func OpenAFXDPFleet(ifName string, rx, zeroCopy, affinity bool, queues int) (*AFXDPFleet, error) {
	opts := []xdp.Option{xdp.WithQueues(queues)}
	if !affinity {
		opts = append(opts, xdp.WithoutAffinity())
	}
	if rx {
		opts = append(opts, xdp.WithFilter(xdp.MatchAll()), xdp.WithReceiveHeavy())
	} else {
		opts = append(opts, xdp.WithFilter(xdp.MatchNone()), xdp.WithTxFrames(4096))
	}
	if zeroCopy {
		opts = append(opts, xdp.WithZeroCopy())
	}
	fleet, err := xdp.Open(ifName, opts...)
	if err != nil {
		return nil, err
	}
	if !fleet.WaitLinkUp(20 * time.Second) {
		fleet.Close()
		return nil, fmt.Errorf("afxdp: %s link did not come up within 20s of the XDP attach", ifName)
	}
	return &AFXDPFleet{fleet: fleet}, nil
}

func (f *AFXDPFleet) NumQueues() int { return f.fleet.NumQueues() }

// PinnedCPUs reports, per queue, the CPU go-afxdp pinned that queue's worker
// to, or -1 where it is unpinned. Only meaningful after the first batch: the
// pin happens on the worker's first trip through the datapath.
func (f *AFXDPFleet) PinnedCPUs() []int {
	socks := f.fleet.Sockets()
	cpus := make([]int, len(socks))
	for i, s := range socks {
		cpus[i] = s.PinnedCPU()
	}
	return cpus
}
func (f *AFXDPFleet) Close() error { return f.fleet.Close() }

// TxBackends returns one transmit backend per bound queue.
func (f *AFXDPFleet) TxBackends() []TxBackend {
	socks := f.fleet.Sockets()
	b := make([]TxBackend, len(socks))
	for i, s := range socks {
		b[i] = &socketTx{s: s}
	}
	return b
}

// RxBackends returns one receive backend per bound queue.
func (f *AFXDPFleet) RxBackends() []RxBackend {
	socks := f.fleet.Sockets()
	b := make([]RxBackend, len(socks))
	for i, s := range socks {
		b[i] = &socketRx{s: s}
	}
	return b
}

// socketTx / socketRx wrap one xdp.Socket. Close is a no-op — the owning Fleet
// closes every socket.
type socketTx struct{ s *xdp.Socket }

func (t *socketTx) SendBatch(frames [][]byte) (int, error) { return t.s.SendBatch(frames) }
func (t *socketTx) Close() error                           { return nil }

type socketRx struct{ s *xdp.Socket }

// Recv reports rxNanos 0: AF_XDP descriptors carry no arrival timestamp without
// the rx-timestamp metadata extension, which ixgbe does not implement, so the
// sink falls back to its own clock. The batching here is a single Poll rather
// than a ring block timer, so that fallback is much closer to the truth than it
// would be on AF_PACKET.
func (r *socketRx) Recv(fn func(frame []byte, rxNanos int64)) int {
	s := r.s
	s.Fill(s.NumFreeFillSlots()) // Poll returns immediately if nothing is filled
	n, err := s.Poll(200 * time.Millisecond)
	if err != nil || n == 0 {
		return 0 // closed, or idle timeout — the caller re-checks its context
	}
	descs := s.Receive(n)
	for _, d := range descs {
		fn(s.GetFrame(d), 0)
	}
	cnt := len(descs)
	s.Recycle(descs)
	return cnt
}

func (r *socketRx) Close() error { return nil }
