//go:build !(linux && cgo && dpdk && amd64)

package trafficgen

import "errors"

// DPDKFleet is the generator's DPDK transmit backend; this build has no DPDK
// (build with -tags dpdk against libdpdk to get it).
type DPDKFleet struct{}

func OpenDPDKFleet(device string, queues int, affinity bool) (*DPDKFleet, error) {
	return nil, errors.New("dpdk: this teractl was built without DPDK (make build DPDK=1)")
}

func (f *DPDKFleet) MAC() [6]byte            { return [6]byte{} }
func (f *DPDKFleet) Driver() string          { return "" }
func (f *DPDKFleet) NumQueues() int          { return 0 }
func (f *DPDKFleet) PinnedCPUs() []int       { return nil }
func (f *DPDKFleet) TxBackends() []TxBackend { return nil }
func (f *DPDKFleet) Close() error            { return nil }
