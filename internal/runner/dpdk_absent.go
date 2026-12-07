//go:build !(linux && cgo && dpdk && amd64)

package runner

// The dpdk driver is not in this binary. Config validation accepts the driver
// name regardless of build tags -- the config layer must not depend on which
// backends were compiled in, or the same file would validate differently on
// two machines -- so the refusal happens here, at Start, where it can say what
// to do about it. The tag set includes amd64 because packetio's dpdk backend
// is amd64-only; on any other architecture `make build DPDK=1` is not the fix
// and the message says so.

import (
	"fmt"

	"github.com/atoonk/teraplane/internal/config"
)

const dpdkBuildHint = "driver dpdk needs a binary built with the dpdk tag: " +
	"make build DPDK=1 (dpdk is amd64-only in packetio)"

func (r *Runner) openMultiDpdk(cfg *config.Config, ifNames []string) (ioPort, error) {
	return nil, fmt.Errorf("%s (interfaces %v)", dpdkBuildHint, ifNames)
}

func (r *Runner) openDpdkQueues(cfg *config.Config, name string, rx, tx int, port uint16) ([]ioPort, error) {
	return nil, fmt.Errorf("%s (interface %s)", dpdkBuildHint, name)
}

// DPDKEALStarted reports whether this process has initialised DPDK's
// environment. Without the backend it never has.
func DPDKEALStarted() bool { return false }

// DpdkPort reports nothing: no dpdk device can be open in this binary.
func (r *Runner) DpdkPort(name string) (DpdkPortInfo, bool) { return DpdkPortInfo{}, false }

// PortRestartBlocker reports nothing: only a dpdk device can block a port
// restart, and none can be open in this binary.
func (r *Runner) PortRestartBlocker() string { return "" }
