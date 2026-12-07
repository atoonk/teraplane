//go:build !(linux && cgo && mlx5)

package runner

// The mlx5 driver is not in this binary. Config validation accepts the driver
// name regardless of build tags -- the config layer must not depend on which
// backends were compiled in, or the same file would validate differently on
// two machines -- so the refusal happens here, at Start, where it can say what
// to do about it.

import (
	"fmt"

	"github.com/atoonk/teraplane/internal/config"
)

func (r *Runner) openMultiMlx5(cfg *config.Config, ifNames []string) (ioPort, error) {
	return nil, fmt.Errorf("driver mlx5 needs a binary built with the mlx5 tag: "+
		"make build MLX5=1 (interfaces %v)", ifNames)
}

func (r *Runner) openMlx5Queues(cfg *config.Config, name string, rx, tx int, port uint16) ([]ioPort, error) {
	return nil, fmt.Errorf("driver mlx5 needs a binary built with the mlx5 tag: "+
		"make build MLX5=1 (interface %s)", name)
}
