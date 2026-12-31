//go:build !(linux && cgo && dpdk && amd64)

package runner

import (
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

type sharedMemory struct{}

func (r *Runner) shareDpdkMemory(*config.Config, int) error { return nil }

func (r *Runner) awaitDpdkLinks()                      {}
func (r *Runner) workerPool(int) *dataplane.BufferPool { return nil }
