package runner

// Ownership of application classification (docs/DESIGN-DPI.md §4.4).
//
// One classifier instance per worker, because the engine behind the interface
// is not thread-safe and because per-worker state is what lets classification
// run with no locks at all. The registry that names applications is built once
// from the first instance's catalog and shared read-only.

import (
	"errors"
	"fmt"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

var errNoClassifier = errors.New("this binary was built without a classifier (make build NDPI=static|shared)")

// dpiSet is the process-wide classification state: the shared registry and one
// classifier per worker.
type dpiSet struct {
	reg     *dataplane.AppRegistry
	workers []*dataplane.DPIWorker
	cls     []dataplane.Classifier
	cfg     dataplane.DPIConfig
	engine  string
	version string
}

func dpiConfigOf(cfg *config.Config) (dataplane.DPIConfig, bool) {
	d := cfg.System.DPI
	if d == nil || !d.Enable {
		return dataplane.DPIConfig{}, false
	}
	return dataplane.DPIConfig{
		MaxClassifying: d.MaxClassifying,
		PacketBudget:   d.PacketBudget,
		TimeoutSec:     d.ClassifyTimeout,
		ProtocolsFile:  d.ProtocolsFile,
	}, true
}

// buildDPI creates one classifier per worker. Returns nil when classification
// is off. Any failure is reported rather than silently degrading: a router
// that was asked to classify and cannot must say so at start.
func (r *Runner) buildDPI(cfg *config.Config, workers int) (*dpiSet, error) {
	dc, on := dpiConfigOf(cfg)
	if !on {
		return nil, nil
	}
	if !classifierAvailable() {
		return nil, fmt.Errorf("system dpi enable: %w", errNoClassifier)
	}
	set := &dpiSet{cfg: dc}
	set.engine, set.version = classifierEngine()
	for i := 0; i < workers; i++ {
		c, err := newClassifier(dc.ProtocolsFile)
		if err != nil {
			set.Close()
			return nil, fmt.Errorf("classifier for worker %d: %w", i, err)
		}
		set.cls = append(set.cls, c)
	}
	// The registry is built from one catalog and shared: every worker's
	// classifier is the same engine with the same rules, so their catalogs
	// agree by construction.
	set.reg = dataplane.NewAppRegistry(set.cls[0].Catalog())
	for _, c := range set.cls {
		c.Bind(set.reg)
	}
	set.workers = dataplane.NewDPIWorkers(set.cls, set.reg, dc)
	// Store the EFFECTIVE sizing back, so `show dpi` reports the budget and
	// timeout actually in force rather than the zeros that meant "default".
	set.cfg = dataplane.EffectiveDPIConfig(dc)
	return set, nil
}

// Close releases every classifier instance.
func (s *dpiSet) Close() {
	if s == nil {
		return
	}
	for _, c := range s.cls {
		if c != nil {
			c.Close()
		}
	}
	s.cls = nil
}

// DPI exposes the running classification state to the control plane.
func (r *Runner) DPI() *dpiSet { return r.dpi }

// Registry is the application naming table, or nil when classification is off.
func (s *dpiSet) Registry() *dataplane.AppRegistry {
	if s == nil {
		return nil
	}
	return s.reg
}

// Engine names the linked classifier for `teractl show dpi`.
func (s *dpiSet) Engine() (string, string) {
	if s == nil {
		return "", ""
	}
	return s.engine, s.version
}

// Config reports the effective sizing.
func (s *dpiSet) Config() dataplane.DPIConfig {
	if s == nil {
		return dataplane.DPIConfig{}
	}
	return s.cfg
}

// attachDPI gives a worker its own classification state. Must be called after
// dp.SetWorkerID: the worker index selects which classifier instance and which
// slab this dataplane owns, and getting that wrong would put every flow's
// classification on one instance — a data race the ownership rule is designed
// to make impossible, reintroduced by wiring.
func (r *Runner) attachDPI(dp *dataplane.Dataplane) {
	if r.dpi == nil {
		dp.InitDPI(nil)
		return
	}
	id := dp.WorkerID()
	if id < 0 || id >= len(r.dpi.workers) {
		// More workers than classifier instances would mean two workers
		// sharing one: refuse rather than corrupt. buildDPI sizes from the
		// same queue count, so this is a wiring assertion, not a runtime case.
		dp.InitDPI(nil)
		return
	}
	dp.InitDPI(r.dpi.workers[id])
}

// Stats aggregates every worker's classification counters. Read through the
// worker mailbox like all dataplane counters, so the hot path stays free of
// atomics.
func (s *dpiSet) Stats() dataplane.DPIStats {
	if s == nil {
		return dataplane.DPIStats{}
	}
	return dataplane.DPIWorkerStats(s.workers)
}
