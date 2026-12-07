//go:build ndpi

package runner

import (
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/ndpi"
)

// This file, and its !ndpi twin, are the only places the build tag decides
// anything outside internal/ndpi itself. Everything else takes a
// dataplane.Classifier and does not care where it came from.

func init() { config.ClassifierAvailable = func() bool { return true } }

// classifierAvailable reports whether this build can classify.
func classifierAvailable() bool { return true }

// newClassifier builds one classifier instance. Called once per worker: nDPI's
// detection module is not thread-safe, so each worker owns its own.
func newClassifier(protocolsFile string) (dataplane.Classifier, error) {
	return ndpi.NewAdapter(protocolsFile)
}

// classifierEngine names the linked engine, for `teractl show dpi`.
func classifierEngine() (name, version string) { return "nDPI", ndpi.Version() }
