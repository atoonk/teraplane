//go:build !ndpi

package runner

import (
	"errors"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// The pure-Go build carries no classifier: `system dpi enable` fails
// validation with a message naming the build flag, rather than starting a
// router that reports every flow as unknown forever.

func classifierAvailable() bool { return false }

func newClassifier(protocolsFile string) (dataplane.Classifier, error) {
	return nil, errors.New("this binary was built without a classifier (make build NDPI=static|shared)")
}

func classifierEngine() (name, version string) { return "", "" }
