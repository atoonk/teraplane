package server

import (
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// teractl tells what was left out from damage by this name.
func TestNATNotCheckedName(t *testing.T) {
	if api.NATNotChecked != dataplane.CGNotChecked {
		t.Errorf("%q in the API, %q in the store", api.NATNotChecked, dataplane.CGNotChecked)
	}
}
