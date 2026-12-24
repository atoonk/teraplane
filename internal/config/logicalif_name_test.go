package config

import (
	"testing"

	"github.com/atoonk/teraplane/internal/wire"
)

// LogicalIf.Name is the one spelling of an interface in every output.
func TestLogicalIfName(t *testing.T) {
	for _, c := range []struct {
		lif  LogicalIf
		want string
	}{
		{LogicalIf{Device: "eth0"}, "eth0"},
		{LogicalIf{Device: "eth0", VLAN: 100}, "eth0.100"},
		{LogicalIf{Device: "eth0", VLAN: wire.Stacked(100, 20)}, "eth0.100.20"},
		{LogicalIf{Device: IRBDevice}, "irb.0"}, // unit 0 of the irb, not the irb itself
		{LogicalIf{Device: IRBDevice, VLAN: 7}, "irb.7"},
	} {
		if got := c.lif.Name(); got != c.want {
			t.Errorf("%+v = %q, want %q", c.lif, got, c.want)
		}
	}
}
