package runner

import "testing"

// The cost on a plan line is read by a person. A table that is not configured
// is left out, zero is said, and one of something is singular.
func TestRestartCostWording(t *testing.T) {
	for _, c := range []struct {
		flows, sessions int64
		want            string
	}{
		{-1, -1, "all ports"},
		{0, -1, "all ports, 0 flows"},
		{1, -1, "all ports, 1 flow"},
		{4, -1, "all ports, 4 flows"},
		{-1, 1, "all ports, 1 NAT session"},
		{1200, 40, "all ports, 1200 flows, 40 NAT sessions"},
		{1, 1, "all ports, 1 flow, 1 NAT session"},
	} {
		if got := restartCost(c.flows, c.sessions); got != c.want {
			t.Errorf("restartCost(%d, %d) = %q, want %q", c.flows, c.sessions, got, c.want)
		}
	}
}
