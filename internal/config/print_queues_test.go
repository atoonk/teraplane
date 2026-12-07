package config

import "testing"

// An unset `queues` means every queue the NIC has, so a written `queues 1` is
// a different config, not the default spelled out. The printer dropped it, so
// the file a commit rewrites booted next time on all of the NIC's queues.
func TestQueuesOneSurvivesPrint(t *testing.T) {
	src := `system { hostname h; }
interfaces {
    a { driver afxdp; queues 1; address 10.0.0.1/24; }
    b { driver afxdp; address 10.0.1.1/24; }
}
`
	c1, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Parse("t", Print(c1))
	if err != nil {
		t.Fatalf("reparse of printed config: %v", err)
	}
	if q := c2.Interfaces["a"].Queues; q != 1 {
		t.Fatalf("a: queues %d after Print/Parse, want 1", q)
	}
	if q := c2.Interfaces["b"].Queues; q != 0 {
		t.Fatalf("b: queues %d after Print/Parse, want unset (0)", q)
	}
}
