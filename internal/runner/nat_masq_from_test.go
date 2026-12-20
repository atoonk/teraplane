package runner

import (
	"testing"
)

// One masquerade rule with two `from` reaches the dataplane as two rules, as a
// cgnat rule does.
func TestMasqueradeSeveralFromCompileToOneRuleEach(t *testing.T) {
	r := &Runner{}
	cfg := mustParse(t, natBase+`nat {
    masquerade lan { from 10.0.0.0/24; from 10.1.0.0/24; to 203.0.113.1; }
}
`)
	r.buildNATStore(cfg)
	nc := r.natConfigFor(cfg)
	if len(nc.Masquerade) != 2 {
		t.Fatalf("%d dataplane rules, want 2", len(nc.Masquerade))
	}
	for i, p := range []uint32{be32(mustAddr(t, "10.0.0.0")), be32(mustAddr(t, "10.1.0.0"))} {
		m := nc.Masquerade[i]
		if m.Name != "lan" || m.ExtAddr != be32(mustAddr(t, "203.0.113.1")) || m.Prefix != p || m.Mask != mask32(24) {
			t.Fatalf("rule %d: %+v", i, m)
		}
	}
}
