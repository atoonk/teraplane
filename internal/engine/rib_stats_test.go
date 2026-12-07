package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ActiveSource answers for one prefix what ActiveSources answers for a table,
// so the lookup handler does not copy a full table to read one row.
func TestActiveSourceAgreesWithActiveSources(t *testing.T) {
	e, _ := lbTestEngine(t)
	for _, s := range []struct {
		name string
		dist uint8
	}{{"bgp", 20}, {"ospf", 110}} {
		if err := e.RegisterEphemeral(s.name, s.dist, 0); err != nil {
			t.Fatal(err)
		}
	}
	nh := netip.MustParseAddr("10.0.0.2")
	both := netip.MustParsePrefix("10.251.0.0/24")
	only := netip.MustParsePrefix("10.252.0.0/24")
	dead := netip.MustParsePrefix("10.253.0.0/24")
	if err := e.EphemeralApply("ospf", []EphemeralRoute{
		{Prefix: both, NextHop: nh}, {Prefix: only, NextHop: nh},
		// Unresolved: no route covers 192.0.2.1, so nothing is installed.
		{Prefix: dead, NextHop: netip.MustParseAddr("192.0.2.1")},
	}, false); err != nil {
		t.Fatal(err)
	}
	if err := e.EphemeralApply("bgp", []EphemeralRoute{{Prefix: both, NextHop: nh}}, false); err != nil {
		t.Fatal(err)
	}
	all := e.RIB().ActiveSources("main")
	for _, c := range []struct {
		pfx  netip.Prefix
		want string
	}{
		{both, "bgp"}, {only, "ospf"}, {netip.MustParsePrefix("10.0.0.0/24"), "connected"},
		{dead, ""}, {netip.MustParsePrefix("10.254.0.0/24"), ""},
	} {
		got, ok := e.RIB().ActiveSource("main", c.pfx)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("ActiveSource(%v) = %q, %v; want %q", c.pfx, got, ok, c.want)
		}
		if all[c.pfx.String()] != c.want {
			t.Errorf("ActiveSources[%v] = %q, want %q", c.pfx, all[c.pfx.String()], c.want)
		}
	}
	if _, ok := e.RIB().ActiveSource("no-such-table", both); ok {
		t.Error("a table that does not exist has an active source")
	}
}

// The engine's view of the RIB counters: a route whose prefix covers nobody's
// next hop is answered incrementally, and one that does is a full settle
// naming its cause.
func TestRIBStatsSeparateIncrementalFromFull(t *testing.T) {
	e, _ := lbTestEngine(t)
	if err := e.RegisterEphemeral("bgp", 20, 0); err != nil {
		t.Fatal(err)
	}
	nh := netip.MustParseAddr("10.0.0.2")
	before := e.RIB().Stats()
	if err := e.EphemeralApply("bgp", []EphemeralRoute{{Prefix: netip.MustParsePrefix("10.250.0.0/24"), NextHop: nh}}, false); err != nil {
		t.Fatal(err)
	}
	mid := e.RIB().Stats()
	if mid.Fast != before.Fast+1 || mid.Full != before.Full {
		t.Fatalf("a leaf route: incremental %d -> %d, full %d -> %d; want one incremental settle and no full one",
			before.Fast, mid.Fast, before.Full, mid.Full)
	}
	if mid.NextHops != before.NextHops+1 {
		t.Errorf("tracked next hops %d -> %d, want one more", before.NextHops, mid.NextHops)
	}
	// 10.0.0.0/30 is more specific than the connected /24 and contains the
	// next hop above: the route through it has to be resolved again.
	if err := e.EphemeralApply("bgp", []EphemeralRoute{{Prefix: netip.MustParsePrefix("10.0.0.0/30"), NextHop: netip.MustParseAddr("10.0.0.9")}}, false); err != nil {
		t.Fatal(err)
	}
	after := e.RIB().Stats()
	if after.FullResolver != mid.FullResolver+1 || after.Fast != mid.Fast {
		t.Fatalf("a route covering a next hop: full-resolver %d -> %d, incremental %d -> %d; want one full settle",
			mid.FullResolver, after.FullResolver, mid.Fast, after.Fast)
	}
	if after.LastFullCause == "" {
		t.Error("the full settle named no cause")
	}
}

// The verify record is what the lab sweep reads: one "ok" line per checked
// settle, one "MISMATCH" line per disagreement, each on a single line.
func TestRibVerifierRecordsEverySettle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "verify.txt")
	v := ribVerifier(path)
	v(3, "")
	v(1, "ops differ:\n  fast: add main 10.0.0.0/8\n  full: (none)")
	v(7, "")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 lines, got %d:\n%s", len(lines), b)
	}
	if !strings.HasPrefix(lines[0], "ok pid=") || !strings.HasSuffix(lines[0], " n=3") {
		t.Errorf("line 1: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "MISMATCH pid=") || !strings.Contains(lines[1], " n=1 ops differ: |   fast: add main 10.0.0.0/8 |   full: (none)") {
		t.Errorf("line 2: %q", lines[1])
	}
	if !strings.HasPrefix(lines[2], "ok pid=") || !strings.HasSuffix(lines[2], " n=7") {
		t.Errorf("line 3: %q", lines[2])
	}

	// A second verifier on the same file appends (a lab starts several daemons).
	ribVerifier(path)(2, "")
	b, _ = os.ReadFile(path)
	if n := strings.Count(string(b), "\n"); n != 4 {
		t.Errorf("a second daemon truncated the record: %d lines", n)
	}

	// A value that names no file ("1") only logs, and must not create one.
	dir := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	ribVerifier("1")(1, "")
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("TERAPLANE_RIB_VERIFY=1 created %v", ents)
	}
}

// With the switch on, an engine checks its own incremental settles.
func TestEngineVerifiesWhenAsked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "verify.txt")
	t.Setenv("TERAPLANE_RIB_VERIFY", path)
	e, _ := lbTestEngine(t)
	if err := e.RegisterEphemeral("bgp", 20, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.EphemeralApply("bgp", []EphemeralRoute{{Prefix: netip.MustParsePrefix("10.250.0.0/24"), NextHop: netip.MustParseAddr("10.0.0.2")}}, false); err != nil {
		t.Fatal(err)
	}
	st := e.RIB().Stats()
	if st.VerifyOK == 0 || st.VerifyMismatch != 0 {
		t.Fatalf("verify ok %d mismatch %d, want at least one ok and no mismatch", st.VerifyOK, st.VerifyMismatch)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "ok pid=") || strings.Contains(string(b), "MISMATCH") {
		t.Errorf("record file: %q", b)
	}
}
