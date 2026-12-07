package runner

// One backend changing among N VIPs used to rebuild all N Maglev tables on
// every worker thread: 0.4 ms each, so every worker stopped forwarding for
// 0.4 s at 1000 VIPs each time a health agent took one backend out. The
// runner now builds each distinct table once, off the workers, and a VIP
// whose backends did not change keeps its table.

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

func TestLBOneBackendChangeBuildsOneTable(t *testing.T) {
	const vips = 40
	var b strings.Builder
	b.WriteString("interfaces { lan { driver afpacket; address 10.0.0.1/16; } }\nrouting { table main { } }\nloadbalancer {\n")
	for i := 0; i < vips; i++ {
		// every VIP its own pair of backends: forty distinct tables
		fmt.Fprintf(&b, "  vip v%d { address 198.51.100.%d; protocol udp; port 9000; backend 10.0.1.%d; backend 10.0.2.%d; }\n", i, i+1, i+1, i+1)
	}
	b.WriteString("}\n")
	cfg, err := config.Parse("t", b.String())
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{{Device: "lan"}: 0}}
	for w := 0; w < 3; w++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2,
			IPv4Features: []dataplane.Feature{dataplane.LBFeature(), dataplane.LBRevFeature()}})
		wk, stop := runWorker(dp, &spinIO{})
		defer stop()
		r.Workers = append(r.Workers, wk)
	}

	r.SetLB(cfg)
	if got := r.lbTables.Builds(); got != vips {
		t.Fatalf("%d VIPs on 3 workers built %d tables, want %d (one per VIP, shared)", vips, got, vips)
	}
	if n := len(r.LBStats()); n != vips {
		t.Fatalf("the workers run %d VIPs, want %d", n, vips)
	}

	// a health agent takes one backend of one VIP out
	before := r.lbTables.Builds()
	r.SetLBBackends(map[string][]LBBackendEntry{"v7": {{Address: netip.MustParseAddr("10.0.1.8"), Weight: 1}}})
	if got := r.lbTables.Builds() - before; got != 1 {
		t.Fatalf("one backend change built %d tables, want 1", got)
	}
	for _, v := range r.LBStats() {
		want := 2
		if v.Addr == "198.51.100.8" {
			want = 1
		}
		if len(v.Backends) != want {
			t.Fatalf("VIP %v has %d backends after the change, want %d", v.Addr, len(v.Backends), want)
		}
	}

	// and puts it back: the first table was swept, so this is one more build,
	// not forty
	before = r.lbTables.Builds()
	r.SetLBBackends(nil)
	if got := r.lbTables.Builds() - before; got != 1 {
		t.Fatalf("restoring the backend built %d tables, want 1", got)
	}
}
