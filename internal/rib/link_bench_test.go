package rib

import (
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// The cost of a link change at scale: a full table of eBGP /24s through two
// peers on a transit port, and customer ports beside it. One customer port
// carries nothing, the other a static route through its CPE.
//
//	TP_RIB_BENCH_N=1000000 go test ./internal/rib -run '^$' -bench BenchmarkLinkToggle -benchtime 6x -count 5

var (
	lbTransit = config.LogicalIf{Device: "transit"}
	lbCust    = config.LogicalIf{Device: "cust"}
	lbCPE     = config.LogicalIf{Device: "cust2"}
)

type linkBench struct {
	r       *RIB
	mirrors []Entry
	links   Links
}

var linkBenches = map[int]*linkBench{}

func linkBenchRIB(b *testing.B, n int) *linkBench {
	if lb := linkBenches[n]; lb != nil {
		return lb
	}
	var ms0, ms1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms0)
	r := New()
	r.RegisterSource("ebgp", 20)
	p := netip.MustParsePrefix
	lb := &linkBench{r: r, mirrors: []Entry{
		{Table: "main", Source: SourceConnected, Prefix: p("203.0.113.0/24"), If: lbTransit},
		{Table: "main", Source: SourceLocal, Prefix: p("203.0.113.1/32"), If: lbTransit},
		{Table: "main", Source: SourceConnected, Prefix: p("198.51.100.0/30"), If: lbCust},
		{Table: "main", Source: SourceLocal, Prefix: p("198.51.100.1/32"), If: lbCust},
		{Table: "main", Source: SourceConnected, Prefix: p("198.51.100.4/30"), If: lbCPE},
		{Table: "main", Source: SourceLocal, Prefix: p("198.51.100.5/32"), If: lbCPE},
	}, links: Links{lbTransit: {Table: "main", Eligible: true}, lbCust: {Table: "main", Eligible: true}, lbCPE: {Table: "main", Eligible: true}}}
	r.SyncInterfaces(lb.mirrors, lb.links)
	if _, err := r.Set(Entry{Table: "main", Source: SourceStatic, Prefix: p("192.0.2.0/24"),
		NextHop: netip.MustParseAddr("198.51.100.6")}); err != nil {
		b.Fatal(err)
	}
	peers := []netip.Addr{netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("203.0.113.3")}
	ents := make([]Entry, n)
	for i := range ents {
		a := 20<<24 + uint32(i)<<8
		ents[i] = Entry{Table: "main", Source: "ebgp", NextHop: peers[i%2],
			Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), 0}), 24)}
	}
	if _, err := r.SyncSource("ebgp", ents); err != nil {
		b.Fatal(err)
	}
	ents = nil
	runtime.GC()
	runtime.ReadMemStats(&ms1)
	b.Logf("%d routes: RIB heap %d MB", n, (int64(ms1.HeapAlloc)-int64(ms0.HeapAlloc))>>20)
	linkBenches[n] = lb
	return lb
}

func BenchmarkLinkToggle(b *testing.B) {
	n := 100_000
	if v, _ := strconv.Atoi(os.Getenv("TP_RIB_BENCH_N")); v > 0 {
		n = v
	}
	for _, c := range []struct {
		name string
		lif  config.LogicalIf
		ops  int // FIB changes per flip
	}{
		{"unrelated-port", lbCust, 0},
		{"port-with-a-static", lbCPE, 1},
		{"transit-port", lbTransit, n},
	} {
		b.Run(c.name, func(b *testing.B) {
			lb := linkBenchRIB(b, n)
			for i := 0; i < b.N; i++ {
				l := lb.links[c.lif]
				l.Eligible = !l.Eligible
				lb.links[c.lif] = l
				ops, _ := lb.r.SyncInterfaces(lb.mirrors, lb.links)
				if len(ops) != c.ops {
					b.Fatalf("%s eligible %v: %d ops, want %d", c.lif.Device, l.Eligible, len(ops), c.ops)
				}
			}
			// leave the port up for the next case
			if l := lb.links[c.lif]; !l.Eligible {
				l.Eligible = true
				lb.links[c.lif] = l
				lb.r.SyncInterfaces(lb.mirrors, lb.links)
			}
		})
	}
}
