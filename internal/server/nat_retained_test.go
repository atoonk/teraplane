package server

import (
	"encoding/binary"
	"log/slog"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// What the session store has counted stays in the API and the metrics when the last rule
// that needs a store is removed, and a static rule is left.
func TestNATCountsWithoutAStore(t *testing.T) {
	parse := func(more string) *config.Config {
		cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.1.0.1/24; nat inside; }
    b { driver afpacket; address 203.0.113.1/24; nat outside; }
}
nat {
    max-sessions 1024;
    static-nat pin { internal 10.1.0.9; external 203.0.113.9; }
    `+more+`
}`)
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	static := parse("")
	pooled := parse(`pool p { prefix 198.51.100.1/32; }
    cgnat c { from 10.1.0.0/29; pool p; max-sessions-per-subscriber 2; }`)
	if err := config.Validate(pooled); err != nil {
		t.Fatal(err)
	}
	r, stop := runner.NewTestRunner(dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2,
		IPv4Features: []dataplane.Feature{{Name: "nat44", Fn: dataplane.Nat44Fn}}}))
	t.Cleanup(stop)
	r.IfIDs = map[config.LogicalIf]uint16{{Device: "a"}: 0, {Device: "b"}: 1}
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	e := engine.New(static, r, "", t.TempDir())
	t.Cleanup(e.Close)
	s := New(e, "test", slog.New(slog.DiscardHandler))

	const inside, remote, ext = 0x0a010002, 0xcb007107, 0xc6336401
	send := func(inIf uint16, src, dst uint32, sport, dport uint16) {
		p := make([]byte, dataplane.EthHeaderLen+dataplane.IPv4HeaderLen+8)
		copy(p, []byte{2, 0, 0, 0, 0, byte(inIf) + 1})
		binary.BigEndian.PutUint16(p[12:], dataplane.EtherTypeIPv4)
		h := p[dataplane.EthHeaderLen:]
		h[0], h[8], h[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(h[2:], uint16(len(h)))
		binary.BigEndian.PutUint32(h[12:], src)
		binary.BigEndian.PutUint32(h[16:], dst)
		binary.BigEndian.PutUint16(h[10:], dataplane.ChecksumIPv4(h[:dataplane.IPv4HeaderLen]))
		l4 := h[dataplane.IPv4HeaderLen:]
		binary.BigEndian.PutUint16(l4, sport)
		binary.BigEndian.PutUint16(l4[2:], dport)
		binary.BigEndian.PutUint16(l4[4:], uint16(len(l4)))
		r.Exec(func(dp *dataplane.Dataplane) {
			id, ok := dp.Pool.Alloc()
			if !ok {
				t.Error("no buffer")
				return
			}
			copy(dp.Pool.Data(id)[dataplane.Headroom:], p)
			dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(p)), inIf)
			f := dp.GetFrame()
			f.Buffers[0], f.N = id, 1
			dp.SendFrame(dp.EthernetInput, f)
			dp.RunPending()
			if dp.Panics != 0 {
				t.Error("the worker panicked")
			}
		})
	}
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
		dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
	})

	check := func(when string, refused int, table bool, accepted uint64) {
		t.Helper()
		w := httptest.NewRecorder()
		s.stateNAT(w, httptest.NewRequest("GET", "/v1/state/nat", nil))
		st := s.gatherNAT()
		if w.Code != 200 || (len(st.Failures) != 0) != table || st.EIFAccepted != accepted || st.Hairpin != accepted {
			t.Errorf("%s: %d, %d reasons, %d accepted, %d hairpin, want %d of both: %s",
				when, w.Code, len(st.Failures), st.EIFAccepted, st.Hairpin, accepted, w.Body)
		}
		for _, f := range st.Failures {
			if f.Reason == "subscriber-session-limit" && f.Count != uint64(refused) {
				t.Errorf("%s: %d refused, want %d", when, f.Count, refused)
			}
		}
		m := renderMetrics(metricsSnapshot{version: "test", drops: map[string]uint64{}, nat: st})
		for _, line := range []string{`teraplane_nat_refusals_total{reason="subscriber-session-limit"} 1`, "teraplane_nat_eif_accepted_total 1"} {
			if strings.Contains(m, line) != (refused != 0) {
				t.Errorf("%s: %s in the metrics: %v", when, line, refused == 0)
			}
		}
	}
	r.SetNAT(static)
	check("a static rule only", 0, false, 0)
	r.SetNAT(pooled)
	check("nothing refused yet", 0, true, 0)
	send(0, inside, remote, 4000, 80)  // a session
	send(1, remote+1, ext, 80, 4000)   // another remote, on the same mapping
	send(0, inside, remote, 4001, 80)  // one session too many
	send(0, inside+1, ext, 5000, 4000) // another inside host, to the same mapping
	check("with a store", 1, true, 1)
	r.SetNAT(static)
	check("the store is gone", 1, true, 1)
	r.SetNAT(pooled)
	check("another store", 1, true, 1)
	// And with no rule at all.
	none := *static
	none.NAT = (&config.Config{}).NAT
	r.SetNAT(&none)
	if st := s.gatherNAT(); st.Enabled {
		t.Error("setup: a rule is left")
	}
	check("no rule", 1, true, 1)
}

func TestNATCounted(t *testing.T) {
	if (api.NATState{Sessions: &api.NATSessionSummary{}, SessActive: 1}).Counted() {
		t.Error("nothing is counted")
	}
	for i, st := range []api.NATState{{SNAT: 1}, {DNAT: 1}, {Passthrough: 1}, {SessCreated: 1}, {OutOfPorts: 1}, {FragDrops: 1},
		{StaleReturns: 1}, {Hairpin: 1}, {EIFAccepted: 1}, {Failures: []api.NATFailure{{}}}} {
		if !st.Counted() {
			t.Errorf("state %d: a count is not seen", i)
		}
	}
}

// By reflection, so that a count that is new is not forgotten.
func TestNATStateHasEveryCount(t *testing.T) {
	names := map[string]string{"FragNoSession": "FragDrops", "StaleReturn": "StaleReturns",
		// Not in the API. TableFull is among the refusals.
		"TableFull": "", "ICMPErrTranslated": "", "ICMPErrNoSession": ""}
	var st runner.NATStats
	from := reflect.ValueOf(&st).Elem()
	var fields []reflect.StructField
	for _, f := range reflect.VisibleFields(from.Type()) {
		if !f.Anonymous {
			fields = append(fields, f)
			from.FieldByIndex(f.Index).SetUint(uint64(len(fields)))
		}
	}
	out := reflect.ValueOf(natStateFrom(st))
	for i, field := range fields {
		name := field.Name
		to, renamed := names[name]
		if !renamed {
			to = name
		}
		if to == "" {
			continue
		}
		if f := out.FieldByName(to); !f.IsValid() || f.Uint() != uint64(i+1) {
			t.Errorf("%s is not in the NAT state as %s", name, to)
		}
	}
}

// What a runner's store says about its sweep is in the NAT state: the sweeper of the
// store ticks, and the ticks are counted there.
func TestNATStateHasTheSweepOfTheRunnersStore(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.1.0.1/24; nat inside; }
    b { driver afpacket; address 203.0.113.1/24; nat outside; }
}
nat {
    max-sessions 1024;
    pool p { prefix 198.51.100.1/32; }
    cgnat c { from 10.1.0.0/29; pool p; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	r, stop := runner.NewTestRunner(dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2,
		IPv4Features: []dataplane.Feature{{Name: "nat44", Fn: dataplane.Nat44Fn}}}))
	t.Cleanup(stop)
	r.IfIDs = map[config.LogicalIf]uint16{{Device: "a"}: 0, {Device: "b"}: 1}
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	e := engine.New(cfg, r, "", t.TempDir())
	t.Cleanup(e.Close)
	s := New(e, "test", slog.New(slog.DiscardHandler))
	r.SetNAT(cfg)
	if _, ok := r.NATStoreStats(); !ok {
		t.Fatal("the rules made no store")
	}
	// The sweeper comes eight times a second.
	deadline := time.Now().Add(5 * time.Second)
	for s.gatherNAT().SweepPasses == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if st := s.gatherNAT(); st.SweepPasses == 0 {
		t.Errorf("no tick of the sweep in the NAT state after 5 s: %+v", st)
	}
}
