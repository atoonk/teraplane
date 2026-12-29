package server

import (
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/wire"
)

// qinqServer is a server over a one-worker dataplane with port a, its outer
// unit 100 and the pair 100.20 (and with pairs false, only the first two).
func qinqServer(t *testing.T, pairs bool) (*httptest.Server, *runner.Runner, map[string]uint16) {
	t.Helper()
	return qinqServerWith(t, pairs, "")
}

// qinqServerWith puts outerPrefix ("inactive: ") before the service-vlan and
// inside ("protocol 802.1q;") in it.
func qinqServerWith(t *testing.T, pairs bool, outerPrefix string, inside ...string) (*httptest.Server, *runner.Runner, map[string]uint16) {
	t.Helper()
	pair := strings.Join(inside, " ")
	if pairs {
		pair += " vlan 20 { address 192.0.2.1/24; ingress-acl [ f ]; }"
	}
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.1.0.1/24; mtu 1800; vlan 100 { mtu 1600; address 198.51.100.1/24; } `+outerPrefix+`service-vlan 100 { `+pair+` } }
}
routing { table main { } }
acl { filter f { default-action permit; } }`)
	if err != nil {
		t.Fatal(err)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	r, stop := runner.NewTestRunner(dp)
	t.Cleanup(stop)
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	r.Ports = map[string]uint16{"a": 0}
	ids := map[string]uint16{"a": 0}
	r.IfIDs = map[config.LogicalIf]uint16{{Device: "a"}: 0}
	r.Exec(func(dp *dataplane.Dataplane) {
		ids["a.100"] = dp.AddInterface(0, 100)
		r.IfIDs[config.LogicalIf{Device: "a", VLAN: 100}] = ids["a.100"]
		if pairs {
			ids["a.100.20"] = dp.AddInterface(0, wire.Stacked(100, 20))
			r.IfIDs[config.LogicalIf{Device: "a", VLAN: wire.Stacked(100, 20)}] = ids["a.100.20"]
		}
	})
	e := engine.New(cfg, r, "", t.TempDir())
	t.Cleanup(e.Close)
	s := New(e, "test", slog.New(slog.DiscardHandler))
	ts := httptest.NewServer(s.middleware(s.mux()))
	t.Cleanup(ts.Close)
	return ts, r, ids
}

func rowsOf(t *testing.T, ts *httptest.Server) (map[string]api.Interface, string) {
	t.Helper()
	code, body := do(t, ts, "GET", "/v1/state/interfaces", "", "", "")
	if code != 200 {
		t.Fatalf("interfaces: %d %s", code, body)
	}
	var env api.Response
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatal(err)
	}
	var rows []api.Interface
	if err := json.Unmarshal(env.Result, &rows); err != nil {
		t.Fatal(err)
	}
	m := map[string]api.Interface{}
	for _, i := range rows {
		m[i.Name] = i
	}
	return m, body
}

// The port row lists its pairs apart from its single-tag units, the pair has
// a row of its own named after both tags, and the port's receive total
// includes the pair's.
func TestInterfacesQinQ(t *testing.T) {
	ts, r, ids := qinqServer(t, true)
	r.Exec(func(dp *dataplane.Dataplane) {
		for name, n := range map[string]uint64{"a": 1, "a.100": 10, "a.100.20": 100} {
			dp.RxPerIf[ids[name]], dp.RxBytesPerIf[ids[name]] = n, n*60
		}
	})
	rows, body := rowsOf(t, ts)
	a, pair := rows["a"], rows["a.100.20"]
	if len(a.VLANs) != 1 || a.VLANs[0] != 100 {
		t.Errorf("vlans = %v, want [100]", a.VLANs)
	}
	if len(a.StackedVLANs) != 1 || a.StackedVLANs[0] != "100.20" {
		t.Errorf("stackedVlans = %v, want [100.20]", a.StackedVLANs)
	}
	if pair.Parent != "a" || pair.MTU != 1800 || pair.Table != "main" {
		t.Errorf("pair row = %+v: want parent a, the port's mtu 1800 (vlan 100's 1600 is not its), table main", pair)
	}
	if pair.ServiceProtocol != "802.1ad" || a.ServiceProtocol != "" || rows["a.100"].ServiceProtocol != "" {
		t.Errorf("serviceProtocol = pair %q, port %q, vlan %q: want 802.1ad on the pair only", pair.ServiceProtocol, a.ServiceProtocol, rows["a.100"].ServiceProtocol)
	}
	if pair.RxPackets != 100 || pair.RxBytes != 6000 {
		t.Errorf("pair rx = %d/%d, want its own 100/6000", pair.RxPackets, pair.RxBytes)
	}
	if a.RxPackets != 111 {
		t.Errorf("port rx = %d, want the sum 111", a.RxPackets)
	}
	if len(pair.Addresses) == 0 || pair.Addresses[0] != "192.0.2.1/24" {
		t.Errorf("pair addresses = %v", pair.Addresses)
	}
	if strings.Contains(body, "1310820") {
		t.Errorf("the raw key of a pair is in the answer: %s", body)
	}

	// show tables and show acl name it too
	var tbl []api.Table
	getResult(t, ts, "/v1/state/tables", &tbl)
	if len(tbl) == 0 || !strings.Contains(strings.Join(tbl[0].Interfaces, " "), "a.100.20") {
		t.Errorf("tables = %+v: no a.100.20", tbl)
	}
	var acl api.ACLState
	getResult(t, ts, "/v1/state/acl", &acl)
	found := false
	for _, at := range acl.Attachments {
		found = found || at.Interface == "a.100.20"
	}
	if !found {
		t.Errorf("acl attachments = %+v: no a.100.20", acl.Attachments)
	}
}

// Without a pair nothing of the feature shows: no stackedVlans key, no pair row.
func TestInterfacesWithoutQinQUnchanged(t *testing.T) {
	ts, _, _ := qinqServer(t, false)
	rows, body := rowsOf(t, ts)
	if strings.Contains(body, "stackedVlans") {
		t.Errorf("a key of the feature shows with no pair: %s", body)
	}
	if _, ok := rows["a.100.20"]; ok {
		t.Error("a pair row without a pair")
	}
	if v := rows["a"].VLANs; len(v) != 1 || v[0] != 100 {
		t.Errorf("vlans = %v, want [100]", v)
	}
}

// A pair under a deactivated service-vlan is not programmed (Effective drops
// it), and its row says so; vlan 100 of the same number is untouched.
func TestInterfacesQinQUnderAnInactiveServiceVLAN(t *testing.T) {
	ts, _, _ := qinqServerWith(t, true, "inactive: ")
	rows, _ := rowsOf(t, ts)
	if rows["a.100"].Inactive || !rows["a.100.20"].Inactive {
		t.Fatalf("inactive rows: a.100 %v, a.100.20 %v; only the pair must be", rows["a.100"].Inactive, rows["a.100.20"].Inactive)
	}
	ts, _, _ = qinqServerWith(t, true, "")
	if rows, _ = rowsOf(t, ts); rows["a.100.20"].Inactive {
		t.Fatal("an active pair is reported inactive")
	}
}

func TestStateInterfacesNamesTheOuterProtocol(t *testing.T) {
	ts, _, _ := qinqServerWith(t, true, "", "protocol 802.1q;")
	rows, _ := rowsOf(t, ts)
	if got := rows["a.100.20"].ServiceProtocol; got != "802.1q" {
		t.Errorf("serviceProtocol = %q, want 802.1q", got)
	}
}
