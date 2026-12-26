package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/runner"
)

func sessionTablesFixture() api.SessionTables {
	return api.SessionTables{Tables: []api.SessionTable{
		{Name: "lb-dnat", Present: true, Active: 1000, Unanswered: 40, HalfOpen: 12, Finished: 300, AnsweredDatagrams: 5, Limit: 4096, HighWater: 1200,
			Created: 9000, Expired: 7900, Evicted: 100, EvictedFinished: 60, EvictedUnanswered: 30, EvictedHalfOpen: 9, EvictedDatagrams: 1,
			Replaced: 4, Retired: 3, Refused: 7, Conflicts: 2},
		{Name: "endpoint-policy", Limit: 1048576},
	}}
}

// TestRenderSessionTableMetrics: every number of both tables is a series
// labelled with the table's name, and the table that does not exist is there
// with its limit and zeros, so the series do not come and go.
func TestRenderSessionTableMetrics(t *testing.T) {
	out := renderMetrics(metricsSnapshot{version: "test", drops: map[string]uint64{}, sess: sessionTablesFixture()})
	for _, want := range []string{
		"# TYPE teraplane_session_table_active gauge",
		`teraplane_session_table_active{table="lb-dnat"} 1000`,
		`teraplane_session_table_active{table="endpoint-policy"} 0`,
		`teraplane_session_table_unanswered{table="lb-dnat"} 40`,
		`teraplane_session_table_limit{table="lb-dnat"} 4096`,
		`teraplane_session_table_limit{table="endpoint-policy"} 1048576`,
		`teraplane_session_table_high_water{table="lb-dnat"} 1200`,
		"# TYPE teraplane_session_table_created_total counter",
		`teraplane_session_table_created_total{table="lb-dnat"} 9000`,
		`teraplane_session_table_expired_total{table="lb-dnat"} 7900`,
		`teraplane_session_table_half_open{table="lb-dnat"} 12`,
		`teraplane_session_table_finished{table="lb-dnat"} 300`,
		`teraplane_session_table_answered_datagrams{table="lb-dnat"} 5`,
		`teraplane_session_table_answered_datagrams{table="endpoint-policy"} 0`,
		`teraplane_session_table_evicted_total{table="lb-dnat"} 100`,
		"# TYPE teraplane_session_table_evictions_total counter",
		`teraplane_session_table_evictions_total{table="lb-dnat",class="finished"} 60`,
		`teraplane_session_table_evictions_total{table="lb-dnat",class="unanswered"} 30`,
		`teraplane_session_table_evictions_total{table="lb-dnat",class="half-open"} 9`,
		`teraplane_session_table_evictions_total{table="lb-dnat",class="datagram"} 1`,
		`teraplane_session_table_evictions_total{table="endpoint-policy",class="finished"} 0`,
		`teraplane_session_table_replaced_total{table="lb-dnat"} 4`,
		`teraplane_session_table_retired_total{table="lb-dnat"} 3`,
		`teraplane_session_table_refused_total{table="lb-dnat"} 7`,
		`teraplane_session_table_refused_total{table="endpoint-policy"} 0`,
		`teraplane_session_table_conflicts_total{table="lb-dnat"} 2`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("the metrics do not contain %q", want)
		}
	}
	if out := renderMetrics(metricsSnapshot{version: "test", drops: map[string]uint64{}}); strings.Contains(out, "teraplane_session_table") {
		t.Error("session table series rendered with no table reported")
	}
}

// TestSessionTablesJSON: the field names of GET /v1/state/session-tables.
func TestSessionTablesJSON(t *testing.T) {
	raw, err := json.Marshal(sessionTablesFixture())
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"tables":[` +
		`{"name":"lb-dnat","present":true,"active":1000,"unanswered":40,"halfOpen":12,"finished":300,"answeredDatagrams":5,"limit":4096,"highWater":1200,` +
		`"created":9000,"expired":7900,"evicted":100,"evictedFinished":60,"evictedUnanswered":30,"evictedHalfOpen":9,"evictedDatagrams":1,` +
		`"replaced":4,"retired":3,"refused":7,"conflicts":2},` +
		`{"name":"endpoint-policy","present":false,"active":0,"unanswered":0,"halfOpen":0,"finished":0,"answeredDatagrams":0,"limit":1048576,"highWater":0,` +
		`"created":0,"expired":0,"evicted":0,"evictedFinished":0,"evictedUnanswered":0,"evictedHalfOpen":0,"evictedDatagrams":0,"replaced":0,"refused":0}]}`
	if string(raw) != want {
		t.Fatalf("JSON:\n%s\nwant\n%s", raw, want)
	}
}

// TestAPISessionTableCarriesEveryNumber: the runner's table reaches the API
// with every gauge and counter in the field of its name.
func TestAPISessionTableCarriesEveryNumber(t *testing.T) {
	got := apiSessionTable(runner.SessionTable{
		Name: "lb-dnat", Present: true, Active: 1, Unanswered: 2, HalfOpen: 3, Finished: 4, AnsweredDatagrams: 5,
		Limit: 6, HighWater: 7, Created: 8, Expired: 9, Evicted: 10, EvictedFinished: 11, EvictedUnanswered: 12,
		EvictedHalfOpen: 13, EvictedDatagrams: 14, Replaced: 15, Retired: 16, Refused: 17, Conflicts: 18,
	})
	want := api.SessionTable{
		Name: "lb-dnat", Present: true, Active: 1, Unanswered: 2, HalfOpen: 3, Finished: 4, AnsweredDatagrams: 5,
		Limit: 6, HighWater: 7, Created: 8, Expired: 9, Evicted: 10, EvictedFinished: 11, EvictedUnanswered: 12,
		EvictedHalfOpen: 13, EvictedDatagrams: 14, Replaced: 15, Retired: 16, Refused: 17, Conflicts: 18,
	}
	if got != want {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}
