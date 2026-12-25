package server

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/runner"
)

// GET /v1/state/session-tables: the load balancer's DNAT session table and
// the endpoint policy's.
func (s *Server) stateSessionTables(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.gatherSessionTables())
}

// gatherSessionTables builds what GET /v1/state/session-tables and /metrics
// share. The runner adds up a few counters per shard: no session is walked,
// so a scrape costs the same at a thousand sessions and at ten million.
func (s *Server) gatherSessionTables() api.SessionTables {
	out := api.SessionTables{}
	for _, t := range s.engine.Runner().SessionTables() {
		out.Tables = append(out.Tables, apiSessionTable(t))
	}
	return out
}

// apiSessionTable is the runner's table as the API gives it: every number,
// under the name the API has for it.
func apiSessionTable(t runner.SessionTable) api.SessionTable {
	return api.SessionTable{
		Name: t.Name, Present: t.Present,
		Active: t.Active, Unanswered: t.Unanswered, HalfOpen: t.HalfOpen, Finished: t.Finished, AnsweredDatagrams: t.AnsweredDatagrams,
		Limit: t.Limit, HighWater: t.HighWater,
		Created: t.Created, Expired: t.Expired, Evicted: t.Evicted,
		EvictedFinished: t.EvictedFinished, EvictedUnanswered: t.EvictedUnanswered,
		EvictedHalfOpen: t.EvictedHalfOpen, EvictedDatagrams: t.EvictedDatagrams,
		Replaced: t.Replaced, Retired: t.Retired, Refused: t.Refused, Conflicts: t.Conflicts,
	}
}

// renderSessionTables writes the session table metrics, one series per
// table. Both tables are always there, so the series do not come and go
// with the first DNAT VIP or endpoint policy.
func renderSessionTables(b *strings.Builder, st api.SessionTables) {
	if len(st.Tables) == 0 {
		return
	}
	fam := func(name, typ, help string, v func(api.SessionTable) uint64) {
		metricHead(b, name, typ, help)
		for _, t := range st.Tables {
			fmt.Fprintf(b, "%s{table=\"%s\"} %d\n", name, promEsc(t.Name), v(t))
		}
	}
	fam("teraplane_session_table_active", "gauge", "Sessions in the table.",
		func(t api.SessionTable) uint64 { return uint64(t.Active) })
	fam("teraplane_session_table_unanswered", "gauge",
		"Sessions in the table that nothing has come back on. One that is a second old makes way for a new connection when the table is full.",
		func(t api.SessionTable) uint64 { return uint64(t.Unanswered) })
	fam("teraplane_session_table_half_open", "gauge",
		"TCP sessions that were answered and whose handshake is not complete. One makes way five seconds after its first answer when the table is full.",
		func(t api.SessionTable) uint64 { return uint64(t.HalfOpen) })
	fam("teraplane_session_table_finished", "gauge",
		"TCP sessions ended by a RST or by a FIN from each side, not yet expired. These make way first when the table is full.",
		func(t api.SessionTable) uint64 { return uint64(t.Finished) })
	fam("teraplane_session_table_answered_datagrams", "gauge",
		"UDP and ICMP sessions with a packet in return. One found silent for thirty seconds makes way when the table is full and nothing else can. "+
			"An answered session of any other protocol but TCP is not in this count and leaves only when it expires. "+
			"In endpoint-policy the count also has continuing one-way TCP fragment records, which make way by the same rule.",
		func(t api.SessionTable) uint64 { return uint64(t.AnsweredDatagrams) })
	fam("teraplane_session_table_limit", "gauge", "Sessions the table may hold (system session-limits).",
		func(t api.SessionTable) uint64 { return uint64(t.Limit) })
	fam("teraplane_session_table_high_water", "gauge", "Highest observed session count, sampled ten times a second, on reads, and when admission finds the table full.",
		func(t api.SessionTable) uint64 { return uint64(t.HighWater) })
	fam("teraplane_session_table_created_total", "counter",
		"Sessions admitted to the table. ICMP errors that the endpoint policy permits are forwarded without a session and are not counted here or as refused.",
		func(t api.SessionTable) uint64 { return t.Created })
	fam("teraplane_session_table_expired_total", "counter", "Sessions removed after their idle limit.",
		func(t api.SessionTable) uint64 { return t.Expired })
	fam("teraplane_session_table_evicted_total", "counter",
		"Sessions removed from a full table to admit a new connection, all classes.",
		func(t api.SessionTable) uint64 { return t.Evicted })
	metricHead(b, "teraplane_session_table_evictions_total", "counter",
		"Sessions removed from a full table to admit a new connection, by the class the session was in: finished, unanswered, half-open, datagram (answered UDP and ICMP, and in endpoint-policy continuing one-way TCP fragment records).")
	for _, t := range st.Tables {
		for _, c := range []struct {
			class string
			n     uint64
		}{{"finished", t.EvictedFinished}, {"unanswered", t.EvictedUnanswered}, {"half-open", t.EvictedHalfOpen}, {"datagram", t.EvictedDatagrams}} {
			fmt.Fprintf(b, "teraplane_session_table_evictions_total{table=\"%s\",class=\"%s\"} %d\n", promEsc(t.Name), c.class, c.n)
		}
	}
	fam("teraplane_session_table_replaced_total", "counter",
		"Sessions removed because a new connection took their tuple: a SYN on a connection that had ended, or through another DNAT VIP on a TCP mapping that was finished, unanswered or half-open.",
		func(t api.SessionTable) uint64 { return t.Replaced })
	fam("teraplane_session_table_retired_total", "counter",
		"Sessions that were in the lb-dnat table when the last DNAT VIP was removed and the table went with it. created = active + expired + evicted + replaced + retired, "+
			"exactly in a table at rest; a scrape of a busy table can be off by a few sessions.",
		func(t api.SessionTable) uint64 { return t.Retired })
	fam("teraplane_session_table_refused_total", "counter",
		"Packets of new connections dropped because the table could not take them: it was full and the search found no session to make way, "+
			"or it held more than a limit that had been lowered. Packets, not connections: every retransmitted SYN counts.",
		func(t api.SessionTable) uint64 { return t.Refused })
	fam("teraplane_session_table_conflicts_total", "counter",
		"Packets of new connections through a DNAT VIP dropped because a mapping through another VIP address or VIP port "+
			"still had the same backend address and port and the same client address and port. What holds a mapping: "+
			"an established or half-closed TCP connection; a UDP flow, answered or not, until it expires; a TCP mapping "+
			"unanswered for its first second or half-open for its first five; any unexpired mapping when the new packet is not a bare SYN.",
		func(t api.SessionTable) uint64 { return t.Conflicts })
}
