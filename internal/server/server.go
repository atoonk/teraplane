// Package server is the management REST API over a unix domain socket
// (docs/DESIGN-MGMT.md §9): stdlib mux, snapd-shaped envelope, structured
// errors with stable kinds, generation-based optimistic concurrency.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/lacp"
	"github.com/atoonk/teraplane/internal/nicstats"
	"github.com/atoonk/teraplane/internal/pcp"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/sockpath"
	"github.com/atoonk/teraplane/internal/trafficgen"
)

// Server serves the management API.
type Server struct {
	engine    *engine.Engine
	version   string
	started   time.Time
	log       *slog.Logger
	httpSrv   *http.Server
	sock      string
	shutdown  chan struct{} // closed on Shutdown: unblocks SSE streamers
	captureMu sync.Mutex    // serializes /v1/capture (one dataplane capture at a time)

	// appsMu guards the cached application aggregation. That gather walks the
	// whole flow table, and /metrics is an unauthenticated listener, so the
	// result is reused for appsCacheTTL rather than recomputed per scrape.
	appsMu     sync.Mutex
	appsCached api.AppState
	appsAt     time.Time

	// apiGID, when set, grants management-API access to a group in addition to
	// root and the daemon's own uid (docs/DESIGN-MGMT.md 9). See authz.go.
	apiGID    int
	apiGIDSet bool

	// listeners is the status-page/metrics manager, when teraplane attached one
	// (NewListeners). Nil in tests and embedders without it.
	listeners *Listeners
	sampler   *sampler
}

// New builds the server around an engine.
func New(eng *engine.Engine, version string, log *slog.Logger) *Server {
	return &Server{engine: eng, version: version, started: time.Now(),
		log: log, shutdown: make(chan struct{})}
}

// ListenAndServe binds the unix socket (replacing a stale one) and serves
// until Shutdown.
func (s *Server) ListenAndServe(sockPath string) error {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o750); err != nil {
		return err
	}
	if err := sockpath.Prepare(sockPath); err != nil {
		return err
	}
	l, err := net.Listen("unix", sockPath)
	if err != nil {
		return err
	}
	_ = os.Chmod(sockPath, 0o660)
	// Hand the socket to the configured group, or the grant is inert: 0660
	// root:root means a member of that group is refused by connect(2) long
	// before authorize() can allow them, so -api-group would appear to do
	// nothing. The directory too -- it is 0750, so without this they cannot
	// even traverse to the socket. An operator who works that out reaches for
	// chgrp, and the next restart silently undoes it.
	if s.apiGIDSet {
		if err := os.Chown(filepath.Dir(sockPath), -1, s.apiGID); err != nil {
			s.log.Warn("could not give the API directory to the configured group",
				"dir", filepath.Dir(sockPath), "gid", s.apiGID, "err", err)
		}
		if err := os.Chown(sockPath, -1, s.apiGID); err != nil {
			s.log.Warn("could not give the API socket to the configured group; "+
				"members will be refused at connect", "socket", sockPath, "gid", s.apiGID, "err", err)
		}
	}
	// Say what the authorization actually is. An operator whose access changes
	// on upgrade otherwise has no breadcrumb at all.
	if s.apiGIDSet {
		s.log.Info("management API authorization", "allowed", "uid 0, the daemon's own uid, and gid "+strconv.Itoa(s.apiGID))
	} else {
		s.log.Info("management API authorization", "allowed", "uid 0 and the daemon's own uid (no -api-group set)")
	}
	s.sock = sockPath
	s.httpSrv = &http.Server{
		Handler: s.middleware(s.authorize(s.mux())),
		// Capture SO_PEERCRED once per connection so authorize can see who is
		// calling. Without this the socket's file permissions are the only
		// access control there is.
		ConnContext: peerCredContext,
	}
	err = s.httpSrv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown drains in-flight requests and removes the socket.
func (s *Server) Shutdown(timeout time.Duration) {
	if s.httpSrv == nil {
		return
	}
	close(s.shutdown) // http.Server.Shutdown doesn't wait for streamers
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = s.httpSrv.Shutdown(ctx)
	sockpath.RemoveOwn(s.sock) // only if still a socket (never a swapped-in file)
}

// readRoute is one GET endpoint. The unix socket and the web listener are
// both built from this single list, so what the status page can show cannot
// drift from what teractl can show. A route is local-only when it carries
// the configuration text (the active config, the candidate, the rollback
// ring: secrets and all -- the page gets a redacted copy at /api/v1/config
// instead), or a packet trace/capture, which is a debugging session and not
// a status.
type readRoute struct {
	pattern   string
	handler   http.HandlerFunc
	localOnly bool
}

func (s *Server) readRoutes() []readRoute {
	local := func(p string, h http.HandlerFunc) readRoute { return readRoute{p, h, true} }
	both := func(p string, h http.HandlerFunc) readRoute { return readRoute{p, h, false} }
	return []readRoute{
		both("GET /v1/status", s.status),
		both("GET /v1/state/bgp/neighbors/{ip}/routes", s.stateBGPNeighborRoutes),
		both("GET /v1/state/bgp/neighbors/{ip}/filters", s.stateBGPNeighborFilters),
		local("GET /v1/config/active", s.configActive),
		local("GET /v1/config/candidate", s.configCandidate),
		local("GET /v1/config/diff", s.configDiff),
		local("GET /v1/config/commits", s.configCommits),
		local("GET /v1/config/commits/{n}", s.configCommitGet),
		both("GET /v1/state/interfaces", s.stateInterfaces),
		both("GET /v1/state/interfaces/{name}", s.stateInterfaces),
		both("GET /v1/state/routes", s.stateRoutes),
		both("GET /v1/state/neighbors", s.stateNeighbors),
		both("GET /v1/state/workers", s.stateWorkers),
		both("GET /v1/state/graph", s.stateGraph),
		both("GET /v1/state/counters", s.stateCounters),
		local("GET /v1/trace", s.traceGet),
		local("GET /v1/capture", s.capture),
		both("GET /v1/state/tables", s.stateTables),
		both("GET /v1/state/bridge-domains", s.stateBridgeDomains),
		both("GET /v1/state/tunnels", s.stateTunnels),
		both("GET /v1/state/bonds", s.stateBonds),
		both("GET /v1/state/vrrp", s.stateVRRP),
		both("GET /v1/state/dhcp", s.stateDHCP),
		both("GET /v1/state/bfd", s.stateBFD),
		both("GET /v1/state/policers", s.statePolicers),
		both("GET /v1/rib", s.ribList),
		both("GET /v1/rib/sources", s.ribSources),
		both("GET /v1/rib/stats", s.ribStats),
		both("GET /v1/ports", s.portList),
		both("GET /v1/prefix-sets", s.prefixSetList),
		both("GET /v1/state/lb/agents", s.stateLBAgents),
		both("GET /v1/state/forwarding", s.stateForwarding),
		both("GET /v1/state/lb", s.stateLB),
		both("GET /v1/state/session-tables", s.stateSessionTables),
		both("GET /v1/state/bgp", s.stateBGP),
		both("GET /v1/state/bmp", s.stateBMP),
		both("GET /v1/state/linux-cp", s.stateLinuxCP),
		both("GET /v1/state/mpls", s.stateMPLS),
		both("GET /v1/state/tailscale", s.stateTailscale),
		both("GET /v1/state/wireguard", s.stateWireguard),
		both("GET /v1/state/k8s", s.stateK8s),
		both("GET /v1/state/lookup", s.stateLookup),
		both("GET /v1/state/nat", s.stateNAT),
		both("GET /v1/state/nat/sessions", s.stateNATSessions),
		both("GET /v1/state/nat/subscribers", s.stateNATSubscribers),
		both("GET /v1/state/nat/pcp", s.stateNATPCP),
		both("GET /v1/state/nat/pcp/statistics", s.stateNATPCPStats),
		both("GET /v1/state/nat/consistency", s.stateNATConsistency),
		both("GET /v1/state/nat/errors", s.stateNATErrors),
		both("GET /v1/state/nat/logging", s.stateNATLogging),
		both("GET /v1/state/nat/lookup", s.stateNATLookup),
		both("GET /v1/state/nat/forward", s.stateNATForward),
		both("GET /v1/state/nat/reverse", s.stateNATReverse),
		both("GET /v1/state/acl", s.stateACL),
		both("GET /v1/state/flows", s.stateFlows),
		both("GET /v1/state/dpi", s.stateDPI),
		both("GET /v1/state/applications", s.stateApplications),
		both("GET /v1/state/geoip", s.stateGeoIP),
		both("GET /v1/state/traffic", s.stateTraffic),
		both("GET /v1/events", s.events),
		both("GET /v1/state/web", s.stateWeb),
		both("GET /v1/rates", s.rates),
	}
}

// mux is the unix-socket API: every read route, and everything that writes.
func (s *Server) mux() *http.ServeMux {
	m := http.NewServeMux()
	for _, r := range s.readRoutes() {
		m.HandleFunc(r.pattern, r.handler)
	}
	m.HandleFunc("POST /v1/bgp/clear", s.bgpClear)
	m.HandleFunc("PUT /v1/config/candidate", s.configCandidatePut)
	m.HandleFunc("PATCH /v1/config/candidate", s.configCandidatePatch)
	m.HandleFunc("POST /v1/config/validate", s.configValidate)
	m.HandleFunc("POST /v1/config/commit", s.configCommit)
	m.HandleFunc("POST /v1/config/commit/confirm", s.configConfirm)
	m.HandleFunc("POST /v1/config/discard", s.configDiscard)
	m.HandleFunc("POST /v1/config/rollback/{n}", s.configRollback)

	m.HandleFunc("POST /v1/routes", s.routeAdd)
	m.HandleFunc("POST /v1/routes:batch", s.routeBatch)
	m.HandleFunc("DELETE /v1/routes/{table}/{prefix}", s.routeDelete)

	m.HandleFunc("POST /v1/trace", s.traceArm)

	m.HandleFunc("PUT /v1/rib/sources/{name}", s.ribSourcePut)
	m.HandleFunc("DELETE /v1/rib/sources/{name}", s.ribSourceDelete)
	m.HandleFunc("POST /v1/rib/sources/{name}/routes", s.ribRoutes(false))
	m.HandleFunc("POST /v1/rib/sources/{name}/routes:sync", s.ribRoutes(true))
	m.HandleFunc("DELETE /v1/rib/sources/{name}/routes/{table}/{prefix}", s.ribRouteDelete)

	// ephemeral (hot-plugged) ports (docs/DESIGN-K8S-CNI.md M0)
	m.HandleFunc("POST /v1/ports/{name}", s.portAttach)
	m.HandleFunc("DELETE /v1/ports/{name}", s.portDetach)
	m.HandleFunc("PUT /v1/ports/{name}/policy", s.portPolicySet)
	m.HandleFunc("DELETE /v1/ports/{name}/policy", s.portPolicyClear)
	m.HandleFunc("PUT /v1/prefix-sets/{id}", s.prefixSetPut)
	m.HandleFunc("PATCH /v1/prefix-sets/{id}", s.prefixSetPatch)
	m.HandleFunc("DELETE /v1/prefix-sets/{id}", s.prefixSetDelete)

	// load-balancer backend-sync API (docs/DESIGN-LB.md)
	m.HandleFunc("PUT /v1/lb/agents/{name}", s.lbAgentPut)
	m.HandleFunc("DELETE /v1/lb/agents/{name}", s.lbAgentDelete)
	m.HandleFunc("POST /v1/lb/agents/{name}/vips/{vip}/backends:sync", s.lbBackendsSync)
	// Intent-Based Forwarding (forwarding.go): the runtime view, the
	// operator's administrative state per member, and the dry run.
	m.HandleFunc("PUT /v1/forwarding/groups/{group}/members/{member}/admin", s.forwardingAdminPut)
	m.HandleFunc("DELETE /v1/forwarding/groups/{group}/members/{member}/admin", s.forwardingAdminDelete)
	m.HandleFunc("POST /v1/forwarding/explain", s.forwardingExplain)
	m.HandleFunc("POST /v1/nat/logging/test", s.natLoggingTest)
	m.HandleFunc("POST /v1/flows/export/test", s.flowExportTest)
	m.HandleFunc("POST /v1/nat/clear-sessions", s.natClearSessions)
	m.HandleFunc("POST /v1/nat/pcp/clear", s.natClearPCP)
	m.HandleFunc("POST /v1/geoip/download", s.geoipDownload)
	m.HandleFunc("POST /v1/flows/clear", s.flowsClear)
	m.HandleFunc("POST /v1/ping", s.ping)
	return m
}

// --- RIB: ephemeral sources + observability ---------------------------------

func (s *Server) ribSources(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.engine.EphemeralSources())
}

func (s *Server) ribSourcePut(w http.ResponseWriter, r *http.Request) {
	var req api.RibSourceRequest
	// Optional body, decided by reading it rather than by Content-Length: a
	// streamed request reports -1, which skipped the body entirely and
	// registered the source at the DEFAULT distance and TTL while the caller
	// had asked for specific ones.
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		failDecode(w, err)
		return
	}
	if err := s.engine.RegisterEphemeral(r.PathValue("name"), req.Distance, req.TTLSeconds); err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "source registered"})
}

func (s *Server) ribSourceDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.UnregisterEphemeral(r.PathValue("name")); err != nil {
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "source flushed"})
}

func (s *Server) ribRoutes(sync bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req api.RibRoutesRequest
		if err := decodeJSON(w, r, &req); err != nil {
			failDecode(w, err)
			return
		}
		routes := make([]engine.EphemeralRoute, 0, len(req.Routes))
		for _, rr := range req.Routes {
			pfx, err := netip.ParsePrefix(rr.Prefix)
			if err != nil {
				fail(w, 400, api.KindValidation, "bad prefix "+rr.Prefix, nil)
				return
			}
			nh, err := netip.ParseAddr(rr.NextHop)
			if err != nil {
				fail(w, 400, api.KindValidation, "bad nextHop "+rr.NextHop, nil)
				return
			}
			routes = append(routes, engine.EphemeralRoute{Table: rr.Table,
				Prefix: pfx.Masked(), NextHop: nh, Metric: rr.Metric})
		}
		if err := s.engine.EphemeralApply(r.PathValue("name"), routes, sync); err != nil {
			fail(w, 400, api.KindValidation, err.Error(), nil)
			return
		}
		respond(w, 200, map[string]int{"routes": len(routes)})
	}
}

func (s *Server) ribRouteDelete(w http.ResponseWriter, r *http.Request) {
	pfx, err := netip.ParsePrefix(r.PathValue("prefix"))
	if err != nil {
		fail(w, 400, api.KindValidation, "bad prefix: "+err.Error(), nil)
		return
	}
	if err := s.engine.EphemeralDelete(r.PathValue("name"), r.PathValue("table"), pfx.Masked()); err != nil {
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "route withdrawn"})
}

func (s *Server) ribList(w http.ResponseWriter, r *http.Request) {
	table := r.URL.Query().Get("table")
	if table == "" {
		table = "main"
	}
	var out []api.RibEntry
	for _, e := range s.engine.RIB().Candidates(table) {
		out = append(out, ribEntryAPI(e, table))
	}
	respond(w, 200, out)
}

// ribStats is "show rib stats": what the RIB's recomputations cost. A full
// settle holds the engine lock for the size of the table, so how often one
// runs, and for which prefix, is what explains a slow commit or a late route.
func (s *Server) ribStats(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, ribStatsAPI(s.engine.RIB().Stats()))
}

func ribStatsAPI(st rib.Stats) api.RibStats {
	return api.RibStats{
		Incremental: st.Fast, IncrementalPrefixes: st.FastPrefixes,
		Full: st.Full, FullBase: st.FullBase, FullResolver: st.FullResolver,
		FullSeconds: st.FullTime.Seconds(), LastFullSeconds: st.LastFull.Seconds(),
		MaxFullSeconds: st.MaxFull.Seconds(), LastFullCause: st.LastFullCause,
		NextHops: st.NextHops, VerifyOK: st.VerifyOK, VerifyMismatch: st.VerifyMismatch,
	}
}

// stateLookup is "show route lookup <ip>": the RIB's decision with its
// full candidate field, plus the dataplane's actual answer.
func (s *Server) stateLookup(w http.ResponseWriter, r *http.Request) {
	table := r.URL.Query().Get("table")
	if table == "" {
		table = "main"
	}
	ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
	if err != nil {
		fail(w, 400, api.KindValidation, "bad or missing ?ip=", nil)
		return
	}
	out := api.RouteLookup{IP: ip.String(), Table: table}

	if m, ok := s.engine.RIB().Lookup(table, ip); ok {
		rm := &api.RibMatch{Prefix: m.Prefix.String(), Best: ribEntryAPI(m.Best, table)}
		for _, c := range m.Candidates {
			rm.Candidates = append(rm.Candidates, ribEntryAPI(c, table))
		}
		for _, p := range m.InactiveLonger {
			rm.InactiveLonger = append(rm.InactiveLonger, p.String())
		}
		out.RIB = rm
	}

	run := s.engine.Runner()
	if le, ok := run.ExplainLookup(table, ip); ok && le.Matched {
		fl := &api.FIBLookup{Matched: true, Origin: le.Origin,
			OutputPort: le.Port, Resolved: le.Resolved,
			Interface: run.IfNames()[le.IfID]}
		if le.Leaked {
			fl.ViaTable = run.FibName(le.LeakVia)
		}
		if le.Discard { // discard route: no next-hop/adjacency/egress to report
			fl.Discard = true
			fl.Interface = ""
		}
		if le.V6 {
			fl.Prefix = netip.PrefixFrom(netip.AddrFrom16(le.Prefix6), int(le.Plen)).String()
			if le.NextHop6 != (dataplane.IP6{}) {
				fl.NextHop = netip.AddrFrom16(le.NextHop6).Unmap().String()
			}
		} else {
			fl.Prefix = netip.PrefixFrom(addr4(le.Prefix4), int(le.Plen)).String()
			if le.NextHop4 != 0 {
				fl.NextHop = addr4(le.NextHop4).String()
			}
		}
		if le.HasNeighbor {
			fl.NeighborMAC = config.MAC(le.NeighborMAC).String()
			fl.NeighborState = neighborState(le.NeighborState)
		}
		// Same correction as /v1/state/routes: name the source that won
		// selection rather than the adjacency kind it resolved through.
		// The matched prefix is a route of the table the lookup ended in: for
		// a lookup that crossed a next-table leak, the leak's target. Asked in
		// the table the lookup started in, a route there with the same prefix
		// (the leak itself, for one) lent its source to the target's route.
		if pfx, err := netip.ParsePrefix(fl.Prefix); err == nil {
			in := table
			if fl.ViaTable != "" {
				in = fl.ViaTable
			}
			if o, ok := s.engine.RIB().ActiveSource(in, pfx); ok {
				fl.Origin = o
			}
		}
		out.FIB = fl
	} else {
		out.FIB = &api.FIBLookup{Matched: false}
	}
	respond(w, 200, out)
}

func (s *Server) stateNAT(w http.ResponseWriter, r *http.Request) {
	out := s.gatherNAT()
	s.annotateNAT(&out)
	respond(w, 200, out)
}

// natStateFrom is the part of the NAT state that is counted in NATStats.
func natStateFrom(st runner.NATStats) api.NATState {
	return api.NATState{SNAT: st.SNAT, DNAT: st.DNAT, Passthrough: st.Passthrough,
		SessCreated: st.SessCreated, SessExpired: st.SessExpired, SessCleared: st.SessCleared, OutOfPorts: st.OutOfPorts,
		FragDrops: st.FragNoSession, StaleReturns: st.StaleReturn,
		Hairpin: st.Hairpin}
}

// natSweepState puts what the store says about its expiry sweep into the state.
func natSweepState(out *api.NATState, sw dataplane.NATSweepStats) {
	out.SweepExamined, out.SweepPasses = sw.Examined, sw.Passes
	out.SweepOwing, out.SweepLagSec, out.SweepWaitSec = sw.Owing, int(sw.LagSec), int(sw.WaitSec)
}

// gatherNAT builds the NAT state shared by GET /v1/state/nat and /metrics.
// It summarizes the session table rather than listing it: both callers are
// scrape-frequency, and materializing a million sessions to report a handful
// of integers is not a summary.
func (s *Server) gatherNAT() api.NATState {
	run := s.engine.Runner()
	st := run.NATStats()
	out := natStateFrom(st)
	// What the session stores have counted is kept when the last rule that needs one goes.
	// The static (1:1 and port-forward) hairpin paths count on the worker;
	// the CGNAT path counts in the shared store. One number either way.
	var hairpin uint64
	out.Mappings, out.EIFAccepted, hairpin = run.NATMappings()
	out.Hairpin += hairpin
	ss, ok := run.NATStoreStats()
	if refused := run.NATRefusals(); ok || refused != (dataplane.CGRefusals{}) {
		out.Failures = natFailureTable(refused)
	}
	if ok {
		out.SessActive = ss.Active
		natSweepState(&out, ss.Sweep)
		sum := &api.NATSessionSummary{TCP: ss.TCP, UDP: ss.UDP, ICMP: ss.ICMP, Other: ss.Other}
		for _, a := range sortedAddrKeys(ss.Ports) {
			p := ss.Ports[a]
			info := api.NATPoolInfo{
				Address: addrString(a), PortsUsed: p.Used, PortsFree: p.Cap - p.Used,
				Util: p.Util()}
			if p.BlocksCap > 0 {
				info.BlocksUsed, info.BlocksCap = p.BlocksUsed, p.BlocksCap
				info.BlockUtil = float64(p.BlocksUsed) / float64(p.BlocksCap)
			}
			sum.Pools = append(sum.Pools, info)
		}
		out.Sessions = sum
		out.Subscribers = run.NATSubscriberCount()
		if ps, ok := run.PCPStats(); ok {
			out.PCP = &api.NATPCPSummary{Leases: ps.Active, Requests: ps.Requests, Epoch: ps.Epoch}
		}
		t := run.NATTimeouts()
		out.Timeouts = &api.NATTimeouts{
			TCPEstablished: int(t.TCPEstablished), TCPTransitory: int(t.TCPTransitory),
			TCPClosed: int(t.TCPClosed), UDP: int(t.UDP), ICMP: int(t.ICMP)}
		if subs, addrs, blocks, pps, ok := run.NATDeterministic(); ok {
			out.Deterministic = &api.NATDeterministic{
				Subscribers: subs, Addresses: addrs, BlocksPerAddr: blocks, PortsPerSub: pps}
		}
	}
	for _, rl := range run.NATRules() {
		out.Enabled = true
		out.Rules = append(out.Rules, api.NATRuleInfo{
			Name: rl.Name, Kind: rl.Kind, Hits: rl.Hits, Bytes: rl.Bytes})
	}
	return out
}

func (s *Server) stateACL(w http.ResponseWriter, r *http.Request) {
	run := s.engine.Runner()
	terms, denies := run.ACLStats()
	// index counters by (filter, term)
	type key struct{ f, t string }
	hits := map[key]struct {
		h, b uint64
	}{}
	for _, ts := range terms {
		hits[key{ts.Filter, ts.Term}] = struct{ h, b uint64 }{ts.Hits, ts.Bytes}
	}
	out := api.ACLState{Denies: denies}
	cfg := s.engine.ActiveConfig().Effective
	for _, name := range sortedStrs(keysOfACL(cfg.ACL)) {
		out.Enabled = true
		f := cfg.ACL[name]
		fi := api.ACLFilterInfo{Name: name, DefaultAction: f.DefaultAction}
		if c, ok := hits[key{name, ""}]; ok {
			fi.DefaultHits = c.h
		}
		for _, t := range f.Terms {
			c := hits[key{name, t.Name}]
			fi.Terms = append(fi.Terms, api.ACLTermInfo{
				Name: t.Name, Match: aclMatchSummary(t), Action: t.ActionString(), Hits: c.h, Bytes: c.b})
		}
		out.Filters = append(out.Filters, fi)
	}
	// attachments
	addAttach := func(iface string, ing, egr []string) {
		if len(ing) == 0 && len(egr) == 0 {
			return
		}
		out.Attachments = append(out.Attachments, api.ACLAttachInfo{Interface: iface, Ingress: ing, Egress: egr})
	}
	for _, name := range sortedStrs(keysOfIf(cfg.Interfaces)) {
		ifc := cfg.Interfaces[name]
		addAttach(name, ifc.IngressACL, ifc.EgressACL)
		for _, vid := range sortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			addAttach(fmt.Sprintf("%s.%d", name, vid), sub.IngressACL, sub.EgressACL)
		}
	}
	for _, p := range run.ACLPolicers() {
		out.Enabled = true
		out.Policers = append(out.Policers, api.ACLPolicerInfo{Name: p.Name, Conform: p.Conform, Exceed: p.Exceed})
	}
	counters, rejects := run.ACLCounters()
	out.Rejects = rejects
	for _, c := range counters {
		out.Counters = append(out.Counters, api.ACLCounterInfo{Name: c.Name, Packets: c.Packets, Bytes: c.Bytes})
	}
	respond(w, 200, out)
}

func keysOfACL(m map[string]*config.ACLFilter) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func keysOfIf(m map[string]*config.Interface) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func sortedStrs(s []string) []string { sort.Strings(s); return s }

func sortedVIDs(m map[uint16]*config.Subinterface) []uint16 {
	out := make([]uint16, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// aclMatchSummary renders a term's match criteria for display ("any" if none).
func aclMatchSummary(t *config.ACLTerm) string {
	var parts []string
	if t.Source != nil {
		parts = append(parts, "src "+t.Source.String())
	}
	if t.Destination != nil {
		parts = append(parts, "dst "+t.Destination.String())
	}
	if t.Protocol != "" {
		parts = append(parts, "proto "+t.Protocol)
	}
	if t.SrcPort != nil {
		parts = append(parts, "sport "+t.SrcPort.String())
	}
	if t.DstPort != nil {
		parts = append(parts, "dport "+t.DstPort.String())
	}
	if len(t.SrcPorts) > 0 {
		parts = append(parts, "sport "+portRangesSummary(t.SrcPorts))
	}
	if len(t.DstPorts) > 0 {
		parts = append(parts, "dport "+portRangesSummary(t.DstPorts))
	}
	if len(t.State) > 0 {
		parts = append(parts, "state "+strings.Join(t.State, ","))
	}
	if len(t.Application) > 0 {
		parts = append(parts, "app "+strings.Join(t.Application, ","))
	}
	if len(t.SrcCountry) > 0 {
		parts = append(parts, "src-cc "+strings.Join(t.SrcCountry, ","))
	}
	if len(t.DstCountry) > 0 {
		parts = append(parts, "dst-cc "+strings.Join(t.DstCountry, ","))
	}
	if len(t.SrcASN) > 0 {
		parts = append(parts, "src-as "+asnListSummary(t.SrcASN))
	}
	if len(t.DstASN) > 0 {
		parts = append(parts, "dst-as "+asnListSummary(t.DstASN))
	}
	if len(parts) == 0 {
		return "any"
	}
	return strings.Join(parts, " ")
}

func asnListSummary(l []uint32) string {
	parts := make([]string, len(l))
	for i, a := range l {
		parts[i] = strconv.FormatUint(uint64(a), 10)
	}
	return strings.Join(parts, ",")
}

func portRangesSummary(l []config.PortRange) string {
	parts := make([]string, len(l))
	for i := range l {
		parts[i] = l[i].String()
	}
	return strings.Join(parts, ",")
}

// natSessionsDefaultLimit bounds an unqualified listing. A NAT gateway can
// hold millions of sessions; the default answer to "show me the sessions" is a
// page, not the table. Callers ask for more explicitly.
const natSessionsDefaultLimit = 100

func (s *Server) stateNATSessions(w http.ResponseWriter, r *http.Request) {
	f, err := natFilterFromQuery(r)
	if err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	sessions, matched := s.engine.Runner().NATSessionsFiltered(f)
	out := api.NATSessionList{Sessions: []api.NATSession{}, Matched: matched, Limit: f.Limit}
	for _, sn := range sessions {
		out.Sessions = append(out.Sessions, api.NATSession{
			Proto:    protoName(sn.Proto),
			Inside:   addrPort(sn.InAddr, sn.InPort),
			Remote:   addrPort(sn.RemAddr, sn.RemPort),
			External: addrPort(sn.ExtAddr, sn.ExtPort),
			Packets:  sn.Pkts, Bytes: sn.Bytes,
			AgeSec: sn.AgeNs / int64(time.Second), Rule: sn.Rule,
		})
	}
	out.Returned = len(out.Sessions)
	respond(w, 200, out)
}

// natFilterFromQuery reads the session filter from the query string:
// ?inside=&external=&port=&remote=&proto=&limit=
func natFilterFromQuery(r *http.Request) (dataplane.NATSessionFilter, error) {
	q := r.URL.Query()
	f := dataplane.NATSessionFilter{Limit: natSessionsDefaultLimit}
	addr := func(key string) (uint32, error) {
		v := q.Get(key)
		if v == "" {
			return 0, nil
		}
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() {
			return 0, fmt.Errorf("%s: %q is not an IPv4 address", key, v)
		}
		b := a.As4()
		return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]), nil
	}
	var err error
	if f.Inside, err = addr("inside"); err != nil {
		return f, err
	}
	if f.External, err = addr("external"); err != nil {
		return f, err
	}
	if f.Remote, err = addr("remote"); err != nil {
		return f, err
	}
	if v := q.Get("port"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil || p < 0 || p > 65535 {
			return f, fmt.Errorf("port: %q is not a port number", v)
		}
		f.ExtPort = uint16(p)
	}
	if v := q.Get("proto"); v != "" {
		p, ok := protoNumber(v)
		if !ok {
			return f, fmt.Errorf("proto: %q is not tcp, udp, icmp, or a protocol number", v)
		}
		f.Proto, f.HasProto = p, true
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return f, fmt.Errorf("limit: %q is not a count", v)
		}
		f.Limit = n // 0 means "everything", for scripts that really want it
	}
	return f, nil
}

// natClearSessions is POST /v1/nat/clear-sessions {"inside": "10.0.0.5"} —
// with no inside address it clears the whole table.
func (s *Server) natClearSessions(w http.ResponseWriter, r *http.Request) {
	var req api.NATClearRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	var inside uint32
	if req.Inside != "" {
		a, err := netip.ParseAddr(req.Inside)
		if err != nil || !a.Is4() {
			fail(w, 400, api.KindValidation, fmt.Sprintf("inside: %q is not an IPv4 address", req.Inside), nil)
			return
		}
		b := a.As4()
		inside = uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	}
	respond(w, 200, api.NATClearResult{Cleared: s.engine.Runner().ClearNATSessions(inside)})
}

// stateNATConsistency runs the CGNAT store's invariant walk. This is the check
// that would have caught the expedite defect in the second it happened rather
// than after a counter wrapped past four billion, so it is reachable from an
// operator's terminal and from a soak harness, not only from a unit test.
func (s *Server) stateNATConsistency(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, natConsistency(s.engine.Runner().NATConsistency()))
}

// natConsistency is the answer for what the walk found.
func natConsistency(v []dataplane.CGViolation, counts dataplane.CGCounts, checked bool) api.NATConsistency {
	out := api.NATConsistency{Checked: checked, Violations: []api.NATViolation{},
		CountsSkipped: checked && counts != dataplane.CGCountsCompared,
		CountsOpen:    checked && counts == dataplane.CGCountsOpen}
	for _, x := range v {
		out.Violations = append(out.Violations, api.NATViolation{
			Check: x.Check, Index: x.Index, Detail: x.Detail})
	}
	out.Count = len(out.Violations)
	return out
}

// stateNATSubscribers lists subscribers, busiest first.
func (s *Server) stateNATSubscribers(w http.ResponseWriter, r *http.Request) {
	limit := natSessionsDefaultLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			fail(w, 400, api.KindValidation, fmt.Sprintf("limit: %q is not a count", v), nil)
			return
		}
		limit = n
	}
	var only uint32
	if v := r.URL.Query().Get("address"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() {
			fail(w, 400, api.KindValidation, fmt.Sprintf("address: %q is not an IPv4 address", v), nil)
			return
		}
		b := a.As4()
		only = uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	}
	list, total, maxSess, maxPorts := s.engine.Runner().NATSubscribers(limit, only)
	out := api.NATSubscriberList{Subscribers: []api.NATSubscriber{}, Total: total}
	if maxSess != 0 || maxPorts != 0 {
		out.Limits = &api.NATLimits{MaxSessions: maxSess, MaxPorts: maxPorts}
	}
	for _, sub := range list {
		e := api.NATSubscriber{Address: addrString(sub.Address),
			Sessions: sub.Sessions, Ports: sub.Ports, Blocks: sub.Blocks,
			BlockIdleSecs: sub.BlkIdleSecs}
		if sub.PairAddr != 0 {
			e.External = addrString(sub.PairAddr)
		}
		out.Subscribers = append(out.Subscribers, e)
	}
	respond(w, 200, out)
}

// stateNATPCP lists the Port Control Protocol leases: the external ports
// subscribers hold by request rather than by traffic. Sorted by subscriber
// then internal port so two reads of a steady table read the same.
func (s *Server) stateNATPCP(w http.ResponseWriter, r *http.Request) {
	run := s.engine.Runner()
	st, on := run.PCPStats()
	out := api.PCPLeaseList{Enabled: on, Leases: []api.PCPLease{}, Epoch: st.Epoch}
	if !on {
		respond(w, 200, out)
		return
	}
	var only netip.Addr
	if v := r.URL.Query().Get("address"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() {
			fail(w, 400, api.KindValidation, fmt.Sprintf("address: %q is not an IPv4 address", v), nil)
			return
		}
		only = a
	}
	now := time.Now()
	leases := run.PCPLeases()
	sort.Slice(leases, func(i, j int) bool {
		a, b := leases[i], leases[j]
		if a.Internal.Addr() != b.Internal.Addr() {
			return a.Internal.Addr().Less(b.Internal.Addr())
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		return a.Internal.Port() < b.Internal.Port()
	})
	for _, l := range leases {
		if only.IsValid() && l.Internal.Addr() != only {
			continue
		}
		e := api.PCPLease{Opcode: strings.ToLower(pcp.OpcodeName(l.Opcode)), Protocol: protoName(l.Proto),
			Subscriber: l.Internal.Addr().String(), Table: run.FibName(dataplane.FibID(l.VRF)),
			Internal: l.Internal.String(), External: l.External.String(), Client: l.Client.String(),
			Created: l.Created.UTC().Format(time.RFC3339)}
		if e.Table == "main" {
			e.Table = ""
		}
		if l.Remote.IsValid() {
			e.Remote = l.Remote.String()
		}
		if rem := l.Expires.Sub(now); rem > 0 {
			e.Remaining = int(rem / time.Second)
		}
		out.Leases = append(out.Leases, e)
	}
	out.Total = len(out.Leases)
	respond(w, 200, out)
}

// stateNATPCPStats is the PCP counter table. Requests are accounted exactly
// once between Responses (by result code) and Drops (by reason), so an
// operator can reconcile the two against the request count.
func (s *Server) stateNATPCPStats(w http.ResponseWriter, r *http.Request) {
	st, on := s.engine.Runner().PCPStats()
	respond(w, 200, pcpStatsAPI(st, on))
}

// gatherPCP is the PCP counter table for /metrics.
func (s *Server) gatherPCP() api.PCPStats {
	st, on := s.engine.Runner().PCPStats()
	return pcpStatsAPI(st, on)
}

func pcpStatsAPI(st pcp.Stats, on bool) api.PCPStats {
	c := func(name string, n uint64) api.PCPCounter { return api.PCPCounter{Name: name, Count: n} }
	out := api.PCPStats{Enabled: on, Requests: st.Requests, Active: st.Active, Epoch: st.Epoch,
		Opcodes: []api.PCPCounter{c("announce", st.Announce), c("map", st.Map), c("peer", st.Peer)},
		Drops: []api.PCPCounter{
			c("not-inside", st.DropNotInside), c("not-subscriber", st.DropNotSubscriber),
			c("rate-limited", st.DropRateLimited), c("queue-full", st.DropQueueFull), c("short", st.DropShort)},
		Refusals: []api.PCPCounter{
			c("filter-denied", st.FilterDenied), c("third-party-refused", st.ThirdPartyRefused),
			c("local-target", st.LocalTarget),
			c("nonce-mismatch", st.NonceMismatch), c("address-mismatch", st.AddressMismatch),
			c("backend-busy", st.BackendBusy)},
		Leases: []api.PCPCounter{
			c("created", st.Created), c("adopted", st.Adopted), c("refreshed", st.Refreshed),
			c("deleted", st.Deleted), c("expired", st.Expired), c("cleared", st.Cleared)},
	}
	for code, n := range st.Responses {
		out.Responses = append(out.Responses, c(pcp.ResultName(uint8(code)), n))
	}
	return out
}

// natClearPCP drops PCP leases and releases their external ports. Every
// lease, or one inside host's.
func (s *Server) natClearPCP(w http.ResponseWriter, r *http.Request) {
	var req api.PCPClearRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	var inside netip.Addr
	if req.Inside != "" {
		a, err := netip.ParseAddr(req.Inside)
		if err != nil || !a.Is4() {
			fail(w, 400, api.KindValidation, fmt.Sprintf("inside: %q is not an IPv4 address", req.Inside), nil)
			return
		}
		inside = a
	}
	respond(w, 200, api.NATClearResult{Cleared: s.engine.Runner().ClearPCP(inside)})
}

// stateNATErrors is the refusal table: every way a session creation can fail,
// with a count and a sentence saying what to do about it.
func (s *Server) stateNATErrors(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.natFailures())
}

// natFailures is the refusal table, shared by the state endpoint and /metrics
// so the two can never disagree about why sessions are being refused.
func (s *Server) natFailures() []api.NATFailure {
	return natFailureTable(s.engine.Runner().NATRefusals())
}

// natFailureTable is the reason list and its remediation notes, split out from
// the counts so the wording can be tested directly.
//
// The wording is not decoration: these notes are read during an incident, by
// someone who did not build this, and one of them used to say to RAISE
// port-block-size on a grid-full pool — which is what causes grid exhaustion.
func natFailureTable(r dataplane.CGRefusals) []api.NATFailure {
	return []api.NATFailure{
		{Reason: "subscriber-session-limit", Count: r.SessionLimit,
			Note: "a subscriber hit max-sessions-per-subscriber. This counts refused sessions: a packet " +
				"can still have passed, with a session that another worker had just made for it"},
		{Reason: "subscriber-port-limit", Count: r.PortLimit,
			Note: "a subscriber had as many ports as it may. One limit is in force for all subscribers " +
				"(`show nat subscribers` shows it; 0 there is no separate limit, as in deterministic mode), " +
				"and every cgnat rule must have the same value: if they need more, raise " +
				"max-ports-per-subscriber in all of them in one commit"},
		{Reason: "pool-exhausted", Count: r.PoolExhausted,
			Note: "no port could be had. This count does not tell whether the pool is out of ports or " +
				"only one subscriber is: a subscriber keeps one external address, and a full one refuses " +
				"it while others are idle. Look at the ports of each address in `show nat` (\"1/31744 ports\" " +
				"is one in use of 31744; not at the percentage, which with a port-range counts the blocks " +
				"outside the range as used), at the " +
				"address, ports and blocks of the subscriber (`show nat subscribers`), and at the " +
				"limits in the config: ports-per-subscriber in deterministic mode, and otherwise " +
				"max-ports-per-subscriber and port-block-size"},
		{Reason: "deterministic-ground", Count: r.DetGround,
			Note: "a masquerade or port-forward names an external that is also an " +
				"address of a deterministic cgnat pool. The ports of a deterministic " +
				"address are kept for its subscribers by arithmetic, so the other rule " +
				"cannot be given one and its new sessions are refused. Adding pool " +
				"addresses does not help: this is a config conflict, not capacity. " +
				"Give the masquerade or port-forward an external outside the pool " +
				"(`show nat` lists the pool's addresses)"},
		{Reason: "block-grid-full", Count: r.BlockGridFull,
			Note: "there was no room for another port block on the external address of the subscriber: " +
				"the one it keeps or, for a new subscriber, the one chosen for it. Other addresses " +
				"of the pool can still have room. " +
				"An address with its full port range holds 1008 grid slots of 64 ports, so port-block-size 128 " +
				"seats up to 504 subscribers on it and 512 seats 126, regardless of how idle " +
				"they are: few of the ports of the address (\"1/31744 ports\" in `show nat`) can be in use " +
				"when this fires. With a port-range the blocks outside the range count as used there and in " +
				"teraplane_nat_block_utilization, so these do not show how empty a pool is. " +
				"To seat more subscribers, add " +
				"pool addresses or LOWER port-block-size (halving it doubles the seats, " +
				"at the cost of more log records). Raising port-block-size makes this " +
				"worse: it is the answer to log volume, not to capacity"},
		{Reason: "session-table-full", Count: r.StoreFull,
			Note: "the table of sessions, of port mappings or of subscribers was full. nat max-sessions " +
				"sizes all three: raise it (about 160 bytes per session)"},
		{Reason: "portless-collision", Count: r.PortlessCollision,
			Note: "two inside hosts behind one external ran a portless protocol (GRE/ESP); " +
				"give portless subscribers more pool addresses or a 1:1 mapping"},
		{Reason: "session-key-taken", Count: r.KeyTaken,
			Note: "a new session needed an address and port that another one already has. " +
				"No limit was reached, and more addresses do not help: this is a fault " +
				"in the router, please report it"},
		{Reason: "transient", Count: r.Transient,
			Note: "the port mapping or port block was changing hands at that moment. A later packet " +
				"of the same connection usually goes through: nothing has to be done"},
	}
}

// stateNATLookup explains one tuple:
//
//	?proto=udp&src=100.64.3.7:5533&dst=8.8.8.8:53[&table=vrf]
func (s *Server) stateNATLookup(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	proto, ok := protoNumber(q.Get("proto"))
	if !ok {
		fail(w, 400, api.KindValidation, "proto: want tcp, udp, icmp, or a protocol number", nil)
		return
	}
	src, sport, err := parseAddrPort(q.Get("src"))
	if err != nil {
		fail(w, 400, api.KindValidation, "src: "+err.Error(), nil)
		return
	}
	dst, dport, err := parseAddrPort(q.Get("dst"))
	if err != nil {
		fail(w, 400, api.KindValidation, "dst: "+err.Error(), nil)
		return
	}
	res, ok := s.engine.Runner().NATLookup(proto, src, sport, dst, dport, q.Get("table"))
	if !ok {
		respond(w, 200, api.NATLookup{Note: "no stateful NAT is configured"})
		return
	}
	out := api.NATLookup{
		Found: res.Found, Direction: res.Direction, Protocol: protoName(res.Proto),
		State: res.State, IdleSec: res.IdleSec, TimeoutSec: res.TimeoutS,
		Packets: res.Pkts, Bytes: res.Bytes,
		SubSessions: res.SubSessions, SubPorts: res.SubPorts,
		MaxSessions: res.MaxSessions, MaxPorts: res.MaxPorts,
		HasMapping: res.HasMapping, Note: res.Note,
	}
	if res.InAddr != 0 {
		out.Inside = addrPort(res.InAddr, res.InPort)
	}
	if res.ExtAddr != 0 {
		out.External = addrPort(res.ExtAddr, res.ExtPort)
	}
	if res.RemAddr != 0 {
		out.Remote = addrPort(res.RemAddr, res.RemPort)
	}
	respond(w, 200, out)
}

// stateNATForward: ?subscriber=100.64.3.7 — where that subscriber appears on
// the internet under deterministic assignment.
func (s *Server) stateNATForward(w http.ResponseWriter, r *http.Request) {
	in, _, err := parseAddrPort(r.URL.Query().Get("subscriber"))
	if err != nil {
		fail(w, 400, api.KindValidation, "subscriber: "+err.Error(), nil)
		return
	}
	ext, lo, hi, ok := s.engine.Runner().NATDetForward(in)
	if !ok {
		respond(w, 200, api.NATAttribution{Note: detUnavailable})
		return
	}
	respond(w, 200, api.NATAttribution{Found: true, Subscriber: addrString(in),
		External: addrString(ext), PortLow: lo, PortHigh: hi})
}

// stateNATReverse: ?external=198.51.100.70:41000 — which subscriber held it.
//
// This is the abuse-desk request, and under deterministic assignment it is
// answered by arithmetic: no log to have lost, no retention window to have
// fallen outside of, no collector to have been down.
func (s *Server) stateNATReverse(w http.ResponseWriter, r *http.Request) {
	ext, port, err := parseAddrPort(r.URL.Query().Get("external"))
	if err != nil {
		fail(w, 400, api.KindValidation, "external: "+err.Error(), nil)
		return
	}
	if port == 0 {
		fail(w, 400, api.KindValidation,
			"external: a port is required, because an address alone covers every subscriber sharing it", nil)
		return
	}
	in, ok := s.engine.Runner().NATDetReverse(ext, port)
	if !ok {
		respond(w, 200, api.NATAttribution{Note: detUnavailable})
		return
	}
	lo, hi := uint16(0), uint16(0)
	if _, l, h, ok := s.engine.Runner().NATDetForward(in); ok {
		lo, hi = l, h
	}
	respond(w, 200, api.NATAttribution{Found: true, Subscriber: addrString(in),
		External: addrString(ext), PortLow: lo, PortHigh: hi})
}

const detUnavailable = "no deterministic cgnat rule covers this address " +
	"(deterministic attribution needs `cgnat <name> { mode deterministic; }`)"

// parseAddrPort accepts "10.0.0.1:5000" or a bare address.
func parseAddrPort(s string) (uint32, uint16, error) {
	if s == "" {
		return 0, 0, fmt.Errorf("required")
	}
	host, portStr, hasPort := strings.Cut(s, ":")
	a, err := netip.ParseAddr(host)
	if err != nil || !a.Is4() {
		return 0, 0, fmt.Errorf("%q is not an IPv4 address", host)
	}
	b := a.As4()
	addr := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	var port uint16
	if hasPort {
		n, err := strconv.Atoi(portStr)
		if err != nil || n < 0 || n > 65535 {
			return 0, 0, fmt.Errorf("%q is not a port", portStr)
		}
		port = uint16(n)
	}
	return addr, port, nil
}

func protoName(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmpv6"
	}
	return fmt.Sprintf("proto-%d", p)
}

func protoNumber(s string) (uint8, bool) {
	switch strings.ToLower(s) {
	case "icmp":
		return 1, true
	case "tcp":
		return 6, true
	case "udp":
		return 17, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 255 {
		return 0, false
	}
	return uint8(n), true
}

func addrPort(a uint32, port uint16) string {
	return fmt.Sprintf("%s:%d", addrString(a), port)
}

func addrString(a uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(a>>24), byte(a>>16), byte(a>>8), byte(a))
}

// sortedAddrKeys orders a map keyed by IPv4-as-uint32 so output is stable.
func sortedAddrKeys[V any](m map[uint32]V) []uint32 {
	out := make([]uint32, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ping: router-originated echo (troubleshooting).
func (s *Server) ping(w http.ResponseWriter, r *http.Request) {
	var req api.PingRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	ip, err := netip.ParseAddr(req.IP)
	if err != nil {
		fail(w, 400, api.KindValidation, "bad ip: "+err.Error(), nil)
		return
	}
	res, err := s.engine.Ping(req.Table, ip, req.Count, req.TimeoutMs)
	if err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, res)
}

func ribEntryAPI(e rib.Entry, table string) api.RibEntry {
	// A floating static route competes, and is shown, at the distance of the
	// group selection chose, with that group's next hop (on-link by rule).
	out := api.RibEntry{Table: table, Prefix: e.Prefix.String(), Source: e.Source,
		Distance: e.EffectiveDistance(), Metric: e.Metric, Status: string(e.Status),
		ShadowedBy: e.ShadowedBy, Reason: e.Reason}
	if hops := ribHops(&e); len(hops) > 1 {
		// Multipath. The row's next hop is the configured one the first
		// path comes from: after a member is lost, showing the first one
		// configured beside the first path put a dead next hop on the
		// surviving interface, "resolved via" a subnet that does not hold it.
		for _, h := range hops {
			out.NextHops = append(out.NextHops, h.String())
		}
		first := pathSource(hops, e.ViaPrefix)
		switch {
		case len(e.Paths) > 0 && first.IsValid():
			out.NextHop = first.String()
			if e.Immediate.IsValid() && e.Immediate != first {
				out.ImmediateNextHop = e.Immediate.String()
				out.ResolvedVia = e.ViaPrefix.String()
			}
		case len(e.Paths) == 0 && e.NextHop.IsValid():
			out.NextHop = e.NextHop.String() // not installed: as configured
		}
	} else {
		if e.NextHop.IsValid() {
			out.NextHop = e.NextHop.String()
		} else if e.Static != nil && e.Immediate.IsValid() {
			out.NextHop = e.Immediate.String()
		}
		if e.Immediate.IsValid() && e.Immediate != e.NextHop && e.Static == nil {
			out.ImmediateNextHop = e.Immediate.String()
			out.ResolvedVia = e.ViaPrefix.String()
		}
	}
	for _, p := range e.Paths {
		rp := api.RibPath{NextHop: p.NextHop.String(), Interface: lifName(p.If)}
		if p.Weight > 1 {
			rp.Weight = p.Weight
		}
		out.Paths = append(out.Paths, rp)
	}
	if e.Drop {
		out.Discard = true
		if e.ViaPrefix.IsValid() { // inherited: the discard route the next hop lies in
			out.ResolvedVia = e.ViaPrefix.String()
		}
	}
	switch e.Kind {
	case rib.KindNextTable:
		out.NextTable = e.NextTable
	case rib.KindTunnel:
		out.Tunnel = e.Tunnel
	}
	if e.If.Device != "" {
		out.Interface = lifName(e.If)
	}
	return out
}

// ribHops is the next hops e forwards through as configured or learned: the
// group selection chose for a floating static route (the first group when
// none is usable), its own for every other.
func ribHops(e *rib.Entry) []netip.Addr {
	if e.Static != nil {
		d := e.EffectiveDistance()
		for _, g := range e.Static.Groups {
			if g.Distance == d {
				return g.NextHops
			}
		}
		return nil
	}
	if len(e.NextHops) > 0 {
		return e.NextHops
	}
	if e.NextHop.IsValid() {
		return []netip.Addr{e.NextHop}
	}
	return nil
}

// pathSource is the next hop of hops that the first resolved path comes
// from: the first one inside via, the route that resolved that path. The
// RIB resolves the next hops in order and the first that resolves gives the
// first path, and every next hop before it resolved through no route: none
// of them lies inside via.
func pathSource(hops []netip.Addr, via netip.Prefix) netip.Addr {
	if !via.IsValid() {
		return netip.Addr{}
	}
	for _, h := range hops {
		if via.Contains(h) {
			return h
		}
	}
	return netip.Addr{}
}

// events streams the engine's event feed as Server-Sent Events: named
// event types, monotonic ids, Last-Event-ID resume, 15 s keepalive
// comments — trivially consumable with `curl -N`.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		fail(w, http.StatusInternalServerError, api.KindInternal, "streaming unsupported", nil)
		return
	}
	var lastID uint64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		lastID, _ = strconv.ParseUint(v, 10, 64)
	}
	filter := map[api.EventType]bool{}
	if f := r.URL.Query().Get("filter"); f != "" {
		for _, t := range strings.Split(f, ",") {
			filter[api.EventType(strings.TrimSpace(t))] = true
		}
	}
	ch, cancel := s.engine.Subscribe(lastID)
	defer cancel()

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	fmt.Fprintf(w, ": teraplane event stream\n\n")
	fl.Flush()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdown:
			return
		case <-keepalive.C:
			fmt.Fprintf(w, ": keepalive\n\n")
			fl.Flush()
		case ev := <-ch:
			if len(filter) > 0 && !filter[ev.Type] {
				continue
			}
			data, _ := json.Marshal(ev)
			fmt.Fprintf(w, "event: %s\nid: %d\ndata: %s\n\n", ev.Type, ev.ID, data)
			fl.Flush()
		}
	}
}

// --- middleware: recovery → request id → access log -----------------------

func (s *Server) middleware(next http.Handler) http.Handler { return s.wrap(next, false) }

// wrap is the request middleware: a request id, panic recovery, one log line.
// quiet is the web listener: a page polling every couple of seconds is not
// worth an Info line per request, so only failures are logged at that level;
// and its clients are strangers, so their X-Request-Id is not echoed.
func (s *Server) wrap(next http.Handler, quiet bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := ""
		if !quiet {
			reqID = r.Header.Get("X-Request-Id")
		}
		if reqID == "" {
			var b [8]byte
			_, _ = rand.Read(b[:])
			reqID = hex.EncodeToString(b[:])
		}
		w.Header().Set("X-Request-Id", reqID)
		rec := &statusRecorder{ResponseWriter: w, status: 200}
		start := time.Now()
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("panic", "req", reqID, "panic", p, "stack", string(debug.Stack()))
				fail(rec, http.StatusInternalServerError, api.KindInternal, "internal error", nil)
			}
			level := slog.LevelInfo
			if quiet && rec.status < 400 {
				level = slog.LevelDebug
			}
			s.log.Log(r.Context(), level, "http", "req", reqID, "method", r.Method, "path", r.URL.Path,
				"status", rec.status, "dur", time.Since(start).Round(time.Microsecond))
		}()
		next.ServeHTTP(rec, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// Flush keeps the wrapped writer streamable (SSE needs http.Flusher).
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// --- envelope helpers ------------------------------------------------------

func respond(w http.ResponseWriter, status int, result any) {
	raw, err := json.Marshal(result)
	if err != nil {
		fail(w, http.StatusInternalServerError, api.KindInternal, err.Error(), nil)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(api.Response{Type: "sync", Status: status, Result: raw})
}

func fail(w http.ResponseWriter, status int, kind api.ErrorKind, msg string, value any) {
	var raw json.RawMessage
	if value != nil {
		raw, _ = json.Marshal(value)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(api.Response{Type: "error", Status: status,
		Error: &api.Error{Message: msg, Kind: kind, Value: raw}})
}

// failFromErr maps engine/config errors onto kinds.
func failFromErr(w http.ResponseWriter, err error) {
	var vErr *config.ValidationError
	switch {
	case preconditionFailed(w, err):
		// Already answered 412. Here rather than at each call site because
		// every commit error funnels through this function: a guarded endpoint
		// added later gets the right status without having to remember.
	case errors.As(err, &vErr):
		fail(w, http.StatusBadRequest, api.KindValidation, err.Error(), vErr.Problems)
	default:
		fail(w, http.StatusBadRequest, api.KindValidation, err.Error(), nil)
	}
}

// Route-edit sentinels. The HTTP status used to be chosen with
// strings.Contains on the error text, which was both un-idiomatic and wrong:
// the validator emits a dozen of its own "does not exist" messages, so a route
// rejected for an unrelated reason was reported 404 not-found, and matching
// "bad " could hit any message containing that substring. errors.Is cannot
// drift when someone rewords a message.
var (
	errNoSuchTable = errors.New("table does not exist")
	errBadRoute    = errors.New("bad route")
)

// routeEditStatus maps an error from CommitIsolated to an HTTP reply.
func routeEditStatus(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNoSuchTable):
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
	case errors.Is(err, errBadRoute):
		fail(w, http.StatusBadRequest, api.KindValidation, err.Error(), nil)
	default:
		// Not the caller's edit: a validation or apply failure from the commit
		// itself. failFromErr keeps the structured problems[] list.
		failFromErr(w, err)
	}
}

// ifMatch turns the optional If-Match header into a guard for the engine to
// evaluate under the lock that protects the change itself.
//
// It deliberately does not decide the outcome here. Comparing the generation
// in a handler and committing afterwards leaves a gap in which another client
// commits: both callers pass a check against the same generation, both apply,
// and the second silently overwrites work it never saw -- exactly what
// If-Match is for. The only compare that means anything is the one the engine
// does while holding the commit lock.
//
// ok is false when the header is present but could not be a generation at all;
// the response has already been written in that case.
func (s *Server) ifMatch(w http.ResponseWriter, r *http.Request) (guard *engine.Precondition, ok bool) {
	raw, present := r.Header["If-Match"]
	if !present || len(raw) == 0 {
		return nil, true
	}
	m := strings.Trim(strings.Join(raw, ","), `"`)
	gen, err := strconv.ParseUint(m, 10, 64)
	if err != nil {
		// Not a number, so it can never match any generation. Refused with the
		// same status as a stale one: from the caller's side "your If-Match
		// does not hold" is the accurate answer either way.
		cur := s.engine.ActiveConfig().Generation
		fail(w, http.StatusPreconditionFailed, api.KindPrecondition,
			fmt.Sprintf("generation is %d, If-Match was %s", cur, m),
			api.Precondition{Current: cur})
		return nil, false
	}
	return &engine.Precondition{Generation: gen}, true
}

// preconditionFailed reports whether err is an engine guard that did not hold,
// answering it with 412 and the generation the caller should retry against.
func preconditionFailed(w http.ResponseWriter, err error) bool {
	var pe *engine.PreconditionError
	if !errors.As(err, &pe) {
		return false
	}
	fail(w, http.StatusPreconditionFailed, api.KindPrecondition, pe.Error(),
		api.Precondition{Expected: pe.Want, Current: pe.Got})
	return true
}

// --- config handlers -------------------------------------------------------

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	a := s.engine.ActiveConfig()
	st := api.Status{
		Hostname: a.Config.System.Hostname,
		Version:  s.version, APIVersion: api.Version, Generation: a.Generation,
		Workers: len(s.engine.Runner().Workers), UptimeSec: int64(time.Since(s.started).Seconds()),
	}
	if deadline, gen, armed := s.engine.PendingConfirmDetail(); armed {
		st.ConfirmDeadline = deadline.Format(time.RFC3339)
		st.ConfirmGeneration = gen
	}
	st.Degraded = append(s.engine.Degraded(), s.bgpLatchedNotes()...)
	respond(w, 200, st)
}

// bgpLatchedNotes lists each BGP neighbor its prefix limit shut down. The
// speaker holds such a session down until it is cleared, so it is a state an
// operator has to act on, and status is where they look first. Computed on
// each call rather than recorded: it disappears when the neighbor is cleared
// or its limit raised. Reads the per-session state only (no RIB walk).
func (s *Server) bgpLatchedNotes() []api.DegradedNote {
	if !s.engine.BGPEnabled() {
		return nil
	}
	var out []api.DegradedNote
	for _, n := range s.engine.BGPSessions() {
		if !n.PrefixLimitTripped {
			continue
		}
		at := n.Down
		if at.IsZero() {
			at = time.Now()
		}
		out = append(out, api.DegradedNote{
			Time: at.UTC().Format(time.RFC3339),
			Detail: fmt.Sprintf("bgp neighbor %s shut down: it exceeded its prefix limit; "+
				"raise its max-prefix and commit, or `teractl clear bgp neighbor %s`", n.Address, n.Address),
		})
	}
	return out
}

func (s *Server) configConfirm(w http.ResponseWriter, r *http.Request) {
	// If-Match here names WHICH commit is being confirmed. With two operators
	// the armed timer belongs to whoever committed last, so a confirmation
	// that does not say what it means cancels whatever it finds.
	guard, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	confirmed, gen, err := s.engine.ConfirmIf(guard)
	if err != nil {
		if preconditionFailed(w, err) {
			return
		}
		failFromErr(w, err)
		return
	}
	if !confirmed {
		fail(w, http.StatusConflict, api.KindConflict, "no confirmed commit is pending", nil)
		return
	}
	respond(w, 200, map[string]any{
		"status": "commit confirmed", "generation": gen})
}

func (s *Server) configCommits(w http.ResponseWriter, r *http.Request) {
	recs, err := s.engine.Commits()
	if err != nil {
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
		return
	}
	out := make([]api.CommitRecord, len(recs))
	for i, rec := range recs {
		out[i] = api.CommitRecord{Index: i, Generation: rec.Generation,
			Time: rec.Time.Format(time.RFC3339), Comment: rec.Comment}
	}
	respond(w, 200, out)
}

func (s *Server) configCommitGet(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 0 {
		fail(w, 400, api.KindValidation, "bad commit index", nil)
		return
	}
	rec, err := s.engine.CommitAt(n)
	if err != nil {
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
		return
	}
	respond(w, 200, api.ConfigDoc{Generation: rec.Generation, Text: rec.Text})
}

func (s *Server) configRollback(w http.ResponseWriter, r *http.Request) {
	guard, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || n < 0 {
		fail(w, 400, api.KindValidation, "bad rollback index", nil)
		return
	}
	rec, err := s.engine.RollbackIf(guard, n)
	if err != nil {
		if preconditionFailed(w, err) {
			return
		}
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]any{
		"status":     fmt.Sprintf("rollback %d loaded into candidate (commit it to apply)", n),
		"generation": rec.Generation,
		"time":       rec.Time.Format(time.RFC3339),
		"comment":    rec.Comment,
	})
}

func (s *Server) configActive(w http.ResponseWriter, r *http.Request) {
	a := s.engine.ActiveConfig()
	w.Header().Set("ETag", `"`+strconv.FormatUint(a.Generation, 10)+`"`)
	if r.URL.Query().Get("format") == "json" {
		raw, _ := json.Marshal(a.Config)
		respond(w, 200, api.ConfigDoc{Generation: a.Generation, JSON: raw})
		return
	}
	respond(w, 200, api.ConfigDoc{Generation: a.Generation, Text: a.Text})
}

func (s *Server) configCandidate(w http.ResponseWriter, r *http.Request) {
	text, gen := s.engine.Candidate()
	// Deliberately NO ETag. An ETag identifies the version of the
	// representation it came from, and the candidate has no version: editing
	// it does not move the generation, which describes the ACTIVE config. A
	// validator that never changes when the document does invites exactly the
	// wrong conclusion -- that echoing it back protects the candidate from a
	// concurrent editor. It does not; candidate edits are last-writer-wins.
	// The generation is still in the body, where it says what it means: the
	// active config this candidate was based on.
	if r.URL.Query().Get("format") == "json" {
		raw, _ := json.Marshal(s.engine.CandidateConfig())
		respond(w, 200, api.ConfigDoc{Generation: gen, JSON: raw})
		return
	}
	respond(w, 200, api.ConfigDoc{Generation: gen, Text: text})
}

func (s *Server) configCandidatePut(w http.ResponseWriter, r *http.Request) {
	guard, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	body, err := readTextBody(w, r)
	if err != nil {
		failDecode(w, err)
		return
	}
	text := string(body)
	// accept raw config text, {"text": ...}, or {"config": {typed JSON}}
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		var doc api.ConfigDoc
		if err := json.Unmarshal(body, &doc); err != nil {
			fail(w, 400, api.KindValidation, "body must be config text, {\"text\": ...}, or {\"config\": ...}", nil)
			return
		}
		switch {
		case doc.Text != "":
			text = doc.Text
		case len(doc.JSON) > 0:
			cfg := config.New()
			dec := json.NewDecoder(strings.NewReader(string(doc.JSON)))
			dec.DisallowUnknownFields()
			if err := dec.Decode(cfg); err != nil {
				fail(w, 400, api.KindValidation, "bad config JSON: "+err.Error(), nil)
				return
			}
			text = config.Print(cfg) // normalize through the canonical printer
		default:
			fail(w, 400, api.KindValidation, "body carries neither text nor config", nil)
			return
		}
	}
	if err := s.engine.SetCandidateIf(guard, text); err != nil {
		if preconditionFailed(w, err) {
			return
		}
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "candidate updated"})
}

// configCandidatePatch applies set/delete/activate/deactivate one-liners
// to the candidate (Content-Type text/x-teraplane-set or plain text) — the
// flat dual of the braces grammar. All-or-nothing per request.
func (s *Server) configCandidatePatch(w http.ResponseWriter, r *http.Request) {
	guard, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	body, err := readTextBody(w, r)
	if err != nil {
		failDecode(w, err)
		return
	}
	err = s.engine.EditCandidateIf(guard, func(c *config.Config) error {
		return config.ApplySetLines(c, string(body))
	})
	if err != nil {
		if preconditionFailed(w, err) {
			return
		}
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "candidate updated"})
}

func (s *Server) configDiff(w http.ResponseWriter, r *http.Request) {
	changes, err := s.engine.Validate()
	if err != nil {
		failFromErr(w, err)
		return
	}
	respond(w, 200, api.DiffResult{Plan: config.RenderPlan(changes), Changes: toAPIChanges(changes)})
}

func (s *Server) configValidate(w http.ResponseWriter, r *http.Request) {
	// One answer from the engine, read under one lock: the plan, the warnings
	// and the waiting commit are of the same moment.
	chk, err := s.engine.CheckCandidate()
	if err != nil {
		failFromErr(w, err)
		return
	}
	respond(w, 200, api.DiffResult{Plan: config.RenderPlan(chk.Changes), Changes: toAPIChanges(chk.Changes),
		Warnings: chk.Warnings, Publishes: chk.Publishes, ConfirmPending: chk.ConfirmPending})
}

func (s *Server) configCommit(w http.ResponseWriter, r *http.Request) {
	guard, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	var req api.CommitRequest
	// The body is optional, but whether it is PRESENT is decided by reading
	// it, not by Content-Length. A streamed body reports -1, so this skipped
	// the request entirely and dropped confirmSeconds with it: the commit
	// applied with no auto-rollback while the caller believed they had armed
	// one. That is the same unprotected commit the negative-value check below
	// refuses to deliver, arriving through a different door.
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		failDecode(w, err)
		return
	}
	// A negative confirm window is not a shorter safety net, it is none at all:
	// the engine arms only on > 0, so it would commit unprotected while the
	// caller believes they asked for auto-rollback. Refuse rather than
	// downgrade. (Zero is the explicit "no confirm" and stays valid.)
	if req.ConfirmSeconds < 0 {
		fail(w, 400, api.KindValidation,
			fmt.Sprintf("confirm_seconds %d is negative; use a positive number of seconds, "+
				"or omit it for an ordinary commit", req.ConfirmSeconds), nil)
		return
	}
	res, err := s.engine.Commit(engine.CommitOpts{Comment: req.Comment,
		ConfirmSeconds: req.ConfirmSeconds, Expect: guard})
	if err != nil {
		failFromErr(w, err)
		return
	}
	respond(w, 200, commitResult(res))
}

func (s *Server) configDiscard(w http.ResponseWriter, r *http.Request) {
	guard, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	if err := s.engine.DiscardIf(guard); err != nil {
		failFromErr(w, err)
		return
	}
	respond(w, 200, map[string]string{"status": "candidate discarded"})
}

// --- imperative route API (transactions of one) ---------------------------

// routeFromRequest builds a config.Route from an API request, handling both the
// single-path (NextHop) and multipath (NextHops, optionally weighted) forms.
func routeFromRequest(req api.RouteRequest) (config.Route, error) {
	if req.Discard {
		if req.NextHop != "" || len(req.NextHops) > 0 {
			return config.Route{}, fmt.Errorf("a discard route takes no nextHop or nextHops")
		}
		return config.Route{Discard: true}, nil
	}
	if req.NextHop == "discard" {
		// What GET /v1/state/routes prints for a discard route. It is not an
		// address, and the request has a field of its own for it.
		return config.Route{}, fmt.Errorf(`bad nextHop "discard": write a discard route with "discard": true`)
	}
	if len(req.NextHops) > 0 {
		hops := make([]netip.Addr, 0, len(req.NextHops))
		weights := make([]uint16, 0, len(req.NextHops))
		weighted := false
		for _, h := range req.NextHops {
			nh, err := netip.ParseAddr(h.NextHop)
			if err != nil {
				return config.Route{}, fmt.Errorf("bad nextHop %q: %w", h.NextHop, err)
			}
			w := h.Weight
			if w == 0 {
				w = 1
			} else if w > 1 {
				weighted = true
			}
			hops = append(hops, nh)
			weights = append(weights, w)
		}
		rt := config.Route{NextHop: hops[0]}
		if len(hops) > 1 {
			rt.NextHops = hops
			if weighted {
				rt.Weights = weights
			}
		}
		return rt, nil
	}
	nh, err := netip.ParseAddr(req.NextHop)
	if err != nil {
		return config.Route{}, fmt.Errorf("bad nextHop %q: %w", req.NextHop, err)
	}
	return config.Route{NextHop: nh}, nil
}

func (s *Server) routeAdd(w http.ResponseWriter, r *http.Request) {
	guard, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	var req api.RouteRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	pfx, err := netip.ParsePrefix(req.Prefix)
	if err != nil {
		fail(w, 400, api.KindValidation, "bad prefix: "+err.Error(), nil)
		return
	}
	rt, err := routeFromRequest(req)
	if err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	table := req.Table
	if table == "" {
		table = "main"
	}
	// A transaction of one (docs/DESIGN-MGMT.md 5): this edits a private copy
	// of the active config, so it neither commits nor discards whatever an
	// operator has staged in the shared candidate.
	res, err := s.engine.CommitIsolated(func(c *config.Config) error {
		t := c.Routing.Tables[table]
		if t == nil {
			return fmt.Errorf("%w: %q", errNoSuchTable, table)
		}
		t.Routes[pfx.Masked()] = rt
		return nil
	}, func(c *config.Config) { // carry: minimal, idempotent, no captured state
		if t := c.Routing.Tables[table]; t != nil {
			t.Routes[pfx.Masked()] = rt
		}
	}, engine.CommitOpts{Comment: "api: route add", Expect: guard})
	if err != nil {
		routeEditStatus(w, err)
		return
	}
	respond(w, 201, map[string]any{"generation": res.Generation})
}

// routeBatch: atomic all-or-nothing route set changes — one candidate
// edit, one commit (the FRR "ip -batch" use case, docs/DESIGN-MGMT.md §9).
func (s *Server) routeBatch(w http.ResponseWriter, r *http.Request) {
	guard, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	var req api.RouteBatchRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	table := req.Table
	if table == "" {
		table = "main"
	}
	// A transaction of one (docs/DESIGN-MGMT.md 5), atomic across the whole
	// batch: an isolated copy of the active config, so the shared candidate is
	// neither committed nor discarded by this call.
	res, err := s.engine.CommitIsolated(func(c *config.Config) error {
		t := c.Routing.Tables[table]
		if t == nil {
			return fmt.Errorf("%w: %q", errNoSuchTable, table)
		}
		if req.Replace {
			t.Routes = map[netip.Prefix]config.Route{}
		}
		for _, rr := range req.Routes {
			pfx, err := netip.ParsePrefix(rr.Prefix)
			if err != nil {
				return fmt.Errorf("%w: bad prefix %q: %w", errBadRoute, rr.Prefix, err)
			}
			rt, err := routeFromRequest(rr)
			if err != nil {
				return fmt.Errorf("%w: route %q: %w", errBadRoute, rr.Prefix, err)
			}
			t.Routes[pfx.Masked()] = rt
		}
		if !req.Replace {
			for _, p := range req.Delete {
				pfx, err := netip.ParsePrefix(p)
				if err != nil {
					return fmt.Errorf("%w: bad delete prefix %q: %w", errBadRoute, p, err)
				}
				delete(t.Routes, pfx.Masked())
			}
		}
		return nil
		// carry is nil on purpose: a batch is a wholesale statement about a
		// table (replace:true clears it outright), and replaying that into an
		// operator's staged candidate would destroy work they did not ask us to
		// touch. They get a warning instead.
	}, nil, engine.CommitOpts{Comment: "api: routes batch", Expect: guard})
	if err != nil {
		routeEditStatus(w, err)
		return
	}
	respond(w, 200, commitResult(res))
}

func (s *Server) routeDelete(w http.ResponseWriter, r *http.Request) {
	guard, ok := s.ifMatch(w, r)
	if !ok {
		return
	}
	table := r.PathValue("table")
	pfx, err := netip.ParsePrefix(r.PathValue("prefix"))
	if err != nil {
		fail(w, 400, api.KindValidation, "bad prefix: "+err.Error(), nil)
		return
	}
	// Decide presence against the ACTIVE config, before committing anything.
	// It used to be a flag set inside the edit closure, which reported success
	// for a route that was never in the FIB as soon as the closure ran a second
	// time -- and answering "was it there?" from a config the caller never
	// asked about is the wrong question anyway.
	a := s.engine.ActiveConfig()
	// A stale caller hears that it is stale, not that the route is missing.
	// RFC 9110 evaluates a precondition before the request's own processing,
	// and the distinction is operational: 412 means "re-read and retry", while
	// 404 invites a routing daemon to conclude the withdrawal already took.
	// This cannot answer wrongly -- the generation only ever counts up, so one
	// that already differs from the caller's can never come back to it -- and
	// it is not the authoritative check: the engine still evaluates the guard
	// under the commit lock below.
	if guard != nil && guard.Generation != a.Generation {
		fail(w, http.StatusPreconditionFailed, api.KindPrecondition,
			(&engine.PreconditionError{Want: guard.Generation, Got: a.Generation}).Error(),
			api.Precondition{Expected: guard.Generation, Current: a.Generation})
		return
	}
	active := a.Effective
	at := active.Routing.Tables[table]
	if at == nil {
		fail(w, http.StatusNotFound, api.KindNotFound,
			fmt.Sprintf("table %q does not exist", table), nil)
		return
	}
	if _, ok := at.Routes[pfx.Masked()]; !ok {
		// Nothing to do: say so without committing, so a routing daemon
		// withdrawing a route it never had cannot churn the rollback ring.
		fail(w, http.StatusNotFound, api.KindNotFound,
			fmt.Sprintf("no route %s in table %s", pfx, table), nil)
		return
	}
	// A transaction of one, like routeAdd: the shared candidate is not touched.
	res, err := s.engine.CommitIsolated(func(c *config.Config) error {
		t := c.Routing.Tables[table]
		if t == nil {
			return fmt.Errorf("%w: %q", errNoSuchTable, table)
		}
		delete(t.Routes, pfx.Masked())
		return nil
	}, func(c *config.Config) { // carry: minimal, idempotent, no captured state
		if t := c.Routing.Tables[table]; t != nil {
			delete(t.Routes, pfx.Masked())
		}
	}, engine.CommitOpts{Comment: "api: route delete", Expect: guard})
	if err != nil {
		routeEditStatus(w, err)
		return
	}
	respond(w, 200, map[string]any{"generation": res.Generation})
}

// --- state handlers --------------------------------------------------------

// gatherInterfaces aggregates per-interface and per-subinterface counters +
// config into the API shape, shared by GET /v1/state/interfaces and the metrics
// exporter. Returns every interface/subinterface row (no name filter).
func (s *Server) gatherInterfaces() []api.Interface {
	a := s.engine.ActiveConfig()
	run := s.engine.Runner()
	stats := run.Stats()
	txPerIf := map[uint16]uint64{}                // packets, by physical port (parent-row TX)
	txBytesPerIf := map[uint16]uint64{}           // bytes, by physical port
	rxPerIf := map[uint16]uint64{}                // packets, by logical interface
	rxBytesPerIf := map[uint16]uint64{}           // bytes, by logical interface
	txLog := map[uint16]uint64{}                  // packets, by logical egress interface (per-subif TX)
	txBytesLog := map[uint16]uint64{}             // bytes, by logical egress interface
	dpdkPorts := map[string]runner.DpdkPortInfo{} // dpdk ports as the PMD reported them (withDpdkLink)
	// Loss with no drop reason in the graph: discarded by the kernel before we
	// read it, or abandoned when the send failed after we forwarded it.
	kdrops := run.KernelRxDrops()
	oversize := run.RxOversize()
	mismatch := run.RxRingMismatch()
	failedQueues := run.FailedQueues()
	txOversize := run.TxOversize()
	txdrops, txerrs := run.TxDrops()
	xsk := run.XskStats()
	napi := run.NAPITuning()
	linkLocals := run.LinkLocals6() // the dataplane's derived fe80:: per routed interface
	for _, ws := range stats {
		for port, n := range ws.TxPerIf {
			txPerIf[uint16(port)] += n
		}
		for port, n := range ws.TxBytesPerIf {
			txBytesPerIf[uint16(port)] += n
		}
		for ifID, n := range ws.RxPerIf {
			rxPerIf[uint16(ifID)] += n
		}
		for ifID, n := range ws.RxBytesPerIf {
			rxBytesPerIf[uint16(ifID)] += n
		}
		for ifID, n := range ws.TxPerIfLog {
			txLog[uint16(ifID)] += n
		}
		for ifID, n := range ws.TxBytesPerIfLog {
			txBytesLog[uint16(ifID)] += n
		}
	}
	// The tunnels with no mtu set, read back in one round-trip (below).
	var unsetTun []config.LogicalIf
	for name, ifc := range a.Config.Interfaces {
		if ifc.MTU == 0 && (ifc.Tunnel != nil || ifc.Wireguard != nil || ifc.Tailscale != nil) {
			unsetTun = append(unsetTun, config.LogicalIf{Device: name})
		}
	}
	tunMTU := run.InterfaceMTUs(unsetTun)
	var out []api.Interface
	for _, name := range sortedNames(a.Config.Interfaces) {
		ifc := a.Config.Interfaces[name]
		mtu := ifc.MTU
		if mtu == 0 {
			mtu = 1500
			// A tunnel's unset mtu is not 1500: what the dataplane holds
			// (1476 for plain GRE, 1420 for wireguard), which is also what
			// `tcp-mss mtu` there follows.
			if m := tunMTU[config.LogicalIf{Device: name}]; m != 0 {
				mtu = m
			}
		}
		mac := run.MACOf(name)
		if name == config.IRBDevice {
			mac = "" // the irb parent is a container; its units carry the BVI MACs
		}
		if ifc.Bond != nil {
			mac = run.BondMACStr(name) // a bond owns its MAC (no physical port)
		}
		e := api.Interface{Name: name, Driver: ifc.Driver, Queues: run.QueueCount(name, ifc.Queues),
			MAC: mac, Table: tableOr(ifc.Table), Inactive: ifc.Inactive, MTU: mtu,
			Bridge: ifc.Bridge}
		// A dpdk port's device, as the PMD reports it, read once for the row.
		var dpdk runner.DpdkPortInfo
		dpdkOK := false
		if ifc.Driver == "dpdk" {
			dpdk, dpdkOK = run.DpdkPort(name)
		}
		// TX is a PHYSICAL-port counter, so it belongs only to interfaces that
		// have a port. A virtual one (tailscale, tunnel, loopback) has none,
		// and attributing port 0's traffic to it makes an idle interface read
		// as busy; its own egress is the per-logical-interface count below.
		if port, ok := run.PortIndex(name); ok {
			e.TxPackets = txPerIf[port]
			e.TxBytes = txBytesPerIf[port]
			e.RxKernelDrops = kdrops[port]
			e.RxOversize = oversize[port]
			e.RxRingMismatch = mismatch[port]
			e.FailedQueues, e.QueueError = failedQueues[port].Count, failedQueues[port].Why
			// NIC-ring drops (rx_out_of_buffer etc.) live only in the driver's
			// private ethtool stats. Only a real Ethernet port has them, and its
			// config name is the netdev name.
			switch ifc.Driver {
			case "afxdp", "afpacket":
				e.RxNicDrops = nicstats.Drops(name)
			case "dpdk":
				// A vfio port has no netdev to read ethtool stats from; the
				// PMD counts the same ring drops itself.
				if dpdkOK {
					e.RxNicDrops = dpdk.Missed + dpdk.NoBuffer
				}
			}
			if n := txdrops[port]; n > 0 {
				e.TxDrops = n
				e.TxLastError = txErrorText(txerrs[port])
			}
			e.TxOversize = txOversize[port]
			// Populated whenever the port has AF_XDP sockets, zeros included:
			// "show interfaces eno2" must be able to prove there is no loss,
			// and a block that disappears when everything is fine reads as a
			// missing feature. Loss reporting gates on the counters, not on
			// whether this is present.
			if st, ok := xsk[port]; ok {
				e.Xsk = &api.XskStats{RxDropped: st.RxDropped, RxInvalid: st.RxInvalid,
					RxRingFull: st.RxRingFull, FillEmpty: st.FillEmpty,
					TxInvalid: st.TxInvalid, TxRingEmpty: st.TxRingEmpty,
					Received: st.Received, Polls: st.Polls,
					Kicks: st.Kicks, KicksSuppressed: st.KicksSuppressed,
					Tuning: napi[port]}
			}
		} else if id, ok := run.IfID(config.LogicalIf{Device: name}); ok {
			e.TxPackets = txLog[id]
			e.TxBytes = txBytesLog[id]
		}
		if ifc.Bond != nil {
			// a bond has no physical port; each frame is hashed to a member port at
			// tx, so the bond's TX is the sum over its members (routed or bridged).
			var txp, txb uint64
			for _, mn := range ifc.Bond.Members {
				p := run.PortOf(mn)
				txp += txPerIf[p]
				txb += txBytesPerIf[p]
			}
			e.TxPackets, e.TxBytes = txp, txb
		}
		// RX is tracked per logical interface; the physical row shows the sum of
		// the untagged interface and every VLAN subinterface riding on it.
		if id, ok := run.IfID(config.LogicalIf{Device: name}); ok {
			e.RxPackets += rxPerIf[id]
			e.RxBytes += rxBytesPerIf[id]
		}
		for vid := range ifc.VLANs {
			if id, ok := run.IfID(config.LogicalIf{Device: name, VLAN: vid}); ok {
				e.RxPackets += rxPerIf[id]
				e.RxBytes += rxBytesPerIf[id]
			}
		}
		e.PeerMemoryFaults = run.PeerMemoryFaults(name)
		if ifc.Driver == "memif" && ifc.Memif != nil {
			e.MemifSocket = ifc.Memif.Socket
			if c, ok := run.MemifConnected(name); ok {
				e.MemifConnected = c
			}
		}
		if dpdkOK {
			// The link is filled in with the row's (withDpdkLink).
			e.DpdkDevice, e.DpdkDriver, e.DpdkCoexists = dpdk.Device, dpdk.Driver, dpdk.Coexists
			dpdkPorts[name] = dpdk
		}
		if ifc.Driver == "vhostuser" && ifc.Vhost != nil {
			e.VhostSocket = ifc.Vhost.Socket
			if c, ok := run.VhostConnected(name); ok {
				e.VhostConnected = c
			}
			if m, ok := run.VhostGuestMTU(name); ok {
				e.VhostGuestMTU = m
			}
			if g, ok := run.VhostGSOStats(name); ok && (g.RxObjects|g.PassObjects|g.Segmented|g.DropIncompatible) != 0 {
				e.GSO = &api.GSOStats{
					RxObjects: g.RxObjects, RxSegments: g.RxSegments, Segmented: g.Segmented,
					PassObjects: g.PassObjects, PassBytes: g.PassBytes, DropIncompatible: g.DropIncompatible,
					ChainAllocFail: g.ChainAllocFail, ChainDepthHWM: g.ChainDepthHWM,
				}
			}
		}
		for _, addr := range ifc.Addrs {
			e.Addresses = append(e.Addresses, addr.String())
		}
		if ll, ok := linkLocals[config.LogicalIf{Device: name}]; ok {
			e.Addresses = append(e.Addresses, ll.String()+"/64") // last: the configured ones keep their order
		}
		for _, vid := range sortedVIDs(ifc.VLANs) {
			e.VLANs = append(e.VLANs, int(vid))
		}
		out = append(out, e)
		// One row per 802.1Q subinterface (Junos-style logical units): its own
		// addresses, table binding, and per-unit RX and (routed-egress) TX. The
		// parent row's TX still shows the physical-port total (which also catches
		// locally-originated and L2/bridged egress that isn't attributed to a unit).
		for _, vid := range sortedVIDs(ifc.VLANs) {
			sname := fmt.Sprintf("%s.%d", name, vid)
			sub := ifc.VLANs[vid]
			smtu := sub.MTU
			if smtu == 0 {
				smtu = mtu
			}
			stable := sub.Table
			if stable == "" {
				stable = ifc.Table
			}
			smac := run.MACOf(name)
			if name == config.IRBDevice {
				// an irb unit is a BVI: its MAC is the bridge domain's gateway MAC
				if m, ok := run.BVIMAC(a.Config, sname); ok {
					smac = net.HardwareAddr(m[:]).String()
				}
			}
			se := api.Interface{Name: sname, Parent: name, Driver: ifc.Driver, MAC: smac,
				Table: tableOr(stable), Inactive: sub.Inactive || ifc.Inactive, MTU: smtu,
				Bridge: sub.Bridge}
			if id, ok := run.IfID(config.LogicalIf{Device: name, VLAN: vid}); ok {
				se.RxPackets = rxPerIf[id]
				se.RxBytes = rxBytesPerIf[id]
				se.TxPackets = txLog[id]
				se.TxBytes = txBytesLog[id]
			}
			for _, addr := range sub.Addrs {
				se.Addresses = append(se.Addresses, addr.String())
			}
			if ll, ok := linkLocals[config.LogicalIf{Device: name, VLAN: vid}]; ok {
				se.Addresses = append(se.Addresses, ll.String()+"/64")
			}
			out = append(out, se)
		}
	}
	withDpdkLink(out, withPorts(out, run.PortStateOf), dpdkPorts)
	withIRB(out, s.engine.IRBOper())
	withLinkFollow(out, a.Effective)
	return out
}

// withPorts fills the link (Link, LinkSince, LinkReason) and the operational
// state (Eligible, OperReason) of each row from state (Runner.PortStateOf): a
// VLAN unit (Parent set) has its port's. Each port is read once, both of them
// in one read, so a port and its units agree within one answer even while the
// link changes, and so do a row's link and its eligibility: a link shown up
// is never shown out of routing for no carrier. This is where the runner's
// link state becomes the API's. A row of an interface the monitor does not
// follow is left without either. The irb and its units are not ports: an
// irb unit is not its parent's (withIRB). It returns what it read, by port.
func withPorts(rows []api.Interface, state func(name string) runner.PortState) map[string]runner.PortState {
	read := map[string]runner.PortState{}
	for k := range rows {
		name := rows[k].Parent
		if name == "" {
			name = rows[k].Name
		}
		if name == config.IRBDevice {
			continue
		}
		s, seen := read[name]
		if !seen {
			s = state(name)
			read[name] = s
		}
		if s.LinkOK {
			rows[k].Link = apiLinkState[s.Link.State]
			rows[k].LinkReason = apiLinkReason[s.Link.Reason]
			if !s.Link.Since.IsZero() {
				rows[k].LinkSince = s.Link.Since.UTC().Format(time.RFC3339)
			}
		}
		if s.OperOK {
			eligible := s.Oper.Eligible
			rows[k].Eligible = &eligible
			if s.Oper.Reason != runner.OperReasonNone {
				rows[k].OperReason = s.Oper.Reason.String()
			}
			// The time left of a decision still pending: an up hold, or a
			// hold or grace that keeps an eligible port routed. A port out
			// of routing for a loss already believed has none, though a
			// restart grace may still be running under it.
			pending := s.Oper.Eligible || s.Oper.Reason == runner.OperReasonHoldUp
			if left := time.Until(s.Oper.HoldUntil); pending && !s.Oper.HoldUntil.IsZero() && left > 0 {
				rows[k].HoldRemainingMs = max(left.Milliseconds(), 1)
			}
			rows[k].DampLevel = int(s.Oper.DampLevel)
			if s.Oper.Flaps > 0 {
				rows[k].Flaps = s.Oper.Flaps
				if !s.Oper.Since.IsZero() {
					rows[k].LastFlap = s.Oper.Since.UTC().Format(time.RFC3339)
				}
			}
		}
	}
	return read
}

// withDpdkLink fills the live link of each dpdk port's row (DpdkLinkUp,
// DpdkSpeedMbps, DpdkLinkUnknown) from the read withPorts took of it, the one
// its Link is from: read on its own, a link that changed between the two
// reads was shown up in one field and down in the other. devices are the
// ports as the PMD reported them for this answer (Runner.DpdkPort), by name.
func withDpdkLink(rows []api.Interface, read map[string]runner.PortState, devices map[string]runner.DpdkPortInfo) {
	for k := range rows {
		d, ok := devices[rows[k].Name] // a port's own row: a VLAN unit's name is not a port's
		if !ok {
			continue
		}
		s := read[rows[k].Name]
		known := s.LinkOK && s.Link.State != runner.LinkStateUnknown
		rows[k].DpdkLinkUp, rows[k].DpdkSpeedMbps, rows[k].DpdkLinkUnknown =
			dpdkLinkNow(s.Link.State == runner.LinkStateUp, known, s.SpeedMbps, d)
	}
}

// withIRB fills the eligibility of each irb unit's row from its own bridge
// domain, as the engine last derived it (Engine.IRBOper): each unit by its
// own name, irb.0 included, never by the irb's. An irb unit has no link.
func withIRB(rows []api.Interface, units map[config.LogicalIf]engine.IRBOper) {
	for k := range rows {
		if rows[k].Parent != config.IRBDevice {
			continue
		}
		unit, ok := config.IRBUnit(rows[k].Name)
		if !ok {
			continue
		}
		o, ok := units[config.LogicalIf{Device: config.IRBDevice, VLAN: unit}]
		if !ok {
			continue
		}
		eligible := o.Eligible
		rows[k].Eligible = &eligible
		rows[k].OperReason = o.Reason
	}
}

// withLinkFollow marks the rows of the interfaces with `link-follow disable`
// in eff (a VLAN unit has its port's): routing uses them whatever the link
// reads, so they are eligible, and say why. The link itself, the hold and
// the flaps stay as the runner reads them.
func withLinkFollow(rows []api.Interface, eff *config.Config) {
	if eff == nil {
		return
	}
	for k := range rows {
		name := rows[k].Parent
		if name == "" {
			name = rows[k].Name
		}
		if ifc := eff.Interfaces[name]; ifc == nil || !ifc.LinkFollowDisable {
			continue
		}
		rows[k].LinkFollowDisabled = true
		if rows[k].Eligible != nil {
			yes := true
			rows[k].Eligible = &yes
			rows[k].OperReason = "link-follow-disabled"
		}
	}
}

var (
	apiLinkState = map[runner.LinkState]api.LinkState{
		runner.LinkStateUnknown: api.LinkUnknown, runner.LinkStateUp: api.LinkUp, runner.LinkStateDown: api.LinkDown,
	}
	apiLinkReason = map[runner.LinkReason]api.LinkReason{
		runner.LinkReasonGone: api.LinkReasonNetdevGone, runner.LinkReasonNotOpen: api.LinkReasonPortsNotOpen,
		runner.LinkReasonUnreadable: api.LinkReasonNetdevUnreadable,
	}
)

// stateInterfaces serves GET /v1/state/interfaces[/{name}].
func (s *Server) stateInterfaces(w http.ResponseWriter, r *http.Request) {
	all := s.gatherInterfaces()
	want := r.PathValue("name")
	if want == "" {
		respond(w, 200, all)
		return
	}
	for _, e := range all {
		if e.Name == want {
			respond(w, 200, e)
			return
		}
	}
	fail(w, 404, api.KindNotFound, "no interface "+want, nil)
}

func (s *Server) stateRoutes(w http.ResponseWriter, r *http.Request) {
	table := r.URL.Query().Get("table")
	if table == "" {
		table = "main"
	}
	run := s.engine.Runner()
	if _, ok := run.FibID(table); !ok {
		fail(w, 404, api.KindNotFound, "no table "+table, nil)
		return
	}
	ifName := run.IfNames()
	var out []api.Route
	for _, ri := range run.Routes(table) {
		// A connected or local route has no next hop to resolve: its hosts are
		// resolved one by one as traffic asks for them, and each then shows up
		// as a neighbor. Its adjacency never carries a rewrite, so reading the
		// rewrite alone printed RESOLVED false beside every connected subnet,
		// which reads as a broken interface.
		resolved := ri.Resolved || ri.Origin == "connected" || ri.Origin == "local"
		e := api.Route{Table: table, Origin: ri.Origin, Iface: ifName[ri.IfID], Resolved: resolved}
		if ri.NextTable { // route leak: show "next-table <target>", no egress interface
			e.Prefix = netip.PrefixFrom(addr4(ri.Prefix4), int(ri.Plen)).String()
			e.NextHop = "next-table " + run.FibName(ri.NextTableID)
			e.Iface, e.Resolved = "", true
			out = append(out, e)
			continue
		}
		if ri.Discard { // discard route: show "discard", no egress interface
			if ri.V6 {
				e.Prefix = netip.PrefixFrom(netip.AddrFrom16(ri.Prefix6), int(ri.Plen)).String()
			} else {
				e.Prefix = netip.PrefixFrom(addr4(ri.Prefix4), int(ri.Plen)).String()
			}
			e.NextHop = "discard"
			e.Iface, e.Resolved = "", true
			out = append(out, e)
			continue
		}
		if ri.V6 {
			e.Prefix = netip.PrefixFrom(netip.AddrFrom16(ri.Prefix6), int(ri.Plen)).String()
			if ri.NextHop6 != (dataplane.IP6{}) {
				e.NextHop = netip.AddrFrom16(ri.NextHop6).Unmap().String()
			}
		} else {
			e.Prefix = netip.PrefixFrom(addr4(ri.Prefix4), int(ri.Plen)).String()
			if ri.NextHop4 != 0 {
				e.NextHop = addr4(ri.NextHop4).String()
			}
		}
		for _, p := range ri.Paths { // ECMP members with weights
			nh := addr4(p.NextHop4).String()
			if ri.V6 {
				nh = netip.AddrFrom16(p.NextHop6).Unmap().String()
			}
			e.NextHops = append(e.NextHops, api.RouteNextHop{NextHop: nh, Weight: p.Weight})
		}
		out = append(out, e)
	}
	// ORIGIN says WHO installed the route. The dataplane only knows the
	// adjacency kind, under which every protocol-learned route reads
	// "static"; the RIB knows the source that won selection. Entries the RIB
	// never saw (datapath-installed glean host routes) keep the derived value.
	if src := s.engine.RIB().ActiveSources(table); len(src) > 0 {
		for i := range out {
			if o, ok := src[out[i].Prefix]; ok {
				out[i].Origin = o
			}
		}
	}
	respond(w, 200, out)
}

func (s *Server) stateNeighbors(w http.ResponseWriter, r *http.Request) {
	run := s.engine.Runner()
	var out []api.Neighbor
	for _, n := range run.Neighbors() {
		e := api.Neighbor{MAC: config.MAC(n.MAC).String(), State: neighborState(n.State),
			Workers: n.Workers, Resolved: n.Resolved}
		if n.V6 {
			e.IP = netip.AddrFrom16(n.IP6).Unmap().String()
		} else {
			e.IP = addr4(n.IP4).String()
		}
		e.Iface = run.IfNames()[n.IfID]
		// ORIGIN says WHO put the entry there; STATE says what kind it is.
		// Everything non-static used to read "learned", so a kernel import
		// rendered as `lcp / learned` -- two columns contradicting each other
		// on the row an operator reads while debugging resolution.
		switch e.State {
		case "static":
			e.Origin = "config"
		case "lcp":
			e.Origin = "kernel"
		case "incomplete":
			// Nobody learned it: a ROUTE's next hop needs a MAC and does not
			// have one yet. That is the row an operator sees while a next hop
			// is unresolved -- including just after a static was removed or a
			// kernel import withdrawn, where the entry survives precisely
			// because a route still points at it. Calling that "learned" named
			// the one origin it cannot have.
			e.Origin = "route"
		default:
			e.Origin = "learned"
		}
		out = append(out, e)
	}
	respond(w, 200, out)
}

func (s *Server) stateWorkers(w http.ResponseWriter, r *http.Request) {
	var out []api.Worker
	for _, ws := range s.engine.Runner().Stats() {
		var drops uint64
		for _, n := range ws.Drops {
			drops += n
		}
		idle := "sleeps"
		if ws.Polls {
			idle = "polls"
		}
		out = append(out, api.Worker{ID: ws.ID, Core: ws.Core, Queues: ws.Queues, Idle: idle,
			RxPackets: ws.RxPackets, TxPackets: ws.TxPackets, Drops: drops})
	}
	respond(w, 200, out)
}

// traceArm arms packet tracing (POST /v1/trace, body {count:n}). The next n
// packets on each worker record their node-by-node path, fetched via GET /v1/trace.
func (s *Server) traceArm(w http.ResponseWriter, r *http.Request) {
	var req api.TraceRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	if req.Count <= 0 {
		req.Count = traceDefaultCount
	}
	// ArmTrace fans the count out to EVERY worker, and each appends to its own
	// unbounded slice that lives until the next arm. Unbounded, this is one API
	// call away from an out-of-memory kill: count x workers retained traces.
	if req.Count > traceMaxCount {
		fail(w, 400, api.KindValidation,
			fmt.Sprintf("count %d exceeds the maximum of %d (it is armed on every worker, "+
				"so the retained total is count x workers)", req.Count, traceMaxCount), nil)
		return
	}
	s.engine.Runner().ArmTrace(req.Count)
	respond(w, 200, map[string]any{"status": "armed", "count": req.Count})
}

// Bounds on the debug capture surfaces. Both are armed on every worker and
// retain what they collect, so "how much" has to be the daemon's decision, not
// the caller's.
const (
	traceDefaultCount = 16
	traceMaxCount     = 4096 // per worker
	captureMaxCount   = 1 << 20
	captureMaxWaitSec = 600
)

// traceGet returns the captured packet paths (GET /v1/trace).
func (s *Server) traceGet(w http.ResponseWriter, r *http.Request) {
	out := []api.PacketTrace{}
	for _, p := range s.engine.Runner().Traces() {
		out = append(out, api.PacketTrace{Path: p})
	}
	respond(w, 200, out)
}

// capture streams a live pcap of frames on one physical interface
// (GET /v1/capture?iface=&count=&dir=&proto=&host=&port=&maxwait=). It writes a
// classic-pcap global header then packet records as they are captured, stopping
// at count, maxwait seconds, or client disconnect. Full BPF filtering is left to
// the consumer (pipe into tcpdump -r -).
func (s *Server) capture(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	iface := q.Get("iface")
	if iface == "" {
		fail(w, 400, api.KindValidation, "iface is required", nil)
		return
	}
	run := s.engine.Runner()
	// LINKTYPE for the pcap: Ethernet frames for a physical port/bond/BVI, raw IP
	// for a GRE tunnel's inner packets (which carry no Ethernet header).
	const linkEthernet, linkRawIP = uint32(1), uint32(101)
	var targets dataplane.CaptureTargets
	linkType := linkEthernet

	// A BVI is an irb unit (e.g. "irb.100"), not a key in Interfaces: capture the
	// L2 frames it routes in and out of its bridge domain.
	if dev, unit, isUnit := splitIfUnit(iface); isUnit && dev == config.IRBDevice {
		id, ok := run.IfID(config.LogicalIf{Device: config.IRBDevice, VLAN: unit})
		if !ok {
			fail(w, 404, api.KindNotFound, "no BVI "+iface, nil)
			return
		}
		targets.IfIDs = []uint16{id}
	} else {
		ifc := s.engine.ActiveConfig().Config.Interfaces[iface]
		if ifc == nil {
			fail(w, 404, api.KindNotFound, "no interface "+iface, nil)
			return
		}
		switch {
		case ifc.Driver != "": // physical interface: its one port
			targets.Ports = []uint16{run.PortOf(iface)}
		case ifc.Bond != nil: // a bond: capture every member port (whichever a flow hashed to)
			for _, m := range ifc.Bond.Members {
				targets.Ports = append(targets.Ports, run.PortOf(m))
			}
		case ifc.Tunnel != nil: // a GRE tunnel: capture its decapsulated/pre-encap inner IP packets
			id, ok := run.GRETunnelIfID(iface)
			if !ok {
				fail(w, 404, api.KindNotFound, "GRE tunnel "+iface+" is not active", nil)
				return
			}
			targets.IfIDs = []uint16{id}
			linkType = linkRawIP
		default: // loopback / VXLAN bridge overlay: no capturable port or ifID
			fail(w, 400, api.KindValidation, "capture is supported on physical interfaces, bonds, GRE tunnels, and BVIs, not "+iface, nil)
			return
		}
	}
	count, _ := strconv.Atoi(q.Get("count"))
	if count <= 0 {
		fail(w, 400, api.KindValidation, "count must be a positive integer", nil)
		return
	}
	if count > captureMaxCount {
		fail(w, 400, api.KindValidation,
			fmt.Sprintf("count %d exceeds the maximum of %d", count, captureMaxCount), nil)
		return
	}
	maxWait := 10
	if mw, err := strconv.Atoi(q.Get("maxwait")); err == nil && mw > 0 {
		maxWait = mw
	}
	// There is one capture slot for the whole daemon (captureMu), so an
	// unbounded maxwait lets a single request hold it for as long as it likes
	// and lock every other operator out of capturing.
	if maxWait > captureMaxWaitSec {
		fail(w, 400, api.KindValidation,
			fmt.Sprintf("maxwait %ds exceeds the maximum of %ds (a capture holds the "+
				"daemon's single capture slot for its whole duration)", maxWait, captureMaxWaitSec), nil)
		return
	}
	filter, err := buildCaptureFilter(q)
	if err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	if !s.captureMu.TryLock() {
		fail(w, 409, api.KindConflict, "a capture is already in progress", nil)
		return
	}
	defer s.captureMu.Unlock()

	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	if err := trafficgen.WritePcapHeader(w, 65535, linkType); err != nil {
		return
	}
	if fl != nil {
		fl.Flush()
	}

	run.ArmCapture(targets, filter, count)
	defer run.DisarmCapture()

	deadline := time.Now().Add(time.Duration(maxWait) * time.Second)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	written := 0
	for written < count && time.Now().Before(deadline) {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdown:
			return
		case <-ticker.C:
		}
		for _, p := range run.DrainCapture() {
			if written >= count {
				break
			}
			if err := trafficgen.WritePcapRecord(w, p.TsSec, p.TsUsec, p.Data); err != nil {
				return
			}
			written++
		}
		if fl != nil {
			fl.Flush()
		}
	}
}

// splitIfUnit splits an interface unit name like "irb.100" into its device
// ("irb") and unit number (100). ok is false when there is no ".<number>" suffix.
func splitIfUnit(name string) (dev string, unit uint16, ok bool) {
	dev, u, found := strings.Cut(name, ".")
	if !found {
		return "", 0, false
	}
	n, err := strconv.ParseUint(u, 10, 16)
	if err != nil {
		return "", 0, false
	}
	return dev, uint16(n), true
}

// buildCaptureFilter parses the capture query params into a dataplane filter.
func buildCaptureFilter(q url.Values) (dataplane.CaptureFilter, error) {
	var f dataplane.CaptureFilter
	switch q.Get("dir") {
	case "", "both":
	case "in":
		f.Dir = dataplane.CapIn
	case "out":
		f.Dir = dataplane.CapOut
	default:
		return f, fmt.Errorf("dir must be in, out, or both")
	}
	switch strings.ToLower(q.Get("proto")) {
	case "":
	case "icmp":
		f.Proto = 1
	case "tcp":
		f.Proto = 6
	case "udp":
		f.Proto = 17
	case "icmp6", "icmpv6":
		f.Proto = 58
	case "arp":
		f.Arp = true
	default:
		return f, fmt.Errorf("proto must be icmp, tcp, udp, icmp6, or arp")
	}
	if h := q.Get("host"); h != "" {
		addr, err := netip.ParseAddr(h)
		if err != nil {
			return f, fmt.Errorf("bad host %q", h)
		}
		f.HasHost = true
		if addr.Is4() {
			a := addr.As4()
			f.HostV4 = uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		} else {
			f.HostIsV6 = true
			f.HostV6 = dataplane.IP6(addr.As16())
		}
	}
	if p := q.Get("port"); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n <= 0 || n > 65535 {
			return f, fmt.Errorf("bad port %q", p)
		}
		f.Port = uint16(n)
	}
	return f, nil
}

// stateTables lists the routing tables (VRFs), their FIB size, and the routed
// interfaces bound to each (GET /v1/state/tables).
func (s *Server) stateTables(w http.ResponseWriter, r *http.Request) {
	a := s.engine.ActiveConfig()
	run := s.engine.Runner()
	ifByTable := map[string][]string{}
	bind := func(t, name string) { ifByTable[tableOr(t)] = append(ifByTable[tableOr(t)], name) }
	for _, name := range sortedNames(a.Config.Interfaces) {
		ifc := a.Config.Interfaces[name]
		if ifc.Bridge == "" && name != config.IRBDevice && (len(ifc.Addrs) > 0 || ifc.Table != "") {
			bind(ifc.Table, name)
		}
		for _, vid := range sortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			if sub.Bridge != "" {
				continue
			}
			t := sub.Table
			if t == "" {
				t = ifc.Table
			}
			label := fmt.Sprintf("%s.%d", name, vid)
			if name == config.IRBDevice {
				label = fmt.Sprintf("%s.%d", config.IRBDevice, vid)
			}
			bind(t, label)
		}
	}
	out := []api.Table{}
	for _, t := range run.TableNames() {
		out = append(out, api.Table{Name: t, Routes: len(run.Routes(t)), Interfaces: ifByTable[t]})
	}
	respond(w, 200, out)
}

// stateBridgeDomains lists L2 bridge domains: members (from config), the
// BVI/l3-interface + MAC, VXLAN VNI/VTEPs, and the learned MAC table.
func (s *Server) stateBridgeDomains(w http.ResponseWriter, r *http.Request) {
	a := s.engine.ActiveConfig()
	run := s.engine.Runner()
	membersOf := map[string][]string{}
	for _, iname := range sortedNames(a.Config.Interfaces) {
		ifc := a.Config.Interfaces[iname]
		if ifc.Bridge != "" {
			membersOf[ifc.Bridge] = append(membersOf[ifc.Bridge], iname)
		}
		for _, vid := range sortedVIDs(ifc.VLANs) {
			if sub := ifc.VLANs[vid]; sub.Bridge != "" {
				membersOf[sub.Bridge] = append(membersOf[sub.Bridge], fmt.Sprintf("%s.%d", iname, vid))
			}
		}
	}
	// Which stations came from a received Type-2, indexed by bridge-domain id
	// so the L2FIB walk below can name their source.
	evpnMACs := map[dataplane.BdID]map[[6]byte]netip.Addr{}
	// And which interface ids are VXLAN tunnels, so a station behind one can be
	// named by the VTEP it sits behind rather than by a bare interface number.
	tunIfaces := map[dataplane.BdID]map[uint16]netip.Addr{}
	for name, bd := range a.Config.Bridges {
		if bd.VXLAN == nil {
			continue
		}
		if t := run.VXLANTunnelIfaces(name); len(t) > 0 {
			tunIfaces[run.BdIDs[name]] = t
		}
		if !bd.VXLAN.EVPN {
			continue
		}
		if m := run.EVPNMACs(name); len(m) > 0 {
			evpnMACs[run.BdIDs[name]] = m
		}
	}
	twins := s.engine.EVPNTwins()
	macsByBd := map[dataplane.BdID][]api.MACEntry{}
	for _, e := range run.L2Fib() {
		iface := e.IfName
		if iface == "" {
			if vtep, ok := tunIfaces[e.BD][e.IfID]; ok {
				iface = "vxlan:" + vtep.String()
			} else {
				iface = fmt.Sprintf("if%d", e.IfID)
			}
		}
		ent := api.MACEntry{
			MAC: net.HardwareAddr(e.MAC[:]).String(), Iface: iface,
			Static: e.Static, AgeEp: e.Age, Workers: e.Workers}
		if vtep, ok := evpnMACs[e.BD][e.MAC]; ok {
			ent.EVPNVTEP = vtep.String()
		}
		macsByBd[e.BD] = append(macsByBd[e.BD], ent)
	}
	names := make([]string, 0, len(a.Config.Bridges))
	for n := range a.Config.Bridges {
		names = append(names, n)
	}
	sort.Strings(names)
	out := []api.BridgeDomain{}
	for _, name := range names {
		bd := a.Config.Bridges[name]
		e := api.BridgeDomain{Name: name, Members: membersOf[name]}
		if bd.L3Interface != "" {
			e.BVI = bd.L3Interface
			if m, ok := run.BVIMAC(a.Config, bd.L3Interface); ok {
				e.BVIMAC = net.HardwareAddr(m[:]).String()
			}
		}
		if bd.VXLAN != nil {
			e.VNI = bd.VXLAN.VNI
			e.VXLANLocal = bd.VXLAN.Local.String()
			for _, rr := range bd.VXLAN.Remotes {
				e.VXLANRemotes = append(e.VXLANRemotes, rr.String())
			}
			e.EVPN = bd.VXLAN.EVPN
			if bd.VXLAN.EVPN {
				tw := twins[name]
				e.EVPNTwin, e.EVPNTwinUp = tw.Devices, tw.Up
				e.EVPNTwinProblem, e.EVPNRefused = tw.Problem, tw.Refused
			}
			// The learned members come from the runner, not the config: for an
			// EVPN domain the configured list is empty and the real membership
			// is whatever BGP last said.
			if _, learned := run.VXLANMembers(name); len(learned) > 0 {
				for _, rr := range learned {
					e.VXLANLearned = append(e.VXLANLearned, rr.String())
				}
			}
		}
		e.MACs = macsByBd[run.BdIDs[name]]
		out = append(out, e)
	}
	respond(w, 200, out)
}

// stateTunnels lists GRE tunnels from config (no per-tunnel counters exist).
func (s *Server) stateTunnels(w http.ResponseWriter, r *http.Request) {
	a := s.engine.ActiveConfig()
	out := []api.TunnelInfo{}
	for _, name := range sortedNames(a.Config.Interfaces) {
		ifc := a.Config.Interfaces[name]
		if ifc.Tunnel == nil {
			continue
		}
		t := ifc.Tunnel
		out = append(out, api.TunnelInfo{Name: name, Source: t.Source.String(),
			Destination: t.Destination.String(), Key: t.Key, Sequence: t.Sequence})
	}
	respond(w, 200, out)
}

// stateBonds lists link bundles from config joined with each member's egress
// (TX) counters from the dataplane, so an operator can see the load spread.
func (s *Server) stateBonds(w http.ResponseWriter, r *http.Request) {
	a := s.engine.ActiveConfig()
	run := s.engine.Runner()
	txPkts := map[uint16]uint64{}
	txBytes := map[uint16]uint64{}
	rxPkts := map[uint16]uint64{}
	rxBytes := map[uint16]uint64{}
	for _, ws := range run.Stats() {
		for port, n := range ws.TxPerIf {
			txPkts[uint16(port)] += n
		}
		for port, n := range ws.TxBytesPerIf {
			txBytes[uint16(port)] += n
		}
		for port, n := range ws.RxPerPort {
			rxPkts[uint16(port)] += n
		}
		for port, n := range ws.RxBytesPerPort {
			rxBytes[uint16(port)] += n
		}
	}
	out := []api.BondInfo{}
	for _, name := range sortedNames(a.Config.Interfaces) {
		ifc := a.Config.Interfaces[name]
		if ifc.Bond == nil {
			continue
		}
		bi := api.BondInfo{Name: name, Mac: run.BondMACStr(name), MinLinks: ifc.Bond.MinLinks}
		var lacpOf map[string]*api.BondMemberLACP
		brief, _ := run.BondBriefOf(name)
		bi.State = brief.State
		if st, ok := run.BondLACPState(name); ok {
			bi.Lacp, lacpOf = bondLACPInfo(st, brief.BelowMin)
		}
		active := run.BondActiveMembers(name)
		for _, m := range ifc.Bond.Members {
			port := run.PortOf(m)
			bi.Members = append(bi.Members, api.BondMemberInfo{
				Name: m, Port: port, Up: active[port], Link: brief.Link[m],
				RxPkts: rxPkts[port], RxBytes: rxBytes[port],
				TxPkts: txPkts[port], TxBytes: txBytes[port],
				Lacp: lacpOf[m]})
		}
		out = append(out, bi)
	}
	respond(w, 200, out)
}

// bondLACPInfo renders a bond's LACP state: the bundle's own identity, and
// each member's state by interface name.
func bondLACPInfo(st runner.BondLACP, below bool) (*api.BondLACPInfo, map[string]*api.BondMemberLACP) {
	mac := func(m [6]byte) string { return net.HardwareAddr(m[:]).String() }
	bi := &api.BondLACPInfo{
		Mode: config.LACPActive, Rate: config.LACPFast,
		SystemPriority: st.Config.SystemPriority, System: mac(st.Config.System),
		Key: st.Config.Key, RxDropped: st.Dropped,
	}
	if st.Config.Passive {
		bi.Mode = config.LACPPassive
	}
	if !st.Config.Fast {
		bi.Rate = config.LACPSlow
	}
	members := map[string]*api.BondMemberLACP{}
	for _, m := range st.Members {
		ml := &api.BondMemberLACP{
			State: m.Mux.String(), Selected: m.Selected.String(), Receive: m.Rx.String(),
			Detail: runner.LACPMemberState(m.PortStatus, below),
			Port:   m.Actor.Port, Flags: m.Actor.State.String(),
			RxPDUs: m.RxPDUs, TxPDUs: m.TxPDUs, RxBad: m.RxBad, RxLoop: m.RxLoop, Expiries: m.Expiries,
		}
		// Defaulted: nothing has been heard (or not within the timeout), and
		// the partner fields hold the protocol's placeholder, not a partner.
		if m.Actor.State&lacp.Defaulted == 0 {
			ml.Partner = &api.BondLACPPartner{
				SystemPriority: m.Partner.SystemPriority, System: mac(m.Partner.System),
				Key: m.Partner.Key, PortPriority: m.Partner.PortPriority, Port: m.Partner.Port,
				Flags: m.Partner.State.String(),
			}
		}
		members[m.Name] = ml
	}
	return bi, members
}

// statePolicers lists every policer (named-block and inline-in-a-term), joining
// its configured rate(s) with the runtime conform/exceed counters. Named-block
// policers appear whether or not any term references them; this is where a
// policer not attached to any ACL becomes visible.
func (s *Server) statePolicers(w http.ResponseWriter, r *http.Request) {
	a := s.engine.ActiveConfig()
	run := s.engine.Runner()
	type ce struct{ conform, exceed uint64 }
	counts := map[string]ce{}
	for _, p := range run.ACLPolicers() {
		counts[p.Name] = ce{p.Conform, p.Exceed}
	}
	out := []api.PolicerInfo{}
	// named-block policers; bucket name is "name" or "name#i" for multiple caps
	pnames := make([]string, 0, len(a.Config.Policers))
	for n := range a.Config.Policers {
		pnames = append(pnames, n)
	}
	sort.Strings(pnames)
	for _, pname := range pnames {
		p := a.Config.Policers[pname]
		for i, lim := range p.Limits {
			bucket := pname
			if len(p.Limits) > 1 {
				bucket = fmt.Sprintf("%s#%d", pname, i)
			}
			c := counts[bucket]
			out = append(out, api.PolicerInfo{Name: bucket, Kind: "named",
				Rate: lim.Rate, PPS: lim.PPS, Burst: p.Burst, Conform: c.conform, Exceed: c.exceed})
		}
	}
	// inline term policers; bucket name is "<filter>/<term>"
	anames := make([]string, 0, len(a.Config.ACL))
	for n := range a.Config.ACL {
		anames = append(anames, n)
	}
	sort.Strings(anames)
	for _, aname := range anames {
		for _, t := range a.Config.ACL[aname].Terms {
			if t.Action == "rate-limit" && t.Policer == "" && t.Rate > 0 {
				bucket := aname + "/" + t.Name
				c := counts[bucket]
				out = append(out, api.PolicerInfo{Name: bucket, Kind: "inline",
					Rate: t.Rate, PPS: t.RatePPS, Conform: c.conform, Exceed: c.exceed})
			}
		}
	}
	respond(w, 200, out)
}

func (s *Server) stateGraph(w http.ResponseWriter, r *http.Request) {
	var out []api.GraphNode
	for _, n := range s.engine.Runner().Graph() {
		g := api.GraphNode{Name: n.Name, Calls: n.Calls, Vectors: n.Vectors, Off: n.Off}
		if n.Calls > 0 {
			g.VecCall = float64(n.Vectors) / float64(n.Calls)
		}
		out = append(out, g)
	}
	respond(w, 200, out)
}

func (s *Server) stateCounters(w http.ResponseWriter, r *http.Request) {
	agg := api.Counters{Drops: map[string]uint64{}}
	var gso api.GSOSegmentation
	var br api.BridgeCounters
	var tg api.TunnelGRO
	var icmp api.IcmpGenerated
	var res api.ResolverCounters
	for _, ws := range s.engine.Runner().Stats() {
		agg.RxPackets += ws.RxPackets
		agg.RxBytes += ws.RxBytes
		agg.TxPackets += ws.TxPackets
		agg.TxBytes += ws.TxBytes
		agg.Panics += ws.Panics
		agg.FragNoL4 += ws.FragNoL4
		agg.TCPMSSClamped += ws.TCPMSSClamped
		for k, n := range ws.Drops {
			agg.Drops[k] += n
		}
		icmp.TimeExceeded += ws.TimeExceeded
		icmp.PacketTooBig += ws.PacketTooBig
		res.ArpRequestsSent += ws.Arp.RequestsSent
		res.ArpRepliesSent += ws.Arp.RepliesSent
		res.ArpRepliesLearned += ws.Arp.RepliesLearned
		res.ArpRequestsLearned += ws.Arp.RequestsLearned
		res.ArpGratuitous += ws.Arp.Gratuitous
		res.ArpNotForUs += ws.Arp.NotForUs
		res.ArpMalformed += ws.Arp.Malformed
		res.ArpLearnRefused += ws.Arp.LearnRefused
		res.ArpPinOverruled += ws.Arp.PinOverruled
		res.ArpAddrConflict += ws.Arp.AddrConflict
		res.NdSolicitsSent += ws.Nd.SolSent
		res.NdAdvertsSent += ws.Nd.AdvSent
		res.NdAdvertsLearned += ws.Nd.AdvLearned
		res.NdSolicitsLearned += ws.Nd.SolLearned
		res.NdNotForUs += ws.Nd.NotForUs
		res.NdMalformed += ws.Nd.Malformed
		res.NdAdvertsNoEntry += ws.Nd.AdvNoEntry
		res.NdLearnRefused += ws.Nd.LearnRefused
		res.NdPinOverruled += ws.Nd.PinOverruled
		res.NdAddrConflict += ws.Nd.AddrConflict
		gso.FramesSegmented += ws.GSO.FramesSegmented
		gso.SegmentsOut += ws.GSO.SegmentsOut
		gso.DropNoBuffer += ws.GSO.DropNoBuffer
		gso.DropBadFrame += ws.GSO.DropBadFrame
		br.KnownUnicast += ws.L2.KnownUnicast
		br.Flooded += ws.L2.Flooded
		br.FloodCopies += ws.L2.FloodCopies
		br.Hairpin += ws.L2.Hairpin
		br.NoMembers += ws.L2.NoMembers
		br.LearnFull += ws.L2.LearnFull
		br.OwnFull += ws.L2.OwnFull
		br.CloneFail += ws.L2.CloneFail
		br.Aged += ws.L2.Aged
		br.BviPunt += ws.L2.BviPunt
		br.BviInject += ws.L2.BviInject
		tg.MergedSegs += ws.TunnelGRO.MergedSegs
		tg.Trains += ws.TunnelGRO.Trains
		tg.SplitDgrams += ws.TunnelGRO.SplitDgrams
		tg.SplitTrains += ws.TunnelGRO.SplitTrains
		tg.SplitBadDesc += ws.TunnelGRO.SplitBadDesc
	}
	if gso != (api.GSOSegmentation{}) {
		agg.Segmentation = &gso
	}
	if br != (api.BridgeCounters{}) {
		agg.Bridge = &br
	}
	if tg != (api.TunnelGRO{}) {
		agg.TunnelGRO = &tg
	}
	if icmp != (api.IcmpGenerated{}) {
		agg.Icmp = &icmp
	}
	if res != (api.ResolverCounters{}) {
		agg.Resolver = &res
	}
	if hs := s.engine.HostStackCounters(); hs != (api.HostStackCounters{}) {
		agg.HostStack = &hs
	}
	respond(w, 200, agg)
}

// --- helpers ---------------------------------------------------------------

// readTextBody reads a whole text body -- a config document or a batch of set
// lines -- refusing one that is too large instead of cutting it off.
//
// A LimitReader TRUNCATES, and truncated configuration is the worst shape this
// mistake can take. The braces grammar usually catches it, because a cut
// document has unbalanced braces, but the set-line form is line-oriented: a
// prefix of valid lines is indistinguishable from what the caller meant to
// send. A 1 MiB batch of route statements was accepted with 200 and its tail
// discarded, silently, which for a routing daemon means some routes installed
// and the rest quietly forgotten.
func readTextBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	return readBodyUpTo(w, r, maxConfigBody)
}

func readBodyUpTo(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
}

// maxRequestBody bounds every JSON request body: the small typed requests
// (a route, a backend set, a commit's options).
const maxRequestBody = 1 << 20

// maxConfigBody bounds a configuration document or a batch of set lines. It
// was the 1 MiB above, which is about 18,000 ACL terms: the daemon booted
// from a 59 MB file that `config load` then could not send back to it. The
// bound is there so a runaway client cannot make the daemon buffer without
// end, not to say how large a configuration may be.
const maxConfigBody = 256 << 20

// errTrailingJSON reports a body that says more than one thing.
var errTrailingJSON = errors.New("body must carry exactly one JSON document")

// decodeJSON reads exactly one JSON document from the request body.
//
// MaxBytesReader rather than a LimitReader: truncating an oversized body at
// the limit turns "too big" into "unexpected EOF", so the caller is told their
// JSON is malformed when the real problem is its size. With this, oversize is
// a distinguishable error and failDecode answers it 413.
//
// The second Decode is what refuses trailing content. A decoder stops at the
// end of the first document and says nothing about the rest, so a body
// carrying two objects applied the first and silently discarded the second --
// leaving the caller no way to know which of the two took effect.
//
// A body that is absent entirely returns io.EOF. Handlers whose body is
// OPTIONAL check for that and keep their zero-value request; see configCommit.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra json.RawMessage
	err := dec.Decode(&extra)
	switch {
	case err == io.EOF:
		return nil
	case err == nil:
		return errTrailingJSON
	default:
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err // a size problem stays a size problem
		}
		return errTrailingJSON
	}
}

// failDecode answers a body that could not be read, separating "too large"
// from "malformed" so a client can tell whether to shrink it or fix it.
func failDecode(w http.ResponseWriter, err error) {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		fail(w, http.StatusRequestEntityTooLarge, api.KindValidation,
			fmt.Sprintf("request body is larger than the %d-byte limit", tooBig.Limit), nil)
		return
	}
	fail(w, 400, api.KindValidation, err.Error(), nil)
}

// commitResult renders what the engine reported. Every field comes from the
// same locked moment: re-reading ActiveConfig() here is what let a response
// carry one commit's changes next to another commit's generation.
func commitResult(res engine.Result) api.CommitResult {
	out := api.CommitResult{
		Generation: res.Generation,
		Changes:    toAPIChanges(res.Changes),
		Plan:       config.RenderPlan(res.Changes),
		Warnings:   res.Warnings,
		// A call with nothing to commit has nothing to save, unless it tried
		// to save an earlier commit and could not.
		Persisted: res.Persisted || (!res.Committed && res.PersistErr == nil),
		Resaved:   res.Resaved,
	}
	if res.PersistErr != nil {
		out.PersistError = res.PersistErr.Error()
	}
	return out
}

func toAPIChanges(cs []config.Change) []api.Change {
	out := make([]api.Change, len(cs))
	for i, c := range cs {
		out[i] = api.Change{Kind: string(c.Kind), Verb: string(c.Verb), Path: c.Path,
			Old: c.Old, New: c.New, PortRestart: c.PortRestart,
			RestartWhy: c.RestartWhy, RestartCost: c.RestartCost}
	}
	return out
}

func addr4(ip uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)})
}

func neighborState(s uint8) string {
	switch s {
	case dataplane.NeighborStatic:
		return "static"
	case dataplane.NeighborReachable:
		return "reachable"
	case dataplane.NeighborLCP:
		return "lcp"
	default:
		return "incomplete"
	}
}

func tableOr(t string) string {
	if t == "" {
		return "main"
	}
	return t
}

func sortedNames(m map[string]*config.Interface) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// stateNATLogging reports the attribution log: buffer, block allocator, and
// collectors.
func (s *Server) stateNATLogging(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.gatherNATLogging())
}

// gatherNATLogging is shared by the state endpoint and /metrics, so the two can
// never disagree about whether the log is healthy.
func (s *Server) gatherNATLogging() api.NATLogging {
	st := s.engine.Runner().NATLogging()
	out := api.NATLogging{
		Enabled:           st.Enabled,
		Capacity:          st.Buffer.Capacity,
		Pending:           st.Buffer.Pending,
		Emitted:           st.Buffer.Emitted,
		Dropped:           st.Buffer.Dropped,
		DroppedRecords:    st.Buffer.DroppedRecords,
		DroppedRefusals:   st.Buffer.DroppedRefusals,
		BlocksEnabled:     st.Blocks.Enabled,
		BlockSize:         st.Blocks.Size,
		MaxBlocks:         st.Blocks.MaxBlocks,
		BlockIdleSecs:     st.Blocks.IdleSecs,
		BlocksLive:        st.Blocks.Live,
		BlocksFreed:       st.Blocks.Freed,
		InterimInterval:   st.InterimInterval,
		ObservationDomain: st.ObservationDomain,
		RateLimited:       st.RateLimited,
	}
	if ss, ok := s.engine.Runner().NATStoreStats(); ok {
		for _, p := range ss.Ports {
			out.GridUsed += p.BlocksUsed
			out.GridCap += p.BlocksCap
		}
	}
	out.GridFull = s.engine.Runner().NATRefusals().BlockGridFull
	for _, c := range st.Collectors {
		out.Collectors = append(out.Collectors, api.NATLogCollector{
			Address: c.Address, Port: c.Port, Format: c.Format, Events: c.Events,
			Sent: c.Sent, Failed: c.Failed, LastErr: c.LastErr, Transport: c.Transport,
		})
	}
	return out
}

// natLoggingTest injects a synthetic attribution record so an operator can see
// whether records actually arrive, without waiting for a subscriber to fill a
// port block and then having to guess which half of the pipeline is at fault.
func (s *Server) natLoggingTest(w http.ResponseWriter, r *http.Request) {
	ok := s.engine.Runner().InjectNATLogEvent()
	res := api.NATLogTestResult{Injected: ok}
	if !ok {
		res.Note = "NAT attribution logging is not configured: add nat { logging { collector <address>; } }"
	} else {
		res.Note = "a synthetic block-alloc record was queued; it reaches collectors within a second"
	}
	respond(w, 200, res)
}

// txErrorText explains a port's transmit loss to an operator. The counter and
// the errno come from different places -- a backend counts every discarded
// packet, but only some of them had a failing syscall behind them -- so all
// three cases have to say something. An mlx5 port whose ring simply filled up
// reported drops with no errno behind them, and the CLI printed
// "(last error: )" with nothing after it: a blank cause reads as a broken
// counter rather than as congestion.
func txErrorText(errno int32) string {
	switch {
	case errno == -2:
		// Every drop was a frame the backend could not carry whole
		// (TxOversize): the port's frame or the guest's receive buffer is
		// smaller than what was forwarded to it.
		return "frame larger than the port can send whole"
	case errno < 0:
		// AF_XDP and the packetio adapter keep no errno; a negative sentinel
		// means the transmit call itself failed rather than the ring being
		// full, which is the difference between a dead socket and ordinary
		// congestion.
		return "transmit failed (socket closed or queue failed)"
	case errno > 0:
		return syscall.Errno(errno).Error()
	default:
		return "transmit ring full (no error reported)"
	}
}

// dpdkLinkNow is a dpdk port's link for the API, live: the link monitor's raw
// reading of it (up, known, and the PMD's speed: Runner.LinkReading), and the
// device d as the PMD reports it now. The carrier is the reading's, whatever
// its source (the PMD, the netdev under the device); its speed is the
// reading's where it has one, else the PMD's while the link is up (a device
// over a kernel netdev). A reading that is not known (a port with no link to
// read, a read that failed, a port restart) is unknown, never down: up is
// false and so is the speed.
func dpdkLinkNow(up, known bool, speedMbps uint32, d runner.DpdkPortInfo) (linkUp bool, speed uint32, unknown bool) {
	if !known {
		return false, 0, true
	}
	if !up {
		return false, 0, false
	}
	if speedMbps == 0 && d.LinkUp {
		speedMbps = d.SpeedMbps
	}
	return true, speedMbps, false
}
