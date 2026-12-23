package server

// The flow table's REST surface (docs/DESIGN-DPI.md §7).
//
// Listing follows the NAT sessions convention (server.go:533): a server-side
// filter, a default limit, and both `matched` and `returned` so a truncated
// page still reports an exact total. A box tracking a million flows must never
// be able to answer an unqualified GET with a million records.

import (
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/geoip"
	"github.com/atoonk/teraplane/internal/runner"
)

// flowsDefaultLimit bounds an unqualified listing.
const flowsDefaultLimit = 100

func flowFilterFromQuery(q map[string][]string) (dataplane.FlowFilter, error) {
	f := dataplane.FlowFilter{Limit: flowsDefaultLimit}
	get := func(k string) string {
		if v := q[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	for _, kv := range []struct {
		key string
		dst *netip.Addr
	}{{"src", &f.Src}, {"dst", &f.Dst}} {
		if s := get(kv.key); s != "" {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return f, err
			}
			*kv.dst = a
		}
	}
	if s := get("port"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 65535 {
			return f, fmt.Errorf("port must be 0-65535")
		}
		f.Port = uint16(n)
	}
	switch get("family") {
	case "", "any":
	case "inet", "ipv4", "v4", "4":
		f.Family = 4
	case "inet6", "ipv6", "v6", "6":
		f.Family = 6
	default:
		return f, fmt.Errorf("family must be inet or inet6")
	}
	switch get("proto") {
	case "":
	case "tcp":
		f.Proto = 6
	case "udp":
		f.Proto = 17
	case "icmp":
		f.Proto = 1
	case "icmpv6", "icmp6":
		f.Proto = 58
	default:
		return f, fmt.Errorf("proto must be tcp, udp, icmp or icmpv6")
	}
	if s := get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return f, fmt.Errorf("limit must be >= 0")
		}
		f.Limit = n // 0 = everything, for scripts that really want it
	}
	return f, nil
}

func (s *Server) stateFlows(w http.ResponseWriter, r *http.Request) {
	h := s.engine.Runner().Flows()
	if h == nil {
		respond(w, http.StatusOK, api.FlowState{Enabled: false})
		return
	}
	filter, err := flowFilterFromQuery(r.URL.Query())
	if err != nil {
		fail(w, http.StatusBadRequest, api.KindValidation, err.Error(), nil)
		return
	}
	st := h.Stats()
	out := api.FlowState{
		Enabled:      true,
		Active:       st.Active,
		Capacity:     st.Capacity,
		TCP:          int(st.TCP),
		UDP:          int(st.UDP),
		ICMP:         int(st.ICMP),
		Other:        int(st.Other),
		Created:      st.Created,
		Expired:      st.Expired,
		Cleared:      st.Cleared,
		TableFull:    st.Full,
		IndexFull:    st.Collide,
		IndexUsed:    st.IndexUsed,
		IndexEntries: st.IndexEntries,
		V4Active:     st.V4Active,
		V6Active:     st.V6Active,
		Export:       flowExportState(s.engine.Runner()),
		Limit:        filter.Limit,
	}
	flows, matched := h.Snapshot(filter, time.Now().Unix())
	out.Matched, out.Returned = matched, len(flows)
	reg := s.engine.Runner().DPI().Registry()
	memberNames := s.engine.Runner().ForwardingMemberNames()
	for _, f := range flows {
		fl := api.Flow{
			Proto:     protoName(f.Proto),
			Source:    netip.AddrPortFrom(f.Src, f.SrcPort).String(),
			Dest:      netip.AddrPortFrom(f.Dst, f.DstPort).String(),
			State:     f.State,
			Admission: f.Admission,
			Packets:   f.Packets,
			Bytes:     f.Bytes,
			AgeSec:    f.AgeSec,
			IdleSec:   f.IdleSec,
			SeenReply: f.SeenReply,
			AppState:  f.AppState,
			Path:      f.Path,
		}
		if f.Path == "member" {
			fl.Path = memberNames[f.PathMemb] // the id means nothing to an operator
			if fl.Path == "" {
				fl.Path = "member"
			}
		}
		if reg != nil {
			if f.App != dataplane.AppUnknown {
				fl.Application = reg.Name(f.App)
			}
			if f.Master != dataplane.AppUnknown {
				fl.Protocol = reg.Name(f.Master)
			}
		}
		out.Flows = append(out.Flows, fl)
	}
	s.annotateFlows(&out)
	respond(w, http.StatusOK, out)
}

func (s *Server) flowsClear(w http.ResponseWriter, r *http.Request) {
	h := s.engine.Runner().Flows()
	if h == nil {
		fail(w, http.StatusPreconditionFailed, api.KindPrecondition,
			"flow tracking is not enabled (system flows { enable; })", nil)
		return
	}
	filter, err := flowFilterFromQuery(r.URL.Query())
	if err != nil {
		fail(w, http.StatusBadRequest, api.KindValidation, err.Error(), nil)
		return
	}
	filter.Limit = 0
	n := h.Clear(filter, time.Now().Unix())
	respond(w, http.StatusOK, api.FlowClearResult{Cleared: n})
}

// flowExportState renders the exporter's health.
func flowExportState(run *runner.Runner) api.FlowExport {
	es := run.FlowExportStats()
	if !es.Enabled {
		return api.FlowExport{}
	}
	out := api.FlowExport{
		Enabled: true, ActiveTimeout: es.ActiveTimeout,
		Records: es.Emitted, Interim: es.Interim, Exported: es.Records,
		Dropped: es.Dropped, Buffered: es.Buffered,
	}
	for _, c := range es.Collectors {
		out.Collectors = append(out.Collectors, api.FlowExportCollector{
			Address: c.Address, Format: c.Format,
			Messages: c.Sent, SendFails: c.Failed, Templates: c.Templates, LastError: c.LastErr,
			Transport: c.Transport,
		})
		out.Messages += c.Sent
		out.SendFails += c.Failed
		if c.LastErr != "" {
			out.LastError = c.LastErr
		}
	}
	return out
}

// flowExportTest injects a synthetic flow record so an operator can see
// whether records reach a collector without waiting for a flow to end.
func (s *Server) flowExportTest(w http.ResponseWriter, r *http.Request) {
	ok := s.engine.Runner().InjectFlowExportEvent()
	res := api.FlowExportTestResult{Injected: ok}
	if !ok {
		res.Note = "flow export is not configured: add system { flows { export { collector <address>; } } }"
	} else {
		res.Note = "a synthetic TCP record 192.0.2.1:12345 -> 198.51.100.1:443 was queued; it reaches the collectors within a second"
	}
	respond(w, 200, res)
}

// stateDPI reports classification health.
func (s *Server) stateDPI(w http.ResponseWriter, r *http.Request) {
	set := s.engine.Runner().DPI()
	reg := set.Registry()
	if reg == nil {
		respond(w, http.StatusOK, api.DPIState{})
		return
	}
	engine, version := set.Engine()
	cfg := set.Config()
	st := set.Stats()
	respond(w, http.StatusOK, api.DPIState{
		Enabled: true, Engine: engine, Version: version,
		Applications: reg.Nameable(),
		InFlight:     st.InFlight, Capacity: st.Capacity,
		Classified: st.Classified, UnknownFinal: st.UnknownFinal,
		GaveUp: st.GaveUp, Orphaned: st.Orphaned, AtCapacity: st.AtCapacity,
		PacketsFed: st.Fed, BytesFed: st.FedBytes,
		ProvisionalPackets: st.ProvisionalPkts, ProvisionalBytes: st.ProvisionalBytes,
		AppDeniedFlows: st.AppDenyFlows, LeakedPackets: st.LeakPkts, LeakedBytes: st.LeakBytes,
		PacketBudget: cfg.PacketBudget, ClassifyTimeout: cfg.TimeoutSec,
	})
}

// stateApplications reports what is flowing, by application.
func (s *Server) stateApplications(w http.ResponseWriter, r *http.Request) {
	run := s.engine.Runner()
	reg := run.DPI().Registry()
	h := run.Flows()
	if reg == nil || h == nil {
		respond(w, http.StatusOK, api.AppState{})
		return
	}
	byApp, classifying, unknown := h.Applications()
	out := api.AppState{
		Enabled:     true,
		Classifying: api.App{Flows: classifying.Flows, Packets: classifying.Packets, Bytes: classifying.Bytes},
		Unknown:     api.App{Flows: unknown.Flows, Packets: unknown.Packets, Bytes: unknown.Bytes},
	}
	for _, c := range byApp {
		out.Apps = append(out.Apps, api.App{
			Name: reg.Name(c.App), Flows: c.Flows, Packets: c.Packets, Bytes: c.Bytes,
		})
	}
	// Busiest first: an operator asking "what is on my network" wants the
	// answer ordered by traffic, not by name.
	sort.Slice(out.Apps, func(i, j int) bool {
		if out.Apps[i].Bytes != out.Apps[j].Bytes {
			return out.Apps[i].Bytes > out.Apps[j].Bytes
		}
		return out.Apps[i].Name < out.Apps[j].Name
	})
	// ?known=1 returns the vocabulary an `application` term may use, rather
	// than what happens to be flowing. Without it there is no way to check a
	// name short of a commit that fails, and the names come from the
	// classifier build, not from a list anyone can keep in their head.
	if q := r.URL.Query(); q.Get("known") != "" {
		match := strings.ToLower(q.Get("match"))
		for i, n := range reg.Names() {
			// Index 0 is the registry's label for "no application". It is not
			// a name a term may use (the commit refuses it), so it has no
			// business in a list of names a term may use.
			if n == "" || dataplane.AppID(i) == dataplane.AppUnknown {
				continue
			}
			if match == "" || strings.Contains(strings.ToLower(n), match) {
				out.Known = append(out.Known, n)
			}
		}
		sort.Strings(out.Known)
	}
	respond(w, http.StatusOK, out)
}

// stateGeoIP reports the geo-IP feature's health for `show geoip`.
func (s *Server) stateGeoIP(w http.ResponseWriter, r *http.Request) {
	run := s.engine.Runner()
	geo := run.Geo()

	// A single-address lookup: `show geoip <ip>` sends ?ip=.
	if ipStr := r.URL.Query().Get("ip"); ipStr != "" {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			fail(w, http.StatusBadRequest, api.KindValidation, "not an IP address: "+ipStr, nil)
			return
		}
		out := api.GeoIPLookup{Address: ip.String()}
		if t := geo.Table(); t != nil {
			var cc geoip.CountryCode
			var asn uint32
			if ip.Is4() {
				b := ip.As4()
				a := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
				cc, asn = t.CountryOf4(a), t.ASNOf4(a)
			} else {
				var a dataplane.IP6
				copy(a[:], ip.AsSlice())
				cc, asn = t.CountryOf6(&a), t.ASNOf6(&a)
			}
			if cc != geoip.CountryUnknown || asn != 0 {
				out.Found = true
				if cc != geoip.CountryUnknown {
					out.Country = cc.String()
				}
				out.ASN = asn
			}
		}
		respond(w, http.StatusOK, out)
		return
	}

	if geo == nil {
		respond(w, http.StatusOK, api.GeoIPState{})
		return
	}
	st := api.GeoIPState{Enabled: true}
	if t := geo.Table(); t != nil {
		st.Countries, st.ASNs = t.Countries, t.ASNs
		st.NetsCountry4, st.NetsCountry6 = t.NetsCountry4, t.NetsCountry6
		st.NetsASN4, st.NetsASN6 = t.NetsASN4, t.NetsASN6
	}
	for _, m := range geo.Meta() {
		st.Sources = append(st.Sources, api.GeoIPSource{
			Path: m.Path, Type: m.Type, Kind: m.Kind.String(),
			BuildUnix: m.Build.Unix(), Attribution: m.Attribution,
		})
	}
	if at := geo.LoadedAt(); !at.IsZero() {
		st.LoadedUnix = at.Unix()
		st.AgeSeconds = int64(time.Since(at).Seconds())
	}
	gs := run.GeoStats()
	st.Lookups, st.NoDB = gs.Lookups, gs.NoDB
	respond(w, http.StatusOK, st)
}

// geoipDownload fetches a database and swaps it into the running table. The
// daemon does the fetch, not teractl, so the file lands where the daemon can
// read it and the reload happens in the same step: the whole point of the
// command is that the operator does not have to find the URL, place the file,
// and reload by hand.
func (s *Server) geoipDownload(w http.ResponseWriter, r *http.Request) {
	var req api.GeoIPDownloadRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	dr := geoip.DownloadRequest{
		Provider: geoip.Provider(strings.ToLower(req.Provider)),
		ASN:      req.ASN,
		Token:    req.Token,
		Dest:     req.Dest,
	}
	if dr.Provider == "" {
		dr.Provider = geoip.ProviderDBIP
	}

	// -dry-run: report the URL without fetching.
	if req.DryRun {
		url, err := geoip.URLFor(dr)
		if err != nil {
			fail(w, http.StatusBadRequest, api.KindValidation, err.Error(), nil)
			return
		}
		respond(w, http.StatusOK, api.GeoIPDownloadResult{
			// Redacted: the operator knows their own token, and a dry-run URL
			// pasted into a ticket or a CI log should not carry it.
			Provider: string(dr.Provider), URL: geoip.RedactURL(url), DryRun: true,
			Note: "dry run: nothing was downloaded",
		})
		return
	}

	// The destination: the caller's -dest, else the configured database path
	// for this database kind, else a default under the state directory.
	if dr.Dest == "" {
		dest, err := s.geoDefaultDest(dr)
		if err != nil {
			fail(w, http.StatusBadRequest, api.KindValidation, err.Error(), nil)
			return
		}
		dr.Dest = dest
	}
	// A caller-chosen destination is renamed over, as root, with a 0644 file.
	// Constrain it to somewhere this daemon already owns before that happens.
	if err := s.checkGeoDest(dr.Dest); err != nil {
		fail(w, http.StatusBadRequest, api.KindValidation, err.Error(), nil)
		return
	}

	url, n, err := geoip.DownloadWithFallback(dr)
	if err != nil {
		fail(w, http.StatusBadGateway, api.KindInternal, err.Error(), nil)
		return
	}
	res := api.GeoIPDownloadResult{
		Provider: string(dr.Provider), URL: geoip.RedactURL(url), Path: dr.Dest, Bytes: n,
	}
	// Reload the running table if this path is the one the config names.
	// Through the engine, not Runner().SetGeo directly: the reload must take
	// the transaction lock so it cannot race a concurrent commit's own swap.
	if s.geoPathIsConfigured(dr.Dest) {
		if err := s.engine.ReloadGeo(); err == nil {
			res.Reloaded = true
		} else {
			res.Note = "downloaded, but reload failed: " + err.Error()
		}
	} else {
		res.Note = "downloaded to " + dr.Dest + "; add it to system geoip { } and commit to use it"
	}
	respond(w, http.StatusOK, res)
}

// geoDefaultDest picks where a downloaded file lands when the operator gave no
// path: the configured database path for this kind if one is set, else a
// sensible spot under the state directory.
func (s *Server) geoDefaultDest(dr geoip.DownloadRequest) (string, error) {
	g := s.engine.ActiveConfig().Effective.System.GeoIP
	if g != nil {
		if dr.ASN && g.ASNDatabase != "" {
			return g.ASNDatabase, nil
		}
		if !dr.ASN && g.CountryDatabase != "" {
			return g.CountryDatabase, nil
		}
	}
	dir := s.engine.StateDir()
	if dir == "" {
		return "", fmt.Errorf("no destination: this daemon has no state directory, " +
			"so configure system geoip { } first or pass -dest")
	}
	return filepath.Join(dir, "geoip", geoip.DefaultFileName(dr)), nil
}

// checkGeoDest bounds where a downloaded database may land.
//
// The destination arrived in the request body and the download ends in an
// os.Rename over it, so without this an API caller could atomically replace
// any file the daemon can write -- as root, world-readable. The URL is not
// caller-controlled and the content must parse as MMDB, so this is not
// arbitrary content, but "MMDB bytes over /etc/ld.so.preload" is damage
// enough.
//
// Allowed: a path the active config already names (the operator committed it),
// or one under <state-dir>/geoip. The parent directory is resolved through
// symlinks so a link planted there cannot redirect the write outside.
func (s *Server) checkGeoDest(dest string) error {
	if !filepath.IsAbs(dest) {
		return fmt.Errorf("geoip destination %s must be an absolute path", dest)
	}
	clean := filepath.Clean(dest)
	if s.geoPathIsConfigured(clean) {
		return nil
	}
	dir := s.engine.StateDir()
	if dir == "" {
		return fmt.Errorf("geoip destination %s is not a configured database path, "+
			"and this daemon has no state directory to fall back on", dest)
	}
	root := filepath.Join(dir, "geoip")
	// Resolve the parent, not the file: the file itself usually does not exist
	// yet. EvalSymlinks on a missing parent is fine -- it simply fails closed.
	parent, err := filepath.EvalSymlinks(filepath.Dir(clean))
	if err != nil {
		// No resolvable parent: allow it only if the lexical path is already
		// inside the root, so a first download into <state-dir>/geoip works.
		parent = filepath.Dir(clean)
	}
	rootResolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		rootResolved = root
	}
	rel, err := filepath.Rel(rootResolved, parent)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("geoip destination %s is outside %s and is not a path "+
			"named by system geoip { }; download it there and commit the path instead",
			dest, root)
	}
	return nil
}

// geoPathIsConfigured reports whether a path is one the active config names, so
// a download to it should trigger a live reload.
func (s *Server) geoPathIsConfigured(path string) bool {
	g := s.engine.ActiveConfig().Effective.System.GeoIP
	return g != nil && (g.CountryDatabase == path || g.ASNDatabase == path)
}

// stateTraffic aggregates live flows by a geo dimension: `show traffic`. This
// is the query-time join — the flow table already carries addresses and
// applications, the geo table resolves country/ASN, and this walks the two
// together only when an operator asks, with no per-flow geo storage on the hot
// path.
//
// Query params: dim=country|asn (default country), dir=src|dst (default dst,
// matching the "traffic to a country" framing), app=<name> to filter to one
// application ("unknown" for flows the classifier could not name).
func (s *Server) stateTraffic(w http.ResponseWriter, r *http.Request) {
	run := s.engine.Runner()
	h := run.Flows()
	geo := run.Geo()
	q := r.URL.Query()

	dimName := q.Get("dim")
	if dimName == "" {
		dimName = "country"
	}
	dirName := q.Get("dir")
	if dirName == "" {
		dirName = "dst"
	}
	if dimName != "country" && dimName != "asn" {
		fail(w, http.StatusBadRequest, api.KindValidation, "dim must be country or asn", nil)
		return
	}
	if dirName != "src" && dirName != "dst" {
		fail(w, http.StatusBadRequest, api.KindValidation, "dir must be src or dst", nil)
		return
	}

	out := api.TrafficState{Dimension: dimName, Direction: dirName, Buckets: []api.TrafficBucket{}}
	if h == nil || geo == nil || geo.Table() == nil {
		respond(w, http.StatusOK, out) // Enabled stays false: no flows or no geo database
		return
	}
	out.Enabled = true

	// Resolve the application filter, if any. "unknown" names the flows the
	// classifier could not name (AppUnknown), which reg.Lookup does not carry.
	var appID dataplane.AppID
	filterApp := false
	if name := q.Get("app"); name != "" {
		out.App = name
		filterApp = true
		if strings.EqualFold(name, "unknown") {
			appID = dataplane.AppUnknown
		} else if reg := run.DPI().Registry(); reg != nil {
			id, ok := reg.Lookup(name)
			if !ok {
				fail(w, http.StatusBadRequest, api.KindValidation,
					"unknown application "+name+" (teractl show applications -known)", nil)
				return
			}
			appID = id
		} else {
			fail(w, http.StatusBadRequest, api.KindValidation,
				"application filtering needs a classifier build (system dpi { enable; })", nil)
			return
		}
	}

	dim := trafficDim(dimName, dirName)
	buckets := h.TrafficBy(geo.Table(), dim, appID, filterApp)
	// Sort by bytes descending — the operator wants the heaviest first.
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].Bytes > buckets[j].Bytes })
	for _, b := range buckets {
		tb := api.TrafficBucket{Flows: b.Flows, Packets: b.Packets, Bytes: b.Bytes}
		if dimName == "asn" {
			tb.ASN = b.ASN
		} else {
			tb.Country = b.Country.String()
		}
		out.Buckets = append(out.Buckets, tb)
	}
	respond(w, http.StatusOK, out)
}

func trafficDim(dimName, dirName string) dataplane.TrafficDim {
	switch {
	case dimName == "asn" && dirName == "src":
		return dataplane.TrafficSrcASN
	case dimName == "asn":
		return dataplane.TrafficDstASN
	case dirName == "src":
		return dataplane.TrafficSrcCountry
	default:
		return dataplane.TrafficDstCountry
	}
}
