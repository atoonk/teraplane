// Package client is the typed Go client for the teraplane management API — a
// thin wrapper over REST/JSON on the daemon's unix socket, sharing wire
// types with the server via package api. It is the module's public Go
// surface (teractl is built on it), and deliberately has no access to
// daemon internals: anything this client does, curl can do.
//
//	c, err := client.New("/run/teraplane/api.sock")
//	st, err := c.Status(ctx)
//	err = c.AddRoute(ctx, "main", "10.9.0.0/16", "10.2.0.7")
//	res, err := c.Commit(ctx, api.CommitRequest{Comment: "add drain route"})
package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/atoonk/teraplane/api"
)

// DefaultSocket is where the daemon listens unless configured otherwise: the
// path the shipped unit passes, the installation docs create and every
// published example uses.
const DefaultSocket = "/run/teraplane/api.sock"

// maxResponse caps how much of a response the client reads. A full-table view
// (a transit peer's adj-rib-in, `show routes` with a million routes) is
// around 100 MB of JSON; the old 8 MiB cap cut those off mid-document and the
// result was reported as a malformed response.
const maxResponse = 1 << 30

// Client talks to one teraplane instance.
type Client struct {
	http *http.Client
	sock string
}

// New returns a client for the daemon on the given unix socket
// ("" = DefaultSocket).
func New(sockPath string) *Client {
	if sockPath == "" {
		sockPath = DefaultSocket
	}
	return &Client{
		sock: sockPath,
		http: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		}},
	}
}

// APIError is a structured error from the daemon. Match on Kind:
//
//	var apiErr *client.APIError
//	if errors.As(err, &apiErr) && apiErr.Kind == api.KindNotFound { ... }
type APIError struct {
	Status int
	Kind   api.ErrorKind
	Msg    string
	Value  json.RawMessage
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s (%d %s)", e.Msg, e.Status, e.Kind)
}

// IsNotFound reports whether err is a 404 from the daemon.
func IsNotFound(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Kind == api.KindNotFound
}

// PreconditionFailed reports whether err is a 412 -- the router moved on from
// the generation the call was guarded with -- and returns the generation it is
// at now, so a caller can re-read and retry without parsing any English.
func PreconditionFailed(err error) (current uint64, ok bool) {
	var ae *APIError
	if !errors.As(err, &ae) || ae.Kind != api.KindPrecondition {
		return 0, false
	}
	var p api.Precondition
	if len(ae.Value) > 0 {
		_ = json.Unmarshal(ae.Value, &p)
	}
	return p.Current, true
}

// ReqOption tunes a single request.
type ReqOption func(http.Header)

// IfMatch guards a config-changing call: it applies only if the router's
// active generation is still this one, and returns 412 otherwise. Get the
// generation from Status, from a CommitResult, or from the ETag on a config
// read. Without it a call is last-writer-wins, which is the right default for
// a person at a terminal and the wrong one for automation.
func IfMatch(generation uint64) ReqOption {
	return func(h http.Header) {
		h.Set("If-Match", `"`+strconv.FormatUint(generation, 10)+`"`)
	}
}

// header folds request options into a header, preserving any the caller
// already supplied.
func header(base http.Header, opts []ReqOption) http.Header {
	if len(opts) == 0 {
		return base
	}
	h := http.Header{}
	for k, vs := range base {
		h[k] = append([]string(nil), vs...)
	}
	for _, o := range opts {
		o(h)
	}
	return h
}

// do performs a request and decodes the envelope. Body types: nil,
// []byte/string (sent raw), anything else (JSON-encoded).
func (c *Client) do(ctx context.Context, method, path string, body any, out any, hdr http.Header) error {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	case string:
		rd = strings.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://teraplane"+path, rd)
	if err != nil {
		return err
	}
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("teraplane at %s: %w", c.sock, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return err
	}
	if len(raw) > maxResponse {
		return fmt.Errorf("response to %s %s is larger than %d MiB; narrow the query", method, path, maxResponse>>20)
	}
	var env api.Response
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("bad response (%d): %.200s", resp.StatusCode, raw)
	}
	if env.Type == "error" || env.Error != nil {
		ae := &APIError{Status: env.Status, Kind: api.KindInternal, Msg: "unknown error"}
		if env.Error != nil {
			ae.Kind, ae.Msg, ae.Value = env.Error.Kind, env.Error.Message, env.Error.Value
		}
		return ae
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

// --- status & state ----------------------------------------------------------

func (c *Client) Status(ctx context.Context) (api.Status, error) {
	var out api.Status
	err := c.do(ctx, "GET", "/v1/status", nil, &out, nil)
	return out, err
}

func (c *Client) Interfaces(ctx context.Context) ([]api.Interface, error) {
	var out []api.Interface
	err := c.do(ctx, "GET", "/v1/state/interfaces", nil, &out, nil)
	return out, err
}

func (c *Client) Interface(ctx context.Context, name string) (api.Interface, error) {
	var out api.Interface
	err := c.do(ctx, "GET", "/v1/state/interfaces/"+url.PathEscape(name), nil, &out, nil)
	return out, err
}

func (c *Client) Routes(ctx context.Context, table string) ([]api.Route, error) {
	var out []api.Route
	q := ""
	if table != "" {
		q = "?table=" + url.QueryEscape(table)
	}
	err := c.do(ctx, "GET", "/v1/state/routes"+q, nil, &out, nil)
	return out, err
}

func (c *Client) Neighbors(ctx context.Context) ([]api.Neighbor, error) {
	var out []api.Neighbor
	err := c.do(ctx, "GET", "/v1/state/neighbors", nil, &out, nil)
	return out, err
}

func (c *Client) Workers(ctx context.Context) ([]api.Worker, error) {
	var out []api.Worker
	err := c.do(ctx, "GET", "/v1/state/workers", nil, &out, nil)
	return out, err
}

func (c *Client) Graph(ctx context.Context) ([]api.GraphNode, error) {
	var out []api.GraphNode
	err := c.do(ctx, "GET", "/v1/state/graph", nil, &out, nil)
	return out, err
}

func (c *Client) Counters(ctx context.Context) (api.Counters, error) {
	var out api.Counters
	err := c.do(ctx, "GET", "/v1/state/counters", nil, &out, nil)
	return out, err
}

// Tables lists the routing tables (VRFs).
func (c *Client) Tables(ctx context.Context) ([]api.Table, error) {
	var out []api.Table
	err := c.do(ctx, "GET", "/v1/state/tables", nil, &out, nil)
	return out, err
}

// BridgeDomains lists L2 bridge domains + their learned MAC tables.
func (c *Client) BridgeDomains(ctx context.Context) ([]api.BridgeDomain, error) {
	var out []api.BridgeDomain
	err := c.do(ctx, "GET", "/v1/state/bridge-domains", nil, &out, nil)
	return out, err
}

// Tunnels lists GRE tunnels.
func (c *Client) Tunnels(ctx context.Context) ([]api.TunnelInfo, error) {
	var out []api.TunnelInfo
	err := c.do(ctx, "GET", "/v1/state/tunnels", nil, &out, nil)
	return out, err
}

// Bonds lists link bundles with each member's egress counters.
func (c *Client) Bonds(ctx context.Context) ([]api.BondInfo, error) {
	var out []api.BondInfo
	err := c.do(ctx, "GET", "/v1/state/bonds", nil, &out, nil)
	return out, err
}

// VRRP returns the virtual routers and their state.
func (c *Client) VRRP(ctx context.Context) (api.VRRPState, error) {
	var out api.VRRPState
	err := c.do(ctx, "GET", "/v1/state/vrrp", nil, &out, nil)
	return out, err
}

// DHCP returns the DHCP clients and their leases.
func (c *Client) DHCP(ctx context.Context) (api.DHCPState, error) {
	var out api.DHCPState
	err := c.do(ctx, "GET", "/v1/state/dhcp", nil, &out, nil)
	return out, err
}

// BFD returns the BFD sessions.
func (c *Client) BFD(ctx context.Context) (api.BFDState, error) {
	var out api.BFDState
	err := c.do(ctx, "GET", "/v1/state/bfd", nil, &out, nil)
	return out, err
}

// Policers lists all policers with their conform/exceed counters.
func (c *Client) Policers(ctx context.Context) ([]api.PolicerInfo, error) {
	var out []api.PolicerInfo
	err := c.do(ctx, "GET", "/v1/state/policers", nil, &out, nil)
	return out, err
}

// ArmTrace arms packet tracing for the next n packets per worker.
func (c *Client) ArmTrace(ctx context.Context, n int) error {
	return c.do(ctx, "POST", "/v1/trace", api.TraceRequest{Count: n}, nil, nil)
}

// Traces fetches the captured packet paths.
func (c *Client) Traces(ctx context.Context) ([]api.PacketTrace, error) {
	var out []api.PacketTrace
	err := c.do(ctx, "GET", "/v1/trace", nil, &out, nil)
	return out, err
}

// Capture streams a live pcap of frames on an interface from the daemon into w,
// blocking until the daemon closes the stream (count reached, maxwait elapsed, or
// ctx cancelled). q carries iface/count/dir/proto/host/port/maxwait.
func (c *Client) Capture(ctx context.Context, q url.Values, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://teraplane/v1/capture?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("teraplane at %s: %w", c.sock, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		var env api.Response
		if json.Unmarshal(raw, &env) == nil && env.Error != nil {
			return fmt.Errorf("%s", env.Error.Message)
		}
		return fmt.Errorf("capture: %s", resp.Status)
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

func (c *Client) NAT(ctx context.Context) (api.NATState, error) {
	var out api.NATState
	err := c.do(ctx, "GET", "/v1/state/nat", nil, &out, nil)
	return out, err
}

// NATSessions lists stateful NAT sessions. query is the raw filter string
// (inside=, external=, port=, remote=, proto=, limit=); empty means the
// server's default page.
func (c *Client) NATSessions(ctx context.Context, query string) (api.NATSessionList, error) {
	var out api.NATSessionList
	path := "/v1/state/nat/sessions"
	if query != "" {
		path += "?" + query
	}
	err := c.do(ctx, "GET", path, nil, &out, nil)
	return out, err
}

// ClearNATSessions drops stateful NAT sessions — all of them, or just one
// inside host's when inside is non-empty. Returns how many were removed.
func (c *Client) ClearNATSessions(ctx context.Context, inside string) (int, error) {
	var out api.NATClearResult
	err := c.do(ctx, "POST", "/v1/nat/clear-sessions", api.NATClearRequest{Inside: inside}, &out, nil)
	return out.Cleared, err
}

// LB returns the load-balancer state: configured VIPs with per-backend counters.
func (c *Client) LB(ctx context.Context) (api.LBState, error) {
	var out api.LBState
	err := c.do(ctx, "GET", "/v1/state/lb", nil, &out, nil)
	return out, err
}

// SessionTables returns the two shared session tables: occupancy, limit and
// what each has admitted, expired, evicted and refused.
func (c *Client) SessionTables(ctx context.Context) (api.SessionTables, error) {
	var out api.SessionTables
	err := c.do(ctx, "GET", "/v1/state/session-tables", nil, &out, nil)
	return out, err
}

// Forwarding returns the Intent-Based Forwarding runtime view: groups, their
// members with administrative state and health, and policy term hits.
func (c *Client) Forwarding(ctx context.Context) (api.ForwardingState, error) {
	var out api.ForwardingState
	err := c.do(ctx, "GET", "/v1/state/forwarding", nil, &out, nil)
	return out, err
}

// SetForwardingAdmin sets one member's administrative state (enabled | drain |
// disabled). It is runtime state, not config: it survives commits but not a
// daemon restart.
func (c *Client) SetForwardingAdmin(ctx context.Context, group, member, admin, note string) error {
	return c.SetForwardingState(ctx, group, member, admin, "", note)
}

// SetForwardingState sets either or both of a member's runtime dimensions:
// admin (enabled | drain | disabled) and the operator's health assertion
// (degraded | healthy). An empty string leaves that dimension alone.
func (c *Client) SetForwardingState(ctx context.Context, group, member, admin, health, note string) error {
	path := "/v1/forwarding/groups/" + url.PathEscape(group) + "/members/" + url.PathEscape(member) + "/admin"
	if admin == "enabled" && health == "" {
		return c.do(ctx, "DELETE", path, nil, nil, nil)
	}
	return c.do(ctx, "PUT", path,
		api.ForwardingAdminRequest{Admin: admin, Health: health, Note: note}, nil, nil)
}

// ExplainForwarding dry-runs an interface's forwarding policy for one tuple.
func (c *Client) ExplainForwarding(ctx context.Context, iface, src, dst, proto string,
	sport, dport int, application string) (api.ForwardingExplain, error) {
	q := url.Values{}
	q.Set("interface", iface)
	q.Set("src", src)
	q.Set("dst", dst)
	if application != "" {
		q.Set("application", application)
	}
	if proto != "" {
		q.Set("proto", proto)
	}
	if sport > 0 {
		q.Set("sport", strconv.Itoa(sport))
	}
	if dport > 0 {
		q.Set("dport", strconv.Itoa(dport))
	}
	var out api.ForwardingExplain
	err := c.do(ctx, "POST", "/v1/forwarding/explain?"+q.Encode(), nil, &out, nil)
	return out, err
}

// BGP returns the embedded speaker's config and per-peer session state.
func (c *Client) BGP(ctx context.Context) (api.BGPState, error) {
	var out api.BGPState
	err := c.do(ctx, "GET", "/v1/state/bgp", nil, &out, nil)
	return out, err
}

// BMP returns the provenance receiver's state (GET /v1/state/bmp).
func (c *Client) BMP(ctx context.Context) (api.BMPState, error) {
	var out api.BMPState
	err := c.do(ctx, "GET", "/v1/state/bmp", nil, &out, nil)
	return out, err
}

// Web is GET /v1/state/web: the status page and metrics listeners.
func (c *Client) Web(ctx context.Context) (api.WebState, error) {
	var out api.WebState
	err := c.do(ctx, "GET", "/v1/state/web", nil, &out, nil)
	return out, err
}

// Rates returns the sampler's rate history: window as a duration string
// (10m, 1h, 24h), iface "" for every interface.
func (c *Client) Rates(ctx context.Context, window, iface string) (api.Rates, error) {
	var out api.Rates
	q := url.Values{}
	if window != "" {
		q.Set("window", window)
	}
	if iface != "" {
		q.Set("interface", iface)
	}
	path := "/v1/rates"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	err := c.do(ctx, "GET", path, nil, &out, nil)
	return out, err
}

// AttachPort hot-plugs an existing interface as an ephemeral dataplane port.
func (c *Client) AttachPort(ctx context.Context, name string, req api.PortAttachRequest) (api.PortInfo, error) {
	var out api.PortInfo
	err := c.do(ctx, "POST", "/v1/ports/"+name, req, &out, nil)
	return out, err
}

// DetachPort removes a hot-plugged ephemeral port.
func (c *Client) DetachPort(ctx context.Context, name string) error {
	return c.do(ctx, "DELETE", "/v1/ports/"+name, nil, nil, nil)
}

// SetPortPolicy installs a pod's NetworkPolicy programs on an ephemeral port.
func (c *Client) SetPortPolicy(ctx context.Context, name string, req api.PortPolicyRequest) error {
	return c.do(ctx, "PUT", "/v1/ports/"+name+"/policy", req, nil, nil)
}

// ClearPortPolicy removes a pod's NetworkPolicy programs (default-allow).
func (c *Client) ClearPortPolicy(ctx context.Context, name string) error {
	return c.do(ctx, "DELETE", "/v1/ports/"+name+"/policy", nil, nil, nil)
}

// SetPrefixSet replaces a shared prefix set's membership.
func (c *Client) SetPrefixSet(ctx context.Context, id uint32, prefixes []string) error {
	return c.do(ctx, "PUT", fmt.Sprintf("/v1/prefix-sets/%d", id),
		api.PrefixSetRequest{Prefixes: prefixes}, nil, nil)
}

// UpdatePrefixSet applies a membership delta to a shared prefix set.
func (c *Client) UpdatePrefixSet(ctx context.Context, id uint32, add, remove []string) error {
	return c.do(ctx, "PATCH", fmt.Sprintf("/v1/prefix-sets/%d", id),
		api.PrefixSetRequest{Add: add, Remove: remove}, nil, nil)
}

// DeletePrefixSet removes a shared prefix set.
func (c *Client) DeletePrefixSet(ctx context.Context, id uint32) error {
	return c.do(ctx, "DELETE", fmt.Sprintf("/v1/prefix-sets/%d", id), nil, nil, nil)
}

// PrefixSets lists the shared prefix sets.
func (c *Client) PrefixSets(ctx context.Context) ([]api.PrefixSetInfo, error) {
	var out []api.PrefixSetInfo
	err := c.do(ctx, "GET", "/v1/prefix-sets", nil, &out, nil)
	return out, err
}

// EphemeralPorts lists hot-plugged ports.
func (c *Client) EphemeralPorts(ctx context.Context) ([]api.PortInfo, error) {
	var out []api.PortInfo
	err := c.do(ctx, "GET", "/v1/ports", nil, &out, nil)
	return out, err
}

// Kubernetes returns the pod-identity subsystem's state.
func (c *Client) Kubernetes(ctx context.Context) (api.K8sState, error) {
	var out api.K8sState
	err := c.do(ctx, "GET", "/v1/state/k8s", nil, &out, nil)
	return out, err
}

// LinuxCP returns the Linux Control Plane's interface <-> TAP mirrors.
func (c *Client) LinuxCP(ctx context.Context) (api.LinuxCPState, error) {
	var out api.LinuxCPState
	err := c.do(ctx, "GET", "/v1/state/linux-cp", nil, &out, nil)
	return out, err
}

// MPLS returns the MPLS state (enablement, label routes, counters).
func (c *Client) MPLS(ctx context.Context) (api.MPLSState, error) {
	var out api.MPLSState
	err := c.do(ctx, "GET", "/v1/state/mpls", nil, &out, nil)
	return out, err
}

// BGPPeerRoutes returns a peer's received (advertised=false, adj-rib-in) or
// advertised (advertised=true, adj-rib-out) routes.
func (c *Client) BGPPeerRoutes(ctx context.Context, ip string, advertised bool) (api.BGPPeerRoutes, error) {
	dir := "received"
	if advertised {
		dir = "advertised"
	}
	var out api.BGPPeerRoutes
	err := c.do(ctx, "GET", "/v1/state/bgp/neighbors/"+ip+"/routes?direction="+dir, nil, &out, nil)
	return out, err
}

// ClearBGPPeer resets a neighbor's session, whatever state it is in, and lifts a
// shutdown for its prefix limit (soft=false), or re-runs policy on what has
// already been exchanged with it (soft=true). It does not wait for the session.
func (c *Client) ClearBGPPeer(ctx context.Context, ip string, soft bool) error {
	_, err := c.ClearBGPNeighbor(ctx, ip, soft)
	return err
}

// ClearBGPNeighbor is ClearBGPPeer with the router's note: what a reset asked
// for, or why it did not start the session (the neighbor is held for its link).
func (c *Client) ClearBGPNeighbor(ctx context.Context, ip string, soft bool) (note string, err error) {
	body := map[string]any{"neighbor": ip, "soft": soft}
	var out struct {
		Note string `json:"note"`
	}
	err = c.do(ctx, "POST", "/v1/bgp/clear", body, &out, nil)
	return out.Note, err
}

// BGPPeerFilters returns the filter chain the speaker is RUNNING for a peer.
func (c *Client) BGPPeerFilters(ctx context.Context, ip string) (api.BGPNeighborFilters, error) {
	var out api.BGPNeighborFilters
	err := c.do(ctx, "GET", "/v1/state/bgp/neighbors/"+ip+"/filters", nil, &out, nil)
	return out, err
}

func (c *Client) ACL(ctx context.Context) (api.ACLState, error) {
	var out api.ACLState
	err := c.do(ctx, "GET", "/v1/state/acl", nil, &out, nil)
	return out, err
}

// Flows returns the generic flow table's state. query is the raw query string
// (src, dst, port, proto, limit), or "" for the default bounded listing.
func (c *Client) Flows(ctx context.Context, query string) (api.FlowState, error) {
	var out api.FlowState
	path := "/v1/state/flows"
	if query != "" {
		path += "?" + query
	}
	err := c.do(ctx, "GET", path, nil, &out, nil)
	return out, err
}

// ClearFlows reclaims tracked flows matching the query (empty = all).
func (c *Client) ClearFlows(ctx context.Context, query string) (api.FlowClearResult, error) {
	var out api.FlowClearResult
	path := "/v1/flows/clear"
	if query != "" {
		path += "?" + query
	}
	err := c.do(ctx, "POST", path, nil, &out, nil)
	return out, err
}

// DPI returns application-classification health.
func (c *Client) DPI(ctx context.Context) (api.DPIState, error) {
	var out api.DPIState
	err := c.do(ctx, "GET", "/v1/state/dpi", nil, &out, nil)
	return out, err
}

// GeoIP reports the loaded geo databases and the compiled table's shape.
func (c *Client) GeoIP(ctx context.Context) (api.GeoIPState, error) {
	var out api.GeoIPState
	err := c.do(ctx, "GET", "/v1/state/geoip", nil, &out, nil)
	return out, err
}

// GeoIPLookup asks the router what it thinks one address is: the fastest way
// to answer "why did my country term not match".
func (c *Client) GeoIPLookup(ctx context.Context, ip string) (api.GeoIPLookup, error) {
	var out api.GeoIPLookup
	err := c.do(ctx, "GET", "/v1/state/geoip?ip="+url.QueryEscape(ip), nil, &out, nil)
	return out, err
}

// Traffic aggregates live flows by a geo dimension (country or ASN),
// optionally filtered to one application: `show traffic`.
func (c *Client) Traffic(ctx context.Context, query string) (api.TrafficState, error) {
	var out api.TrafficState
	path := "/v1/state/traffic"
	if query != "" {
		path += "?" + query
	}
	err := c.do(ctx, "GET", path, nil, &out, nil)
	return out, err
}

// GeoIPDownload has the router fetch a geo database. The daemon does the fetch
// so the file lands where the daemon can read it and the reload happens in the
// same step.
func (c *Client) GeoIPDownload(ctx context.Context, req api.GeoIPDownloadRequest) (api.GeoIPDownloadResult, error) {
	var out api.GeoIPDownloadResult
	err := c.do(ctx, "POST", "/v1/geoip/download", req, &out, nil)
	return out, err
}

// Applications returns what is flowing, aggregated by application.
func (c *Client) Applications(ctx context.Context) (api.AppState, error) {
	return c.ApplicationsQuery(ctx, "")
}

// ApplicationsQuery is Applications with a raw query string, for `known` and
// `match`.
func (c *Client) ApplicationsQuery(ctx context.Context, query string) (api.AppState, error) {
	var out api.AppState
	path := "/v1/state/applications"
	if query != "" {
		path += "?" + query
	}
	err := c.do(ctx, "GET", path, nil, &out, nil)
	return out, err
}

// --- configuration -----------------------------------------------------------

func (c *Client) ActiveConfig(ctx context.Context) (api.ConfigDoc, error) {
	var out api.ConfigDoc
	err := c.do(ctx, "GET", "/v1/config/active", nil, &out, nil)
	return out, err
}

func (c *Client) CandidateConfig(ctx context.Context) (api.ConfigDoc, error) {
	var out api.ConfigDoc
	err := c.do(ctx, "GET", "/v1/config/candidate", nil, &out, nil)
	return out, err
}

// SetCandidate replaces the whole candidate with config text.
func (c *Client) SetCandidate(ctx context.Context, text string, opts ...ReqOption) error {
	return c.do(ctx, "PUT", "/v1/config/candidate", text, nil, header(nil, opts))
}

// ApplySet applies set/delete/activate/deactivate one-liners to the
// candidate (the flat path syntax).
func (c *Client) ApplySet(ctx context.Context, lines string, opts ...ReqOption) error {
	return c.do(ctx, "PATCH", "/v1/config/candidate", lines, nil,
		header(http.Header{"Content-Type": []string{"text/x-teraplane-set"}}, opts))
}

func (c *Client) Diff(ctx context.Context) (api.DiffResult, error) {
	var out api.DiffResult
	err := c.do(ctx, "GET", "/v1/config/diff", nil, &out, nil)
	return out, err
}

func (c *Client) Validate(ctx context.Context) (api.DiffResult, error) {
	var out api.DiffResult
	err := c.do(ctx, "POST", "/v1/config/validate", nil, &out, nil)
	return out, err
}

func (c *Client) Commit(ctx context.Context, req api.CommitRequest, opts ...ReqOption) (api.CommitResult, error) {
	var out api.CommitResult
	err := c.do(ctx, "POST", "/v1/config/commit", req, &out, header(nil, opts))
	return out, err
}

// Confirm makes a pending confirmed commit permanent. Pass IfMatch with the
// generation being confirmed (Status.ConfirmGeneration): with two operators the
// armed timer belongs to whoever committed last, so an unqualified confirm can
// cancel an auto-rollback somebody else is relying on.
func (c *Client) Confirm(ctx context.Context, opts ...ReqOption) error {
	return c.do(ctx, "POST", "/v1/config/commit/confirm", nil, nil, header(nil, opts))
}

func (c *Client) Discard(ctx context.Context, opts ...ReqOption) error {
	return c.do(ctx, "POST", "/v1/config/discard", nil, nil, header(nil, opts))
}

func (c *Client) Commits(ctx context.Context) ([]api.CommitRecord, error) {
	var out []api.CommitRecord
	err := c.do(ctx, "GET", "/v1/config/commits", nil, &out, nil)
	return out, err
}

func (c *Client) CommitAt(ctx context.Context, n int) (api.ConfigDoc, error) {
	var out api.ConfigDoc
	err := c.do(ctx, "GET", "/v1/config/commits/"+strconv.Itoa(n), nil, &out, nil)
	return out, err
}

// Rollback loads the n-th previous commit into the candidate.
func (c *Client) Rollback(ctx context.Context, n int, opts ...ReqOption) error {
	return c.do(ctx, "POST", "/v1/config/rollback/"+strconv.Itoa(n), nil, nil, header(nil, opts))
}

// --- routes (imperative convenience) ----------------------------------------

func (c *Client) AddRoute(ctx context.Context, table, prefix, nextHop string, opts ...ReqOption) error {
	return c.do(ctx, "POST", "/v1/routes",
		api.RouteRequest{Table: table, Prefix: prefix, NextHop: nextHop}, nil, header(nil, opts))
}

// AddRouteMulti installs a multipath (ECMP) route; set a hop's Weight > 1 for
// weighted / unequal-cost ECMP.
func (c *Client) AddRouteMulti(ctx context.Context, table, prefix string, hops []api.RouteNextHop, opts ...ReqOption) error {
	return c.do(ctx, "POST", "/v1/routes",
		api.RouteRequest{Table: table, Prefix: prefix, NextHops: hops}, nil, header(nil, opts))
}

func (c *Client) DeleteRoute(ctx context.Context, table, prefix string, opts ...ReqOption) error {
	if table == "" {
		table = "main"
	}
	return c.do(ctx, "DELETE",
		"/v1/routes/"+url.PathEscape(table)+"/"+url.PathEscape(prefix), nil, nil, header(nil, opts))
}

func (c *Client) BatchRoutes(ctx context.Context, req api.RouteBatchRequest, opts ...ReqOption) (api.CommitResult, error) {
	var out api.CommitResult
	err := c.do(ctx, "POST", "/v1/routes:batch", req, &out, header(nil, opts))
	return out, err
}

// --- RIB: ephemeral sources + observability -----------------------------------

// RegisterRibSource creates/refreshes an ephemeral route source.
func (c *Client) RegisterRibSource(ctx context.Context, name string, req api.RibSourceRequest) error {
	return c.do(ctx, "PUT", "/v1/rib/sources/"+url.PathEscape(name), req, nil, nil)
}

// UnregisterRibSource withdraws everything the source installed.
func (c *Client) UnregisterRibSource(ctx context.Context, name string) error {
	return c.do(ctx, "DELETE", "/v1/rib/sources/"+url.PathEscape(name), nil, nil, nil)
}

func (c *Client) RibSources(ctx context.Context) ([]api.RibSource, error) {
	var out []api.RibSource
	err := c.do(ctx, "GET", "/v1/rib/sources", nil, &out, nil)
	return out, err
}

// RibPush installs routes for a source; sync=true replaces the source's
// whole set declaratively.
func (c *Client) RibPush(ctx context.Context, name string, routes []api.RibRoute, sync bool) error {
	path := "/v1/rib/sources/" + url.PathEscape(name) + "/routes"
	if sync {
		path += ":sync"
	}
	return c.do(ctx, "POST", path, api.RibRoutesRequest{Routes: routes}, nil, nil)
}

func (c *Client) RibDelete(ctx context.Context, name, table, prefix string) error {
	if table == "" {
		table = "main"
	}
	return c.do(ctx, "DELETE", "/v1/rib/sources/"+url.PathEscape(name)+
		"/routes/"+url.PathEscape(table)+"/"+url.PathEscape(prefix), nil, nil, nil)
}

// --- load balancer (docs/DESIGN-LB.md) --------------------------------------

// RegisterLBAgent registers or refreshes a health agent's lease.
func (c *Client) RegisterLBAgent(ctx context.Context, name string, ttlSeconds int) error {
	return c.do(ctx, "PUT", "/v1/lb/agents/"+url.PathEscape(name),
		api.LBAgentRequest{TTLSeconds: ttlSeconds}, nil, nil)
}

// UnregisterLBAgent withdraws everything the agent pushed.
func (c *Client) UnregisterLBAgent(ctx context.Context, name string) error {
	return c.do(ctx, "DELETE", "/v1/lb/agents/"+url.PathEscape(name), nil, nil, nil)
}

// LBSyncBackends declaratively replaces an agent's live backend set for one VIP.
func (c *Client) LBSyncBackends(ctx context.Context, agent, vip string, backends []api.LBBackend) error {
	path := "/v1/lb/agents/" + url.PathEscape(agent) + "/vips/" + url.PathEscape(vip) + "/backends:sync"
	return c.do(ctx, "POST", path, api.LBBackendSync{Backends: backends}, nil, nil)
}

// LBAgents lists the registered health agents.
func (c *Client) LBAgents(ctx context.Context) ([]api.LBAgentInfo, error) {
	var out []api.LBAgentInfo
	err := c.do(ctx, "GET", "/v1/state/lb/agents", nil, &out, nil)
	return out, err
}

// Rib lists a table's candidates with statuses (show rib).
func (c *Client) Rib(ctx context.Context, table string) ([]api.RibEntry, error) {
	q := ""
	if table != "" {
		q = "?table=" + url.QueryEscape(table)
	}
	var out []api.RibEntry
	err := c.do(ctx, "GET", "/v1/rib"+q, nil, &out, nil)
	return out, err
}

// RibStats reports how the RIB recomputed after its changes.
func (c *Client) RibStats(ctx context.Context) (api.RibStats, error) {
	var out api.RibStats
	err := c.do(ctx, "GET", "/v1/rib/stats", nil, &out, nil)
	return out, err
}

// Lookup explains what the router does with a packet to ip
// (show route lookup <ip>).
func (c *Client) Lookup(ctx context.Context, table, ip string) (api.RouteLookup, error) {
	q := "?ip=" + url.QueryEscape(ip)
	if table != "" {
		q += "&table=" + url.QueryEscape(table)
	}
	var out api.RouteLookup
	err := c.do(ctx, "GET", "/v1/state/lookup"+q, nil, &out, nil)
	return out, err
}

// Ping sends router-originated IPv4 echo requests (troubleshooting;
// RTTs are approximate).
func (c *Client) Ping(ctx context.Context, req api.PingRequest) (api.PingResult, error) {
	var out api.PingResult
	err := c.do(ctx, "POST", "/v1/ping", req, &out, nil)
	return out, err
}

// --- events -------------------------------------------------------------------

// Events subscribes to the daemon's SSE feed, delivering events on the
// returned channel until ctx is done (the channel then closes). lastID
// resumes after a reconnect; filter narrows event types (nil = all).
func (c *Client) Events(ctx context.Context, lastID uint64, filter []api.EventType) (<-chan api.Event, error) {
	q := ""
	if len(filter) > 0 {
		parts := make([]string, len(filter))
		for i, f := range filter {
			parts[i] = string(f)
		}
		q = "?filter=" + url.QueryEscape(strings.Join(parts, ","))
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://teraplane/v1/events"+q, nil)
	if err != nil {
		return nil, err
	}
	if lastID > 0 {
		req.Header.Set("Last-Event-ID", strconv.FormatUint(lastID, 10))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("events: HTTP %d", resp.StatusCode)
	}
	ch := make(chan api.Event, 16)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue // event:/id: are inside the JSON too; comments keep-alive
			}
			var ev api.Event
			if json.Unmarshal([]byte(line[len("data: "):]), &ev) == nil {
				select {
				case ch <- ev:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return ch, nil
}

// WaitReady polls Status until the daemon answers or the timeout expires
// (convenience for scripts starting teraplane).
func (c *Client) WaitReady(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := c.Status(ctx); err == nil {
			return nil
		} else if time.Now().After(deadline) {
			return fmt.Errorf("teraplane not ready at %s: %w", c.sock, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Tailscale returns the state of every tailscale interface: the tailnet nodes
// whose WireGuard is terminated in the dataplane, their learned addresses, and
// their peers.
func (c *Client) Tailscale(ctx context.Context) (api.TailscaleStateList, error) {
	var out api.TailscaleStateList
	err := c.do(ctx, "GET", "/v1/state/tailscale", nil, &out, nil)
	return out, err
}

// Wireguard reports the state of every wireguard interface: peers,
// handshakes, counters.
func (c *Client) Wireguard(ctx context.Context) (api.WireguardStateList, error) {
	var out api.WireguardStateList
	err := c.do(ctx, "GET", "/v1/state/wireguard", nil, &out, nil)
	return out, err
}

// NATSubscribers lists NAT subscribers, busiest first. query is the raw filter
// string (address=, limit=); empty means the server's default page.
func (c *Client) NATSubscribers(ctx context.Context, query string) (api.NATSubscriberList, error) {
	var out api.NATSubscriberList
	path := "/v1/state/nat/subscribers"
	if query != "" {
		path += "?" + query
	}
	err := c.do(ctx, "GET", path, nil, &out, nil)
	return out, err
}

// NATPCP lists the Port Control Protocol leases. query is the raw filter
// string (address=); empty lists them all.
func (c *Client) NATPCP(ctx context.Context, query string) (api.PCPLeaseList, error) {
	var out api.PCPLeaseList
	path := "/v1/state/nat/pcp"
	if query != "" {
		path += "?" + query
	}
	err := c.do(ctx, "GET", path, nil, &out, nil)
	return out, err
}

// NATPCPStats returns the PCP server's counter table.
func (c *Client) NATPCPStats(ctx context.Context) (api.PCPStats, error) {
	var out api.PCPStats
	err := c.do(ctx, "GET", "/v1/state/nat/pcp/statistics", nil, &out, nil)
	return out, err
}

// ClearNATPCP drops PCP leases and releases their ports: all of them, or one
// inside host's when inside is non-empty. Returns how many were removed.
func (c *Client) ClearNATPCP(ctx context.Context, inside string) (int, error) {
	var out api.NATClearResult
	err := c.do(ctx, "POST", "/v1/nat/pcp/clear", api.PCPClearRequest{Inside: inside}, &out, nil)
	return out.Cleared, err
}

// NATErrors returns the NAT refusal table: every way a session creation can
// fail, with a count.
func (c *Client) NATErrors(ctx context.Context) ([]api.NATFailure, error) {
	var out []api.NATFailure
	err := c.do(ctx, "GET", "/v1/state/nat/errors", nil, &out, nil)
	return out, err
}

// NATLookup explains what the dataplane would do with one tuple.
func (c *Client) NATLookup(ctx context.Context, query string) (api.NATLookup, error) {
	var out api.NATLookup
	err := c.do(ctx, "GET", "/v1/state/nat/lookup?"+query, nil, &out, nil)
	return out, err
}

// NATForward reports the public address and port block a subscriber owns under
// deterministic assignment; NATReverse goes the other way.
func (c *Client) NATForward(ctx context.Context, subscriber string) (api.NATAttribution, error) {
	var out api.NATAttribution
	err := c.do(ctx, "GET", "/v1/state/nat/forward?subscriber="+url.QueryEscape(subscriber), nil, &out, nil)
	return out, err
}

func (c *Client) NATReverse(ctx context.Context, external string) (api.NATAttribution, error) {
	var out api.NATAttribution
	err := c.do(ctx, "GET", "/v1/state/nat/reverse?external="+url.QueryEscape(external), nil, &out, nil)
	return out, err
}

// NATLogging returns the state of the CGNAT attribution log.
func (c *Client) NATLogging(ctx context.Context) (api.NATLogging, error) {
	var out api.NATLogging
	err := c.do(ctx, "GET", "/v1/state/nat/logging", nil, &out, nil)
	return out, err
}

// NATLoggingTest injects a synthetic attribution record through the real
// export pipeline.
func (c *Client) NATLoggingTest(ctx context.Context) (api.NATLogTestResult, error) {
	var out api.NATLogTestResult
	err := c.do(ctx, "POST", "/v1/nat/logging/test", nil, &out, nil)
	return out, err
}

// FlowExportTest queues a synthetic flow record through the exporter.
func (c *Client) FlowExportTest(ctx context.Context) (api.FlowExportTestResult, error) {
	var out api.FlowExportTestResult
	err := c.do(ctx, "POST", "/v1/flows/export/test", nil, &out, nil)
	return out, err
}

// NATConsistency runs the CGNAT store's invariant walk on the router and
// returns what it found. An empty violation list with Checked true means that what
// api.NATConsistency names is sound, unless CountsSkipped is set: then the counts were
// not compared. Checked false means NAT is not configured and nothing was examined.
func (c *Client) NATConsistency(ctx context.Context) (api.NATConsistency, error) {
	var out api.NATConsistency
	err := c.do(ctx, "GET", "/v1/state/nat/consistency", nil, &out, nil)
	return out, err
}
