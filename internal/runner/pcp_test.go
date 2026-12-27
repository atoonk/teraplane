package runner

// The PCP service against a real CGNAT store, with no workers: the Backend
// is exercised through the server's Handle, which is exactly what the service
// goroutine does with a datagram a worker handed it.

import (
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/pcp"
)

func pcpConf(pool, extra string) string {
	return cgnatBase + `nat {
    pool wan { prefix ` + pool + `; }
    cgnat subs { from 100.64.0.0/10; pool wan; max-ports-per-subscriber 4; }
    pcp { ` + extra + ` }
}
`
}

// pcpRunner is a runner with interface and table identities but no workers,
// so the Backend can resolve roles and rules.
func pcpRunner(t *testing.T, src string) *Runner {
	t.Helper()
	r := &Runner{
		IfIDs:  map[config.LogicalIf]uint16{{Device: "eno1"}: 1, {Device: "eno2"}: 2},
		FibIDs: map[string]dataplane.FibID{"main": 0},
	}
	r.buildNATStore(mustParse(t, src))
	t.Cleanup(func() { r.stopPCP() })
	return r
}

func pcpMap(t *testing.T, r *Runner, client netip.Addr, port uint16, ifID uint16, lifetime uint32) (pcp.Response, bool) {
	t.Helper()
	req := &pcp.Request{Version: pcp.Version, Opcode: pcp.OpMap, Lifetime: lifetime,
		ClientIP: client, Protocol: 6, InternalPort: port}
	req.Nonce[0] = 7
	out := r.pcp.Load().srv.Handle(time.Now(), pcp.EncodeRequest(req), netip.AddrPortFrom(client, 5350), ifID)
	if out == nil {
		return pcp.Response{}, false
	}
	resp, _, err := pcp.DecodeResponse(out)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return resp, true
}

func TestPCPServiceFollowsTheStore(t *testing.T) {
	r := pcpRunner(t, pcpConf("203.0.113.64/29", ""))
	if r.pcp.Load() == nil {
		t.Fatal("a pcp block did not start the service")
	}
	if !r.UDPPortBusy(config.PCPPort) {
		t.Fatal("port 5351 not registered as claimed")
	}
	client := netip.MustParseAddr("100.64.1.10")

	// Wrong interface: silently dropped. Right interface: a mapping from the
	// pool, charged to the subscriber's port quota.
	if _, ok := pcpMap(t, r, client, 5000, 2, 600); ok {
		t.Fatal("request on the outside interface was answered")
	}
	resp, ok := pcpMap(t, r, client, 5000, 1, 600)
	if !ok || resp.Result != pcp.ResultSuccess {
		t.Fatalf("MAP: ok=%v %+v", ok, resp)
	}
	if !netip.MustParsePrefix("203.0.113.64/29").Contains(resp.ExternalIP) {
		t.Fatalf("external %s is not from the pool", resp.ExternalIP)
	}
	if n := r.natCGStore.PinnedMappings(); n != 1 {
		t.Fatalf("pinned %d, want 1", n)
	}
	subs, _ := r.natCGStore.Subscribers(10)
	if len(subs) != 1 || subs[0].Ports != 1 {
		t.Fatalf("subscribers %+v", subs)
	}
	// A non-subscriber inside host is dropped.
	if _, ok := pcpMap(t, r, netip.MustParseAddr("10.9.9.9"), 5000, 1, 600); ok {
		t.Fatal("non-subscriber answered")
	}
	// The rule's port quota is the PCP quota too.
	for p := uint16(5001); p <= 5003; p++ {
		if resp, _ := pcpMap(t, r, client, p, 1, 600); resp.Result != pcp.ResultSuccess {
			t.Fatalf("port %d: %s", p, pcp.ResultName(resp.Result))
		}
	}
	if resp, _ := pcpMap(t, r, client, 5004, 1, 600); resp.Result != pcp.ResultUserExQuota {
		t.Fatalf("fifth mapping: %s, want USER_EX_QUOTA", pcp.ResultName(resp.Result))
	}

	// A commit that keeps the store keeps the leases; one that rebuilds it
	// forgets them and the pins with them.
	epoch := r.pcp.Load().srv.Epoch(time.Now())
	r.buildNATStore(mustParse(t, pcpConf("203.0.113.64/29", "third-party;")))
	if len(r.PCPLeases()) != 4 {
		t.Fatalf("a pcp-only edit dropped leases: %d left", len(r.PCPLeases()))
	}
	if !r.pcp.Load().srv.Config().ThirdParty {
		t.Fatal("config change did not reach the server")
	}
	old := r.natCGStore
	r.buildNATStore(mustParse(t, pcpConf("203.0.113.128/29", "")))
	if r.natCGStore == old {
		t.Fatal("pool change did not rebuild the store")
	}
	if n := len(r.PCPLeases()); n != 0 {
		t.Fatalf("%d leases survived a store rebuild", n)
	}
	if e := r.pcp.Load().srv.Epoch(time.Now()); e > epoch && e > 1 {
		t.Fatalf("epoch did not restart: %d", e)
	}
	if n := r.natCGStore.PinnedMappings(); n != 0 {
		t.Fatalf("new store has %d pins", n)
	}

	// clear nat sessions drops the leases first, so the pins go too.
	if resp, _ := pcpMap(t, r, client, 5000, 1, 600); resp.Result != pcp.ResultSuccess {
		t.Fatalf("MAP after rebuild: %s", pcp.ResultName(resp.Result))
	}
	r.ClearNATSessions(0)
	if len(r.PCPLeases()) != 0 || r.natCGStore.PinnedMappings() != 0 {
		t.Fatalf("clear left %d leases, %d pins", len(r.PCPLeases()), r.natCGStore.PinnedMappings())
	}
	if err := r.natCGStore.Verify(); err != nil {
		t.Fatalf("store invariants: %v", err)
	}

	// Removing the block stops the service and frees the port.
	r.buildNATStore(mustParse(t, cgnatBase+"nat { pool wan { prefix 203.0.113.128/29; } cgnat subs { from 100.64.0.0/10; pool wan; } }\n"))
	if r.pcp.Load() != nil || r.UDPPortBusy(config.PCPPort) {
		t.Fatal("service still up without a pcp block")
	}
}

func TestPCPServiceFilter(t *testing.T) {
	src := pcpConf("203.0.113.64/29", "filter pcp-policy;") + `acl {
    filter pcp-policy {
        default-action permit;
        term no-mail { protocol tcp; destination-port [ 25 465 587 ]; action deny; }
        term no-guests { destination 100.64.9.0/24; action deny; }
    }
}
`
	r := pcpRunner(t, src)
	client := netip.MustParseAddr("100.64.1.10")
	if resp, _ := pcpMap(t, r, client, 25, 1, 600); resp.Result != pcp.ResultNotAuthorized {
		t.Fatalf("tcp/25: %s, want NOT_AUTHORIZED", pcp.ResultName(resp.Result))
	}
	if resp, _ := pcpMap(t, r, client, 8080, 1, 600); resp.Result != pcp.ResultSuccess {
		t.Fatalf("tcp/8080: %s", pcp.ResultName(resp.Result))
	}
	guest := netip.MustParseAddr("100.64.9.5")
	if resp, _ := pcpMap(t, r, guest, 8080, 1, 600); resp.Result != pcp.ResultNotAuthorized {
		t.Fatalf("guest: %s, want NOT_AUTHORIZED", pcp.ResultName(resp.Result))
	}
	st, _ := r.PCPStats()
	if st.FilterDenied != 2 || st.Active != 1 {
		t.Fatalf("stats %+v", st)
	}
	// An ACL edit reaches the policy without a NAT push.
	cfg := mustParse(t, pcpConf("203.0.113.64/29", "filter pcp-policy;")+`acl {
    filter pcp-policy { default-action permit; }
}
`)
	r.pcp.Load().refresh(cfg)
	if resp, _ := pcpMap(t, r, guest, 8080, 1, 600); resp.Result != pcp.ResultSuccess {
		t.Fatalf("after ACL edit: %s", pcp.ResultName(resp.Result))
	}
}

func TestPCPServiceLogsMappings(t *testing.T) {
	r := pcpRunner(t, cgnatBase+`nat {
    pool wan { prefix 203.0.113.64/29; }
    cgnat subs { from 100.64.0.0/10; pool wan; port-block-size 128; }
    pcp { }
    logging { collector 10.0.0.5; }
}
`)
	sink := &countingSink{}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	nl.sinks = []NATLogSink{sink}
	nl.mu.Unlock()

	client := netip.MustParseAddr("100.64.1.10")
	resp, _ := pcpMap(t, r, client, 5000, 1, 600)
	if resp.Result != pcp.ResultSuccess {
		t.Fatalf("MAP: %s", pcp.ResultName(resp.Result))
	}
	pcpMap(t, r, client, 5000, 1, 0)
	r.stopNATLogging(true) // drains what is buffered
	evs, _ := sink.got()
	var got []dataplane.NATLogEvent
	for _, e := range evs {
		if e.Kind == dataplane.NATLogPCPMap || e.Kind == dataplane.NATLogPCPUnmap {
			got = append(got, e)
		}
	}
	if len(got) != 2 || got[0].Kind != dataplane.NATLogPCPMap || got[1].Kind != dataplane.NATLogPCPUnmap {
		t.Fatalf("pcp events %+v", got)
	}
	e := got[0]
	if e.Proto != 6 || e.PortLo != resp.ExternalPort || e.PortHi != resp.ExternalPort ||
		e.ExtAddr != be32(resp.ExternalIP) || e.InAddr != be32(client) {
		t.Fatalf("map event %+v for grant %+v", e, resp)
	}
}

// TestPCPBootOrderSeesInterfaces pins the boot sequence: buildNATStore runs
// before any worker is programmed, so interface IDs (and with them the nat
// inside roles) do not exist when the first snapshot is taken. Programming
// the worker must refresh the snapshot, or every request at boot is dropped
// as "not inside" until the first commit. Lab 373 found exactly that.
func TestPCPBootOrderSeesInterfaces(t *testing.T) {
	cfg := mustParse(t, pcpConf("198.51.100.0/29", ""))
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{}, FibIDs: map[string]dataplane.FibID{"main": 0}}
	r.buildNATStore(cfg)
	t.Cleanup(func() { r.stopPCP() })
	client := netip.MustParseAddr("100.64.1.10")
	if _, ok := pcpMap(t, r, client, 5000, 1, 300); ok {
		t.Fatalf("a request before the interfaces exist was answered")
	}
	// The worker is programmed: IDs are assigned, then programPCP runs.
	r.IfIDs[config.LogicalIf{Device: "eno1"}] = 1
	r.IfIDs[config.LogicalIf{Device: "eno2"}] = 2
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	r.programPCP(dp, cfg)
	resp, ok := pcpMap(t, r, client, 5000, 1, 300)
	if !ok || resp.Result != pcp.ResultSuccess {
		t.Fatalf("after programming: ok=%v result=%s", ok, pcp.ResultName(resp.Result))
	}
}

// Removing the pcp block while the store survives must release every pin:
// the store keeps its mappings, and a pin nobody can reach would hold its
// port for the store's life and answer NO_RESOURCES to the next pcp block.
// All four reviewers of d6ecb94 found this one.
func TestPCPRemovalReleasesPins(t *testing.T) {
	r := pcpRunner(t, pcpConf("203.0.113.64/29", ""))
	client := netip.MustParseAddr("100.64.1.10")
	if resp, ok := pcpMap(t, r, client, 5000, 1, 600); !ok || resp.Result != pcp.ResultSuccess {
		t.Fatalf("MAP: %+v", resp)
	}
	old := r.natCGStore
	r.buildNATStore(mustParse(t, cgnatBase+"nat { pool wan { prefix 203.0.113.64/29; } cgnat subs { from 100.64.0.0/10; pool wan; max-ports-per-subscriber 4; } }\n"))
	if r.natCGStore != old {
		t.Fatal("the store was rebuilt; the test premise is wrong")
	}
	if r.pcp.Load() != nil {
		t.Fatal("service still up")
	}
	if n := r.natCGStore.PinnedMappings(); n != 0 {
		t.Fatalf("%d pins survived the removal", n)
	}
	if err := r.natCGStore.Verify(); err != nil {
		t.Fatalf("store invariants: %v", err)
	}
	r.buildNATStore(mustParse(t, pcpConf("203.0.113.64/29", "")))
	if resp, ok := pcpMap(t, r, client, 5000, 1, 600); !ok || resp.Result != pcp.ResultSuccess {
		t.Fatalf("re-request after re-adding pcp: ok=%v result=%s", ok, pcp.ResultName(resp.Result))
	}
}

// The gateway's own address and the subnet's broadcast are inside the
// rule's `from` prefix; a mapping to either is refused, and a request
// claiming to come from the gateway is not answered at all.
func TestPCPServiceRefusesLocalTargets(t *testing.T) {
	r := pcpRunner(t, pcpConf("203.0.113.64/29", "third-party;"))
	svc := r.pcp.Load()
	for _, a := range []string{"100.64.0.1", "100.64.0.0", "100.127.255.255", "203.0.113.1", "203.0.113.3"} {
		if !svc.IsLocal(netip.MustParseAddr(a)) {
			t.Fatalf("%s is not local", a)
		}
	}
	if svc.IsLocal(netip.MustParseAddr("100.64.1.10")) {
		t.Fatal("a subscriber is local")
	}
	client := netip.MustParseAddr("100.64.1.10")
	gw := netip.MustParseAddr("100.64.0.1")
	tp := gw.As16()
	req := &pcp.Request{Version: pcp.Version, Opcode: pcp.OpMap, Lifetime: 600, ClientIP: client,
		Protocol: 6, InternalPort: 80, Options: []pcp.Option{{Code: pcp.OptThirdParty, Data: tp[:]}}}
	out := svc.srv.Handle(time.Now(), pcp.EncodeRequest(req), netip.AddrPortFrom(client, 5350), 1)
	resp, _, err := pcp.DecodeResponse(out)
	if err != nil || resp.Result != pcp.ResultNotAuthorized {
		t.Fatalf("third-party for the gateway: %v %s", err, pcp.ResultName(resp.Result))
	}
	if _, ok := pcpMap(t, r, gw, 80, 1, 600); ok {
		t.Fatal("a request from the gateway's own address was answered")
	}
	if r.natCGStore.PinnedMappings() != 0 {
		t.Fatal("a local target was pinned")
	}
}

// A UDP port the router itself listens on is never granted on the router's
// own address: not as a suggestion, and not by port preservation when the
// internal port happens to match. The pool here is the wan address itself.
func TestPCPServiceKeepsClaimedPorts(t *testing.T) {
	r := pcpRunner(t, `interfaces {
    eno1 { driver afpacket; address 100.64.0.1/10; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
    wg0 { driver wireguard; wireguard { listen-port 51820; listen-address 203.0.113.1; private-key "EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA="; } address 10.9.0.1/24; }
}
nat {
    pool wan { prefix 203.0.113.1/32; }
    cgnat subs { from 100.64.0.0/10; pool wan; max-ports-per-subscriber 4; }
    pcp { }
}
`)
	client := netip.MustParseAddr("100.64.1.10")
	req := &pcp.Request{Version: pcp.Version, Opcode: pcp.OpMap, Lifetime: 600, ClientIP: client,
		Protocol: 17, InternalPort: 51820, SuggestedPort: 51820,
		Options: []pcp.Option{{Code: pcp.OptPreferFailure}}}
	req.Nonce[0] = 9
	out := r.pcp.Load().srv.Handle(time.Now(), pcp.EncodeRequest(req), netip.AddrPortFrom(client, 5350), 1)
	resp, _, err := pcp.DecodeResponse(out)
	if err != nil || resp.Result != pcp.ResultCannotProvideExternal {
		t.Fatalf("PREFER_FAILURE on a claimed port: %v %s", err, pcp.ResultName(resp.Result))
	}
	req.Options = nil
	req.SuggestedPort = 0
	out = r.pcp.Load().srv.Handle(time.Now(), pcp.EncodeRequest(req), netip.AddrPortFrom(client, 5350), 1)
	resp, _, _ = pcp.DecodeResponse(out)
	if resp.Result != pcp.ResultSuccess || resp.ExternalPort == 51820 || resp.ExternalPort == 5351 {
		t.Fatalf("port preservation onto a listener: %s port %d", pcp.ResultName(resp.Result), resp.ExternalPort)
	}
	if resp.ExternalIP != netip.MustParseAddr("203.0.113.1") {
		t.Fatalf("external %s, want the router's own address", resp.ExternalIP)
	}
}

// A masquerade that takes its address from an interface that has none grants
// no mapping: there is nothing to pin behind. The store exists (the other rule
// has an address), so only the rule's own refusal stops it.
func TestPCPPinRefusedWithoutExternal(t *testing.T) {
	r := pcpRunner(t, `interfaces {
    eno1 { driver afpacket; address 100.64.0.1/10; address 10.50.0.1/16; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
    eno3 { driver afpacket; nat outside; }
}
nat {
    masquerade lan { from 100.64.0.0/10; to interface eno2; }
    masquerade nope { from 10.50.0.0/16; to interface eno3; }
    pcp { }
}
`)
	if r.pcp.Load() == nil {
		t.Fatal("a pcp block did not start the service")
	}
	resp, ok := pcpMap(t, r, netip.MustParseAddr("100.64.1.10"), 5000, 1, 600)
	if !ok || resp.Result != pcp.ResultSuccess || resp.ExternalIP != netip.MustParseAddr("203.0.113.1") {
		t.Fatalf("MAP behind the interface's address: ok=%v %+v", ok, resp)
	}
	resp, ok = pcpMap(t, r, netip.MustParseAddr("10.50.1.10"), 5000, 1, 600)
	if !ok || resp.Result == pcp.ResultSuccess {
		t.Fatalf("MAP behind a rule with no external: ok=%v %+v, want a refusal", ok, resp)
	}
	if n := r.natCGStore.PinnedMappings(); n != 1 {
		t.Fatalf("%d pinned mappings, want only the one behind the address", n)
	}
}
