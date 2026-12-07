package pcp

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// fakeBackend is a NAT with two rules, a fixed pool address and a port
// allocator that honours suggestions unless told a port is taken.
type fakeBackend struct {
	inside   map[uint16]bool
	subs     map[netip.Addr]Subscriber
	taken    map[uint16]bool
	pins     int
	unpins   int
	next     uint16
	status   PinStatus
	deny     func(proto uint8, inside, remote netip.AddrPort) bool
	local    map[netip.Addr]bool
	events   []LeaseEvent
	lastPin  PinReq
	existing map[netip.AddrPort]uint16 // dynamic mappings a flow already made
}

var (
	gw      = netip.MustParseAddr("100.64.0.1")
	client  = netip.MustParseAddr("100.64.1.10")
	other   = netip.MustParseAddr("100.64.1.11")
	tenant2 = netip.MustParseAddr("100.64.2.10")
	outside = netip.MustParseAddr("203.0.113.9")
	ext     = netip.MustParseAddr("198.51.100.5")
)

func newFake() *fakeBackend {
	return &fakeBackend{
		inside: map[uint16]bool{1: true},
		subs: map[netip.Addr]Subscriber{
			client: {Rule: "subs", VRF: 0}, other: {Rule: "subs", VRF: 0},
			tenant2: {Rule: "tenant2", VRF: 0},
		},
		taken: map[uint16]bool{}, next: 50000, existing: map[netip.AddrPort]uint16{},
	}
}

func (f *fakeBackend) IsInside(ifID uint16) bool { return f.inside[ifID] }
func (f *fakeBackend) IsLocal(a netip.Addr) bool { return f.local[a] }
func (f *fakeBackend) Subscriber(a netip.Addr, _ uint16) (Subscriber, bool) {
	s, ok := f.subs[a]
	return s, ok
}
func (f *fakeBackend) Pin(r PinReq) (PinGrant, PinStatus) {
	f.lastPin = r
	if f.status != PinOK {
		return PinGrant{}, f.status
	}
	f.pins++
	if p, ok := f.existing[netip.AddrPortFrom(r.InAddr, r.InPort)]; ok {
		return PinGrant{ExtAddr: ext, ExtPort: p, Created: false}, PinOK
	}
	p := r.PreferPort
	if p == 0 || f.taken[p] {
		p = f.next
		f.next++
	}
	f.taken[p] = true
	return PinGrant{ExtAddr: ext, ExtPort: p, Created: true, Token: [2]uint32{uint32(p), 0}}, PinOK
}
func (f *fakeBackend) Unpin(g PinGrant) { f.unpins++; delete(f.taken, g.ExtPort) }
func (f *fakeBackend) Filter(proto uint8, inside, remote netip.AddrPort) bool {
	if f.deny != nil {
		return !f.deny(proto, inside, remote)
	}
	return true
}
func (f *fakeBackend) Log(ev LeaseEvent) { f.events = append(f.events, ev) }

var t0 = time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)

func newServer(f *fakeBackend) *Server { return New(DefaultConfig(), f, t0) }

func mapPkt(nonce byte, iport, eport uint16, lifetime uint32, opts ...Option) []byte {
	r := &Request{Version: Version, Opcode: OpMap, Lifetime: lifetime, ClientIP: client,
		Protocol: 17, InternalPort: iport, SuggestedPort: eport, Options: opts}
	r.Nonce[0] = nonce
	return EncodeRequest(r)
}

func peerPkt(nonce byte, iport uint16, lifetime uint32, remote netip.Addr, rport uint16) []byte {
	r := &Request{Version: Version, Opcode: OpPeer, Lifetime: lifetime, ClientIP: client,
		Protocol: 6, InternalPort: iport, RemoteIP: remote, RemotePort: rport}
	r.Nonce[0] = nonce
	return EncodeRequest(r)
}

func from(a netip.Addr) netip.AddrPort { return netip.AddrPortFrom(a, 5350) }

func decode(t *testing.T, b []byte) (Response, Request) {
	t.Helper()
	if b == nil {
		t.Fatal("no response")
	}
	resp, req, err := DecodeResponse(b)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return resp, req
}

func want(t *testing.T, b []byte, result uint8) Response {
	t.Helper()
	resp, _ := decode(t, b)
	if resp.Result != result {
		t.Fatalf("result %s, want %s", ResultName(resp.Result), ResultName(result))
	}
	return resp
}

func TestServerInsideOnly(t *testing.T) {
	f := newFake()
	s := newServer(f)
	if out := s.Handle(t0, mapPkt(1, 5000, 0, 600), from(client), 2); out != nil {
		t.Fatal("request on a non-inside interface was answered")
	}
	if st := s.Stats(t0); st.DropNotInside != 1 || st.Requests != 1 {
		t.Fatalf("stats %+v", st)
	}
	// A spoofed client address from an inside host: ADDRESS_MISMATCH.
	out := s.Handle(t0, mapPkt(1, 5000, 0, 600), from(other), 1)
	resp := want(t, out, ResultAddressMismatch)
	if resp.Lifetime != LongErrorLifetime {
		t.Fatalf("lifetime %d", resp.Lifetime)
	}
	if f.pins != 0 {
		t.Fatal("a refused request pinned a mapping")
	}
}

func TestServerDecodeErrors(t *testing.T) {
	f := newFake()
	s := newServer(f)
	if out := s.Handle(t0, []byte{2}, from(client), 1); out != nil {
		t.Fatal("one-byte message answered")
	}
	if out := s.Handle(t0, []byte{2, 0x81, 0, 0}, from(client), 1); out != nil {
		t.Fatal("response answered")
	}
	v1 := mapPkt(1, 5000, 0, 600)
	v1[0] = 1
	resp := want(t, s.Handle(t0, v1, from(client), 1), ResultUnsuppVersion)
	if resp.Lifetime != LongErrorLifetime {
		t.Fatal("UNSUPP_VERSION is a long-lifetime error")
	}
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600)[:HeaderLen+MapLen-4], from(client), 1), ResultMalformedRequest)
	bad := append(mapPkt(1, 5000, 0, 600), 1, 0, 0, 40)
	want(t, s.Handle(t0, bad, from(client), 1), ResultMalformedOption)
	unk := mapPkt(1, 5000, 0, 600)
	unk[1] = 7
	want(t, s.Handle(t0, unk, from(client), 1), ResultUnsuppOpcode)
	if st := s.Stats(t0); st.DropShort != 2 {
		t.Fatalf("short drops %d", st.DropShort)
	}
}

func TestServerAnnounceAndEpoch(t *testing.T) {
	f := newFake()
	s := newServer(f)
	ann := EncodeRequest(&Request{Version: Version, Opcode: OpAnnounce, ClientIP: client})
	resp := want(t, s.Handle(t0.Add(90*time.Second), ann, from(client), 1), ResultSuccess)
	if resp.Lifetime != 0 || resp.Epoch != 90 {
		t.Fatalf("announce lifetime=%d epoch=%d", resp.Lifetime, resp.Epoch)
	}
	// A clear with something to clear restarts the epoch; an empty one does not.
	if s.Clear(netip.Addr{}, t0.Add(100*time.Second)) != 0 {
		t.Fatal("cleared leases from an empty server")
	}
	if e := s.Epoch(t0.Add(100 * time.Second)); e != 100 {
		t.Fatalf("epoch moved on an empty clear: %d", e)
	}
	want(t, s.Handle(t0.Add(100*time.Second), mapPkt(1, 5000, 0, 600), from(client), 1), ResultSuccess)
	s.Clear(netip.Addr{}, t0.Add(200*time.Second))
	if e := s.Epoch(t0.Add(205 * time.Second)); e != 5 {
		t.Fatalf("epoch after clear: %d, want 5", e)
	}
	if f.unpins != 1 {
		t.Fatalf("clear unpinned %d, want 1", f.unpins)
	}
}

func TestServerMapLifecycle(t *testing.T) {
	f := newFake()
	s := newServer(f)
	// Create with a suggestion, lifetime below the minimum.
	resp := want(t, s.Handle(t0, mapPkt(1, 5000, 40000, 60), from(client), 1), ResultSuccess)
	if resp.ExternalPort != 40000 || resp.ExternalIP != ext || resp.Lifetime != 120 {
		t.Fatalf("grant %+v", resp)
	}
	if f.lastPin.PreferPort != 40000 || f.lastPin.Proto != 17 || f.lastPin.InAddr != client || f.lastPin.InIf != 1 {
		t.Fatalf("pin request %+v", f.lastPin)
	}
	if ls := s.Leases(); len(ls) != 1 || ls[0].External.Port() != 40000 || ls[0].Client != client {
		t.Fatalf("leases %+v", ls)
	}
	// Refresh with the same nonce: lifetime clamped to the maximum, port kept,
	// no second pin. A different suggestion is ignored.
	resp = want(t, s.Handle(t0.Add(time.Minute), mapPkt(1, 5000, 41000, 1<<30), from(client), 1), ResultSuccess)
	if resp.ExternalPort != 40000 || resp.Lifetime != 86400 || f.pins != 1 {
		t.Fatalf("refresh %+v pins=%d", resp, f.pins)
	}
	// Wrong nonce: NOT_AUTHORIZED carrying the remaining lifetime.
	resp = want(t, s.Handle(t0.Add(2*time.Minute), mapPkt(2, 5000, 0, 600), from(client), 1), ResultNotAuthorized)
	if resp.Lifetime != 86400-60 {
		t.Fatalf("NOT_AUTHORIZED lifetime %d, want the remaining %d", resp.Lifetime, 86400-60)
	}
	// Delete with the wrong nonce is refused, with the right one succeeds and
	// echoes the (zero) suggested fields; a repeat is still a success.
	want(t, s.Handle(t0, mapPkt(2, 5000, 0, 0), from(client), 1), ResultNotAuthorized)
	resp = want(t, s.Handle(t0, mapPkt(1, 5000, 0, 0), from(client), 1), ResultSuccess)
	if resp.Lifetime != 0 || resp.ExternalPort != 0 || f.unpins != 1 {
		t.Fatalf("delete %+v unpins=%d", resp, f.unpins)
	}
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 0), from(client), 1), ResultSuccess)
	if len(s.Leases()) != 0 {
		t.Fatal("lease survived delete")
	}
	st := s.Stats(t0)
	if st.Created != 1 || st.Refreshed != 1 || st.Deleted != 1 || st.NonceMismatch != 2 {
		t.Fatalf("stats %+v", st)
	}
	var kinds []LeaseEventKind
	for _, e := range f.events {
		kinds = append(kinds, e.Kind)
	}
	if want := []LeaseEventKind{LeaseCreated, LeaseRefreshed, LeaseDeleted}; !slices.Equal(kinds, want) {
		t.Fatalf("log events: %v, want %v", kinds, want)
	}
}

func TestServerExpiry(t *testing.T) {
	f := newFake()
	s := newServer(f)
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 300), from(client), 1), ResultSuccess)
	want(t, s.Handle(t0, mapPkt(1, 5001, 0, 600), from(client), 1), ResultSuccess)
	if n := s.Expire(t0.Add(299 * time.Second)); n != 0 {
		t.Fatalf("expired %d early", n)
	}
	if n := s.Expire(t0.Add(300 * time.Second)); n != 1 || f.unpins != 1 {
		t.Fatalf("expired %d at 300s, unpins %d", n, f.unpins)
	}
	// The refresh moves the deadline.
	want(t, s.Handle(t0.Add(500*time.Second), mapPkt(1, 5001, 0, 600), from(client), 1), ResultSuccess)
	if n := s.Expire(t0.Add(700 * time.Second)); n != 0 {
		t.Fatal("refreshed lease expired on its old deadline")
	}
	if n := s.Expire(t0.Add(1100 * time.Second)); n != 1 {
		t.Fatalf("expired %d at the new deadline", n)
	}
	if st := s.Stats(t0); st.Expired != 2 || st.Active != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestServerPreferFailure(t *testing.T) {
	f := newFake()
	s := newServer(f)
	f.taken[40000] = true
	pf := Option{Code: OptPreferFailure}
	resp := want(t, s.Handle(t0, mapPkt(1, 5000, 40000, 600, pf), from(client), 1), ResultCannotProvideExternal)
	if resp.Lifetime != ShortErrorLifetime || f.unpins != 1 || len(s.Leases()) != 0 {
		t.Fatalf("resp %+v unpins=%d leases=%d", resp, f.unpins, len(s.Leases()))
	}
	// Without the option the same request gets another port.
	resp = want(t, s.Handle(t0, mapPkt(1, 5000, 40000, 600), from(client), 1), ResultSuccess)
	if resp.ExternalPort == 40000 {
		t.Fatal("taken port granted")
	}
	// PREFER_FAILURE on an existing lease with a different suggestion.
	want(t, s.Handle(t0, mapPkt(1, 5000, 40000, 600, pf), from(client), 1), ResultCannotProvideExternal)
	// The option is echoed on success.
	resp = want(t, s.Handle(t0, mapPkt(1, 5000, resp.ExternalPort, 600, pf), from(client), 1), ResultSuccess)
	if len(resp.Options) != 1 || resp.Options[0].Code != OptPreferFailure {
		t.Fatalf("options %+v", resp.Options)
	}
	// With lifetime 0 the option makes no sense.
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 0, pf), from(client), 1), ResultMalformedOption)
	// On PEER it is not defined.
	p := &Request{Version: Version, Opcode: OpPeer, Lifetime: 600, ClientIP: client, Protocol: 6,
		InternalPort: 1, RemoteIP: outside, RemotePort: 443, Options: []Option{pf}}
	want(t, s.Handle(t0, EncodeRequest(p), from(client), 1), ResultUnsuppOption)
}

func TestServerOptions(t *testing.T) {
	f := newFake()
	s := newServer(f)
	// FILTER is deferred: UNSUPP_OPTION.
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, Option{Code: OptFilter, Data: make([]byte, 20)}), from(client), 1), ResultUnsuppOption)
	// Unknown mandatory: UNSUPP_OPTION; unknown optional: ignored.
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, Option{Code: 9}), from(client), 1), ResultUnsuppOption)
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, Option{Code: 200, Data: []byte{1}}), from(client), 1), ResultSuccess)
	if f.pins != 1 {
		t.Fatalf("pins %d", f.pins)
	}
}

func TestServerThirdParty(t *testing.T) {
	f := newFake()
	s := newServer(f)
	tp := func(a netip.Addr) Option {
		v := a.As16()
		return Option{Code: OptThirdParty, Data: v[:]}
	}
	// Off by default.
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, tp(other)), from(client), 1), ResultUnsuppOption)
	cfg := DefaultConfig()
	cfg.ThirdParty = true
	s.SetConfig(cfg)
	// Naming yourself is malformed (section 13.1).
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, tp(client)), from(client), 1), ResultMalformedRequest)
	// Another tenant's host: refused.
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, tp(tenant2)), from(client), 1), ResultNotAuthorized)
	// A host with no rule at all: dropped.
	if out := s.Handle(t0, mapPkt(1, 5000, 0, 600, tp(netip.MustParseAddr("10.9.9.9"))), from(client), 1); out != nil {
		t.Fatal("third-party for a non-subscriber answered")
	}
	// Same rule: the mapping is for the target, the lease records the client.
	resp := want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, tp(other)), from(client), 1), ResultSuccess)
	if f.lastPin.InAddr != other || len(resp.Options) != 1 || resp.Options[0].Code != OptThirdParty {
		t.Fatalf("pin %+v options %+v", f.lastPin, resp.Options)
	}
	ls := s.Leases()
	if ls[0].Internal.Addr() != other || ls[0].Client != client {
		t.Fatalf("lease %+v", ls[0])
	}
	// Bad option length.
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, Option{Code: OptThirdParty, Data: []byte{1, 2}}), from(client), 1), ResultMalformedOption)
	if st := s.Stats(t0); st.ThirdPartyRefused != 2 {
		t.Fatalf("third-party refusals %d", st.ThirdPartyRefused)
	}
}

func TestServerProtocolRules(t *testing.T) {
	f := newFake()
	s := newServer(f)
	mk := func(proto uint8, port uint16) []byte {
		r := &Request{Version: Version, Opcode: OpMap, Lifetime: 600, ClientIP: client, Protocol: proto, InternalPort: port}
		return EncodeRequest(r)
	}
	want(t, s.Handle(t0, mk(0, 5000), from(client), 1), ResultMalformedRequest)
	want(t, s.Handle(t0, mk(0, 0), from(client), 1), ResultUnsuppProtocol)
	want(t, s.Handle(t0, mk(17, 0), from(client), 1), ResultUnsuppProtocol)
	want(t, s.Handle(t0, mk(1, 5000), from(client), 1), ResultUnsuppProtocol)
	want(t, s.Handle(t0, mk(6, 5000), from(client), 1), ResultSuccess)
	// Never suggest the PCP ports themselves.
	resp := want(t, s.Handle(t0, mapPkt(1, 6000, 5351, 600), from(client), 1), ResultSuccess)
	if resp.ExternalPort == 5351 || f.lastPin.PreferPort != 0 {
		t.Fatalf("5351 suggestion honoured: %+v", resp)
	}
}

// Section 11.3: 5350 and 5351 are never mapped, so a client that asked for
// one of them with PREFER_FAILURE must hear CANNOT_PROVIDE_EXTERNAL, not
// SUCCESS with some other port. Clearing the suggestion before the check made
// "suggested != granted" false, and the other port went out as SUCCESS.
func TestServerPreferFailureOnPCPPorts(t *testing.T) {
	pf := Option{Code: OptPreferFailure}
	for _, port := range []uint16{5350, 5351} {
		f := newFake()
		s := newServer(f)
		resp := want(t, s.Handle(t0, mapPkt(1, 6000, port, 600, pf), from(client), 1), ResultCannotProvideExternal)
		if resp.Lifetime != ShortErrorLifetime || len(s.Leases()) != 0 || f.pins != f.unpins {
			t.Fatalf("port %d: resp %+v leases=%d pins=%d unpins=%d", port, resp, len(s.Leases()), f.pins, f.unpins)
		}
		// A lease that exists already: the refresh asking for the PCP port
		// with PREFER_FAILURE fails the same way, and the lease stays.
		ok := want(t, s.Handle(t0, mapPkt(1, 6000, 0, 600), from(client), 1), ResultSuccess)
		want(t, s.Handle(t0, mapPkt(1, 6000, port, 600, pf), from(client), 1), ResultCannotProvideExternal)
		if ls := s.Leases(); len(ls) != 1 || ls[0].External.Port() != ok.ExternalPort {
			t.Fatalf("port %d: lease after refused refresh %+v", port, ls)
		}
	}
}

func TestServerAdmissionAndPolicy(t *testing.T) {
	f := newFake()
	s := newServer(f)
	stranger := netip.MustParseAddr("10.9.9.9")
	r := &Request{Version: Version, Opcode: OpMap, Lifetime: 600, ClientIP: stranger, Protocol: 17, InternalPort: 5000}
	if out := s.Handle(t0, EncodeRequest(r), from(stranger), 1); out != nil {
		t.Fatal("non-subscriber answered")
	}
	if st := s.Stats(t0); st.DropNotSubscriber != 1 {
		t.Fatalf("stats %+v", st)
	}
	f.deny = func(proto uint8, inside, remote netip.AddrPort) bool {
		return proto == 6 && inside.Port() == 25
	}
	mk := func(proto uint8, port uint16) []byte {
		return EncodeRequest(&Request{Version: Version, Opcode: OpMap, Lifetime: 600, ClientIP: client, Protocol: proto, InternalPort: port})
	}
	resp := want(t, s.Handle(t0, mk(6, 25), from(client), 1), ResultNotAuthorized)
	if resp.Lifetime != LongErrorLifetime || f.pins != 0 {
		t.Fatalf("denied %+v pins=%d", resp, f.pins)
	}
	want(t, s.Handle(t0, mk(17, 25), from(client), 1), ResultSuccess)
	// A delete is never subject to the filter: releasing is always allowed.
	f.deny = func(uint8, netip.AddrPort, netip.AddrPort) bool { return true }
	del := &Request{Version: Version, Opcode: OpMap, ClientIP: client, Protocol: 17, InternalPort: 25}
	want(t, s.Handle(t0, EncodeRequest(del), from(client), 1), ResultSuccess)
}

func TestServerQuotas(t *testing.T) {
	f := newFake()
	s := newServer(f)
	cfg := DefaultConfig()
	cfg.MaxMappings = 2
	s.SetConfig(cfg)
	want(t, s.Handle(t0, mapPkt(1, 1, 0, 600), from(client), 1), ResultSuccess)
	want(t, s.Handle(t0, mapPkt(1, 2, 0, 600), from(client), 1), ResultSuccess)
	resp := want(t, s.Handle(t0, mapPkt(1, 3, 0, 600), from(client), 1), ResultUserExQuota)
	if resp.Lifetime != ShortErrorLifetime {
		t.Fatalf("USER_EX_QUOTA lifetime %d", resp.Lifetime)
	}
	// Another subscriber is unaffected.
	r := &Request{Version: Version, Opcode: OpMap, Lifetime: 600, ClientIP: other, Protocol: 17, InternalPort: 1}
	want(t, s.Handle(t0, EncodeRequest(r), from(other), 1), ResultSuccess)
	// Deleting one frees the slot.
	want(t, s.Handle(t0, mapPkt(1, 1, 0, 0), from(client), 1), ResultSuccess)
	want(t, s.Handle(t0, mapPkt(1, 3, 0, 600), from(client), 1), ResultSuccess)
	// The store's own quotas and exhaustion.
	r.InternalPort = 9
	f.status = PinQuota
	want(t, s.Handle(t0, EncodeRequest(r), from(other), 1), ResultUserExQuota)
	f.status = PinNoResources
	resp = want(t, s.Handle(t0, EncodeRequest(r), from(other), 1), ResultNoResources)
	if resp.Lifetime != ShortErrorLifetime {
		t.Fatalf("NO_RESOURCES lifetime %d", resp.Lifetime)
	}
	f.status = PinBusy
	want(t, s.Handle(t0, EncodeRequest(r), from(other), 1), ResultNoResources)
	if st := s.Stats(t0); st.BackendBusy != 1 {
		t.Fatalf("busy %d", st.BackendBusy)
	}
}

func TestServerPeer(t *testing.T) {
	f := newFake()
	s := newServer(f)
	// Invalid remote peers.
	want(t, s.Handle(t0, peerPkt(1, 5000, 600, outside, 0), from(client), 1), ResultMalformedRequest)
	want(t, s.Handle(t0, peerPkt(1, 5000, 600, netip.IPv4Unspecified(), 443), from(client), 1), ResultMalformedRequest)
	want(t, s.Handle(t0, peerPkt(1, 5000, 600, netip.MustParseAddr("2001:db8::1"), 443), from(client), 1), ResultMalformedRequest)
	// PEER on a socket whose outbound flow already holds a mapping adopts it.
	f.existing[netip.AddrPortFrom(client, 5000)] = 61000
	resp := want(t, s.Handle(t0, peerPkt(1, 5000, 600, outside, 443), from(client), 1), ResultSuccess)
	if resp.ExternalPort != 61000 {
		t.Fatalf("peer did not return the flow's port: %+v", resp)
	}
	_, rr := decode(t, s.Handle(t0, peerPkt(1, 5000, 600, outside, 443), from(client), 1))
	if rr.RemoteIP != outside || rr.RemotePort != 443 || rr.Protocol != 6 {
		t.Fatalf("peer echo %+v", rr)
	}
	ls := s.Leases()
	if len(ls) != 1 || ls[0].Remote != netip.AddrPortFrom(outside, 443) || ls[0].Opcode != OpPeer {
		t.Fatalf("lease %+v", ls)
	}
	// A MAP may not delete a PEER-created lease; a PEER may.
	m := &Request{Version: Version, Opcode: OpMap, ClientIP: client, Protocol: 6, InternalPort: 5000}
	m.Nonce[0] = 1
	want(t, s.Handle(t0, EncodeRequest(m), from(client), 1), ResultNotAuthorized)
	want(t, s.Handle(t0, peerPkt(1, 5000, 0, outside, 443), from(client), 1), ResultSuccess)
	if f.unpins != 1 {
		t.Fatalf("unpins %d", f.unpins)
	}
	if st := s.Stats(t0); st.Adopted != 1 || st.Peer != 6 {
		t.Fatalf("stats %+v", st)
	}
}

func TestServerRateLimit(t *testing.T) {
	f := newFake()
	s := newServer(f)
	ann := EncodeRequest(&Request{Version: Version, Opcode: OpAnnounce, ClientIP: client})
	got := 0
	for i := 0; i < 40; i++ {
		if s.Handle(t0, ann, from(client), 1) != nil {
			got++
		}
	}
	if got != 16 {
		t.Fatalf("%d of 40 back-to-back requests answered, want the burst of 16", got)
	}
	// Another client has its own bucket.
	o := EncodeRequest(&Request{Version: Version, Opcode: OpAnnounce, ClientIP: other})
	if s.Handle(t0, o, from(other), 1) == nil {
		t.Fatal("second client limited by the first's flood")
	}
	// A second later the first client has four more.
	got = 0
	for i := 0; i < 10; i++ {
		if s.Handle(t0.Add(time.Second), ann, from(client), 1) != nil {
			got++
		}
	}
	if got != 4 {
		t.Fatalf("%d answered after one second, want 4", got)
	}
	if st := s.Stats(t0); st.DropRateLimited != 24+6 {
		t.Fatalf("rate-limited %d", st.DropRateLimited)
	}
}

func TestServerResetAndClearOne(t *testing.T) {
	f := newFake()
	s := newServer(f)
	want(t, s.Handle(t0, mapPkt(1, 1, 0, 600), from(client), 1), ResultSuccess)
	r := &Request{Version: Version, Opcode: OpMap, Lifetime: 600, ClientIP: other, Protocol: 17, InternalPort: 1}
	want(t, s.Handle(t0, EncodeRequest(r), from(other), 1), ResultSuccess)
	if n := s.Clear(other, t0); n != 1 || f.unpins != 1 || len(s.Leases()) != 1 {
		t.Fatalf("clear one: n=%d unpins=%d leases=%d", n, f.unpins, len(s.Leases()))
	}
	// Reset forgets without unpinning: the store the pins lived in is gone.
	if n := s.Reset(t0.Add(time.Hour), nil); n != 1 || f.unpins != 1 || len(s.Leases()) != 0 {
		t.Fatalf("reset: n=%d unpins=%d leases=%d", n, f.unpins, len(s.Leases()))
	}
	if e := s.Epoch(t0.Add(time.Hour + 3*time.Second)); e != 3 {
		t.Fatalf("epoch after reset %d", e)
	}
	if n := s.Expire(t0.Add(2 * time.Hour)); n != 0 {
		t.Fatalf("expired %d forgotten leases", n)
	}
}

// Nothing is answered to a source that is not a subscriber, whatever the
// request: an error reply is a datagram the router would emit toward an
// address the sender chose, and every check before admission runs on bytes
// the sender wrote. (Review after d6ecb94: ANNOUNCE, UNSUPP_VERSION,
// MALFORMED_REQUEST and ADDRESS_MISMATCH were all reflected pre-admission.)
func TestServerSilentBeforeAdmission(t *testing.T) {
	f := newFake()
	s := newServer(f)
	stranger := netip.MustParseAddr("10.9.9.9") // inside interface, no rule
	announce := EncodeRequest(&Request{Version: Version, Opcode: OpAnnounce, ClientIP: stranger})
	v1 := mapPkt(1, 5000, 0, 600)
	v1[0] = 1
	spoofed := mapPkt(1, 5000, 0, 600) // ClientIP is client, source is not
	for name, pkt := range map[string][]byte{"announce": announce, "version": v1,
		"malformed": []byte{2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, "spoofed": spoofed} {
		if out := s.Handle(t0, pkt, from(stranger), 1); out != nil {
			t.Fatalf("%s from a non-subscriber was answered", name)
		}
	}
	// The router's own inside address is inside the rule's prefix in the
	// fake too; a request claiming to be the gateway is just as silent.
	f.subs[gw] = Subscriber{Rule: "subs"}
	f.local = map[netip.Addr]bool{gw: true}
	if out := s.Handle(t0, EncodeRequest(&Request{Version: Version, Opcode: OpAnnounce, ClientIP: gw}), from(gw), 1); out != nil {
		t.Fatal("a request from the gateway's own address was answered")
	}
	if st := s.Stats(t0); st.DropNotSubscriber != 5 || st.Requests != 5 {
		t.Fatalf("stats %+v", st)
	}
	// A subscriber still gets its error replies.
	want(t, s.Handle(t0, v1, from(client), 1), ResultUnsuppVersion)
	want(t, s.Handle(t0, announce, from(client), 1), ResultAddressMismatch)
}

func TestServerLocalTarget(t *testing.T) {
	f := newFake()
	s := newServer(f)
	cfg := DefaultConfig()
	cfg.ThirdParty = true
	s.SetConfig(cfg)
	bcast := netip.MustParseAddr("100.127.255.255")
	f.subs[gw] = Subscriber{Rule: "subs"}
	f.subs[bcast] = Subscriber{Rule: "subs"}
	f.local = map[netip.Addr]bool{gw: true, bcast: true}
	tp := func(a netip.Addr) Option {
		v := a.As16()
		return Option{Code: OptThirdParty, Data: v[:]}
	}
	for _, target := range []netip.Addr{gw, bcast} {
		resp := want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, tp(target)), from(client), 1), ResultNotAuthorized)
		if resp.Lifetime != LongErrorLifetime {
			t.Fatalf("lifetime %d", resp.Lifetime)
		}
	}
	if st := s.Stats(t0); st.LocalTarget != 2 || f.pins != 0 {
		t.Fatalf("stats %+v pins %d", st, f.pins)
	}
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600, tp(other)), from(client), 1), ResultSuccess)
}

func TestServerOversizeIsMalformed(t *testing.T) {
	s := newServer(newFake())
	pkt := append(mapPkt(1, 5000, 0, 600), make([]byte, MaxMessage)...)
	want(t, s.Handle(t0, pkt, from(client), 1), ResultMalformedRequest)
}

func TestServerBroadcastPeerRefused(t *testing.T) {
	s := newServer(newFake())
	want(t, s.Handle(t0, peerPkt(1, 6000, 600, netip.MustParseAddr("255.255.255.255"), 53), from(client), 1), ResultMalformedRequest)
}

// A MAP over a PEER-created mapping is an explicit inbound mapping of it
// (section 11.4 item 4): the lease becomes a MAP lease, so the MAP that
// refreshed it can also delete it. Before this the refresh was accepted and
// the delete refused, which left a client unable to release what it held.
func TestServerMapPromotesPeerLease(t *testing.T) {
	f := newFake()
	s := newServer(f)
	want(t, s.Handle(t0, peerPkt(1, 6000, 600, outside, 53), from(client), 1), ResultSuccess)
	mp := func(lifetime uint32) []byte {
		r := &Request{Version: Version, Opcode: OpMap, Lifetime: lifetime, ClientIP: client, Protocol: 6, InternalPort: 6000}
		r.Nonce[0] = 1
		return EncodeRequest(r)
	}
	want(t, s.Handle(t0, mp(600), from(client), 1), ResultSuccess)
	if ls := s.Leases(); len(ls) != 1 || ls[0].Opcode != OpMap || !ls[0].Remote.IsValid() {
		t.Fatalf("leases %+v", ls)
	}
	// A PEER refresh keeps it a MAP; a PEER delete cannot take it away.
	want(t, s.Handle(t0, peerPkt(1, 6000, 600, outside, 53), from(client), 1), ResultSuccess)
	want(t, s.Handle(t0, peerPkt(1, 6000, 0, outside, 53), from(client), 1), ResultNotAuthorized)
	if ls := s.Leases(); len(ls) != 1 || ls[0].Opcode != OpMap {
		t.Fatalf("leases %+v", ls)
	}
	want(t, s.Handle(t0, mp(0), from(client), 1), ResultSuccess)
	if len(s.Leases()) != 0 || f.unpins != 1 {
		t.Fatalf("leases %d unpins %d", len(s.Leases()), f.unpins)
	}
}

// A PEER carrying a MAP lease's nonce refreshes the lease (section 12.3), and
// that is all it does: the lease stays a MAP and gains no remote peer. It used
// to take the PEER's remote, so the lease listing showed an inbound mapping as
// if it were tied to one outside host.
func TestServerPeerRefreshLeavesMapLeaseWithoutRemote(t *testing.T) {
	f := newFake()
	s := newServer(f)
	// peerPkt speaks TCP, so the MAP is a TCP one: the same lease key.
	mp := &Request{Version: Version, Opcode: OpMap, Lifetime: 600, ClientIP: client, Protocol: 6, InternalPort: 5000}
	mp.Nonce[0] = 1
	want(t, s.Handle(t0, EncodeRequest(mp), from(client), 1), ResultSuccess)
	want(t, s.Handle(t0.Add(time.Minute), peerPkt(1, 5000, 900, outside, 53), from(client), 1), ResultSuccess)
	ls := s.Leases()
	if len(ls) != 1 || ls[0].Opcode != OpMap {
		t.Fatalf("leases %+v, want the one MAP lease", ls)
	}
	if ls[0].Remote.IsValid() {
		t.Errorf("the MAP lease took the refreshing PEER's remote %v", ls[0].Remote)
	}
	if got := ls[0].Expires.Sub(t0.Add(time.Minute)); got != 900*time.Second {
		t.Errorf("the PEER did not refresh the lease: %v left, want 15m", got)
	}

	// A PEER lease still follows its own refreshes.
	want(t, s.Handle(t0, peerPkt(2, 6000, 600, outside, 53), from(client), 1), ResultSuccess)
	want(t, s.Handle(t0, peerPkt(2, 6000, 600, outside, 54), from(client), 1), ResultSuccess)
	for _, l := range s.Leases() {
		if l.Opcode == OpPeer && l.Remote.Port() != 54 {
			t.Errorf("a PEER lease did not take its refresh's remote: %v", l.Remote)
		}
	}
}

// Reset runs the backend's store swap under the server lock, before the
// leases are dropped: a request cannot slip between the two.
func TestServerResetSwapsUnderLock(t *testing.T) {
	f := newFake()
	s := newServer(f)
	want(t, s.Handle(t0, mapPkt(1, 5000, 0, 600), from(client), 1), ResultSuccess)
	swapped := false
	s.Reset(t0.Add(time.Minute), func() {
		if len(s.leases) != 1 {
			t.Errorf("swap ran after the leases were dropped")
		}
		if s.mu.TryLock() {
			t.Errorf("swap ran without the server lock")
			s.mu.Unlock()
		}
		swapped = true
	})
	if !swapped || len(s.leases) != 0 || f.unpins != 0 {
		t.Fatalf("swapped=%v leases=%d unpins=%d", swapped, len(s.leases), f.unpins)
	}
}
