package pcp

import (
	"container/heap"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Server is the PCP request state machine: leases, nonces, lifetimes, rate
// limits and counters. It holds no sockets and no store of its own; the
// Backend pins and unpins NAT mappings and answers the policy questions, so
// the whole protocol is unit-testable against a fake.
//
// Every method is safe for concurrent use. In the daemon one goroutine calls
// Handle and Expire; the API goroutine calls Leases, Stats and Clear.

// Config is the operator's `nat { pcp { ... } }` stanza, resolved.
type Config struct {
	MinLifetime uint32 // seconds; a shorter non-zero request is raised to this
	MaxLifetime uint32 // seconds; a longer request is clamped to this
	// MaxMappings is the per-subscriber cap on PCP leases. The runner always
	// passes a positive value (the config default is 32); 0 disables the cap
	// and exists for tests only.
	MaxMappings int
	// ThirdParty allows the THIRD_PARTY option; the target must be admitted
	// by the same NAT rule as the requester.
	ThirdParty bool
	// RatePerClient is the per-client request budget in requests per second
	// (burst 4x); 0 disables the per-client limit.
	RatePerClient float64
	// RateGlobal is the whole-server budget in requests per second (burst
	// 4x); 0 disables it.
	RateGlobal float64
}

// DefaultConfig is what the stanza means with every leaf omitted.
func DefaultConfig() Config {
	return Config{MinLifetime: 120, MaxLifetime: 86400, MaxMappings: 32,
		RatePerClient: 4, RateGlobal: 2000}
}

// Subscriber is what the backend knows about an inside address that a NAT
// rule admits.
type Subscriber struct {
	Rule string // rule name; third-party requests must stay inside one rule
	VRF  uint32 // the table the address lives in; part of the lease key
	// ExtAddr is the rule's single external address, or the zero Addr when
	// the pool decides (a cgnat rule).
	ExtAddr netip.Addr
}

// PinReq asks the backend to hold a mapping for an inside socket.
type PinReq struct {
	Proto      uint8
	InAddr     netip.Addr
	InPort     uint16
	VRF        uint32
	InIf       uint16 // inside interface the request arrived on
	ExtAddr    netip.Addr
	PreferPort uint16
}

// PinGrant is a held mapping. Token is opaque to the server and is handed
// back to Unpin unchanged.
type PinGrant struct {
	ExtAddr netip.Addr
	ExtPort uint16
	Created bool
	Token   [2]uint32
}

// PinStatus is the backend's refusal, in the server's terms.
type PinStatus uint8

const (
	PinOK PinStatus = iota
	PinQuota
	PinNoResources
	PinBusy // another lease pins the mapping, or it is mid-release on a worker
	PinUnavailable
)

// Backend is what the server needs from the NAT.
type Backend interface {
	// IsInside reports whether the interface carries the nat inside role.
	IsInside(ifID uint16) bool
	// Subscriber resolves an inside address arriving on ifID to the rule that
	// admits it, ok=false when no rule does.
	Subscriber(addr netip.Addr, ifID uint16) (Subscriber, bool)
	// IsLocal reports whether addr is the router's own (an interface address,
	// or the network or broadcast address of a configured prefix). Such an
	// address can sit inside a rule's `from` prefix, but a mapping to it is
	// never a subscriber's and is refused.
	IsLocal(addr netip.Addr) bool
	Pin(PinReq) (PinGrant, PinStatus)
	Unpin(PinGrant)
	// Filter is the operator's policy over what may be requested: the
	// protocol, the inside endpoint being exposed and the remote peer
	// (unspecified for MAP). true permits.
	Filter(proto uint8, inside, remote netip.AddrPort) bool
	// Log records a lease event for the attribution log.
	Log(ev LeaseEvent)
}

// LeaseEventKind is what happened to a lease.
type LeaseEventKind uint8

const (
	LeaseCreated LeaseEventKind = iota + 1
	LeaseRefreshed
	LeaseDeleted // the client released it (lifetime 0)
	LeaseExpired
	LeaseCleared // the operator cleared it, or the server forgot it
)

// LeaseEvent is one lease lifecycle event for the NAT attribution log.
type LeaseEvent struct {
	Kind  LeaseEventKind
	Lease LeaseInfo
}

// LeaseInfo is a lease as shown to the operator.
type LeaseInfo struct {
	Opcode   uint8
	Proto    uint8
	VRF      uint32
	Internal netip.AddrPort
	External netip.AddrPort
	Remote   netip.AddrPort // PEER only
	Client   netip.Addr
	Created  time.Time
	Expires  time.Time
}

type leaseKey struct {
	vrf    uint32
	proto  uint8
	inAddr netip.Addr
	inPort uint16
}

type lease struct {
	key     leaseKey
	opcode  uint8
	nonce   Nonce
	client  netip.Addr
	remote  netip.AddrPort
	grant   PinGrant
	created time.Time
	expires time.Time
	heapIdx int
}

type leaseHeap []*lease

func (h leaseHeap) Len() int           { return len(h) }
func (h leaseHeap) Less(i, j int) bool { return h[i].expires.Before(h[j].expires) }
func (h leaseHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].heapIdx = i; h[j].heapIdx = j }
func (h *leaseHeap) Push(x any)        { l := x.(*lease); l.heapIdx = len(*h); *h = append(*h, l) }
func (h *leaseHeap) Pop() any {
	old := *h
	n := len(old)
	l := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	l.heapIdx = -1
	return l
}
func (h leaseHeap) peek() *lease     { return h[0] }
func (h *leaseHeap) remove(l *lease) { heap.Remove(h, l.heapIdx) }
func (h *leaseHeap) fix(l *lease)    { heap.Fix(h, l.heapIdx) }

// bucket is a token bucket; tokens are fractional so low rates work.
type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) take(now time.Time, rate, burst float64) bool {
	if rate <= 0 {
		return true
	}
	if b.last.IsZero() {
		b.tokens = burst
	} else if el := now.Sub(b.last); el > 0 {
		b.tokens += el.Seconds() * rate
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	if now.After(b.last) {
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// maxClientBuckets bounds the per-client limiter table. Beyond it the oldest
// idle entries are dropped on the next Expire tick; a flood from many spoofed
// inside addresses therefore costs a bounded amount of memory.
const maxClientBuckets = 4096

// Stats are the server's counters. Everything an operator needs to answer
// "why did the client not get a mapping" without a packet capture.
type Stats struct {
	Requests  uint64 // datagrams handed to the server
	Announce  uint64
	Map       uint64
	Peer      uint64
	Responses [ResultExcessiveRemotePeers + 1]uint64 // by result code
	// Silent drops, by reason.
	DropNotInside     uint64 // arrived on an interface without the nat inside role
	DropNotSubscriber uint64 // client (or third-party target) matches no NAT rule
	DropRateLimited   uint64
	DropQueueFull     uint64 // the worker-to-server queue was full
	DropShort         uint64 // shorter than a header, or a response (R bit set)
	// Refusals worth their own line.
	FilterDenied      uint64
	ThirdPartyRefused uint64
	LocalTarget       uint64 // the inside host named is the router itself
	NonceMismatch     uint64
	AddressMismatch   uint64
	BackendBusy       uint64
	// Lease lifecycle.
	Created   uint64
	Adopted   uint64 // pin took over a mapping outbound traffic had made
	Refreshed uint64
	Deleted   uint64
	Expired   uint64
	Cleared   uint64 // dropped by Clear (operator) or Reset (store rebuilt)
	Active    int
	Epoch     uint32
}

// Server is one PCP server instance. Construct with New.
type Server struct {
	mu      sync.Mutex
	cfg     Config
	backend Backend
	leases  map[leaseKey]*lease
	perSub  map[subKey]int
	expiry  leaseHeap
	clients map[netip.Addr]*bucket
	global  bucket
	epoch   time.Time

	stats struct {
		requests, announce, mapN, peer                                                  atomic.Uint64
		responses                                                                       [ResultExcessiveRemotePeers + 1]atomic.Uint64
		notInside, notSubscriber, rateLimited, queueFull, short                         atomic.Uint64
		filterDenied, thirdPartyRefused, localTarget, nonceMismatch, addrMismatch, busy atomic.Uint64
		created, adopted, refreshed, deleted, expired, cleared                          atomic.Uint64
	}
}

type subKey struct {
	vrf  uint32
	addr netip.Addr
}

// New builds a server. now is the epoch base (section 8.5: seconds since the
// server's mapping state was last reset).
func New(cfg Config, backend Backend, now time.Time) *Server {
	return &Server{
		cfg: cfg, backend: backend,
		leases:  make(map[leaseKey]*lease),
		perSub:  make(map[subKey]int),
		clients: make(map[netip.Addr]*bucket),
		epoch:   now,
	}
}

// SetConfig applies a new stanza live. Existing leases keep their granted
// lifetimes; the new limits apply to the next request.
func (s *Server) SetConfig(cfg Config) {
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

// Config returns the active stanza.
func (s *Server) Config() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// Epoch is the RFC 6887 epoch: seconds since the last state reset.
func (s *Server) Epoch(now time.Time) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epochLocked(now)
}

func (s *Server) epochLocked(now time.Time) uint32 {
	d := now.Sub(s.epoch)
	if d < 0 {
		return 0
	}
	return uint32(d / time.Second)
}

// Reset forgets every lease WITHOUT unpinning (the store that held the pins
// is gone) and restarts the epoch, so clients notice (section 8.5) and
// re-request. Called when the NAT store is rebuilt; swap, when not nil, is
// run under the server lock BEFORE the leases are dropped, and is where the
// backend re-points itself at the new store. Doing the swap anywhere else
// leaves a window in which a request pins into the new store and is then
// forgotten here (a leaked pin), or unpins an old token into the new one.
func (s *Server) Reset(now time.Time, swap func()) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if swap != nil {
		swap()
	}
	n := len(s.leases)
	for k, l := range s.leases {
		s.backend.Log(LeaseEvent{Kind: LeaseCleared, Lease: l.info()})
		delete(s.leases, k)
	}
	s.expiry = s.expiry[:0]
	s.perSub = make(map[subKey]int)
	s.epoch = now
	s.stats.cleared.Add(uint64(n))
	return n
}

// Clear deletes leases, unpinning each: every lease when inside is the zero
// Addr, otherwise one inside host's. The epoch restarts when anything was
// dropped, because a client whose mapping vanished must learn that.
func (s *Server) Clear(inside netip.Addr, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, l := range s.leases {
		if inside.IsValid() && !inside.IsUnspecified() && l.key.inAddr != inside {
			continue
		}
		s.dropLocked(l, LeaseCleared)
		delete(s.leases, k)
		n++
	}
	if n > 0 {
		s.epoch = now
	}
	s.stats.cleared.Add(uint64(n))
	return n
}

// dropLocked unpins and unindexes a lease; the caller removes it from the
// map (or is iterating it).
func (s *Server) dropLocked(l *lease, kind LeaseEventKind) {
	if l.heapIdx >= 0 {
		s.expiry.remove(l)
	}
	s.backend.Unpin(l.grant)
	sk := subKey{l.key.vrf, l.key.inAddr}
	if s.perSub[sk] <= 1 {
		delete(s.perSub, sk)
	} else {
		s.perSub[sk]--
	}
	s.backend.Log(LeaseEvent{Kind: kind, Lease: l.info()})
}

// Expire releases every lease whose lifetime has passed, and trims the
// per-client limiter table. Call it about once a second.
func (s *Server) Expire(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for len(s.expiry) > 0 && !s.expiry.peek().expires.After(now) {
		l := s.expiry.peek()
		s.dropLocked(l, LeaseExpired)
		delete(s.leases, l.key)
		n++
	}
	s.stats.expired.Add(uint64(n))
	if len(s.clients) > maxClientBuckets {
		for a, b := range s.clients {
			if now.Sub(b.last) > 10*time.Second {
				delete(s.clients, a)
			}
		}
		// Still over after dropping the idle ones: a flood from many
		// addresses. Drop arbitrarily; a bucket restarts full, which is a
		// burst of 4x the rate, and that is the price of bounded memory.
		for a := range s.clients {
			if len(s.clients) <= maxClientBuckets/2 {
				break
			}
			delete(s.clients, a)
		}
	}
	return n
}

// Leases returns a snapshot of every lease, unordered.
func (s *Server) Leases() []LeaseInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]LeaseInfo, 0, len(s.leases))
	for _, l := range s.leases {
		out = append(out, l.info())
	}
	return out
}

// Stats returns a snapshot of the counters.
func (s *Server) Stats(now time.Time) Stats {
	st := &s.stats
	var out Stats
	out.Requests, out.Announce, out.Map, out.Peer = st.requests.Load(), st.announce.Load(), st.mapN.Load(), st.peer.Load()
	for i := range st.responses {
		out.Responses[i] = st.responses[i].Load()
	}
	out.DropNotInside, out.DropNotSubscriber, out.DropRateLimited = st.notInside.Load(), st.notSubscriber.Load(), st.rateLimited.Load()
	out.DropQueueFull, out.DropShort = st.queueFull.Load(), st.short.Load()
	out.FilterDenied, out.ThirdPartyRefused, out.NonceMismatch = st.filterDenied.Load(), st.thirdPartyRefused.Load(), st.nonceMismatch.Load()
	out.AddressMismatch, out.BackendBusy, out.LocalTarget = st.addrMismatch.Load(), st.busy.Load(), st.localTarget.Load()
	out.Created, out.Adopted, out.Refreshed = st.created.Load(), st.adopted.Load(), st.refreshed.Load()
	out.Deleted, out.Expired, out.Cleared = st.deleted.Load(), st.expired.Load(), st.cleared.Load()
	s.mu.Lock()
	out.Active = len(s.leases)
	out.Epoch = s.epochLocked(now)
	s.mu.Unlock()
	return out
}

// NoteQueueFull counts a datagram the transport had to drop before the
// server saw it. It counts as a request too, so that requests stay the sum
// of replies and drops.
func (s *Server) NoteQueueFull() {
	s.stats.requests.Add(1)
	s.stats.queueFull.Add(1)
}

// NoteNotInside is the transport's counterpart to Handle's own inside check,
// for a datagram it dropped before copying it.
func (s *Server) NoteNotInside() {
	s.stats.requests.Add(1)
	s.stats.notInside.Add(1)
}

func (l *lease) info() LeaseInfo {
	return LeaseInfo{
		Opcode: l.opcode, Proto: l.key.proto, VRF: l.key.vrf,
		Internal: netip.AddrPortFrom(l.key.inAddr, l.key.inPort),
		External: netip.AddrPortFrom(l.grant.ExtAddr, l.grant.ExtPort),
		Remote:   l.remote, Client: l.client, Created: l.created, Expires: l.expires,
	}
}

// Handle processes one request datagram and returns the response to send,
// or nil for a silent drop. src is the datagram's source, inIf the interface
// it arrived on.
//
// Nothing is answered until the SOURCE is known to be a subscriber on an
// inside interface: an error reply is still a datagram the router emits
// toward an address a stranger chose, and the checks before it (version,
// shape, client address) all run on bytes that stranger wrote.
func (s *Server) Handle(now time.Time, pkt []byte, src netip.AddrPort, inIf uint16) []byte {
	s.stats.requests.Add(1)
	// Section 8.2: a request that did not come in on an inside interface is
	// silently ignored. This is the whole of the RFC's threat model and the
	// reason the server is not a reflector toward the internet.
	if !s.backend.IsInside(inIf) {
		s.stats.notInside.Add(1)
		return nil
	}
	if _, ok := s.backend.Subscriber(src.Addr(), inIf); !ok || s.backend.IsLocal(src.Addr()) {
		s.stats.notSubscriber.Add(1)
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.admitLocked(src.Addr(), now) {
		s.stats.rateLimited.Add(1)
		return nil
	}
	req, err := DecodeRequest(pkt)
	epoch := s.epochLocked(now)
	if err == nil && len(pkt) > MaxMessage {
		// Section 7: 1100 bytes is the ceiling on both sides. The decoder
		// stops at the options it understands, so a longer datagram would
		// otherwise pass on whatever prefix parsed.
		err = ErrMalformed
	}
	switch err {
	case nil:
	case ErrTooShort, ErrIsResponse:
		s.stats.short.Add(1)
		return nil
	case ErrUnsuppVersion:
		return s.errorReply(&req, ResultUnsuppVersion, epoch)
	case ErrMalformed:
		return s.errorReply(&req, ResultMalformedRequest, epoch)
	case ErrMalformedOption:
		return s.errorReply(&req, ResultMalformedOption, epoch)
	default:
		return s.errorReply(&req, ResultMalformedRequest, epoch)
	}
	if req.ClientIP != src.Addr() {
		s.stats.addrMismatch.Add(1)
		return s.errorReply(&req, ResultAddressMismatch, epoch)
	}
	switch req.Opcode {
	case OpAnnounce:
		s.stats.announce.Add(1)
		return s.reply(&req, Response{Epoch: epoch})
	case OpMap:
		s.stats.mapN.Add(1)
	case OpPeer:
		s.stats.peer.Add(1)
	default:
		return s.errorReply(&req, ResultUnsuppOpcode, epoch)
	}
	return s.handleMapping(now, &req, src.Addr(), inIf, epoch)
}

func (s *Server) admitLocked(client netip.Addr, now time.Time) bool {
	if !s.global.take(now, s.cfg.RateGlobal, 4*s.cfg.RateGlobal) {
		return false
	}
	if s.cfg.RatePerClient <= 0 {
		return true
	}
	b := s.clients[client]
	if b == nil {
		b = &bucket{}
		s.clients[client] = b
	}
	return b.take(now, s.cfg.RatePerClient, 4*s.cfg.RatePerClient)
}

func (s *Server) reply(req *Request, resp Response) []byte {
	s.stats.responses[resp.Result].Add(1)
	return resp.Encode(req)
}

func (s *Server) errorReply(req *Request, result uint8, epoch uint32) []byte {
	lt := uint32(ShortErrorLifetime)
	if LongLifetimeError(result) {
		lt = LongErrorLifetime
	}
	return s.reply(req, Response{Result: result, Lifetime: lt, Epoch: epoch})
}

// errorReplyLifetime is an error whose lifetime the RFC ties to an existing
// mapping (NOT_AUTHORIZED on a nonce mismatch: the remaining lifetime).
func (s *Server) errorReplyLifetime(req *Request, result uint8, epoch, lifetime uint32) []byte {
	return s.reply(req, Response{Result: result, Lifetime: lifetime, Epoch: epoch})
}

// handleMapping is MAP and PEER (sections 11.3, 12.3, 13, 15).
func (s *Server) handleMapping(now time.Time, req *Request, client netip.Addr, inIf uint16, epoch uint32) []byte {
	// --- options (section 13) ---
	target := client
	preferFailure := false
	var echo []Option
	for _, o := range req.Options {
		switch o.Code {
		case OptThirdParty:
			if len(o.Data) != 16 {
				return s.errorReply(req, ResultMalformedOption, epoch)
			}
			tp := addrFrom16(o.Data)
			if tp == client {
				// Section 13.1: THIRD_PARTY naming the requester itself.
				return s.errorReply(req, ResultMalformedRequest, epoch)
			}
			if !s.cfg.ThirdParty {
				s.stats.thirdPartyRefused.Add(1)
				return s.errorReply(req, ResultUnsuppOption, epoch)
			}
			target = tp
			echo = append(echo, o)
		case OptPreferFailure:
			if req.Opcode != OpMap {
				return s.errorReply(req, ResultUnsuppOption, epoch)
			}
			if len(o.Data) != 0 || req.Lifetime == 0 {
				// Section 11.3: a mandatory option that makes no sense here.
				return s.errorReply(req, ResultMalformedOption, epoch)
			}
			preferFailure = true
			echo = append(echo, o)
		default:
			if o.Mandatory() {
				// FILTER (deferred) and anything unknown below 128.
				return s.errorReply(req, ResultUnsuppOption, epoch)
			}
			// Optional-to-process and unknown: ignored, not echoed.
		}
	}

	// --- protocol and port (section 11.3 / 15.1) ---
	if req.Protocol == 0 && req.InternalPort != 0 {
		return s.errorReply(req, ResultMalformedRequest, epoch)
	}
	if req.Protocol != 6 && req.Protocol != 17 {
		// All-protocols (0) and everything without 16-bit ports. A CGNAT
		// shares an address among subscribers, so a DMZ-host mapping is
		// not something it can hand out.
		return s.errorReply(req, ResultUnsuppProtocol, epoch)
	}
	if req.InternalPort == 0 {
		// All-ports for one protocol: same reasoning, same answer.
		return s.errorReply(req, ResultUnsuppProtocol, epoch)
	}
	if !target.Is4() {
		// The NAT translates IPv4. An IPv6 client is not a subscriber.
		s.stats.notSubscriber.Add(1)
		return nil
	}
	var remote netip.AddrPort
	if req.Opcode == OpPeer {
		if !req.RemoteIP.Is4() || req.RemoteIP.IsUnspecified() || req.RemotePort == 0 ||
			req.RemoteIP.IsLoopback() || req.RemoteIP.IsMulticast() ||
			req.RemoteIP == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return s.errorReply(req, ResultMalformedRequest, epoch)
		}
		remote = netip.AddrPortFrom(req.RemoteIP, req.RemotePort)
	}

	// --- admission: is the target a subscriber, on this interface ---
	sub, ok := s.backend.Subscriber(target, inIf)
	if !ok {
		s.stats.notSubscriber.Add(1)
		return nil
	}
	if target != client {
		if s.backend.IsLocal(target) {
			// The gateway's own inside address or the subnet's broadcast
			// address is inside the rule's `from` prefix too; a mapping to
			// it would steer the internet at the router itself.
			s.stats.localTarget.Add(1)
			return s.errorReply(req, ResultNotAuthorized, epoch)
		}
		// The requester must be a subscriber of the SAME rule as the host it
		// speaks for. A rule is the operator's notion of one customer space;
		// across rules a third-party request is one tenant opening ports on
		// another.
		cs, ok := s.backend.Subscriber(client, inIf)
		if !ok || cs.Rule != sub.Rule || cs.VRF != sub.VRF {
			s.stats.thirdPartyRefused.Add(1)
			return s.errorReply(req, ResultNotAuthorized, epoch)
		}
	}

	key := leaseKey{vrf: sub.VRF, proto: req.Protocol, inAddr: target, inPort: req.InternalPort}
	inside := netip.AddrPortFrom(target, req.InternalPort)
	existing := s.leases[key]

	// --- delete (section 15.1) ---
	if req.Lifetime == 0 {
		if existing == nil {
			// Nothing to delete is a success: retransmissions must get the
			// same answer as the first copy. The suggested fields are echoed.
			return s.reply(req, Response{Epoch: epoch, ExternalPort: req.SuggestedPort,
				ExternalIP: req.SuggestedIP, Options: echo})
		}
		if existing.nonce != req.Nonce {
			s.stats.nonceMismatch.Add(1)
			return s.errorReplyLifetime(req, ResultNotAuthorized, epoch, existing.remaining(now))
		}
		if existing.opcode != req.Opcode {
			// A MAP may not delete a PEER-created (outbound) mapping, and a
			// PEER may not delete an inbound one.
			return s.errorReplyLifetime(req, ResultNotAuthorized, epoch, existing.remaining(now))
		}
		s.dropLocked(existing, LeaseDeleted)
		delete(s.leases, key)
		s.stats.deleted.Add(1)
		return s.reply(req, Response{Epoch: epoch, ExternalPort: req.SuggestedPort,
			ExternalIP: req.SuggestedIP, Options: echo})
	}

	// --- policy: may this be requested at all ---
	if !s.backend.Filter(req.Protocol, inside, remote) {
		s.stats.filterDenied.Add(1)
		return s.errorReply(req, ResultNotAuthorized, epoch)
	}

	lifetime := req.Lifetime
	if lifetime < s.cfg.MinLifetime {
		lifetime = s.cfg.MinLifetime
	}
	if s.cfg.MaxLifetime > 0 && lifetime > s.cfg.MaxLifetime {
		lifetime = s.cfg.MaxLifetime
	}
	suggested := req.SuggestedPort
	// Section 11.3: 5350 and 5351 are never mapped. Without PREFER_FAILURE
	// the suggestion is dropped and another port granted; with it the
	// client asked for exactly that port, so the answer is
	// CANNOT_PROVIDE_EXTERNAL (on create and on refresh alike).
	askedPCPPort := suggested == 5350 || suggested == 5351
	if askedPCPPort {
		suggested = 0
	}
	var suggestedIP netip.Addr
	if req.SuggestedIP.IsValid() && !req.SuggestedIP.IsUnspecified() {
		suggestedIP = req.SuggestedIP
	}

	// --- refresh (sections 11.3 and 12.3) ---
	if existing != nil {
		if existing.nonce != req.Nonce {
			s.stats.nonceMismatch.Add(1)
			return s.errorReplyLifetime(req, ResultNotAuthorized, epoch, existing.remaining(now))
		}
		if preferFailure && (askedPCPPort || (suggested != 0 && suggested != existing.grant.ExtPort) ||
			(suggestedIP.IsValid() && suggestedIP != existing.grant.ExtAddr)) {
			return s.errorReply(req, ResultCannotProvideExternal, epoch)
		}
		existing.expires = now.Add(time.Duration(lifetime) * time.Second)
		s.expiry.fix(existing)
		if req.Opcode == OpPeer {
			// A PEER that refreshes a MAP lease extends it and nothing more:
			// the lease is an inbound mapping open to every remote, and
			// writing this request's peer into it made `show nat pcp` print
			// a remote the mapping is not limited to.
			if existing.opcode == OpPeer {
				existing.remote = remote
			}
		} else if existing.opcode == OpPeer {
			// Section 11.4 item 4: a MAP over a PEER-created mapping makes
			// an explicit inbound mapping of it. One lease holds one pin, so
			// the lease becomes a MAP lease; a MAP may now delete it, and a
			// PEER refresh keeps it a MAP.
			existing.opcode = OpMap
		}
		s.stats.refreshed.Add(1)
		s.backend.Log(LeaseEvent{Kind: LeaseRefreshed, Lease: existing.info()})
		return s.reply(req, Response{Lifetime: lifetime, Epoch: epoch,
			ExternalPort: existing.grant.ExtPort, ExternalIP: existing.grant.ExtAddr, Options: echo})
	}

	// --- create ---
	if preferFailure && askedPCPPort {
		return s.errorReply(req, ResultCannotProvideExternal, epoch)
	}
	sk := subKey{sub.VRF, target}
	if s.cfg.MaxMappings > 0 && s.perSub[sk] >= s.cfg.MaxMappings {
		return s.errorReply(req, ResultUserExQuota, epoch)
	}
	grant, st := s.backend.Pin(PinReq{
		Proto: req.Protocol, InAddr: target, InPort: req.InternalPort, VRF: sub.VRF,
		InIf: inIf, ExtAddr: sub.ExtAddr, PreferPort: suggested,
	})
	switch st {
	case PinOK:
	case PinQuota:
		return s.errorReply(req, ResultUserExQuota, epoch)
	case PinBusy:
		s.stats.busy.Add(1)
		return s.errorReply(req, ResultNoResources, epoch)
	default:
		return s.errorReply(req, ResultNoResources, epoch)
	}
	if preferFailure && ((suggested != 0 && suggested != grant.ExtPort) ||
		(suggestedIP.IsValid() && suggestedIP != grant.ExtAddr)) {
		s.backend.Unpin(grant)
		return s.errorReply(req, ResultCannotProvideExternal, epoch)
	}
	l := &lease{
		key: key, opcode: req.Opcode, nonce: req.Nonce, client: client, remote: remote,
		grant: grant, created: now, expires: now.Add(time.Duration(lifetime) * time.Second),
		heapIdx: -1,
	}
	s.leases[key] = l
	s.perSub[sk]++
	heap.Push(&s.expiry, l)
	if grant.Created {
		s.stats.created.Add(1)
	} else {
		s.stats.adopted.Add(1)
	}
	s.backend.Log(LeaseEvent{Kind: LeaseCreated, Lease: l.info()})
	return s.reply(req, Response{Lifetime: lifetime, Epoch: epoch,
		ExternalPort: grant.ExtPort, ExternalIP: grant.ExtAddr, Options: echo})
}

func (l *lease) remaining(now time.Time) uint32 {
	d := l.expires.Sub(now)
	if d <= 0 {
		return 0
	}
	return uint32((d + time.Second - 1) / time.Second)
}
