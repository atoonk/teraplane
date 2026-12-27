package runner

import (
	"log"
	"net/netip"
	"sync"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/pcp"
)

// pcpService is the runner's PCP server (docs/DESIGN-PCP.md): the UDP claim
// on port 5351, the queue between the forwarding workers and the one
// goroutine that runs the protocol, and the Backend the protocol calls into
// the CGNAT store through.
//
// Workers never touch the server. A datagram is copied into a bounded
// channel and the worker moves on; the service goroutine decodes it, walks
// the state machine, pins or unpins in the store (control-plane calls, the
// store mutex is not on the packet path), and injects the reply into the
// table of the interface the request arrived on.
type pcpService struct {
	r    *Runner
	srv  *pcp.Server
	in   chan pcpDatagram
	stop chan struct{}
	wg   sync.WaitGroup

	// snap is what the Backend answers from: rebuilt on every NAT or ACL
	// program push, read under RLock by the service goroutine. The store
	// pointer inside it is compared on refresh: a new store means every lease
	// pointed at mappings that no longer exist, so the server forgets them
	// and restarts its epoch (RFC 6887 section 8.5). That swap happens under
	// the SERVER's lock (Server.Reset takes a swap callback), so no request
	// can pin into the new store and be forgotten, or unpin an old token
	// into it.
	mu   sync.RWMutex
	snap pcpSnapshot
}

type pcpSnapshot struct {
	roles   map[uint16]uint8
	rules   []dataplane.NATMasqRule
	ifTable map[uint16]dataplane.FibID
	store   *dataplane.CGStoreHandle
	filter  *dataplane.PolicyMatcher
	geo     *dataplane.GeoTable
	logging bool
	// local is every IPv4 address the router owns plus the network and
	// broadcast address of every configured prefix: none of them is a
	// subscriber, whatever a rule's `from` prefix says.
	local map[netip.Addr]struct{}
}

type pcpDatagram struct {
	payload []byte
	src     netip.AddrPort
	dst     netip.Addr
	inIf    uint16
}

// pcpQueueDepth bounds the worker-to-service channel. PCP is a few requests
// per subscriber per hour; a full queue is a flood, and the drop is counted.
const pcpQueueDepth = 1024

// pcpReplyBatch is how many queued requests the service goroutine answers
// per worker round-trip. Replies leave through worker 0's mailbox (the only
// inject path that can name an input interface), and one trip per reply
// would cap the server at the mailbox rate; a burst amortizes it.
const pcpReplyBatch = 64

// syncPCP creates, reconfigures, or stops the service to match cfg. Called
// from buildNATStore so the boot path and the commit path share it.
func (r *Runner) syncPCP(cfg *config.Config) {
	pc := cfg.NAT.PCP
	if pc == nil || r.natCGStore == nil {
		r.stopPCP()
		return
	}
	scfg := pcp.Config{
		MinLifetime:   uint32(pc.EffectiveMinLifetime()),
		MaxLifetime:   uint32(pc.EffectiveMaxLifetime()),
		MaxMappings:   pc.EffectiveMaxMappings(),
		ThirdParty:    pc.ThirdParty,
		RatePerClient: float64(pc.EffectiveRateLimit()),
		RateGlobal:    pcp.DefaultConfig().RateGlobal,
	}
	svc := r.pcp.Load()
	if svc == nil {
		svc = &pcpService{r: r, in: make(chan pcpDatagram, pcpQueueDepth), stop: make(chan struct{})}
		svc.srv = pcp.New(scfg, svc, time.Now())
		r.pcp.Store(svc)
		svc.wg.Add(1)
		go svc.loop()
		r.noteUDPClaim(config.PCPPort, true)
		r.Exec(func(dp *dataplane.Dataplane) { dp.ClaimUDPPort(config.PCPPort, svc) })
	} else {
		svc.srv.SetConfig(scfg)
	}
	svc.refresh(cfg)
}

// stopPCP releases the port claim, joins the service goroutine and unpins
// every lease. The unpin is not optional: a commit that removes only the
// `pcp` block keeps the store, and a pin nobody can reach any more would hold
// its port for the life of the store, invisible to `clear nat sessions` and
// to the consistency check, and answer NO_RESOURCES to the next `pcp` block
// (the review after d6ecb94 found all four reviewers on this one). When the
// store is going away too, unpinning into it is wasted work and harmless.
func (r *Runner) stopPCP() {
	svc := r.pcp.Load()
	if svc == nil {
		return
	}
	r.pcp.Store(nil)
	r.noteUDPClaim(config.PCPPort, false)
	r.Exec(func(dp *dataplane.Dataplane) { dp.ClaimUDPPort(config.PCPPort, nil) })
	close(svc.stop)
	svc.wg.Wait()
	if n := svc.srv.Clear(netip.Addr{}, time.Now()); n != 0 {
		log.Printf("pcp: stopped, %d leases released", n)
	}
}

// programPCP installs the port claim on a worker being programmed at boot or
// after a port restart, when syncPCP ran before any worker existed.
func (r *Runner) programPCP(dp *dataplane.Dataplane, cfg *config.Config) {
	if svc := r.pcp.Load(); svc != nil {
		dp.ClaimUDPPort(config.PCPPort, svc)
		// Interface IDs are assigned while the worker is programmed, which
		// is after buildNATStore built the first snapshot: at boot that
		// snapshot has no roles and every request would be "not inside".
		svc.refresh(cfg)
	}
}

// refresh rebuilds the Backend's view of the NAT program from cfg. Cheap and
// idempotent, so it runs on every NAT and ACL push.
func (svc *pcpService) refresh(cfg *config.Config) {
	r := svc.r
	// The rules of the program the workers have: the leases are not read
	// again here, so PCP pins behind the address the store has.
	view := cfg
	if last := r.lastNATConfig; last != nil {
		v := *cfg
		v.NAT.Masquerade = last.NAT.Masquerade
		view = &v
	}
	nc := r.natConfigResolved(view)
	snap := pcpSnapshot{roles: nc.Roles, rules: nc.Masquerade, store: r.natCGStore,
		ifTable: map[uint16]dataplane.FibID{}, logging: cfg.NAT.Logging != nil,
		local: map[netip.Addr]struct{}{}}
	bind := func(lif config.LogicalIf, table string, addrs []netip.Prefix) {
		for _, pfx := range addrs {
			pcpNoteLocal(snap.local, pfx)
		}
		id, ok := r.IfID(lif)
		if !ok {
			return
		}
		if fib, ok := r.FibID(table); ok {
			snap.ifTable[id] = fib
		}
	}
	for name, ifc := range cfg.Interfaces {
		bind(config.LogicalIf{Device: name}, ifc.Table, ifc.Addrs)
		for vid, sub := range ifc.VLANs {
			bind(config.LogicalIf{Device: name, VLAN: vid}, sub.Table, sub.Addrs)
		}
	}
	if fn := cfg.NAT.PCP.Filter; fn != "" {
		if f := cfg.ACL[fn]; f != nil {
			spec := dataplane.ACLSpec{Name: fn}
			if f.DefaultAction != "" {
				spec.HasDefault, spec.DefaultPermit = true, f.DefaultAction == "permit"
			}
			for _, t := range f.Terms {
				rs := ruleSpecFromMatch(t.Name, t.ACLMatch, f.Family)
				rs.Disp = dataplane.ACLDeny
				if t.Action == "permit" {
					rs.Disp = dataplane.ACLPermit
				}
				spec.Rules = append(spec.Rules, rs)
			}
			snap.filter = dataplane.NewPolicyMatcher(spec)
		}
	}
	if g := r.geo.Load(); g != nil {
		snap.geo = g.table
	}
	swap := func() {
		svc.mu.Lock()
		svc.snap = snap
		svc.mu.Unlock()
	}
	svc.mu.RLock()
	old := svc.snap.store
	svc.mu.RUnlock()
	if old != nil && old != snap.store {
		// The store the leases were pinned in is gone: swap and forget
		// under the server lock, as one step.
		if n := svc.srv.Reset(time.Now(), swap); n != 0 {
			log.Printf("pcp: NAT store rebuilt, %d leases forgotten; clients will see a new epoch", n)
		}
		return
	}
	swap()
}

// pcpNoteLocal records an interface address and, for a prefix that has them,
// its network and broadcast addresses.
func pcpNoteLocal(local map[netip.Addr]struct{}, pfx netip.Prefix) {
	if !pfx.Addr().Is4() {
		return
	}
	local[pfx.Addr()] = struct{}{}
	if pfx.Bits() >= 31 {
		return
	}
	a := be32(pfx.Addr())
	mask := uint32(0xffffffff) << (32 - pfx.Bits())
	local[netip.AddrFrom4(u32be(a&mask))] = struct{}{}
	local[netip.AddrFrom4(u32be(a|^mask))] = struct{}{}
}

// Deliver is the plain UDPSink entry. The claim installs the UDPSinkIf
// twin, so this is never reached; no ingress interface means no admission
// check is possible, so it is treated as not inside.
func (svc *pcpService) Deliver(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int) {
	svc.DeliverIf(payload, srcIP, srcPort, dstIP, 0xffff, worker)
}

// DeliverIf runs on a forwarding worker: the cheap admission checks, a
// copy, and the hand-off. Nothing else.
func (svc *pcpService) DeliverIf(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, inIf uint16, _ int) {
	if !svc.IsInside(inIf) {
		// A datagram from the outside is dropped here, before the copy: the
		// server would drop it too, but a flood from the internet should
		// cost a map lookup, not an allocation and a queue slot.
		svc.srv.NoteNotInside()
		return
	}
	if len(payload) > pcp.MaxMessage {
		payload = payload[:pcp.MaxMessage+1] // over the ceiling: the server answers MALFORMED_REQUEST
	}
	d := pcpDatagram{payload: append([]byte(nil), payload...),
		src:  netip.AddrPortFrom(netip.AddrFrom4(u32be(srcIP)), srcPort),
		dst:  netip.AddrFrom4(u32be(dstIP)),
		inIf: inIf}
	select {
	case svc.in <- d:
	default:
		svc.srv.NoteQueueFull()
	}
}

func (svc *pcpService) loop() {
	defer svc.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	replies := make([]LocalInject, 0, pcpReplyBatch)
	for {
		select {
		case <-svc.stop:
			return
		case d := <-svc.in:
			replies = svc.answer(replies[:0], d)
			// Whatever else is already queued rides the same round-trip.
		drain:
			for len(replies) < pcpReplyBatch {
				select {
				case d := <-svc.in:
					replies = svc.answer(replies, d)
				default:
					break drain
				}
			}
			svc.r.InjectLocalFromBatch(replies)
		case <-t.C:
			svc.srv.Expire(time.Now())
		}
	}
}

// answer runs one request through the server and appends its reply, built
// as a datagram from the address the request was sent to, back to the
// client. The reply is injected with the request's arrival interface as the
// input interface, so it routes in that interface's table: the gateway
// address alone cannot pick the table when several VRFs carry it.
func (svc *pcpService) answer(out []LocalInject, d pcpDatagram) []LocalInject {
	reply := svc.srv.Handle(time.Now(), d.payload, d.src, d.inIf)
	if reply == nil {
		return out
	}
	pkt, err := svc.r.buildUDP(netip.AddrPortFrom(d.dst, config.PCPPort), d.src, reply)
	if err != nil {
		log.Printf("pcp: reply to %s: %v", d.src, err)
		return out
	}
	return append(out, LocalInject{IP: pkt, InputIf: d.inIf})
}

// --- pcp.Backend -----------------------------------------------------------

func (svc *pcpService) IsInside(ifID uint16) bool {
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	return svc.snap.roles[ifID] == dataplane.NATRoleInside
}

// Subscriber answers with the rule that would translate a packet from addr
// arriving on ifID: the same walk the datapath does, over the same rules in
// the same order.
func (svc *pcpService) Subscriber(addr netip.Addr, ifID uint16) (pcp.Subscriber, bool) {
	if !addr.Is4() {
		return pcp.Subscriber{}, false
	}
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	scope := svc.snap.ifTable[ifID]
	m := dataplane.MasqRuleFor(svc.snap.rules, be32(addr), scope)
	if m == nil {
		return pcp.Subscriber{}, false
	}
	s := pcp.Subscriber{Rule: m.Name, VRF: uint32(scope)}
	if m.ExtAddr != 0 {
		s.ExtAddr = netip.AddrFrom4(u32be(m.ExtAddr))
	}
	return s, true
}

func (svc *pcpService) IsLocal(addr netip.Addr) bool {
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	_, ok := svc.snap.local[addr]
	return ok
}

func (svc *pcpService) Pin(req pcp.PinReq) (pcp.PinGrant, pcp.PinStatus) {
	svc.mu.RLock()
	store := svc.snap.store
	// A cgnat rule names no external: the pin is granted from the rule's own
	// pool, which the store is told by one of its addresses.
	var poolAddr uint32
	var noExt bool
	if m := dataplane.MasqRuleFor(svc.snap.rules, be32(req.InAddr), dataplane.FibID(req.VRF)); m != nil {
		poolAddr, noExt = m.PoolAddr(), m.NoExternal
	}
	svc.mu.RUnlock()
	if noExt {
		// A `to interface` with no address now: there is nothing to pin behind.
		return pcp.PinGrant{}, pcp.PinUnavailable
	}
	if store == nil {
		return pcp.PinGrant{}, pcp.PinUnavailable
	}
	var ext uint32
	if req.ExtAddr.IsValid() {
		ext = be32(req.ExtAddr)
	}
	// A UDP port the router itself listens on (WireGuard, tailscale, PCP)
	// is reserved in the store on every external address that is also the
	// router's own (natStoreShape), so neither a suggestion nor port
	// preservation can land there; with PREFER_FAILURE the client learns it
	// cannot have it, as it does for 5350 and 5351 (section 11.3).
	res, st := store.PinMapping(dataplane.CGPinReq{
		Proto: req.Proto, InAddr: be32(req.InAddr), InPort: req.InPort,
		VRF: req.VRF, RetIf: req.InIf, ExtAddr: ext, PoolAddr: poolAddr, PreferPort: req.PreferPort})
	switch st {
	case dataplane.CGPinOK:
		return pcp.PinGrant{ExtAddr: netip.AddrFrom4(u32be(res.ExtAddr)), ExtPort: res.ExtPort,
			Created: res.Created, Token: [2]uint32{res.MapIdx, res.SubIdx}}, pcp.PinOK
	case dataplane.CGPinSessionQuota, dataplane.CGPinPortQuota:
		return pcp.PinGrant{}, pcp.PinQuota
	case dataplane.CGPinAlreadyPinned, dataplane.CGPinRetry:
		return pcp.PinGrant{}, pcp.PinBusy
	case dataplane.CGPinNoStore:
		return pcp.PinGrant{}, pcp.PinUnavailable
	}
	return pcp.PinGrant{}, pcp.PinNoResources
}

func (svc *pcpService) Unpin(g pcp.PinGrant) {
	svc.mu.RLock()
	store := svc.snap.store
	svc.mu.RUnlock()
	if store != nil {
		store.UnpinMapping(g.Token[0], g.Token[1])
	}
}

// Filter evaluates the configured policy on the packet the mapping would
// admit: remote peer to inside host. No filter configured permits.
func (svc *pcpService) Filter(proto uint8, inside, remote netip.AddrPort) bool {
	svc.mu.RLock()
	f, geo := svc.snap.filter, svc.snap.geo
	svc.mu.RUnlock()
	if f == nil {
		return true
	}
	var src uint32
	if remote.Addr().Is4() {
		src = be32(remote.Addr())
	}
	return f.Permit(src, be32(inside.Addr()), proto, remote.Port(), inside.Port(), geo)
}

// Log turns a lease event into an attribution record when `nat logging` is
// on. A PCP mapping is a port block of one from the archive's point of view:
// the question it answers ("who held this address and port at this time") is
// the same one, so it rides the port-blocks class with its own kinds.
func (svc *pcpService) Log(ev pcp.LeaseEvent) {
	svc.mu.RLock()
	store, on := svc.snap.store, svc.snap.logging
	svc.mu.RUnlock()
	if !on || store == nil {
		return
	}
	var kind dataplane.NATLogKind
	switch ev.Kind {
	case pcp.LeaseCreated:
		kind = dataplane.NATLogPCPMap
	case pcp.LeaseDeleted, pcp.LeaseExpired, pcp.LeaseCleared:
		kind = dataplane.NATLogPCPUnmap
	default:
		return
	}
	l := ev.Lease
	store.InjectNATLogEvent(dataplane.NATLogEvent{
		Kind: kind, Proto: l.Proto, PortLo: l.External.Port(), PortHi: l.External.Port(),
		InAddr: be32(l.Internal.Addr()), VRF: l.VRF, ExtAddr: be32(l.External.Addr())})
}

// --- observability -----------------------------------------------------------

// PCPLeases lists the live leases; nil when PCP is off.
func (r *Runner) PCPLeases() []pcp.LeaseInfo {
	svc := r.pcp.Load()
	if svc == nil {
		return nil
	}
	return svc.srv.Leases()
}

// PCPStats snapshots the server's counters. ok is false when PCP is off.
func (r *Runner) PCPStats() (pcp.Stats, bool) {
	svc := r.pcp.Load()
	if svc == nil {
		return pcp.Stats{}, false
	}
	return svc.srv.Stats(time.Now()), true
}

// ClearPCP drops leases (all, or one inside host's) and unpins their
// mappings. The epoch restarts so clients re-request.
func (r *Runner) ClearPCP(inside netip.Addr) int {
	svc := r.pcp.Load()
	if svc == nil {
		return 0
	}
	return svc.srv.Clear(inside, time.Now())
}

func u32be(v uint32) [4]byte {
	return [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}
