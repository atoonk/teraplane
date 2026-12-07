package runner

// The IPFIX sink: CGNAT attribution records as RFC 8158 NAT events.
//
// RFC 8158 registers a `natEvent` code point for exactly the thing we log —
// port block allocation (16) and de-allocation (17) — along with the address
// and port-range information elements to carry it. This is
// the standards-conformant event set no shipping implementation we surveyed
// actually produces.
//
// Template IDs are PINNED and published in the documentation. Cisco warns that
// its template IDs may change between releases and tells collector authors to
// read the templates at runtime, which is a reasonable protocol position and an
// unreasonable operational one — a collector built against a documented ID
// should keep working across an upgrade. Ours are part of the interface.

import (
	"strconv"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/ipfix"
)

// IANA information elements. The RFC 8158 additions are marked; the rest are
// from the base IPFIX registry.
const (
	ieSourceIPv4Address           = 8   // the subscriber's inside address
	ieProtocolIdentifier          = 4   //
	ieSourceTransportPort         = 7   //
	iePostNATSourceIPv4Address    = 225 // the translated (public) address
	iePostNAPTSourceTransportPort = 227
	ieNATEvent                    = 230 // RFC 8158 §2, the event code
	ieIngressVRFID                = 234 //
	ieNATPoolID                   = 283 //
	iePortRangeStart              = 361 // RFC 8158 uses these for the block bounds
	iePortRangeEnd                = 362 //
	ieNATQuotaExceededEvent       = 466 // RFC 8158 §3, the quota subtype
	ieMaxEntriesPerUser           = 473 // RFC 8158 §3
	ieObservationTimeMillis       = 323 //
)

// RFC 8158 natEvent code points. 1 and 2 are marked Historic by the RFC and
// deliberately unused here.
const (
	natEventAddressesExhausted = 3
	natEventPortsExhausted     = 12
	natEventQuotaExceeded      = 13
	natEventPortBlockAlloc     = 16
	natEventPortBlockDealloc   = 17
)

// natQuotaExceededEvent subtypes (RFC 8158 §3).
const quotaMaxEntriesPerUser = 3

// Template IDs. Pinned, documented, and part of the interface a collector is
// written against.
const (
	TemplateIDPortBlock = 256
	TemplateIDExhausted = 257
	TemplateIDQuota     = 258
)

// tmplPortBlock carries a port-block allocation or release: who, on what public
// address, which ports, when.
//
// This is the record an abuse desk resolves against. Everything needed to
// answer "who held 198.51.100.80:41000 at 14:32" is in it, and nothing else is.
var tmplPortBlock = ipfix.Template{
	ID: TemplateIDPortBlock,
	Fields: []ipfix.Field{
		{ID: ieObservationTimeMillis, Length: 8},
		{ID: ieNATEvent, Length: 1},
		{ID: ieSourceIPv4Address, Length: 4},
		{ID: iePostNATSourceIPv4Address, Length: 4},
		{ID: iePortRangeStart, Length: 2},
		{ID: iePortRangeEnd, Length: 2},
		{ID: ieIngressVRFID, Length: 4},
	},
}

// tmplExhausted reports a pool that ran out of addresses or ports.
var tmplExhausted = ipfix.Template{
	ID: TemplateIDExhausted,
	Fields: []ipfix.Field{
		{ID: ieObservationTimeMillis, Length: 8},
		{ID: ieNATEvent, Length: 1},
		{ID: ieNATPoolID, Length: 4},
	},
}

// tmplQuota reports a subscriber refused by its own limit, and carries the
// limit — so the record says what to change, not merely that something broke.
var tmplQuota = ipfix.Template{
	ID: TemplateIDQuota,
	Fields: []ipfix.Field{
		{ID: ieObservationTimeMillis, Length: 8},
		{ID: ieNATEvent, Length: 1},
		{ID: ieNATQuotaExceededEvent, Length: 4},
		{ID: ieMaxEntriesPerUser, Length: 4},
		{ID: ieSourceIPv4Address, Length: 4},
	},
}

var allTemplates = []ipfix.Template{tmplPortBlock, tmplExhausted, tmplQuota}

// ipfixSink batches records into IPFIX messages and sends them over UDP.
type ipfixSink struct {
	name   string
	sender *udpSender
	enc    *ipfix.Encoder
	events map[string]bool

	templateEvery time.Duration
	templatesAt   time.Time // when templates were last sent
	tmpl          sinkTemplates

	epoch time.Time

	// cur is the event being encoded. Parking it on the sink and using a bound
	// method value keeps the encoder callback from capturing anything, so a
	// record costs no allocation — the syslog sink has had that property since
	// it shipped and IPFIX is the default format.
	cur   dataplane.NATLogEvent
	curTS time.Time
	// The three writers are bound ONCE at construction. A method value is
	// itself a heap allocation, so taking `s.writeBlock` per record would keep
	// the very cost this indirection removes.
	fnBlock, fnExhausted, fnQuota func(ipfix.RecordWriter)
}

// Tick gives an idle sink a chance to do time-based work — for IPFIX, re-sending
// templates. Called by the drain when there are no events.
func (s *ipfixSink) Tick() {
	now := time.Now()
	if s.templatesDue(now) {
		s.sendTemplates(now)
	}
}

// templatesDue: never sent, the interval is up, or a datagram failed since
// they were last sent (the collector may have restarted, or the templates
// themselves may be what failed). Waiting out the interval would leave the
// collector unable to decode anything for up to template-interval.
//
// Not while the FIB is still unprogrammed: the send would fail, and the
// failure would be booked against a collector that is fine. They stay due.
func (s *ipfixSink) templatesDue(now time.Time) bool {
	due := s.templatesAt.IsZero() || now.Sub(s.templatesAt) >= s.templateEvery || s.tmpl.due(s.sender)
	return due && !s.sender.fibPending()
}

// writeBlock/writeExhausted/writeQuota are bound method values, so no closure
// is allocated per record.
func (s *ipfixSink) writeBlock(w ipfix.RecordWriter) {
	ev := natEventPortBlockAlloc
	if s.cur.Kind == dataplane.NATLogBlockFree || s.cur.Kind == dataplane.NATLogPCPUnmap {
		ev = natEventPortBlockDealloc
	}
	w.Millis(s.curTS)
	w.U8(uint8(ev))
	w.U32(s.cur.InAddr)
	w.U32(s.cur.ExtAddr)
	w.U16(s.cur.PortLo)
	w.U16(s.cur.PortHi)
	w.U32(s.cur.VRF)
}

func (s *ipfixSink) writeExhausted(w ipfix.RecordWriter) {
	w.Millis(s.curTS)
	w.U8(natEventPortsExhausted)
	w.U32(s.cur.ExtAddr)
}

func (s *ipfixSink) writeQuota(w ipfix.RecordWriter) {
	w.Millis(s.curTS)
	w.U8(natEventQuotaExceeded)
	w.U32(quotaMaxEntriesPerUser)
	w.U32(s.cur.Limit)
	w.U32(s.cur.InAddr)
}

func newIPFIXSink(col config.NATCollector, domain int, epoch time.Time) *ipfixSink {
	s := &ipfixSink{
		name:          col.Address + ":" + strconv.Itoa(col.EffectivePort()),
		sender:        newUDPSender(col.Address, col.EffectivePort(), col.Source),
		enc:           ipfix.NewEncoder(uint32(domain), ipfix.DefaultPathMTU),
		events:        eventSet(col),
		templateEvery: time.Duration(col.EffectiveTemplateInterval()) * time.Second,
		epoch:         epoch,
	}
	s.fnBlock, s.fnExhausted, s.fnQuota = s.writeBlock, s.writeExhausted, s.writeQuota
	return s
}

func (s *ipfixSink) Name() string      { return s.name }
func (s *ipfixSink) stats() *udpSender { return s.sender }

func (s *ipfixSink) Close() error {
	// Anything still batched belongs to a collector that is about to lose its
	// socket, so flush before closing rather than dropping it.
	if msg := s.enc.Flush(time.Now()); msg != nil {
		s.sender.send(msg, time.Now())
	}
	return s.sender.close()
}

func (s *ipfixSink) Write(evs []dataplane.NATLogEvent) {
	now := time.Now()

	// Templates are not retransmitted reliably over UDP, so a collector that
	// starts after us — or restarts — can decode nothing until the next one
	// arrives (RFC 7011 §10.3.6). Sending them ahead of the first batch and
	// then on an interval is what bounds that window, and so is sending them
	// again after a failure.
	if s.templatesDue(now) {
		s.sendTemplates(now)
	}

	for i := range evs {
		e := evs[i]
		tmpl, fill, ok := s.record(e, now)
		if !ok {
			continue
		}
		if !s.enc.Fits(tmpl) {
			// A template larger than the path MTU can never be sent. That is an
			// exporter bug, not a collector problem, so do not charge the
			// collector's failure counter for it — just skip and move on.
			continue
		}
		if !s.enc.AddRecord(tmpl, fill) {
			// Full: ship what we have and retry into an empty message, which
			// Fits has already guaranteed will hold it.
			s.flush(now)
			if !s.enc.AddRecord(tmpl, fill) {
				s.sender.failed.Add(1)
			}
		}
	}
	// Batching is bounded by the drain interval, not by filling a message: an
	// operator watching a quiet CGN should see records within a second, not
	// whenever enough accumulate to fill 1400 octets.
	s.flush(now)
}

func (s *ipfixSink) flush(now time.Time) {
	if msg := s.enc.Flush(now); msg != nil {
		s.sender.send(msg, now)
	}
}

func (s *ipfixSink) sendTemplates(now time.Time) {
	before, _, _ := s.sender.stats()
	for _, t := range allTemplates {
		if !s.enc.AddTemplate(t) {
			s.flush(now)
			s.enc.AddTemplate(t)
		}
	}
	s.flush(now)
	s.templatesAt = now
	s.tmpl.mark(s.sender, before)
}

// record selects the template and writer for an event, parking the event on the
// sink so the writer needs no closure.
func (s *ipfixSink) record(e dataplane.NATLogEvent, now time.Time) (ipfix.Template, func(ipfix.RecordWriter), bool) {
	s.cur = e
	s.curTS = s.stamp(e, now)
	switch e.Kind {
	case dataplane.NATLogBlockAlloc, dataplane.NATLogBlockActive, dataplane.NATLogBlockFree,
		dataplane.NATLogPCPMap, dataplane.NATLogPCPUnmap:
		// A PCP pin is a one-port block in the archive: same template, same
		// question answered, alloc/dealloc code points.
		if !s.events[config.LogEventPortBlocks] {
			return ipfix.Template{}, nil, false
		}
		return tmplPortBlock, s.fnBlock, true
	case dataplane.NATLogPoolExhaust:
		if !s.events[config.LogEventExhaustion] {
			return ipfix.Template{}, nil, false
		}
		return tmplExhausted, s.fnExhausted, true
	case dataplane.NATLogQuota:
		if !s.events[config.LogEventQuota] {
			return ipfix.Template{}, nil, false
		}
		return tmplQuota, s.fnQuota, true
	}
	return ipfix.Template{}, nil, false
}

// stamp converts a store-relative event time to wall clock, refusing a value
// that has drifted absurdly far from now. An unstamped or clock-skewed record
// in an attribution archive is worse than an approximate one: it cannot be
// un-poisoned later.
func (s *ipfixSink) stamp(e dataplane.NATLogEvent, now time.Time) time.Time {
	ts := s.epoch.Add(time.Duration(e.NowSec) * time.Second)
	// Belt and braces against a clock catastrophe. nowSec already clamps a
	// backward step at the source, so this only has to catch something absurd
	// — the uint32 wrap used to render as the year 2160 — and the window is
	// deliberately wide so an ordinary NTP correction never trips it.
	if d := now.Sub(ts); d < -maxClockSkew || d > maxClockSkew {
		return now
	}
	return ts
}

// eventSet turns a collector's configured event classes into a lookup.
func eventSet(col config.NATCollector) map[string]bool {
	m := map[string]bool{}
	for _, e := range col.EffectiveEvents() {
		m[e] = true
	}
	return m
}
