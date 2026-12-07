package runner

// Flow-export sinks: one per collector, each owning its encoder and socket.
//
// The record itself is format-neutral — writeFlowRecord writes the same
// fields in the same order for every sink, and the templates come from one
// flowTemplates() — so a wire format is a flowEncoder, not a second sink:
// the sink owns the socket, the template bookkeeping and the "message full,
// flush and retry" rule, and asks the encoder only to lay out bytes.
// Everything here runs on the exporter's drain goroutine except stats(),
// which `show flows` reads from the API.

import (
	"strconv"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/ipfix"
	"github.com/atoonk/teraplane/internal/netflow9"
)

// flowIfName is one row of the interface-name table.
type flowIfName struct {
	id   uint16
	name string
}

// flowSinkStats is one collector's health, for `show flows` and metrics.
type flowSinkStats struct {
	Address   string // host:port
	Format    string
	Sent      uint64 // datagrams
	Failed    uint64
	Templates uint64 // template messages sent
	LastErr   string
	Transport string // "kernel" or "dataplane via <interface>", see udpSender.transport
}

// flowRecordWriter is what a record is written through: the fixed-width
// fields writeFlowRecord uses, and the application name, whose encoding is
// the one place the formats differ (variable-length in IPFIX, a fixed
// flowAppNameMax-octet NUL-padded string in NetFlow v9).
type flowRecordWriter interface {
	U8(uint8)
	U16(uint16)
	U32(uint32)
	U64(uint64)
	Bytes16([16]byte)
	FixedString(string, int)
	AppName(string)
}

// flowTpl names one of the three templates every sink carries.
type flowTpl uint8

const (
	flowTplV4 flowTpl = iota
	flowTplV6
	flowTplIfNames
)

// flowEncoder is one wire format. addRecord returns false when the message
// is full, in which case the sink flushes and retries; a fresh message must
// carry the record's template again, so the sink re-adds it first.
type flowEncoder interface {
	format() string
	addTemplate(flowTpl)
	addRecord(flowTpl, func(flowRecordWriter)) bool
	flush(now time.Time) []byte
}

// flowSink is one collector: its socket, its encoder and the template
// bookkeeping. Two sinks for one collector never coexist: buildFlowSinks
// keeps the sink while the collector is configured the same and replaces it
// when anything about it changes.
type flowSink struct {
	id     string // config.FlowExportConfig.CollectorKey
	params string // format, source, domain: what a rebuild is decided on
	send   *udpSender
	enc    flowEncoder
	tmpl   sinkTemplates
}

// flowSinkParams is the rest of a collector's configuration: a change to
// any of it rebuilds the sink (the socket is bound to the source, the
// encoder to the format and domain).
func flowSinkParams(e *config.FlowExportConfig, col config.FlowCollector) string {
	return col.EffectiveFormat() + "|" + col.Source + "|" + strconv.Itoa(e.EffectiveObservationDomain())
}

// buildFlowSinks makes one sink per configured collector, in configuration
// order, taking over from old any sink whose collector is configured the
// same: an operator adding a second collector must not reset the first
// one's counters and sequence numbers. The old sinks not taken over are
// returned for closing.
func buildFlowSinks(e *config.FlowExportConfig, old []*flowSink, eg udpEgress) (sinks, retired []*flowSink) {
	keep := make(map[string]*flowSink, len(old))
	for _, s := range old {
		keep[s.id] = s
	}
	sinks = make([]*flowSink, 0, len(e.Collectors))
	for _, col := range e.Collectors {
		id, params := e.CollectorKey(col), flowSinkParams(e, col)
		if s, ok := keep[id]; ok && s.params == params {
			sinks = append(sinks, s)
			delete(keep, id)
			continue
		}
		v4, v6, ifNames := flowTemplates()
		var enc flowEncoder
		switch col.EffectiveFormat() {
		case config.FlowFormatNetFlow9:
			enc = &netflow9FlowEncoder{
				enc: netflow9.NewEncoder(uint32(e.EffectiveObservationDomain()), netflow9.DefaultPathMTU, time.Now()),
				tpl: [3]netflow9.Template{netflow9Template(v4), netflow9Template(v6), netflow9Template(ifNames)},
			}
		default:
			enc = &ipfixFlowEncoder{
				enc: ipfix.NewEncoder(uint32(e.EffectiveObservationDomain()), ipfix.DefaultPathMTU),
				tpl: [3]ipfix.Template{v4, v6, ifNames},
			}
		}
		send := newUDPSender(col.Address, e.EffectivePort(col), col.Source)
		send.egress = eg
		sinks = append(sinks, &flowSink{
			id: id, params: params,
			send: send,
			enc:  enc,
		})
	}
	for _, s := range old {
		if keep[s.id] == s {
			retired = append(retired, s)
		}
	}
	return sinks, retired
}

// sinkTemplates is the bookkeeping around templates(): how many were sent,
// and the sender's failure count when they last were.
type sinkTemplates struct {
	sent      atomic.Uint64
	failedAtT uint64 // send.failed when templates were last sent (drain goroutine only)
	unsent    bool   // the last template send put nothing on the wire
}

func (m *sinkTemplates) due(send *udpSender) bool {
	_, failed, _ := send.stats()
	return m.unsent || failed != m.failedAtT
}

// mark records a template send that began when the sender had sent
// sentBefore datagrams. A send that put nothing on the wire leaves the
// templates due: the collector has not been taught, and the records that
// follow would reach it undecodable. That is the start-up case on a DPDK
// port, where the first templates go out before the FIB is programmed and
// are counted failed. A failure counted DURING a send that did go out is no
// reason to repeat it: on a connected kernel socket that failure is the
// receipt for an earlier datagram.
func (m *sinkTemplates) mark(send *udpSender, sentBefore uint64) {
	sent, failed, _ := send.stats()
	m.failedAtT = failed
	m.unsent = sent == sentBefore
	m.sent.Add(1)
}

// key identifies the collector as configured: address and port. A live edit
// keeps a sink whose collector is unchanged, socket, counters and sequence
// numbers included.
func (s *flowSink) key() string { return s.id }

// templatesDue reports a send failure since the last templates(): the
// collector may have restarted and forgotten the layouts, so the next
// records are preceded by them rather than waiting for the interval.
func (s *flowSink) templatesDue() bool { return s.tmpl.due(s.send) }

// templates teaches (or re-teaches) the collector the record layouts and
// the interface-name table, and sends them together: the names change on
// commit, not per flow, and a collector that restarts needs both at once.
//
// The encoder's "message full" result on a template is not checked: every
// drain ends with flush(), so the message is empty here, and three templates
// fit one datagram.
func (s *flowSink) templates(names []flowIfName) {
	if s.send.fibPending() {
		// The FIB is not programmed yet (start-up): the send would only be
		// booked as a failure. Leave them due for the first drain after.
		s.tmpl.unsent = true
		return
	}
	before, _, _ := s.send.stats()
	s.enc.addTemplate(flowTplV4)
	s.enc.addTemplate(flowTplV6)
	s.enc.addTemplate(flowTplIfNames)
	for _, n := range names {
		s.add(flowTplIfNames, func(w flowRecordWriter) {
			w.U32(uint32(n.id))
			w.FixedString(n.name, flowIfNameLen)
		})
	}
	s.flush()
	s.tmpl.mark(s.send, before)
}

// record adds one direction of an event; app is the application name.
func (s *flowSink) record(ev *dataplane.FlowRecordEvent, eg *flowRecordEgress, rev bool, app string) {
	t := flowTplV4
	if ev.V6 {
		t = flowTplV6
	}
	s.add(t, func(w flowRecordWriter) {
		writeFlowRecord(w, ev, eg, rev)
		w.AppName(app)
	})
}

// add puts one record in the message, sending the message first when it is
// full. A second refusal would mean the record cannot fit an empty message,
// which the template's own sizing rules out.
func (s *flowSink) add(t flowTpl, write func(flowRecordWriter)) {
	if !s.enc.addRecord(t, write) {
		s.flush()
		s.enc.addTemplate(t)
		s.enc.addRecord(t, write)
	}
}

// flush sends whatever record() has accumulated.
func (s *flowSink) flush() {
	msg := s.enc.flush(time.Now())
	if msg == nil {
		return
	}
	s.send.send(msg, time.Now())
}

func (s *flowSink) stats() flowSinkStats {
	sent, failed, lastErr := s.send.stats()
	return flowSinkStats{
		Address: s.send.addr, Format: s.enc.format(),
		Sent: sent, Failed: failed, Templates: s.tmpl.sent.Load(), LastErr: lastErr,
		Transport: s.send.transport(),
	}
}

func (s *flowSink) close() { _ = s.send.close() }

// ipfixFlowEncoder is the RFC 7011 format.
type ipfixFlowEncoder struct {
	enc *ipfix.Encoder
	tpl [3]ipfix.Template // indexed by flowTpl
}

type ipfixWriter struct{ ipfix.RecordWriter }

func (w ipfixWriter) AppName(s string) { w.String(s) }

func (e *ipfixFlowEncoder) format() string             { return config.FlowFormatIPFIX }
func (e *ipfixFlowEncoder) addTemplate(t flowTpl)      { e.enc.AddTemplate(e.tpl[t]) }
func (e *ipfixFlowEncoder) flush(now time.Time) []byte { return e.enc.Flush(now) }
func (e *ipfixFlowEncoder) addRecord(t flowTpl, write func(flowRecordWriter)) bool {
	return e.enc.AddRecord(e.tpl[t], func(w ipfix.RecordWriter) { write(ipfixWriter{w}) })
}

// netflow9FlowEncoder is the RFC 3954 format: the same templates and record
// fields as IPFIX through the v9 encoder, the application name fixed-width
// because v9 has no variable-length fields, and the observation domain
// travelling as the source ID.
type netflow9FlowEncoder struct {
	enc *netflow9.Encoder
	tpl [3]netflow9.Template // indexed by flowTpl
}

type netflow9Writer struct{ netflow9.RecordWriter }

func (w netflow9Writer) AppName(s string) { w.FixedString(s, flowAppNameMax) }

func (e *netflow9FlowEncoder) format() string             { return config.FlowFormatNetFlow9 }
func (e *netflow9FlowEncoder) addTemplate(t flowTpl)      { e.enc.AddTemplate(e.tpl[t]) }
func (e *netflow9FlowEncoder) flush(now time.Time) []byte { return e.enc.Flush(now) }
func (e *netflow9FlowEncoder) addRecord(t flowTpl, write func(flowRecordWriter)) bool {
	return e.enc.AddRecord(e.tpl[t], func(w netflow9.RecordWriter) { write(netflow9Writer{w}) })
}

// netflow9Template is the v9 form of an IPFIX template: the variable-length
// application name becomes a fixed field, and an options template's scope
// field — our interface index — becomes the v9 "interface" scope type.
func netflow9Template(t ipfix.Template) netflow9.Template {
	out := netflow9.Template{ID: t.ID, ScopeFields: t.ScopeFields}
	for i, f := range t.Fields {
		id, n := f.ID, f.Length
		if n == ipfix.VarLen {
			n = flowAppNameMax
		}
		if i < t.ScopeFields {
			id = netflow9.ScopeInterface
		}
		out.Fields = append(out.Fields, netflow9.Field{ID: id, Length: n})
	}
	return out
}
