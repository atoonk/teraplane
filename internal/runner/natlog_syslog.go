package runner

// The syslog sink: CGNAT attribution records as RFC 5424 messages.
//
// The vocabulary extends an existing one rather than inventing one. The SD-IDs
// and parameter names come from an expired IETF draft,
// draft-ietf-behave-syslog-nat-logging, which is the closest thing to a
// convention that exists and the one VPP's NAT feed uses, so a collector
// already parsing that feed reads the subscriber and external address out of
// ours with no changes. That feed has no event for the port BLOCK (RFC 8158
// reserves natEvent 16/17 for it), so `npblock` is ours.
//
// Two deliberate departures from that field set:
//
//   - No SSUBIX. That subscriber index is a slot number in the sender's own
//     table: it is meaningless to a collector, does not survive a restart, and
//     cannot be joined against anything. Our subscriber identity is its inside
//     address, which is what an abuse report actually names, and it is carried
//     in ISADDR, the field that vocabulary already uses for it.
//   - No PROTO on block records. Our port blocks are protocol-agnostic: one
//     block serves a subscriber's TCP, UDP and ICMP alike. Emitting PROTO="0"
//     to fill the column would be a fiction. (Cisco documents the same
//     property — its bulk-allocation records carry no L4 protocol either.)

import (
	"os"
	"strconv"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/syslog"
)

// Syslog identity. APP-NAME is "NAT" rather than a product name so that a
// collector filtering a mixed feed by app-name picks up carrier-NAT records
// from any vendor with one rule.
const (
	syslogAppName  = "NAT"
	syslogFacility = syslog.FacilityLocal0
)

// MSGIDs for the events this sink emits. The PB* three are the port-block
// events RFC 8158 defines.
const (
	msgIDBlockAlloc  = "PBADD"
	msgIDBlockFree   = "PBDEL"
	msgIDBlockActive = "PBACT"
	msgIDPCPMap      = "PCPADD"
	msgIDPCPUnmap    = "PCPDEL"
	msgIDPoolExhaust = "POOLEX"
	msgIDQuota       = "QUOTA"
)

// SD-IDs. `napmap` and `nsess` are the draft's, reserved here for the mapping and
// session events that Slice E adds; `npblock` is the port-block element.
const (
	sdIDBlock = "npblock"
)

// syslogSink renders events to RFC 5424 and sends one datagram each.
//
// One message per datagram is RFC 5426 §3.1, and it is not negotiable the way
// IPFIX batching is: a syslog receiver is entitled to treat a datagram as
// exactly one message. Cisco packs several records per datagram and has to
// document a custom framing to make it readable; we do not.
type syslogSink struct {
	name     string
	sender   *udpSender
	events   map[string]bool // event classes this collector wants
	hostname string
	procID   string
	buf      []byte
	// epoch converts the store's relative seconds into wall clock. The store
	// stamps events with seconds since its own construction (nat_slab.go keeps
	// no wall-clock per record), so the exporter is where absolute time is
	// attached.
	epoch time.Time
}

func newSyslogSink(col config.NATCollector, hostname string, epoch time.Time) *syslogSink {
	// RFC 5424 §6.2.4 prefers FQDN, then an address, then NILVALUE. The
	// router's CONFIGURED hostname comes first: it is what the operator's
	// archive indexes on and what every other command calls this box. Falling
	// back to os.Hostname() would print a container id that agrees with
	// nothing.
	host := hostname
	if host == "" {
		if h, err := os.Hostname(); err == nil {
			host = h
		}
	}
	if host == "" {
		host = col.Source
	}
	return &syslogSink{
		name:     col.Address + ":" + strconv.Itoa(col.EffectivePort()),
		sender:   newUDPSender(col.Address, col.EffectivePort(), col.Source),
		events:   eventSet(col),
		hostname: host,
		procID:   strconv.Itoa(os.Getpid()),
		buf:      make([]byte, 0, 512),
		epoch:    epoch,
	}
}

func (s *syslogSink) Name() string      { return s.name }
func (s *syslogSink) Close() error      { return s.sender.close() }
func (s *syslogSink) stats() *udpSender { return s.sender }

func (s *syslogSink) Write(evs []dataplane.NATLogEvent) {
	now := time.Now()
	for i := range evs {
		e := evs[i]
		if !s.wants(e.Kind) {
			continue
		}
		s.buf = s.encode(s.buf[:0], e)
		if len(s.buf) == 0 {
			continue
		}
		s.sender.queue(s.buf, now)
	}
	s.sender.flush()
}

// wants maps an event to the configured event class.
func (s *syslogSink) wants(k dataplane.NATLogKind) bool {
	switch k {
	case dataplane.NATLogBlockAlloc, dataplane.NATLogBlockFree, dataplane.NATLogBlockActive,
		dataplane.NATLogPCPMap, dataplane.NATLogPCPUnmap:
		return s.events[config.LogEventPortBlocks]
	case dataplane.NATLogPoolExhaust:
		return s.events[config.LogEventExhaustion]
	case dataplane.NATLogQuota:
		return s.events[config.LogEventQuota]
	}
	return false
}

// encode renders one event. Returns an empty slice for an event with no syslog
// representation, which the caller skips rather than sending an empty datagram.
func (s *syslogSink) encode(dst []byte, e dataplane.NATLogEvent) []byte {
	var msgID string
	switch e.Kind {
	case dataplane.NATLogBlockAlloc:
		msgID = msgIDBlockAlloc
	case dataplane.NATLogBlockFree:
		msgID = msgIDBlockFree
	case dataplane.NATLogBlockActive:
		msgID = msgIDBlockActive
	case dataplane.NATLogPoolExhaust:
		msgID = msgIDPoolExhaust
	case dataplane.NATLogQuota:
		msgID = msgIDQuota
	case dataplane.NATLogPCPMap:
		msgID = msgIDPCPMap
	case dataplane.NATLogPCPUnmap:
		msgID = msgIDPCPUnmap
	default:
		return dst[:0]
	}

	ts := s.epoch.Add(time.Duration(e.NowSec) * time.Second)
	if now := time.Now(); now.Sub(ts) < -maxClockSkew || now.Sub(ts) > maxClockSkew {
		ts = now // a clock catastrophe must not stamp the archive with a bogus century
	}
	h := syslog.Header{
		Facility: syslogFacility,
		Severity: severityFor(e.Kind),
		Time:     ts,
		Hostname: s.hostname,
		AppName:  syslogAppName,
		ProcID:   s.procID,
		MsgID:    msgID,
	}
	dst = h.AppendHeader(dst)
	dst = syslog.OpenSD(dst, sdIDBlock)
	// SVLAN carries the FIB/table id the subscriber sits in.
	dst = syslog.ParamUint(dst, "SVLAN", uint64(e.VRF))
	dst = syslog.Param(dst, "IATYP", "IPv4")
	dst = syslog.ParamIP4(dst, "ISADDR", e.InAddr)
	dst = syslog.Param(dst, "XATYP", "IPv4")
	dst = syslog.ParamIP4(dst, "XSADDR", e.ExtAddr)
	if e.Kind == dataplane.NATLogBlockAlloc || e.Kind == dataplane.NATLogBlockFree ||
		e.Kind == dataplane.NATLogBlockActive {
		dst = syslog.ParamUint(dst, "PBLO", uint64(e.PortLo))
		dst = syslog.ParamUint(dst, "PBHI", uint64(e.PortHi))
	}
	if e.Kind == dataplane.NATLogPCPMap || e.Kind == dataplane.NATLogPCPUnmap {
		// A PCP pin is one port with a protocol, where a block has neither
		// (PROTO is the vocabulary's name for the field in session records).
		dst = syslog.ParamUint(dst, "PROTO", uint64(e.Proto))
		dst = syslog.ParamUint(dst, "PBLO", uint64(e.PortLo))
		dst = syslog.ParamUint(dst, "PBHI", uint64(e.PortHi))
	}
	if e.Kind == dataplane.NATLogQuota && e.Limit != 0 {
		dst = syslog.ParamUint(dst, "LIMIT", uint64(e.Limit))
	}
	dst = syslog.CloseSD(dst)
	if len(dst) > syslog.MaxDatagram {
		// Unreachable: the longest record is ~610 octets with a maximal
		// hostname. Drop and count rather than truncate — a message cut mid
		// value loses its closing quote and bracket, which is an UNPARSEABLE
		// record rather than a clipped one.
		s.sender.failed.Add(1)
		return dst[:0]
	}
	return dst
}

// severityFor grades an event.
//
// Block lifecycle is informational — it is the steady-state record of who had
// what, not a problem. Exhaustion and quota are warnings: they mean a
// subscriber was refused service, which is the thing an operator wants their
// existing severity-based syslog routing to escalate without having to write a
// content filter.
func severityFor(k dataplane.NATLogKind) syslog.Severity {
	switch k {
	case dataplane.NATLogPoolExhaust, dataplane.NATLogQuota:
		return syslog.SeverityWarning
	}
	return syslog.SeverityInfo
}
