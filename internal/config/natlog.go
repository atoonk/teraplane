package config

// NAT attribution logging: the configuration model.
//
// The shape is chosen from what the surveyed carrier NATs get right and wrong.
// The one thing 6WIND gets right and everyone else does not is separating
// WHERE logs go from WHAT is logged: their collector groups are global and the
// event selection is per-policy. Cisco, Juniper and A10 all bind the two
// together, which is why exporting blocks to an archive and quota events to a
// NOC dashboard is awkward on all three. So: a `logging` block holds collectors,
// and each collector selects its own events.
//
// Defaults are chosen so that `logging { collector 10.0.0.5; }` is a complete,
// affordable, standards-conformant configuration. The expensive knob —
// per-session logging — is the one an operator has to type.

// NATLogging is the `nat { logging { ... } }` block.
type NATLogging struct {
	// Collectors is where records go. More than one is normal: blocks to the
	// abuse-desk archive, quota and threshold events to the NOC.
	Collectors []NATCollector `json:"collectors"`

	// ObservationDomain is the IPFIX observation domain ID (RFC 7011), which is
	// how a collector tells our records apart from another exporter's.
	ObservationDomain int `json:"observationDomain,omitempty"`

	// InterimInterval re-logs every live port block on this period, in seconds.
	// 0 disables it.
	//
	// This is the one idea worth taking from Juniper (PORT_BLOCK_ACTIVE) and it
	// is defaulted ON here where they default it off. Over UDP a lost
	// allocation record makes a subscriber unattributable for the whole life of
	// the block — which can be hours — and no amount of care at the exporter
	// fixes a datagram the network dropped. Re-logging turns a lossy stream
	// into an eventually-consistent one: every archive window then contains at
	// least one record for every live block.
	InterimInterval int `json:"interimInterval,omitempty"`

	// QueueDepth is the event buffer, in records. A collector that goes away
	// costs records beyond this depth, and they are counted, never silent.
	QueueDepth int `json:"queueDepth,omitempty"`
}

// NATCollector is one destination.
type NATCollector struct {
	Address string `json:"address"`
	Port    int    `json:"port,omitempty"`   // 0 = the format's default
	Format  string `json:"format,omitempty"` // "ipfix" (default) or "syslog"
	Source  string `json:"source,omitempty"` // optional source address

	// Events selects what this collector receives. Empty means the default set:
	// port blocks, exhaustion and quota. Per-session logging must be asked for.
	Events []string `json:"events,omitempty"`

	// TemplateInterval is how often IPFIX template sets are re-sent, in
	// seconds. Templates are not retransmitted reliably over UDP, so a
	// collector that starts after the exporter cannot decode anything until the
	// next one arrives (RFC 7011 §10.3.6). Ignored for syslog.
	TemplateInterval int `json:"templateInterval,omitempty"`
}

// Defaults. Ports are the IANA assignments: 4739 for IPFIX (RFC 7011 §10.3.1),
// 514 for syslog over UDP (RFC 5426).
const (
	DefaultIPFIXPort        = 4739
	DefaultSyslogPort       = 514
	DefaultObservationDom   = 1
	DefaultInterimInterval  = 900
	DefaultLogQueueDepth    = 4096
	DefaultTemplateInterval = 30

	// MinInterimInterval floors the re-log period. Anything shorter is a
	// self-inflicted flood rather than insurance against packet loss.
	MinInterimInterval = 60

	// Upper bounds. Each of these is a value that used to truncate or allocate
	// without limit rather than being refused: an interim interval past a day
	// is not insurance, a template interval large enough to overflow a
	// time.Duration makes templates re-send on EVERY write, an observation
	// domain past 32 bits wraps to 0 and merges this exporter's records with
	// another's, and a queue depth is a boot-time allocation.
	MaxInterimInterval  = 86400
	MaxTemplateInterval = 86400
	MaxObservationDom   = 4294967295
	MaxLogQueueDepth    = 1 << 20
	MaxBlockIdleTimeout = 86400
)

// Log event classes an operator can select.
const (
	LogEventPortBlocks = "port-blocks"
	LogEventSessions   = "sessions"
	LogEventMappings   = "mappings"
	LogEventExhaustion = "exhaustion"
	LogEventQuota      = "quota"
)

// LogEventClasses is every legal value of `events`, in the order help text and
// error messages should list them.
var LogEventClasses = []string{
	LogEventPortBlocks, LogEventMappings, LogEventSessions,
	LogEventExhaustion, LogEventQuota,
}

// ImplementedLogEvents is the subset of LogEventClasses an encoder can actually
// produce today. `sessions` and `mappings` are named in the grammar because
// they are the obvious next step and the event model already carries them, but
// nothing emits them yet — so the parser refuses them rather than accepting a
// configuration that would export nothing.
var ImplementedLogEvents = []string{LogEventPortBlocks, LogEventExhaustion, LogEventQuota}

func implementedLogEvent(s string) bool {
	for _, e := range ImplementedLogEvents {
		if e == s {
			return true
		}
	}
	return false
}

// defaultLogEvents is what a collector receives when `events` is not given:
// everything affordable at carrier scale, and nothing that is not.
var defaultLogEvents = []string{LogEventPortBlocks, LogEventExhaustion, LogEventQuota}

// EffectiveEvents reports the event classes this collector receives.
func (c NATCollector) EffectiveEvents() []string {
	if len(c.Events) == 0 {
		return append([]string(nil), defaultLogEvents...)
	}
	return append([]string(nil), c.Events...)
}

// Wants reports whether this collector receives a given event class.
func (c NATCollector) Wants(class string) bool {
	for _, e := range c.EffectiveEvents() {
		if e == class {
			return true
		}
	}
	return false
}

// EffectivePort resolves the collector's UDP port, applying the format default.
func (c NATCollector) EffectivePort() int {
	if c.Port != 0 {
		return c.Port
	}
	if c.EffectiveFormat() == "syslog" {
		return DefaultSyslogPort
	}
	return DefaultIPFIXPort
}

// EffectiveFormat resolves the encoding, defaulting to IPFIX — the machine
// format, with a registered schema (RFC 8158) and a smaller record.
func (c NATCollector) EffectiveFormat() string {
	if c.Format == "" {
		return "ipfix"
	}
	return c.Format
}

// EffectiveTemplateInterval resolves the IPFIX template refresh period.
func (c NATCollector) EffectiveTemplateInterval() int {
	if c.TemplateInterval != 0 {
		return c.TemplateInterval
	}
	return DefaultTemplateInterval
}

// LogPlan is the resolved logging configuration, so the runner, `show` and the
// docs all read one derivation of the defaults.
type LogPlan struct {
	Collectors        []NATCollector
	ObservationDomain int
	InterimInterval   int
	QueueDepth        int
	// NeedsBlocks is true when some collector asked for port-block events,
	// which only mean anything if a cgnat rule allocates blocks.
	NeedsBlocks bool
}

// LogPlanOf resolves the effective logging configuration. ok is false when
// logging is not configured.
func (c *Config) LogPlanOf() (LogPlan, bool) {
	if c == nil || c.NAT.Logging == nil || len(c.NAT.Logging.Collectors) == 0 {
		return LogPlan{}, false
	}
	l := c.NAT.Logging
	p := LogPlan{
		Collectors:        l.Collectors,
		ObservationDomain: l.ObservationDomain,
		InterimInterval:   l.InterimInterval,
		QueueDepth:        l.QueueDepth,
	}
	if p.ObservationDomain == 0 {
		p.ObservationDomain = DefaultObservationDom
	}
	// A zero interval means "not set" and gets the default; disabling it is
	// spelled with an explicit -1 so that leaving it out cannot silently give
	// up the loss insurance.
	if p.InterimInterval == 0 {
		p.InterimInterval = DefaultInterimInterval
	} else if p.InterimInterval < 0 {
		p.InterimInterval = 0
	}
	if p.QueueDepth == 0 {
		p.QueueDepth = DefaultLogQueueDepth
	}
	for _, col := range l.Collectors {
		if col.Wants(LogEventPortBlocks) {
			p.NeedsBlocks = true
		}
	}
	return p, true
}
