package config

import (
	"net"
	"net/netip"
	"sort"
	"strconv"
)

// Flow export: the configuration model for `system { flows { export { ... } } }`.
//
// The shape is the one the CGNAT attribution log settled on (natlog.go): a
// list of collectors, each with its own wire format and source address, and
// the exporter-wide knobs beside them. `export { collector 10.0.0.5; }` is a
// complete configuration -- IPFIX on 4739, every forwarded flow, an interim
// record a minute -- and turning export on is enough to turn tracking on: a
// collector that receives nothing because a second switch was never flipped
// is the failure the old grammar had.

// FlowExportConfig is the `export` block.
type FlowExportConfig struct {
	// Collectors is where records go. More than one is normal: IPFIX to the
	// long-term store, NetFlow v9 to the appliance that only speaks that.
	Collectors []FlowCollector `json:"collectors"`

	// Port is the default port for collectors that do not name one. It
	// exists for the original one-collector grammar (`collector <addr>;
	// port <n>;`), which still parses; 0 = each format's own default.
	Port int `json:"port,omitempty"`

	// ActiveTimeout re-exports every live flow on this period, in seconds,
	// so a long download is visible while it runs rather than only once it
	// ends. 0 = DefaultActiveTimeout.
	ActiveTimeout int `json:"activeTimeout,omitempty"`

	// Interfaces restricts tracking-for-export to these ingress interfaces.
	// Empty = every interface. A flow is attributed to the interface its
	// first packet arrived on.
	Interfaces []string `json:"interfaces,omitempty"`

	// QueueDepth is the record buffer between the datapath and the sender;
	// a collector that goes away costs records beyond it, counted.
	QueueDepth int `json:"queueDepth,omitempty"`
	// ObservationDomain identifies this exporter to the collector.
	ObservationDomain int `json:"observationDomain,omitempty"`
	// TemplateInterval is how often templates are re-sent, in seconds.
	TemplateInterval int `json:"templateInterval,omitempty"`
}

// FlowCollector is one destination.
type FlowCollector struct {
	Address string `json:"address"`
	Port    int    `json:"port,omitempty"`   // 0 = the exporter's default port, then the format's
	Format  string `json:"format,omitempty"` // FlowFormatIPFIX (default) | FlowFormatNetFlow9
	Source  string `json:"source,omitempty"` // optional source address
}

// Wire formats.
const (
	FlowFormatIPFIX    = "ipfix"
	FlowFormatNetFlow9 = "netflow-v9"
)

// Defaults and bounds.
const (
	DefaultNetFlow9Port      = 2055
	DefaultActiveTimeout     = 60
	MinActiveTimeout         = 10
	MaxActiveTimeout         = 86400
	DefaultFlowQueueDepth    = 8192
	MaxFlowQueueDepth        = 1 << 20
	DefaultFlowTemplateEvery = 30
)

// Tracking reports whether the flow table should track every forwarded flow:
// `enable` says so, and so does an export block, because exporting is
// tracking with somewhere to send it.
func (f *FlowsConfig) Tracking() bool {
	return f != nil && (f.Enable || f.Export != nil)
}

// EffectiveFormat / EffectivePort / EffectiveActiveTimeout / EffectiveQueueDepth
// / EffectiveTemplateInterval apply the defaults. The runner reads only these.
func (c FlowCollector) EffectiveFormat() string {
	if c.Format == "" {
		return FlowFormatIPFIX
	}
	return c.Format
}

// CollectorKey is a collector's identity, address and port: what an operator
// means by "the same collector". Validation refuses two collectors with one
// key, and the runner keeps a collector's sink across a commit by it.
func (e *FlowExportConfig) CollectorKey(c FlowCollector) string {
	addr := c.Address
	if a, err := netip.ParseAddr(c.Address); err == nil {
		addr = a.String()
	}
	return net.JoinHostPort(addr, strconv.Itoa(e.EffectivePort(c)))
}

func (e *FlowExportConfig) EffectivePort(c FlowCollector) int {
	if c.Port != 0 {
		return c.Port
	}
	if e.Port != 0 {
		return e.Port
	}
	if c.EffectiveFormat() == FlowFormatNetFlow9 {
		return DefaultNetFlow9Port
	}
	return DefaultIPFIXPort
}

func (e *FlowExportConfig) EffectiveActiveTimeout() int {
	if e.ActiveTimeout == 0 {
		return DefaultActiveTimeout
	}
	return e.ActiveTimeout
}

func (e *FlowExportConfig) EffectiveQueueDepth() int {
	if e.QueueDepth == 0 {
		return DefaultFlowQueueDepth
	}
	return e.QueueDepth
}

// EffectiveObservationDomain is the domain the exporter stamps on every
// message: the configured one, or DefaultObservationDom, the same default
// the NAT log uses. 0 is a legal value on the wire and a poor default: RFC
// 7011 section 3.1 reserves it for messages that belong to no particular
// domain.
func (e *FlowExportConfig) EffectiveObservationDomain() int {
	if e.ObservationDomain == 0 {
		return DefaultObservationDom
	}
	return e.ObservationDomain
}

func (e *FlowExportConfig) EffectiveTemplateInterval() int {
	if e.TemplateInterval == 0 {
		return DefaultFlowTemplateEvery
	}
	return e.TemplateInterval
}

// FlowExportInterfaces returns the export interface restriction as a set,
// nil when every interface exports.
func (e *FlowExportConfig) InterfaceSet() map[string]bool {
	if e == nil || len(e.Interfaces) == 0 {
		return nil
	}
	m := make(map[string]bool, len(e.Interfaces))
	for _, n := range e.Interfaces {
		m[n] = true
	}
	return m
}

func (e *FlowExportConfig) clone() *FlowExportConfig {
	if e == nil {
		return nil
	}
	out := *e
	out.Collectors = append([]FlowCollector(nil), e.Collectors...)
	out.Interfaces = append([]string(nil), e.Interfaces...)
	return &out
}

// validateFlowExport checks the export block. Every rule here is one that
// would otherwise be discovered as a collector that stays silent.
func validateFlowExport(c *Config, addf func(string, ...any)) {
	f := c.System.Flows
	if f == nil || f.Export == nil {
		return
	}
	e := f.Export
	if len(e.Collectors) == 0 {
		addf("system flows export requires at least one collector")
	}
	seen := map[string]bool{}
	for _, col := range e.Collectors {
		addr, err := netip.ParseAddr(col.Address)
		if err != nil {
			addf("system flows export collector %q is not an IP address", col.Address)
			continue
		}
		switch col.Format {
		case "", FlowFormatIPFIX, FlowFormatNetFlow9:
		default:
			addf("system flows export collector %s: format must be %s or %s, got %q",
				col.Address, FlowFormatIPFIX, FlowFormatNetFlow9, col.Format)
		}
		if col.Port < 0 || col.Port > 65535 {
			addf("system flows export collector %s: port %d is out of range", col.Address, col.Port)
		}
		if col.Source != "" {
			src, err := netip.ParseAddr(col.Source)
			if err != nil {
				addf("system flows export collector %s: source %q is not an IP address", col.Address, col.Source)
			} else if src.Is4() != addr.Is4() {
				addf("system flows export collector %s: source %s is not the collector's address family", col.Address, col.Source)
			}
		}
		key := e.CollectorKey(col)
		if seen[key] {
			addf("system flows export: collector %s is listed twice", key)
		}
		seen[key] = true
	}
	if e.Port < 0 || e.Port > 65535 {
		addf("system flows export port %d is out of range", e.Port)
	}
	if n := e.ActiveTimeout; n != 0 && (n < MinActiveTimeout || n > MaxActiveTimeout) {
		addf("system flows export active-timeout is seconds, %d-%d, got %d", MinActiveTimeout, MaxActiveTimeout, n)
	}
	if e.QueueDepth < 0 || e.QueueDepth > MaxFlowQueueDepth {
		addf("system flows export queue-depth must be 0 (default) or 1..%d, got %d", MaxFlowQueueDepth, e.QueueDepth)
	}
	if e.ObservationDomain < 0 || e.ObservationDomain > MaxObservationDom {
		addf("system flows export observation-domain must be 0..%d, got %d", MaxObservationDom, e.ObservationDomain)
	}
	if n := e.TemplateInterval; n != 0 && (n < 1 || n > MaxTemplateInterval) {
		addf("system flows export template-interval is seconds, 1-%d, got %d", MaxTemplateInterval, n)
	}
	names := append([]string(nil), e.Interfaces...)
	sort.Strings(names)
	for i, n := range names {
		if c.Interfaces[n] == nil {
			addf("system flows export interfaces: %q is not a configured interface", n)
		}
		if i > 0 && names[i-1] == n {
			addf("system flows export interfaces: %q is listed twice", n)
		}
	}
}
