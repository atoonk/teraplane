package runner

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// A collector is its address and port. A commit that changes anything else
// about it (format, source, observation domain) rebuilds its sink, so the
// sink list never holds two sinks for one collector, and a commit that
// changes nothing about it keeps the sink, socket and counters included.
func TestBuildFlowSinksOnePerCollector(t *testing.T) {
	cfg := &config.FlowExportConfig{
		Collectors:        []config.FlowCollector{{Address: "127.0.0.1", Port: 1}, {Address: "127.0.0.1", Port: 2}},
		ObservationDomain: 7,
	}
	sinks, retired := buildFlowSinks(cfg, nil, nil)
	if len(sinks) != 2 || len(retired) != 0 {
		t.Fatalf("fresh build: %d sinks, %d retired", len(sinks), len(retired))
	}
	first, second := sinks[0], sinks[1]

	// The second collector changes format: one new sink in its place, the
	// old one retired, the first untouched.
	cfg.Collectors[1].Format = config.FlowFormatNetFlow9
	sinks, retired = buildFlowSinks(cfg, sinks, nil)
	if len(sinks) != 2 {
		t.Fatalf("format change: %d sinks, want 2", len(sinks))
	}
	if sinks[0] != first {
		t.Fatal("format change on the second collector rebuilt the first")
	}
	if sinks[1] == second {
		t.Fatal("format change kept the old sink")
	}
	if len(retired) != 1 || retired[0] != second {
		t.Fatalf("format change retired %v, want the old second sink", retired)
	}
	if got := sinks[1].stats().Format; got != config.FlowFormatNetFlow9 {
		t.Fatalf("rebuilt sink reports format %q", got)
	}
	for i, s := range sinks {
		if s.key() != cfg.CollectorKey(cfg.Collectors[i]) {
			t.Fatalf("sink %d key %q, want the collector key %q", i, s.key(), cfg.CollectorKey(cfg.Collectors[i]))
		}
	}

	// Nothing changed: the same sinks, nothing retired.
	again, retired := buildFlowSinks(cfg, sinks, nil)
	if again[0] != sinks[0] || again[1] != sinks[1] || len(retired) != 0 {
		t.Fatal("an unchanged commit rebuilt a sink")
	}

	// A collector removed: its sink retired, the other kept.
	cfg.Collectors = cfg.Collectors[:1]
	sinks, retired = buildFlowSinks(cfg, again, nil)
	if len(sinks) != 1 || sinks[0] != first || len(retired) != 1 || retired[0] != again[1] {
		t.Fatalf("removal: %d sinks, %d retired", len(sinks), len(retired))
	}
	for _, s := range append(sinks, retired...) {
		s.close()
	}
}

// A collector tells exporters apart by the observation domain, and the
// documentation says a router that sets none uses 1. It used 0, the value
// RFC 7011 keeps for messages that belong to no domain, in both formats.
func TestFlowSinkDefaultObservationDomain(t *testing.T) {
	now := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		format string
		set    int
		want   uint32
		at     int // offset of the domain (IPFIX) or source ID (NetFlow v9)
	}{
		{config.FlowFormatIPFIX, 0, 1, 12},
		{config.FlowFormatNetFlow9, 0, 1, 16},
		{config.FlowFormatIPFIX, 7, 7, 12},
		{config.FlowFormatNetFlow9, 7, 7, 16},
	} {
		cfg := &config.FlowExportConfig{
			Collectors:        []config.FlowCollector{{Address: "127.0.0.1", Port: 1, Format: tc.format}},
			ObservationDomain: tc.set,
		}
		sinks, _ := buildFlowSinks(cfg, nil, nil)
		if len(sinks) != 1 {
			t.Fatalf("%s: %d sinks", tc.format, len(sinks))
		}
		sinks[0].enc.addTemplate(flowTplV4)
		msg := sinks[0].enc.flush(now)
		if len(msg) < tc.at+4 {
			t.Fatalf("%s: message of %d octets", tc.format, len(msg))
		}
		if got := binary.BigEndian.Uint32(msg[tc.at:]); got != tc.want {
			t.Errorf("%s with observation-domain %d: the message carries %d, want %d", tc.format, tc.set, got, tc.want)
		}
		sinks[0].close()
	}

	// Writing the default out is not a change: the sink is kept.
	cfg := &config.FlowExportConfig{Collectors: []config.FlowCollector{{Address: "127.0.0.1", Port: 1}}}
	sinks, _ := buildFlowSinks(cfg, nil, nil)
	cfg.ObservationDomain = config.DefaultObservationDom
	again, retired := buildFlowSinks(cfg, sinks, nil)
	if again[0] != sinks[0] || len(retired) != 0 {
		t.Error("observation-domain 1 written out over the default rebuilt the sink")
	}
	again[0].close()
}
