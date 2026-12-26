package runner

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestSessionPressureLines: what the watcher says about a table, look by
// look, a second apart. One line when the table first makes sessions make
// way, a warning at once at the first refusal, a summary no more often than
// once a minute while it goes on, and one line when it has been quiet for
// thirty seconds. The numbers in a line are what happened since the line
// before it.
func TestSessionPressureLines(t *testing.T) {
	var p sessPressure
	now := time.Unix(1_800_000_000, 0)
	tbl := SessionTable{Name: SessionTableLBDNAT, Present: true, Limit: 1000}
	type want struct {
		warn bool
		msg  string
		attr map[string]any
	}
	look := func(name string, w *want) {
		t.Helper()
		now = now.Add(time.Second)
		tbl.Evicted = tbl.EvictedFinished + tbl.EvictedUnanswered + tbl.EvictedHalfOpen + tbl.EvictedDatagrams
		line, ok := p.look(tbl, now)
		if w == nil {
			if ok {
				t.Fatalf("%s: a line was written: %s %v", name, line.msg, line.attr)
			}
			return
		}
		if !ok || line.warn != w.warn || line.msg != w.msg {
			t.Fatalf("%s: line %v, warn %v, %q; want warn %v, %q", name, ok, line.warn, line.msg, w.warn, w.msg)
		}
		got := map[string]any{}
		for i := 0; i < len(line.attr); i += 2 {
			got[line.attr[i].(string)] = line.attr[i+1]
		}
		for k, v := range w.attr {
			if got[k] != v {
				t.Fatalf("%s: %s = %v, want %v (line %v)", name, k, got[k], v, line.attr)
			}
		}
		if got["table"] != SessionTableLBDNAT || got["setting"] != "system session-limits lb-dnat" {
			t.Fatalf("%s: the line does not name the table and its setting: %v", name, line.attr)
		}
	}
	// Filling up: nothing to say.
	tbl.Active = 900
	look("below the limit", nil)
	tbl.Active = 1000
	look("at the limit, nobody made way yet", nil)
	// Sessions make way, nobody is refused: one line, then silence.
	tbl.EvictedFinished, tbl.EvictedUnanswered = 40, 2
	look("first evictions", &want{false, "lb-dnat session table at its limit, making room for new connections", map[string]any{
		"active": 1000, "limit": 1000, "refused_packets": uint64(0), "evicted_finished": uint64(40), "evicted_unanswered": uint64(2),
		"evicted_half_open": uint64(0), "evicted_datagram": uint64(0)}})
	for i := 0; i < 100; i++ {
		tbl.EvictedFinished += 50
		look("more evictions", nil)
	}
	// The first refusal: a warning at once, with everything since the line
	// before.
	tbl.Refused, tbl.EvictedHalfOpen = 382, 7
	look("first refusal", &want{true, "lb-dnat session table full, refusing new connections", map[string]any{
		"refused_packets": uint64(382), "evicted_finished": uint64(5000), "evicted_half_open": uint64(7), "evicted_unanswered": uint64(0)}})
	// While it goes on: a summary a minute later, not before.
	for i := 0; i < 59; i++ {
		tbl.Refused += 10
		look("refusing, inside the minute", nil)
	}
	tbl.Refused += 10
	look("refusing, a minute on", &want{true, "lb-dnat session table still full, refusing new connections", map[string]any{
		"refused_packets": uint64(600), "evicted_finished": uint64(0)}})
	// It stops. Thirty quiet seconds, then one line.
	for i := 0; i < 29; i++ {
		look("quiet, not long enough", nil)
	}
	look("quiet for thirty seconds", &want{false, "lb-dnat session table no longer under pressure", map[string]any{
		"refused_packets": uint64(0)}})
	for i := 0; i < 100; i++ {
		look("still quiet", nil)
	}
	// And the next time is a first time again; a refusal with no line about
	// evictions before it is a warning just the same.
	tbl.Refused += 3
	look("refusing again", &want{true, "lb-dnat session table full, refusing new connections", map[string]any{"refused_packets": uint64(3)}})
	// A pause shorter than thirty seconds does not end it: no second
	// "full" line, and no summary inside the minute.
	for i := 0; i < 20; i++ {
		look("a pause", nil)
	}
	tbl.Refused += 5
	look("refusing after a pause", nil)
}

// sessLog captures the default logger for a test.
func sessLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&b, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &b
}

// TestSessionLimitChangeIsLogged: a live change of a limit is one line, a
// warning when the new limit is below what the table holds; a commit that
// leaves the limits as they are says nothing, and neither does the limit of
// a table that does not exist when it is the same as before.
func TestSessionLimitChangeIsLogged(t *testing.T) {
	out := sessLog(t)
	r := &Runner{}
	r.lbDNATStore = dataplane.NewLBDNATStore()
	limits := func(dnat, pol int) *config.Config {
		c := &config.Config{}
		c.System.SessionLimits = config.SessionLimitsConfig{LBDNAT: dnat, EndpointPolicy: pol}
		return c
	}
	lines := func() []string {
		s := strings.TrimSpace(out.String())
		out.Reset()
		if s == "" {
			return nil
		}
		return strings.Split(s, "\n")
	}
	r.SetSessionLimits(limits(0, 0))
	if l := lines(); l != nil {
		t.Fatalf("the default limits written again: %v", l)
	}
	r.SetSessionLimits(limits(5000, 0))
	if l := lines(); len(l) != 1 || !strings.Contains(l[0], "level=INFO") || !strings.Contains(l[0], "lb-dnat session limit changed") ||
		!strings.Contains(l[0], "from=1048576") || !strings.Contains(l[0], "limit=5000") || !strings.Contains(l[0], `setting="system session-limits lb-dnat"`) {
		t.Fatalf("a raised limit: %v", l)
	}
	r.SetSessionLimits(limits(5000, 0))
	if l := lines(); l != nil {
		t.Fatalf("the same limits again: %v", l)
	}
	// A limit below what the table holds is a warning.
	r.SetSessionLimits(limits(2, 70000))
	l := lines()
	if len(l) != 2 || !strings.Contains(l[0], "lb-dnat session limit changed") || !strings.Contains(l[0], "limit=2") {
		t.Fatalf("a lowered limit on an empty table: %v", l)
	}
	if !strings.Contains(l[1], "level=INFO") || !strings.Contains(l[1], "endpoint-policy session limit changed") || !strings.Contains(l[1], "limit=70000") {
		t.Fatalf("the policy table's limit, with no table yet: %v", l)
	}
	logSessionLimit(SessionTableLBDNAT, 5000, 2, 3)
	if l := lines(); len(l) != 1 || !strings.Contains(l[0], "level=WARN") || !strings.Contains(l[0], "lowered below what the table holds") ||
		!strings.Contains(l[0], "active=3") || !strings.Contains(l[0], "limit=2") || !strings.Contains(l[0], "from=5000") {
		t.Fatalf("a limit lowered below occupancy: %v", l)
	}
	logSessionLimit(SessionTableLBDNAT, 2, 2, 3)
	if l := lines(); l != nil {
		t.Fatalf("an unchanged limit: %v", l)
	}
	if got := r.lbDNATStore.Stats().Limit; got != 2 {
		t.Fatalf("the store's limit is %d, want 2", got)
	}
}

// lockedBuffer is a log sink a test reads while a goroutine writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// sessLogSafe is sessLog for a test whose log is written by another
// goroutine.
func sessLogSafe(t *testing.T) *lockedBuffer {
	t.Helper()
	b := &lockedBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(b, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return b
}

// TestSessionPressureSummarySaysWhatHappened: a table refused once and has
// only made sessions make way since. The summary a minute later does not say
// it is refusing: nothing was refused in that minute. When refusals come
// back, the next summary says so again.
func TestSessionPressureSummarySaysWhatHappened(t *testing.T) {
	var p sessPressure
	now := time.Unix(1_800_000_000, 0)
	tbl := SessionTable{Name: SessionTableLBDNAT, Present: true, Limit: 1000, Active: 1000, Refused: 1}
	line, ok := p.look(tbl, now)
	if !ok || !line.warn || line.msg != "lb-dnat session table full, refusing new connections" {
		t.Fatalf("the first refusal: %v %+v", ok, line)
	}
	next := func(refused, evicted uint64) (sessLine, bool) {
		now = now.Add(time.Second)
		tbl.Refused += refused
		tbl.EvictedFinished += evicted
		tbl.Evicted += evicted
		return p.look(tbl, now)
	}
	for i := 0; i < 59; i++ {
		if line, ok := next(0, 3); ok {
			t.Fatalf("a line inside the minute: %+v", line)
		}
	}
	line, ok = next(0, 3)
	if !ok || line.warn || line.msg != "lb-dnat session table still full, making room for new connections" {
		t.Fatalf("a minute of evictions and no refusal: %v, warn %v, %q", ok, line.warn, line.msg)
	}
	attr := map[string]any{}
	for i := 0; i < len(line.attr); i += 2 {
		attr[line.attr[i].(string)] = line.attr[i+1]
	}
	if attr["refused_packets"] != uint64(0) || attr["evicted_finished"] != uint64(180) {
		t.Fatalf("the summary's numbers: %v", line.attr)
	}
	for i := 0; i < 59; i++ {
		if line, ok := next(2, 1); ok {
			t.Fatalf("a line inside the minute: %+v", line)
		}
	}
	line, ok = next(2, 1)
	if !ok || !line.warn || line.msg != "lb-dnat session table still full, refusing new connections" {
		t.Fatalf("a minute with refusals: %v, warn %v, %q", ok, line.warn, line.msg)
	}
}
