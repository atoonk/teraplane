package server

// Listeners owns the daemon's plain-TCP HTTP listeners -- the status page and
// the Prometheus endpoint -- and keeps them in line with the configuration.
// The engine calls Reconcile from every commit (reconcileListenersLocked),
// teraplane calls it once at boot, and a `set system web port` therefore moves
// the listener live, with no port restart. Before this, `system metrics` was
// read once at boot and a live edit of it committed and did nothing.
//
// A -web / -metrics flag pins that listener's address and the config's block
// only contributes its allow-list; that matches how -metrics always worked.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
)

type Listeners struct {
	s   *Server
	log *slog.Logger

	mu              sync.Mutex
	web, metrics    *tcpListener
	webOverride     string
	metricsOverride string
	// webRefused is why a -web address is NOT being served (off loopback
	// with no allow-list), kept so `show web` says so rather than "not
	// configured".
	webRefused string

	requests, rejected atomic.Uint64
}

// tcpListener is one bound (or failed) listener and what it was built from,
// so Reconcile can tell "same" from "changed".
type tcpListener struct {
	addr  string // as configured
	bound string // as bound (the same unless the port was 0)
	allow []netip.Prefix
	srv   *http.Server
	err   string // set when the bind failed; retried on the next Reconcile
}

// NewListeners attaches the listener manager to a server. Nothing is bound
// until Reconcile.
func NewListeners(s *Server, log *slog.Logger) *Listeners {
	l := &Listeners{s: s, log: log}
	s.listeners = l
	return l
}

// SetOverrides pins the addresses from the command line ("" = follow the
// config).
func (l *Listeners) SetOverrides(web, metrics string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.webOverride, l.metricsOverride = web, metrics
}

// Reconcile binds, moves or closes the listeners to match cfg. Idempotent
// and cheap when nothing changed. What could not be done comes back as
// operator-facing problems; the state (WebState) carries the same text until
// a later Reconcile succeeds.
func (l *Listeners) Reconcile(cfg *config.Config) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var problems []string

	addr, allow, why := l.wantWeb(cfg)
	l.webRefused = why
	if why != "" {
		problems = append(problems, why)
	}
	if l.web != nil && (l.web.addr != addr || !slices.Equal(l.web.allow, allow)) {
		l.web.stop()
		l.web = nil
	}
	if addr != "" && (l.web == nil || l.web.err != "") {
		if l.web == nil {
			l.web = &tcpListener{addr: addr, allow: allow}
		}
		if err := l.web.start(l.s.webHandler(l, allow), l.log, "status page"); err != nil {
			problems = append(problems, "system web: "+err.Error())
		}
	}

	maddr := l.wantMetrics(cfg)
	if l.metrics != nil && l.metrics.addr != maddr {
		l.metrics.stop()
		l.metrics = nil
	}
	if maddr != "" && (l.metrics == nil || l.metrics.err != "") {
		if l.metrics == nil {
			l.metrics = &tcpListener{addr: maddr}
		}
		if err := l.metrics.start(l.s.MetricsServer().Handler, l.log, "metrics"); err != nil {
			problems = append(problems, "system metrics: "+err.Error())
		}
	}
	return problems
}

// wantWeb is the address the status page should be on ("" = off), its
// allow-list, and the reason it must stay off when the combination is unsafe:
// a -web address off loopback with no `allow` in the config. The validator
// refuses that shape in the config itself; the flag bypasses the validator,
// so the same rule is applied here.
func (l *Listeners) wantWeb(cfg *config.Config) (addr string, allow []netip.Prefix, why string) {
	w := cfg.System.Web
	addr = l.webOverride
	if addr == "" && w != nil {
		addr = net.JoinHostPort(w.Listen, strconv.Itoa(w.EffectivePort()))
	}
	if addr == "" {
		return "", nil, ""
	}
	allow = w.AllowPrefixes()
	if len(allow) == 0 && !addrIsLoopback(addr) {
		return "", nil, fmt.Sprintf("system web: not listening on %s: the address is not loopback "+
			"and there is no `allow` list. The page exposes the running configuration, neighbors "+
			"and flows to anyone who can reach the port. Add `system { web { allow [ <prefix> ]; } }` "+
			"or use a loopback address.", addr)
	}
	return addr, allow, ""
}

func (l *Listeners) wantMetrics(cfg *config.Config) string {
	if l.metricsOverride != "" {
		return l.metricsOverride
	}
	if m := cfg.System.Metrics; m != nil && m.Port != 0 {
		return net.JoinHostPort(m.Listen, strconv.Itoa(m.Port))
	}
	return ""
}

func addrIsLoopback(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// start binds synchronously, so "port in use" is known to the commit that
// asked for it, then serves in the background.
func (t *tcpListener) start(h http.Handler, log *slog.Logger, what string) error {
	ln, err := net.Listen("tcp", t.addr)
	if err != nil {
		t.err = fmt.Sprintf("cannot listen on %s: %v", t.addr, err)
		log.Error(what+" listener", "addr", t.addr, "err", err)
		return errors.New(t.err)
	}
	t.err = ""
	t.bound = ln.Addr().String()
	t.srv = &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// A keep-alive connection that sends nothing is closed; without
		// this it lives, with its goroutine and fd, until the peer leaves.
		// No WriteTimeout: the event stream is one response that never
		// ends, and a write deadline would cut it.
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	srv := t.srv
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error(what+" listener", "addr", t.addr, "err", err)
		}
	}()
	log.Info(what+" up", "addr", t.bound)
	return nil
}

// stop closes the listener and its connections at once. Reconcile runs under
// the engine lock and a handler in flight may be waiting for that lock, so a
// graceful drain here would wait on itself; the page reconnects.
func (t *tcpListener) stop() {
	if t.srv != nil {
		_ = t.srv.Close()
	}
}

// Close is the daemon's shutdown: a graceful drain, bounded.
func (l *Listeners) Close(timeout time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for _, t := range []*tcpListener{l.web, l.metrics} {
		if t != nil && t.srv != nil {
			_ = t.srv.Shutdown(ctx)
		}
	}
	l.web, l.metrics = nil, nil
}

// WebState is the operator's view.
func (l *Listeners) WebState() api.WebState {
	l.mu.Lock()
	defer l.mu.Unlock()
	var st api.WebState
	st.Requests = l.requests.Load()
	st.Rejected = l.rejected.Load()
	switch {
	case l.web != nil:
		st.Configured = true
		st.Listen = l.web.bound
		if st.Listen == "" {
			st.Listen = l.web.addr
		}
		st.Error = l.web.err
		for _, p := range l.web.allow {
			st.Allow = append(st.Allow, p.String())
		}
	case l.webRefused != "":
		st.Configured = true
		st.Listen = l.webOverride
		st.Error = l.webRefused
	}
	if l.metrics != nil {
		st.Metrics = api.ListenerState{Configured: true, Listen: l.metrics.bound, Error: l.metrics.err}
		if st.Metrics.Listen == "" {
			st.Metrics.Listen = l.metrics.addr
		}
	}
	return st
}
