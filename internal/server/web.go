package server

// The built-in status page: `system { web { listen; port; allow [...]; } }`
// or -web. A plain-HTTP listener that serves the page, the same read-only
// JSON the unix socket serves (under /api), the live event stream, the
// running configuration with its secrets redacted, and /metrics.
//
// Nothing on it writes: the mux is built from readRoutes() alone, so a
// mutating endpoint added to the unix socket cannot appear here by accident.
// Who may read is the allow-list on the client's TCP peer address -- never a
// proxy header, which anyone can send -- and off loopback the config refuses
// an empty list. TLS and logins are a reverse proxy's job (docs).

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
)

//go:embed webui
var webui embed.FS

// webStatic is every file the page may fetch, by URL name, with its type.
// A map rather than a FileServer so there is no directory listing and no
// path to get creative with.
var webStatic = map[string]string{
	"app.js":    "text/javascript; charset=utf-8",
	"style.css": "text/css; charset=utf-8",
}

// webHandler builds the listener's handler over the given allow-list. The
// Listeners object owns the counters the guard bumps.
func (s *Server) webHandler(l *Listeners, allow []netip.Prefix) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		serveEmbedded(w, "index.html", "text/html; charset=utf-8")
	})
	m.HandleFunc("GET /static/{file}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("file")
		ct, ok := webStatic[name]
		if !ok {
			fail(w, http.StatusNotFound, api.KindNotFound, "no such file", nil)
			return
		}
		serveEmbedded(w, name, ct)
	})
	for _, rt := range s.readRoutes() {
		if rt.localOnly {
			continue
		}
		method, path, _ := strings.Cut(rt.pattern, " ")
		m.Handle(method+" /api"+path, boundedList(rt.handler))
	}
	m.HandleFunc("GET /api/v1/config", s.webConfig)
	m.HandleFunc("GET /metrics", s.metricsHandler)
	return s.wrap(l.guard(allow, m), true)
}

// webListLimit caps a listing on the page. On the socket, limit=0 is an
// operator asking for the whole flow or NAT table, a script's honest need;
// from the page it is a remote reader pulling a million rows through one
// request. The page's own views ask for far less than this.
const webListLimit = 1000

// boundedList rewrites a limit of 0 (everything) or above webListLimit to
// webListLimit before the handler reads it. A limit that is not a count is
// left for the handler's 400.
func boundedList(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if v := q.Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && (n == 0 || n > webListLimit) {
				q.Set("limit", strconv.Itoa(webListLimit))
				r2 := r.Clone(r.Context())
				r2.URL.RawQuery = q.Encode()
				r = r2
			}
		}
		next.ServeHTTP(w, r)
	})
}

func serveEmbedded(w http.ResponseWriter, name, contentType string) {
	b, err := webui.ReadFile("webui/" + name)
	if err != nil {
		fail(w, http.StatusNotFound, api.KindNotFound, "no such file", nil)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

// webConfig is the running configuration as the page shows it: through
// config.Redact, so a reader of the page never holds a key the file holds.
// The ETag is the generation, like GET /v1/config/active.
func (s *Server) webConfig(w http.ResponseWriter, r *http.Request) {
	a := s.engine.ActiveConfig()
	red := config.Redact(a.Config)
	w.Header().Set("ETag", `"`+strconv.FormatUint(a.Generation, 10)+`"`)
	if r.URL.Query().Get("format") == "json" {
		raw, _ := json.Marshal(red)
		respond(w, 200, api.ConfigDoc{Generation: a.Generation, JSON: raw})
		return
	}
	respond(w, 200, api.ConfigDoc{Generation: a.Generation, Text: config.Print(red)})
}

// stateWeb is GET /v1/state/web on both listeners.
func (s *Server) stateWeb(w http.ResponseWriter, r *http.Request) {
	if s.listeners == nil {
		respond(w, 200, api.WebState{})
		return
	}
	respond(w, 200, s.listeners.WebState())
}

// guard is the allow-list, applied to the TCP peer and nothing else, plus the
// response headers a page of live router state should carry: never cached,
// never framed, scripts only from itself.
func (l *Listeners) guard(allow []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.requests.Add(1)
		if !webAllowed(allow, r.RemoteAddr) {
			l.rejected.Add(1)
			// A peer outside the list gets no keep-alive to park on.
			w.Header().Set("Connection", "close")
			fail(w, http.StatusForbidden, api.KindForbidden,
				fmt.Sprintf("%s is not in the web listener's allow list", r.RemoteAddr), nil)
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// webAllowed decides on the peer address. An empty list is the loopback
// case (the config refuses it anywhere else), and it is enforced as that:
// only a loopback peer is served, so a listener that ended up on a wider
// address with no list still shows nothing to the outside.
func webAllowed(allow []netip.Prefix, remote string) bool {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	if len(allow) == 0 {
		return a.IsLoopback()
	}
	for _, p := range allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// rates answers GET /v1/rates?window=10m|24h[&interface=X]: the sampler's
// history. window defaults to 10m; up to 10m is served at one-second
// resolution, longer at one-minute means, at most 24h.
func (s *Server) rates(w http.ResponseWriter, r *http.Request) {
	if s.sampler == nil {
		respond(w, 200, api.Rates{})
		return
	}
	window := 10 * time.Minute
	if v := r.URL.Query().Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second || d > 24*time.Hour {
			fail(w, http.StatusBadRequest, api.KindValidation, "window: a duration between 1s and 24h (10m, 1h, 24h)", nil)
			return
		}
		window = d
	}
	respond(w, 200, s.sampler.rates(window, r.URL.Query().Get("interface")))
}
