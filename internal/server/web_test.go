package server

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// The status-page listener: read-only, allow-listed, secrets redacted, and
// moved live by a commit.

// webTestKey is the private key; webPeerKey the peer's public one, which
// is not a secret and must survive redaction.
const (
	webTestKey = "MnTiQaKnnzzz4DSzs7psZk6pfOcYOOhY88F3EzvqJ98="
	webPeerKey = "3vHt1ZgWwH4tYgFgXcPF/mWXbr2CEY1vuXs1bjguk38="
)

const webBaseConfig = `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key ` + webTestKey + `;
            listen-port 51820;
            listen-address 10.1.0.1;
            peer p { public-key ` + webPeerKey + `; endpoint 10.1.0.2:51820; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }
`

// webPlainConfig has no wireguard interface: the stub runner cannot start
// its node and would put a warning on every commit.
const webPlainConfig = `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
`

func webRig(t *testing.T, text string) (*Server, *Listeners, *engine.Engine) {
	t.Helper()
	cfg, err := config.Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	e := engine.New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	s := New(e, "test", slog.New(slog.DiscardHandler))
	l := NewListeners(s, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { l.Close(time.Second) })
	e.SetListenerHook(l.Reconcile)
	return s, l, e
}

// rawHead sends one HTTP/1.1 request over a plain socket and returns the
// status line and headers as written, before any client library edits them.
func rawHead(t *testing.T, addr, path string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, addr)
	var head strings.Builder
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
		head.WriteString(line)
	}
	return head.String()
}

func webGet(t *testing.T, url string) (int, http.Header, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func TestWebListenerReadOnlyAndRedacted(t *testing.T) {
	s, l, e := webRig(t, webBaseConfig)
	l.SetOverrides("127.0.0.1:0", "127.0.0.1:0")
	if p := l.Reconcile(e.ActiveConfig().Effective); len(p) != 0 {
		t.Fatalf("problems %v", p)
	}
	st := l.WebState()
	if !st.Configured || st.Error != "" || st.Listen == "" || !st.Metrics.Configured {
		t.Fatalf("state %+v", st)
	}
	base := "http://" + st.Listen

	code, hdr, body := webGet(t, base+"/")
	if code != 200 || !strings.Contains(body, "<title>Teraplane</title>") {
		t.Fatalf("/: %d %q", code, body)
	}
	for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "Cache-Control", "X-Content-Type-Options"} {
		if hdr.Get(h) == "" {
			t.Errorf("/ has no %s header", h)
		}
	}
	if code, _, body = webGet(t, base+"/static/app.js"); code != 200 || !strings.Contains(body, "fetch(") {
		t.Fatalf("/static/app.js: %d", code)
	}
	if code, _, _ = webGet(t, base+"/static/../server.go"); code != 404 {
		t.Fatalf("path escape: %d", code)
	}
	// The reads the socket serves are here under /api, the JSON envelope
	// unchanged.
	for _, p := range []string{"/api/v1/status", "/api/v1/state/interfaces", "/api/v1/state/bgp",
		"/api/v1/state/flows", "/api/v1/state/web", "/api/v1/rib", "/metrics"} {
		if code, _, body = webGet(t, base+p); code != 200 {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	// The configuration is served redacted, in both renderings; the raw
	// document, the candidate, the rollback ring, traces and captures are not
	// served at all.
	for _, p := range []string{"/api/v1/config", "/api/v1/config?format=json"} {
		code, _, body = webGet(t, base+p)
		// JSON escapes the angle brackets, so look for the word.
		if code != 200 || strings.Contains(body, webTestKey) || !strings.Contains(body, "redacted") ||
			!strings.Contains(body, webPeerKey) {
			t.Fatalf("%s: %d, redacted=%v key present=%v", p, code,
				strings.Contains(body, "redacted"), strings.Contains(body, webTestKey))
		}
	}
	if !strings.Contains(e.ActiveConfig().Text, webTestKey) {
		t.Fatal("the active config lost the key: Redact modified the original")
	}
	for _, p := range []string{"/api/v1/config/active", "/api/v1/config/candidate", "/api/v1/config/diff",
		"/api/v1/config/commits", "/api/v1/trace", "/api/v1/capture", "/v1/status", "/static/", "/static/index.html"} {
		if code, _, _ = webGet(t, base+p); code != 404 {
			t.Errorf("%s served with %d on the web listener", p, code)
		}
	}
	// Nothing writes. A mutating method on a served path is 405, on an
	// unserved path 404; either way the generation does not move.
	gen := e.ActiveConfig().Generation
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		for _, p := range []string{"/api/v1/config/commit", "/api/v1/config/candidate", "/api/v1/flows/clear",
			"/api/v1/routes", "/api/v1/config", "/api/v1/status"} {
			req, _ := http.NewRequest(m, base+p, strings.NewReader(`{"text":"routing { table main { } }"}`))
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 404 && resp.StatusCode != 405 {
				t.Errorf("%s %s: %d", m, p, resp.StatusCode)
			}
		}
	}
	if e.ActiveConfig().Generation != gen {
		t.Fatal("a request on the web listener moved the generation")
	}
	// The socket's own view of the listener.
	ts := httptest.NewServer(s.middleware(s.mux()))
	defer ts.Close()
	if code, _, body = webGet(t, ts.URL+"/v1/state/web"); code != 200 || !strings.Contains(body, `"requests":`) {
		t.Fatalf("/v1/state/web on the socket: %d %s", code, body)
	}
	if l.WebState().Requests == 0 || l.WebState().Rejected != 0 {
		t.Fatalf("counters %+v", l.WebState())
	}
}

// The event stream reaches the page: a commit made through the engine
// arrives as an SSE event on the web listener.
func TestWebListenerEvents(t *testing.T) {
	_, l, e := webRig(t, webPlainConfig)
	l.SetOverrides("127.0.0.1:0", "")
	l.Reconcile(e.ActiveConfig().Effective)
	resp, err := http.Get("http://" + l.WebState().Listen + "/api/v1/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("events: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if err := e.SetCandidate(webPlainConfig + "system { hostname web-test; }\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(engine.CommitOpts{}); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "event: commit") {
				got <- sc.Text()
				return
			}
		}
		got <- "stream ended: " + sc.Err().Error()
	}()
	select {
	case ev := <-got:
		if !strings.HasPrefix(ev, "event: commit") {
			t.Fatal(ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no commit event within 5s")
	}
}

// The allow-list is decided on the TCP peer, and a commit that changes it
// (or the port) moves the listener without a restart.
func TestWebListenerAllowListAndLiveMove(t *testing.T) {
	_, l, e := webRig(t, webPlainConfig)
	l.SetOverrides("127.0.0.1:0", "")
	// The config's allow-list applies to the flag's listener too.
	commit := func(extra string) engine.Result {
		t.Helper()
		if err := e.SetCandidate(webPlainConfig + extra); err != nil {
			t.Fatal(err)
		}
		res, err := e.Commit(engine.CommitOpts{})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	l.Reconcile(e.ActiveConfig().Effective)
	first := l.WebState().Listen
	if code, _, _ := webGet(t, "http://"+first+"/api/v1/status"); code != 200 {
		t.Fatalf("loopback with no list: %d", code)
	}
	// A list that excludes loopback: 403, counted, nothing served.
	if res := commit("system { web { listen 127.0.0.1; allow [ 192.0.2.0/24 ]; } }\n"); len(res.Warnings) != 0 {
		t.Fatalf("warnings %v", res.Warnings)
	}
	st := l.WebState()
	if code, _, body := webGet(t, "http://"+st.Listen+"/api/v1/status"); code != 403 || strings.Contains(body, "hostname") {
		t.Fatalf("off-list client: %d %s", code, body)
	}
	// On the wire (Go's client strips the hop-by-hop header): a rejected
	// peer is told the connection closes, so it cannot park on keep-alive.
	if head := rawHead(t, st.Listen, "/api/v1/status"); !strings.Contains(head, "Connection: close") {
		t.Fatalf("a rejected peer keeps a keep-alive connection to park on:\n%s", head)
	}
	if l.WebState().Rejected != 2 {
		t.Fatalf("rejected %d, want 2", l.WebState().Rejected)
	}
	if code, _, _ := webGet(t, "http://"+st.Listen+"/"); code != 403 {
		t.Fatal("the page itself is served to an off-list client")
	}
	if l.WebState().Rejected != 3 {
		t.Fatalf("rejected %d, want 3", l.WebState().Rejected)
	}
	// Widen the list: served again, on a listener rebuilt live.
	commit("system { web { listen 127.0.0.1; allow [ 192.0.2.0/24 127.0.0.0/8 ]; } }\n")
	if code, _, _ := webGet(t, "http://"+l.WebState().Listen+"/api/v1/status"); code != 200 {
		t.Fatal("listed client refused")
	}
	// Without the flag the config's own address is used; a port that is
	// taken is reported on the commit and in the state, and retried.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := busy.Addr().(*net.TCPAddr).Port
	l.SetOverrides("", "")
	res := commit("system { web { listen 127.0.0.1; port " + itoa(port) + "; } }\n")
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "cannot listen") {
		t.Fatalf("warnings %v", res.Warnings)
	}
	if st := l.WebState(); !st.Configured || st.Error == "" {
		t.Fatalf("state after a failed bind %+v", st)
	}
	busy.Close()
	// An unrelated commit retries the bind silently.
	if res := commit("system { hostname x; web { listen 127.0.0.1; port " + itoa(port) + "; } }\n"); len(res.Warnings) != 0 {
		t.Fatalf("warnings on the retry %v", res.Warnings)
	}
	if st := l.WebState(); st.Error != "" || st.Listen != "127.0.0.1:"+itoa(port) {
		t.Fatalf("state after the retry %+v", st)
	}
	if code, _, _ := webGet(t, "http://127.0.0.1:"+itoa(port)+"/api/v1/status"); code != 200 {
		t.Fatal("not served after the retry")
	}
	// Removing the block closes the listener.
	commit("")
	if st := l.WebState(); st.Configured {
		t.Fatalf("still configured %+v", st)
	}
	if _, err := net.DialTimeout("tcp", "127.0.0.1:"+itoa(port), time.Second); err == nil {
		t.Fatal("the listener is still open after the block was removed")
	}
}

// A -web address off loopback with no allow-list is refused, and the state
// says why rather than "not configured".
func TestWebOverrideOffLoopbackRefused(t *testing.T) {
	_, l, e := webRig(t, webPlainConfig)
	l.SetOverrides("0.0.0.0:0", "")
	p := l.Reconcile(e.ActiveConfig().Effective)
	if len(p) != 1 || !strings.Contains(p[0], "no `allow` list") {
		t.Fatalf("problems %v", p)
	}
	st := l.WebState()
	if !st.Configured || st.Error == "" || st.Listen != "0.0.0.0:0" {
		t.Fatalf("state %+v", st)
	}
	// With an allow-list in the config the same flag is fine.
	if err := e.SetCandidate(webPlainConfig + "system { web { listen 127.0.0.1; allow [ 10.0.0.0/8 ]; } }\n"); err != nil {
		t.Fatal(err)
	}
	res, err := e.Commit(engine.CommitOpts{})
	if err != nil || len(res.Warnings) != 0 {
		t.Fatalf("commit %v %v", err, res.Warnings)
	}
	if st := l.WebState(); st.Error != "" || len(st.Allow) != 1 {
		t.Fatalf("state %+v", st)
	}
}

func TestWebAllowed(t *testing.T) {
	pfx := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	cases := []struct {
		allow  []netip.Prefix
		remote string
		want   bool
	}{
		{nil, "127.0.0.1:5", true},
		{nil, "[::1]:5", true},
		{nil, "[::ffff:127.0.0.1]:5", true},
		{nil, "10.0.0.1:5", false},
		{nil, "not an address", false},
		{[]netip.Prefix{pfx("10.0.0.0/8")}, "10.2.3.4:5", true},
		{[]netip.Prefix{pfx("10.0.0.0/8")}, "[::ffff:10.2.3.4]:5", true},
		{[]netip.Prefix{pfx("10.0.0.0/8")}, "127.0.0.1:5", false},
		{[]netip.Prefix{pfx("2001:db8::/32")}, "[2001:db8::1]:5", true},
		{[]netip.Prefix{pfx("2001:db8::/32")}, "[2001:db9::1]:5", false},
	}
	for _, c := range cases {
		if got := webAllowed(c.allow, c.remote); got != c.want {
			t.Errorf("allow %v remote %s: %v", c.allow, c.remote, got)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// A listing on the page is bounded whatever the query says; the socket
// keeps limit=0 for scripts that want everything.
func TestWebBoundedList(t *testing.T) {
	var seen, proto string
	h := boundedList(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, proto = r.URL.Query().Get("limit"), r.URL.Query().Get("proto")
	}))
	for q, want := range map[string]string{
		"": "", "limit=0": "1000", "limit=50": "50", "limit=1000": "1000", "limit=99999": "1000", "limit=x": "x",
	} {
		r := httptest.NewRequest("GET", "/api/v1/state/flows?proto=tcp&"+q, nil)
		h.ServeHTTP(httptest.NewRecorder(), r)
		if seen != want {
			t.Errorf("%q: limit %q, want %q", q, seen, want)
		}
		if proto != "tcp" {
			t.Errorf("%q: the other parameters were lost", q)
		}
	}
}
