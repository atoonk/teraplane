package server

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

const ifMatchBaseConfig = `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
}
routing { table main {
    route 10.70.0.0/24 { next-hop 10.1.0.9; }
} }`

// ifMatchServer serves the real mux without the authorization layer, which is
// tested separately and would only get in the way here.
func ifMatchServer(t *testing.T) (*httptest.Server, *engine.Engine) {
	t.Helper()
	cfg, err := config.Parse("t", ifMatchBaseConfig)
	if err != nil {
		t.Fatal(err)
	}
	e := engine.New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	s := New(e, "test", slog.New(slog.DiscardHandler))
	ts := httptest.NewServer(s.middleware(s.mux()))
	t.Cleanup(ts.Close)
	return ts, e
}

func do(t *testing.T, ts *httptest.Server, method, path, ifMatch, ctype, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

func quotedGen(e *engine.Engine) string {
	return `"` + strconv.FormatUint(e.ActiveConfig().Generation, 10) + `"`
}

// TestIfMatchNoLostUpdate is the defect this guard exists to prevent. Two
// clients each assert the same generation and change different routes. Checked
// in the handler and committed afterwards, both passed and both applied: the
// second wrote on top of a generation it had never seen.
func TestIfMatchNoLostUpdate(t *testing.T) {
	for _, racers := range []int{2, 8} {
		t.Run(fmt.Sprintf("%d racers", racers), func(t *testing.T) {
			ts, e := ifMatchServer(t)
			gen := quotedGen(e)

			codes := make([]int, racers)
			bodies := make([]string, racers)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range racers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					body := fmt.Sprintf(`{"prefix":"10.%d.0.0/24","nextHop":"10.1.0.2"}`, 100+i)
					<-start
					codes[i], bodies[i] = do(t, ts, "POST", "/v1/routes", gen, "application/json", body)
				}()
			}
			close(start)
			wg.Wait()

			won, lost := 0, 0
			for i, c := range codes {
				switch c {
				case 201:
					won++
				case http.StatusPreconditionFailed:
					lost++
				default:
					t.Errorf("racer %d got an unexpected %d: %s", i, c, bodies[i])
				}
			}
			if won != 1 {
				t.Errorf("%d of %d racers committed while all asserted generation %s; "+
					"every winner past the first applied to a generation it never saw",
					won, racers, gen)
			}
			if want := racers - 1; lost != want {
				t.Errorf("%d racers were told 412, want %d", lost, want)
			}
			if got := e.ActiveConfig().Generation; got != 2 {
				t.Errorf("generation is %d after one accepted change, want 2", got)
			}
		})
	}
}

// TestIfMatchCoversEveryGuardedEndpoint: each mutating endpoint that accepts
// If-Match must honour a stale one. A guard that is parsed and then dropped on
// the floor reads as working right up until it matters.
func TestIfMatchCoversEveryGuardedEndpoint(t *testing.T) {
	cases := []struct {
		name, method, path, ctype, body string
		fresh                           int // status when the guard holds
	}{
		{"candidate PUT", "PUT", "/v1/config/candidate", "text/plain", ifMatchBaseConfig, 200},
		{"candidate PATCH", "PATCH", "/v1/config/candidate", "text/plain",
			"set routing table main route 10.80.0.0/24 next-hop 10.1.0.2", 200},
		{"commit", "POST", "/v1/config/commit", "application/json", `{"comment":"t"}`, 200},
		{"route add", "POST", "/v1/routes", "application/json",
			`{"prefix":"10.90.0.0/24","nextHop":"10.1.0.2"}`, 201},
		{"route batch", "POST", "/v1/routes:batch", "application/json",
			`{"table":"main","routes":[{"prefix":"10.91.0.0/24","nextHop":"10.1.0.2"}]}`, 200},
		{"route delete", "DELETE", "/v1/routes/main/10.70.0.0%2f24", "", "", 200},
		{"discard", "POST", "/v1/config/discard", "", "", 200},
		{"rollback", "POST", "/v1/config/rollback/0", "", "", 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Run("a stale guard is refused", func(t *testing.T) {
				ts, e := ifMatchServer(t)
				stale := `"` + strconv.FormatUint(e.ActiveConfig().Generation+7, 10) + `"`
				code, body := do(t, ts, c.method, c.path, stale, c.ctype, c.body)
				if code != http.StatusPreconditionFailed {
					t.Fatalf("got %d %s, want 412: the endpoint accepts If-Match "+
						"but does not act on it", code, body)
				}
				if !strings.Contains(body, "generation is 1") {
					t.Errorf("the 412 does not say what the generation actually is, "+
						"so a client cannot retry from it: %s", body)
				}
			})
			t.Run("a current guard is honoured", func(t *testing.T) {
				ts, e := ifMatchServer(t)
				code, body := do(t, ts, c.method, c.path, quotedGen(e), c.ctype, c.body)
				if code != c.fresh {
					t.Errorf("got %d %s, want %d: a guard that holds must not "+
						"block the change", code, body, c.fresh)
				}
			})
			t.Run("no guard at all still works", func(t *testing.T) {
				ts, _ := ifMatchServer(t)
				code, body := do(t, ts, c.method, c.path, "", c.ctype, c.body)
				if code != c.fresh {
					t.Errorf("got %d %s, want %d: If-Match is optional", code, body, c.fresh)
				}
			})
		})
	}
}

// TestIfMatchStaleDeleteSaysStale: a stale caller deleting a route that is
// already gone hears 412, not 404. The difference is what it does next --
// re-read and retry, or conclude the withdrawal took.
func TestIfMatchStaleDeleteSaysStale(t *testing.T) {
	ts, e := ifMatchServer(t)
	gen := quotedGen(e)

	// Someone else deletes it first, moving the generation.
	if code, body := do(t, ts, "DELETE", "/v1/routes/main/10.70.0.0%2f24", "", "", ""); code != 200 {
		t.Fatalf("setup delete got %d %s", code, body)
	}
	if e.ActiveConfig().Generation == 1 {
		t.Fatal("setup delete did not move the generation")
	}

	code, body := do(t, ts, "DELETE", "/v1/routes/main/10.70.0.0%2f24", gen, "", "")
	if code != http.StatusPreconditionFailed {
		t.Errorf("got %d %s, want 412", code, body)
	}
}

// TestIfMatchMalformed: a header that could never be a generation is refused
// rather than ignored. Ignoring it would apply the change unguarded, which is
// the one outcome the caller definitely did not ask for.
func TestIfMatchMalformed(t *testing.T) {
	for _, m := range []string{`"abc"`, `"-1"`, `""`, `"1 2"`, `"18446744073709551616"`} {
		ts, _ := ifMatchServer(t)
		code, body := do(t, ts, "POST", "/v1/routes", m, "application/json",
			`{"prefix":"10.92.0.0/24","nextHop":"10.1.0.2"}`)
		if code != http.StatusPreconditionFailed {
			t.Errorf("If-Match %s got %d %s, want 412", m, code, body)
		}
	}
}

// TestConfirmNamesWhatItConfirms exercises the confirm endpoint end to end:
// status reports which commit is armed, a confirmation naming a different one
// is refused, and the right one works.
func TestConfirmNamesWhatItConfirms(t *testing.T) {
	ts, _ := ifMatchServer(t)

	arm := func(pfx string) uint64 {
		t.Helper()
		code, body := do(t, ts, "PATCH", "/v1/config/candidate", "", "text/plain",
			"set routing table main route "+pfx+" next-hop 10.1.0.2")
		if code != 200 {
			t.Fatalf("staging %s got %d %s", pfx, code, body)
		}
		code, body = do(t, ts, "POST", "/v1/config/commit", "", "application/json",
			`{"comment":"`+pfx+`","confirmSeconds":300}`)
		if code != 200 {
			t.Fatalf("commit %s got %d %s", pfx, code, body)
		}
		var env struct {
			Result struct {
				Generation uint64 `json:"generation"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			t.Fatal(err)
		}
		return env.Result.Generation
	}

	a := arm("10.40.0.0/24") // operator A
	b := arm("10.41.0.0/24") // operator B, over the top

	_, st := do(t, ts, "GET", "/v1/status", "", "", "")
	if !strings.Contains(st, fmt.Sprintf(`"confirmGeneration":%d`, b)) {
		t.Errorf("status does not report which commit is awaiting confirmation: %s", st)
	}

	code, body := do(t, ts, "POST", "/v1/config/commit/confirm",
		fmt.Sprintf(`"%d"`, a), "", "")
	if code != http.StatusPreconditionFailed {
		t.Errorf("A's stale confirmation got %d %s, want 412: it just cancelled "+
			"B's auto-rollback", code, body)
	}

	code, body = do(t, ts, "POST", "/v1/config/commit/confirm",
		fmt.Sprintf(`"%d"`, b), "", "")
	if code != 200 {
		t.Errorf("B could not confirm its own commit: %d %s", code, body)
	}

	code, body = do(t, ts, "POST", "/v1/config/commit/confirm", "", "", "")
	if code != http.StatusConflict {
		t.Errorf("confirming with nothing armed got %d %s, want 409 -- that is a "+
			"caller wrong about state, not a lost race", code, body)
	}
}
