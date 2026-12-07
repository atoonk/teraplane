// lb-health-agent is an example external health-check controller for Teraplane's
// L4 load balancer. It shows how health MEASUREMENT stays out of the data path:
// the balancer just forwards, while this program probes the backends and
// programs the live set over the management API — the same "protocol seat" the
// rib-agent uses for routes (docs/DESIGN-LB.md).
//
// The pattern:
//
//   - register a named agent with a lease (TTL). Backends it pushes never enter
//     the config; a commit or rollback leaves them untouched, and if this agent
//     dies the daemon withdraws them when the lease lapses (a crashed checker
//     can't strand a dead backend in rotation).
//   - probe each backend (TCP connect or HTTP GET) on a tick, applying
//     HAProxy-style rise/fall hysteresis so a single lost probe never flaps a
//     backend.
//   - declaratively sync the healthy set for each VIP (:sync, level-triggered).
//     A drained backend is pushed at weight 0 — existing flows keep landing on
//     it, new flows do not.
//
// VIP definitions live in committed config; this agent only supplies backends.
//
//	sudo lb-health-agent -config health.json
//
// health.json:
//
//	{
//	  "agent": "web-health", "ttlSeconds": 30, "interval": "2s",
//	  "checks": [{
//	    "vip": "web", "type": "http", "port": 80, "path": "/", "expectStatus": 200,
//	    "rise": 2, "fall": 3, "timeout": "1s",
//	    "backends": [
//	      {"address": "10.0.0.11", "weight": 100},
//	      {"address": "10.0.0.12", "weight": 100}
//	    ]
//	  }]
//	}
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/client"
)

// Config is the agent's own configuration (its backend pool + probe spec per VIP).
type Config struct {
	Agent      string  `json:"agent"`
	TTLSeconds int     `json:"ttlSeconds"`
	Interval   string  `json:"interval"` // probe period, e.g. "2s"
	Checks     []Check `json:"checks"`
}

// Check is the health probe + backend pool for one committed VIP.
type Check struct {
	VIP      string    `json:"vip"`          // committed VIP name
	Type     string    `json:"type"`         // "tcp" | "http"
	Port     uint16    `json:"port"`         // probe port
	Path     string    `json:"path"`         // HTTP path
	Status   int       `json:"expectStatus"` // HTTP expected status (0 = any 2xx/3xx)
	Rise     int       `json:"rise"`         // successes to bring a backend up (default 2)
	Fall     int       `json:"fall"`         // failures to take it down (default 3)
	Timeout  string    `json:"timeout"`      // per-probe timeout, e.g. "1s"
	Backends []Backend `json:"backends"`
}

// Backend is one backend to probe and (when healthy) program.
type Backend struct {
	Address string `json:"address"`
	Weight  uint16 `json:"weight"`
	Drain   bool   `json:"drain"` // graceful drain: keep serving existing flows, take no new ones
}

func main() {
	sock := flag.String("socket", client.DefaultSocket, "management API unix socket")
	path := flag.String("config", "health.json", "agent config file")
	flag.Parse()

	cfg, err := loadConfig(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "lb-health-agent: %v\n", err)
		os.Exit(1)
	}
	interval := mustDuration(cfg.Interval, 2*time.Second)

	a := &agent{c: client.New(*sock), cfg: cfg, interval: interval, states: map[string]*healthState{}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := a.c.RegisterLBAgent(ctx, cfg.Agent, cfg.TTLSeconds); err != nil {
		fmt.Fprintf(os.Stderr, "register agent: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "registered lb agent %q  ttl=%ds  interval=%s  socket=%s\n",
		cfg.Agent, cfg.TTLSeconds, interval, *sock)

	// Heartbeat: a write refreshes the lease, so re-register at ttl/2 to hold it.
	var hb sync.WaitGroup
	if cfg.TTLSeconds > 0 {
		hb.Add(1)
		go func() {
			defer hb.Done()
			t := time.NewTicker(time.Duration(cfg.TTLSeconds) * time.Second / 2)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := a.c.RegisterLBAgent(ctx, cfg.Agent, cfg.TTLSeconds); err != nil && ctx.Err() == nil {
						fmt.Fprintf(os.Stderr, "heartbeat: %v\n", err)
					}
				}
			}
		}()
	}

	// Probe loop: on each tick, probe every backend, update hysteresis, and sync
	// the healthy set per VIP.
	t := time.NewTicker(interval)
	defer t.Stop()
	a.tick(ctx) // probe immediately so the first sync doesn't wait a full interval
	for {
		select {
		case <-ctx.Done():
			stop()
			hb.Wait()
			cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := a.c.UnregisterLBAgent(cctx, cfg.Agent); err != nil {
				fmt.Fprintf(os.Stderr, "unregister: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "unregistered %q: backends withdrawn\n", cfg.Agent)
			}
			return
		case <-t.C:
			a.tick(ctx)
		}
	}
}

type agent struct {
	c        *client.Client
	cfg      *Config
	interval time.Duration
	states   map[string]*healthState // key: vip + "/" + backend address
}

// tick probes every backend once and syncs each VIP's healthy set.
func (a *agent) tick(ctx context.Context) {
	for _, chk := range a.cfg.Checks {
		timeout := mustDuration(chk.Timeout, time.Second)
		var up []api.LBBackend
		for _, be := range chk.Backends {
			ok := a.probe(chk, be, timeout)
			st := a.state(chk.VIP, be.Address)
			if st.record(ok, chk.Rise, chk.Fall) {
				fmt.Fprintf(os.Stderr, "%s/%s -> %s\n", chk.VIP, be.Address, upDown(st.up))
			}
			if st.up {
				up = append(up, api.LBBackend{Address: be.Address, Weight: effectiveWeight(be)})
			}
		}
		if err := a.c.LBSyncBackends(ctx, a.cfg.Agent, chk.VIP, up); err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "sync %s: %v\n", chk.VIP, err)
		}
	}
}

func (a *agent) probe(chk Check, be Backend, timeout time.Duration) bool {
	addr := fmt.Sprintf("%s:%d", be.Address, chk.Port)
	switch chk.Type {
	case "http":
		path := chk.Path
		if path == "" {
			path = "/"
		}
		return probeHTTP("http://"+addr+path, chk.Status, timeout)
	default: // tcp
		return probeTCP(addr, timeout)
	}
}

func (a *agent) state(vip, addr string) *healthState {
	k := vip + "/" + addr
	s := a.states[k]
	if s == nil {
		s = &healthState{}
		a.states[k] = s
	}
	return s
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Agent == "" {
		return nil, fmt.Errorf("%s: agent name is required", path)
	}
	return &c, nil
}

func mustDuration(s string, def time.Duration) time.Duration {
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

func upDown(up bool) string {
	if up {
		return "UP"
	}
	return "DOWN"
}
