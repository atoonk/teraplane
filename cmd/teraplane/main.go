// teraplane is the router daemon: it boots the dataplane from a config
// file and serves the management REST API over a unix socket
// (docs/DESIGN-MGMT.md). Requires root for the packet I/O backends.
//
//	sudo teraplane -config /etc/teraplane/teraplane.conf -socket /run/teraplane/api.sock
//
// Bootstrap options (this daemon's own knobs, not router config) follow
// flags > env > defaults, where env is TERAPLANE_<NAME>. Router config
// lives in the config file and behind the API only; there is no SIGHUP
// reload — reloads happen via the API where failures are visible.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	_ "net/http/pprof" // registers /debug/pprof on the default mux (only served when -debug-addr is set)
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/ndpi"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/server"
)

const version = "0.1.0"

// envDefault resolves a bootstrap knob: TERAPLANE_<name>, then the default.
func envDefault(name, def string) string { return envknob.GetOr(name, def) }

// envInt reads a TERAPLANE_<name> integer knob, returning def when unset or
// unparseable. Used for the contention-profiling rates below.
func envInt(name string, def int) int {
	if v := envknob.Get(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func main() {
	confPath := flag.String("config", envDefault("CONFIG", defaultConfigPath), "router configuration file")
	sockPath := flag.String("socket", envDefault("SOCKET", client.DefaultSocket), "management API unix socket")
	apiGroup := flag.String("api-group", envDefault("API_GROUP", ""),
		"group (name or gid) allowed to use the management API; root and the daemon's own user always are")
	stateDir := flag.String("state-dir", envDefault("STATE_DIR", defaultStateDir), "rollback ring and daemon state (empty disables)")
	logLevel := flag.String("log-level", envDefault("LOG_LEVEL", "info"), "debug | info | warn | error")
	frameSize := flag.Int("frame-size", 256, "packets per vector batch")
	metricsAddr := flag.String("metrics", envDefault("METRICS", ""), "Prometheus metrics listen address (e.g. :9100); empty disables")
	webAddr := flag.String("web", envDefault("WEB", ""), "status page listen address (e.g. 127.0.0.1:8080); off loopback it needs system { web { allow [...]; } }; empty follows the config")
	hostStack := flag.Bool("host-stack", envDefault("HOST_STACK", "") != "", "force the userspace host TCP/IP stack on (also starts the demo echo/HTTP listeners); normally it auto-enables whenever the config needs it (e.g. a bgp block)")
	noHostStack := flag.Bool("no-host-stack", false, "force the userspace host stack off (disables embedded BGP); overrides auto-enable and -host-stack")
	kubeconfig := flag.String("kubeconfig", envDefault("KUBECONFIG", ""), "path to a kubeconfig; enables the Kubernetes pod-identity subsystem")
	nodeName := flag.String("node-name", envDefault("NODE_NAME", ""), "this node's Kubernetes node name (defaults to the hostname)")
	debugAddr := flag.String("debug-addr", envDefault("DEBUG_ADDR", ""), "net/http/pprof listen address (e.g. 127.0.0.1:6060); empty disables")
	listDrivers := flag.Bool("drivers", false, "print the interface drivers this binary was built with, one per line, and exit")
	flag.Parse()
	if *listDrivers {
		// A config refused at start for a driver this build lacks is a
		// build-tag question; this is how a lab (or an operator) asks it.
		for _, d := range runner.CompiledDrivers() {
			fmt.Println(d)
		}
		return
	}

	// pprof, off unless asked for. A forwarding plane that drops packets while
	// the box sits idle is a profiling question, and perf alone cannot say
	// WHICH allocation is growing the heap: that needs /debug/pprof/heap.
	// Bind it somewhere local -- it exposes full process state.
	if *debugAddr != "" {
		go func() {
			if err := http.ListenAndServe(*debugAddr, nil); err != nil {
				slog.Error("pprof listener", "addr", *debugAddr, "err", err)
			}
		}()
	}

	// Contention profiling, OFF unless asked for: both add cost to every
	// contended lock and every blocking operation on the hot path, so they are
	// a diagnostic, not a default.
	//
	// Without these two calls /debug/pprof/mutex and /debug/pprof/block return
	// EMPTY profiles rather than an error, which is why a campaign can spend a
	// long time unable to see lock waiting at all. They answer a question a CPU
	// profile structurally cannot: where threads are PARKED. A worker blocked in
	// a futex is not on-CPU, so it is invisible to the CPU profile and shows up
	// only as idle time.
	//
	// TERAPLANE_MUTEX_PROFILE_FRACTION: report 1/N contention events (5-10 is
	// plenty; 1 records all of them).
	// TERAPLANE_BLOCK_PROFILE_RATE: sample one blocking event per N nanoseconds
	// blocked (10000 = 10us, cheap and still catches real stalls; 1 = every one).
	if n := envInt("MUTEX_PROFILE_FRACTION", 0); n > 0 {
		runtime.SetMutexProfileFraction(n)
		slog.Info("mutex profiling enabled", "fraction", n)
	}
	if n := envInt("BLOCK_PROFILE_RATE", 0); n > 0 {
		runtime.SetBlockProfileRate(n)
		slog.Info("block profiling enabled", "rate_ns", n)
	}

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintf(os.Stderr, "bad -log-level %q\n", *logLevel)
		os.Exit(2)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	stateProblem := ""
	if *stateDir != "" {
		lock, problem, err := lockStateDir(*stateDir, 5*time.Second)
		if err != nil {
			log.Error("state dir", "err", err)
			os.Exit(1)
		}
		if lock != nil {
			defer lock.Close() // held for the process lifetime; the kernel drops it on exit
		}
		if stateProblem = problem; problem != "" {
			log.Warn("state dir", "problem", problem)
		}
	}

	// boot = parse file into candidate → validate → program the dataplane.
	// The same validate/apply code the API uses (one mutation path).
	text, err := os.ReadFile(*confPath)
	if err != nil {
		log.Error("read config", "err", err)
		os.Exit(1)
	}
	cfg, notes, err := config.ParseBoot(*confPath, string(text))
	if err != nil {
		log.Error("parse config", "err", err)
		os.Exit(1)
	}
	for _, n := range notes {
		// A statement given twice that a release before took (the last one
		// used). The config works as it did. Loading this file's text as a
		// candidate is refused; any change that is saved writes the file
		// without the repeat, and so does deleting the line by hand.
		log.Warn("configuration file: taken as earlier releases took it; fix the line it names "+
			"(saving any change also rewrites the file without the repeat)", "detail", n)
	}
	warnLooseSecrets(*confPath, cfg.Effective(), log)
	// -kubeconfig enables the runtime-workloads capability: the lb4 and
	// endpoint-policy feature nodes join the graph so the Kubernetes
	// controller can program services and policy live (docs/DESIGN-K8S-CNI.md).
	// The capability is controller-agnostic; the Kubernetes controller is
	// simply the one that exists today. Not a grammar field; set each boot.
	if *kubeconfig != "" {
		cfg.Workloads = true
	}
	// ValidateBoot, not Validate: a problem that disables ONE object must not
	// take the whole router down at startup. With Restart=on-failure in the
	// unit, exiting here is a two-second crash loop that keeps every interface,
	// route and session down -- a far worse outcome than the one dead peer that
	// caused it. Those come back as warnings; anything that makes the config
	// unappliable still exits. A commit through the API gets the strict rule.
	bootWarn, err := config.ValidateBoot(cfg.Effective())
	if err != nil {
		log.Error("validate config", "err", err)
		if v, ok := err.(*config.ValidationError); ok {
			for _, p := range v.Problems {
				fmt.Fprintln(os.Stderr, "  -", p)
			}
		}
		os.Exit(1)
	}
	for _, w := range bootWarn {
		// ERROR, not WARN: the object named here does not work, and the next
		// commit will refuse the config outright. Starting anyway buys the
		// operator the chance to fix it on a running router.
		log.Error("configuration problem: starting anyway, but this will be refused on the next commit", "detail", w)
	}

	// The leases the last daemon kept: each DHCP client asks its server for
	// its address (RFC 2131 3.2) instead of discovering one. nil with none.
	run, err := runner.StartCarrying(cfg.Effective(), *frameSize,
		runner.CarrySavedDHCP(engine.LoadDHCPLeases(*stateDir, time.Now())))
	if err != nil {
		log.Error("start dataplane", "err", err)
		os.Exit(1)
	}
	log.Info("dataplane up", "workers", len(run.Workers), "interfaces", len(cfg.Interfaces))
	if ndpi.Available() {
		log.Info("dpi classifier linked", "engine", "nDPI", "version", ndpi.Version())
	}

	engine.DaemonName = filepath.Base(os.Args[0])
	eng := engine.New(cfg, run, *confPath, *stateDir)
	if stateProblem != "" {
		eng.BootProblem(stateProblem)
	}
	srv := server.New(eng, version, log)
	// Peer-credential authorization (docs/DESIGN-MGMT.md 9). Without a group,
	// only root and the daemon's own uid may use the API — the socket's file
	// permissions are no longer the only thing standing between a local user
	// and full control of the dataplane.
	if err := srv.SetAPIGroup(*apiGroup); err != nil {
		log.Error("api group", "err", err)
		os.Exit(1)
	}

	// Everything a request handler reads off the Server is attached before
	// the first listener accepts: the plain-TCP listeners beside the socket
	// (the status page, `system { web { ... } }` / -web, and Prometheus,
	// `system { metrics { ... } }` / -metrics) and the rate sampler (one
	// counter pass a second, kept in memory for `show rates` and the page,
	// and the edge detector behind the bgp-neighbor/link/flow-table/
	// export-collector/nat-pool events). The listeners are bound from the
	// boot config below and moved live from every commit through the engine
	// hook, so `set system web port` takes effect without a restart. A flag
	// pins that listener's address; the config's block still supplies the
	// allow-list.
	listeners := server.NewListeners(srv, log)
	listeners.SetOverrides(*webAddr, *metricsAddr)
	eng.SetListenerHook(listeners.Reconcile)
	srv.StartSampler()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(*sockPath) }()
	log.Info("management API up", "socket", *sockPath)
	// What does not come up below is logged and recorded as a boot problem:
	// the daemon runs on, and `status` says what it runs without. The tunnel
	// nodes, the BGP speaker and linux-cp record their own in the engine.
	for _, p := range listeners.Reconcile(eng.ActiveConfig().Effective) {
		log.Error("listener", "problem", p)
		eng.BootProblem(p)
	}

	// Userspace host TCP/IP stack: terminates traffic to the router's own addresses
	// in userspace (no kernel TAP), so in-process apps -- the embedded BGP speaker --
	// can serve on a dataplane IP. It auto-enables whenever the config needs it (a
	// bgp block), so no flag is normally required; -host-stack forces it on (with the
	// demo listeners) and -no-host-stack forces it off.
	allowHostStack := !*noHostStack
	eng.SetHostStackPolicy(allowHostStack, *hostStack, 1500)
	needHostStack := *hostStack || cfg.Effective().Routing.BGP != nil
	if allowHostStack && needHostStack {
		if err := eng.EnableHostStack(1500, log); err != nil {
			log.Error("host stack", "err", err)
			eng.BootProblem(fmt.Sprintf("the host stack did not start: %v", err))
		}
	}
	// Bring up the embedded BGP speaker (no-op without a bgp block; captures the
	// logger for later commit-time reconciles even when it no-ops). Errors if a bgp
	// block is present but the host stack was forced off with -no-host-stack.
	if err := eng.StartBGP(log); err != nil {
		log.Error("bgp", "err", err)
	}
	// BMP: bring up the provenance receiver (no-op without a routing { bmp { } }
	// block). Started after the speaker so a router running both sees them in
	// the order an operator reads them.
	if err := eng.StartBMP(log); err != nil {
		log.Error("bmp", "err", err)
	}
	// Tailscale: bring up each `driver tailscale` interface as a tailnet node with
	// WireGuard terminated in the dataplane (no-op without such an interface;
	// docs/DESIGN-TAILSCALE.md).
	if err := eng.StartWireguard(log); err != nil {
		log.Error("wireguard start", "err", err) // non-fatal: failed nodes retry on the next commit
	}
	if err := eng.StartTailscale(log); err != nil {
		log.Error("tailscale", "err", err)
	}
	// Linux Control Plane: mirror linux-cp interfaces to Linux TAPs so FRR/BIRD can
	// run on them (no-op unless an interface has linux-cp).
	if err := eng.StartLinuxCP(log); err != nil {
		log.Error("linux-cp", "err", err)
	}
	// Kubernetes pod-identity subsystem: watch this node's pods for the identity
	// store (docs/DESIGN-K8S-CNI.md). Only when a kubeconfig is given.
	if *kubeconfig != "" {
		node := *nodeName
		if node == "" {
			node, _ = os.Hostname()
		}
		if err := eng.StartKubernetes(*kubeconfig, node, log); err != nil {
			log.Error("kubernetes", "err", err)
			eng.BootProblem(fmt.Sprintf("the kubernetes pod-identity subsystem did not start: %v", err))
		} else {
			log.Info("kubernetes pod-identity subsystem started", "node", node)
		}
	} else {
		// Hot-plugged ports that were attached when the daemon last stopped.
		// With Kubernetes they come back after the first sync instead, so
		// Services and NetworkPolicy are in place before a pod forwards.
		eng.RestoreEphemeralPorts(nil, log)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case s := <-sig:
		log.Info("shutting down", "signal", s.String())
	case err := <-errCh:
		if err != nil {
			log.Error("api server", "err", err)
		}
	}
	// API first (in-flight requests see a consistent router), then the
	// engine's background work, then workers.
	srv.Shutdown(5 * time.Second)
	listeners.Close(2 * time.Second)
	srv.StopSampler()
	eng.Close()
	eng.Runner().Stop() // port replaces may have swapped the runner
	log.Info("bye")
}

// The default paths, matching the documented flag table, the installation
// instructions and the shipped unit.
const (
	defaultConfigPath = "/etc/teraplane/teraplane.conf"
	defaultStateDir   = "/var/lib/teraplane"
)

// warnLooseSecrets reports a config file that holds key material and is
// readable beyond its owner. Commit writes such a file 0600, but a config
// hand-edited into place -- the normal way the first one arrives -- keeps
// whatever mode the editor or the package left, and nothing tightens it until
// somebody happens to commit. A warning at every boot is the only moment the
// operator reliably sees it. Not fatal: refusing to start a router over a
// permission bit would be a worse outage than the exposure it prevents, and
// the fix is one chmod away.
func warnLooseSecrets(path string, cfg *config.Config, log *slog.Logger) {
	if !cfg.BearsSecrets() {
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		return // already read successfully; a race here is not worth a message
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		log.Warn("the config file holds key material and is readable by group or others",
			"path", path, "mode", fmt.Sprintf("%04o", perm),
			"fix", fmt.Sprintf("chmod 0600 %s", path))
	}
}
