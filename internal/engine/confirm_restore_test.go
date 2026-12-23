package engine

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// A router can be running a configuration a commit refuses: a boot starts on
// problems confined to one object each (config.ValidateBoot), and programs
// those objects as they are written. The only commit
// such a router takes is one that repairs all of them, and `commit -confirm`
// is how an operator makes that repair from far away. These tests are about
// the way back when it is not confirmed.

// restoreText is the rig's configuration. With tolerated it has three things
// a boot starts on and a commit refuses: a masquerade with 65 from, a static
// route with a link-local next hop, and a static neighbor that is link-local.
// Without, the masquerade is under the cap and the other two are gone, which
// is the repair. extra is more of table main.
func restoreText(tolerated bool, extra string) string {
	n, nbr, route := 3, "", ""
	if tolerated {
		n = config.MaxMasqueradeFrom + 1
		nbr = "neighbor fe80::5 02:00:00:00:00:05;"
		route = "route 2001:db8:99::/48 { next-hop fe80::5; }"
	}
	var from strings.Builder
	for i := range n {
		fmt.Fprintf(&from, "from 10.%d.%d.0/24; ", 100+i/256, i%256)
	}
	return fmt.Sprintf(`interfaces {
    a { driver afpacket; nat inside; address 10.1.0.1/24; address 2001:db8:1::1/64; }
    b { driver afpacket; nat outside; address 10.2.0.1/24; address 2001:db8:2::1/64; }
}
routing {
    %s
    table main {
        route 198.51.100.0/24 { next-hop 10.1.0.2; }
        %s
        %s
    }
}
nat { masquerade m { %s to 10.2.0.1; } }`, nbr, route, extra, from.String())
}

const restoreUnrelated = "route 203.0.113.0/24 { next-hop 10.1.0.2; }"

// restoreRig is a router that booted on text, with a config file.
type restoreRig struct {
	*acRig
	path string
	boot string // the booted configuration, as the engine prints it
	log  func() string
	// again boots a second router on the same configuration.
	again func(*testing.T, string) *restoreRig
}

// restoreBoot boots text on a worker (acBoot), programs the NAT rules and the
// static neighbors as a boot does, and gives the engine a config file holding
// what it booted. text must be something a boot starts on.
func restoreBoot(t *testing.T, text string) *restoreRig {
	t.Helper()
	log := captureLog(t)
	g := acBoot(t, text)
	eff := g.e.ActiveConfig().Effective
	if _, err := config.ValidateBoot(eff); err != nil {
		t.Fatalf("rig: a boot refuses this configuration: %v", err)
	}
	g.r.SetNAT(eff)
	g.r.SyncStaticNeighbors(eff)
	path := filepath.Join(t.TempDir(), "router.conf")
	boot := g.e.ActiveConfig().Text
	if err := os.WriteFile(path, []byte(boot), 0o644); err != nil {
		t.Fatal(err)
	}
	g.e.mu.Lock()
	g.e.confPath = path
	g.e.mu.Unlock()
	return &restoreRig{acRig: g, path: path, boot: boot, log: log, again: restoreBoot}
}

// captureLog takes the process log for the test and returns what was written.
func captureLog(t *testing.T) func() string {
	t.Helper()
	var mu sync.Mutex
	var b strings.Builder
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return b.Write(p)
	}), nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return b.String()
	}
}

func (g *restoreRig) onDisk() string {
	g.t.Helper()
	b, err := os.ReadFile(g.path)
	if err != nil {
		g.t.Fatal(err)
	}
	return string(b)
}

// confirmed commits text with a confirmation due in seconds.
func (g *restoreRig) confirmed(text string, seconds int) (Result, error) {
	g.t.Helper()
	if err := g.e.SetCandidate(text); err != nil {
		g.t.Fatalf("candidate: %v", err)
	}
	return g.e.Commit(CommitOpts{Comment: "t", ConfirmSeconds: seconds})
}

// expire waits for the confirmation timer to fire and the rollback to end.
// It does not call autoRollback: in the tests that use it the timer does.
func (g *restoreRig) expire() {
	g.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, armed := g.e.PendingConfirm(); !armed {
			return
		}
	}
	g.t.Fatal("the confirmation timer did not fire")
}

// dataplane is what the worker holds that the rig's configurations differ in:
// the tables and addresses (acRig.state), the NAT rules, and the neighbors by
// address.
func (g *restoreRig) dataplane() []string {
	g.t.Helper()
	out := g.state()
	if id, ok := g.r.IfID(irbUnit(10)); ok {
		g.r.Exec(func(dp *dataplane.Dataplane) {
			out = append(out, fmt.Sprintf("mtu irb.10 %d", dp.InterfaceMTU(id)))
		})
	}
	for _, r := range g.r.NATRules() {
		out = append(out, "nat "+r.Kind+" "+r.Name)
	}
	var nbrs []string
	for _, n := range g.r.Neighbors() {
		ip := netip.AddrFrom4([4]byte{byte(n.IP4 >> 24), byte(n.IP4 >> 16), byte(n.IP4 >> 8), byte(n.IP4)})
		if n.V6 {
			ip = netip.AddrFrom16(n.IP6)
		}
		nbrs = append(nbrs, fmt.Sprintf("neighbor %s if%d %x", ip, n.IfID, n.MAC))
	}
	slices.Sort(nbrs)
	return append(out, nbrs...)
}

// masqueraded is how many of the 65 source ranges restoreText can give
// masquerade m the worker translates by it: a host of each, looked up in the
// worker's own rules.
func (g *restoreRig) masqueraded() int {
	g.t.Helper()
	n := 0
	g.r.Exec(func(dp *dataplane.Dataplane) {
		for i := range config.MaxMasqueradeFrom + 1 {
			src := uint32(10)<<24 | uint32(100+i/256)<<16 | uint32(i%256)<<8 | 9
			if rule, ok := dp.NATMasqueradeFor(src, 0); ok && rule == "m" {
				n++
			}
		}
	})
	return n
}

// asBooted checks that the router is as a boot of the rig's configuration
// leaves it: that configuration running and in the file, the worker holding
// what a second router booted on it holds, nothing degraded, no timer, and the
// boot's warnings said again.
func (g *restoreRig) asBooted(wantGen uint64) {
	g.t.Helper()
	a := g.e.ActiveConfig()
	if a.Text != g.boot {
		g.t.Errorf("the router does not run the configuration it booted with:\n%s", a.Text)
	}
	if a.Generation != wantGen {
		g.t.Errorf("generation %d, want %d: the rollback is a commit of its own", a.Generation, wantGen)
	}
	if got := g.onDisk(); got != g.boot {
		g.t.Errorf("the config file does not hold the configuration the router booted with:\n%s", got)
	}
	if text, _ := g.e.Candidate(); text != g.boot {
		g.t.Errorf("the candidate is not the configuration that is running:\n%s", text)
	}
	if d := g.e.Degraded(); len(d) != 0 {
		g.t.Errorf("degraded: %v", d)
	}
	if _, armed := g.e.PendingConfirm(); armed {
		g.t.Error("a timer is still armed")
	}
	fresh := g.again(g.t, g.boot)
	if got, want := g.dataplane(), fresh.dataplane(); !slices.Equal(got, want) {
		g.t.Errorf("the dataplane is not what a boot of this configuration gives:\n got  %q\n want %q", got, want)
	}
	log := g.log()
	if strings.Contains(log, "auto-rollback failed") {
		g.t.Errorf("the log says the rollback failed:\n%s", log)
	}
	warn, err := config.ValidateBoot(fresh.e.ActiveConfig().Effective)
	if err != nil || len(warn) == 0 {
		g.t.Fatalf("rig: the booted configuration has no boot warnings (%v)", err)
	}
	// Each of the boot's warnings is said again by the rollback, once, on a
	// line of its own, and the rollback says nothing else of the kind.
	var said []string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(line, "the rollback restored it as a boot of this configuration starts it") {
			said = append(said, line)
		}
	}
	for _, w := range warn {
		name := strings.SplitN(w, ":", 2)[0]
		if n := len(slices.DeleteFunc(slices.Clone(said), func(l string) bool { return !strings.Contains(l, name) })); n != 1 {
			g.t.Errorf("the rollback said %d times that %q, want once", n, w)
		}
	}
	if len(said) != len(warn) {
		g.t.Errorf("the rollback restored %d things with a warning, the boot warned about %d:\n%s",
			len(said), len(warn), strings.Join(said, "\n"))
	}
}

// The case this is for, end to end. A router booted on a configuration with
// problems a boot tolerates. The operator repairs them, and makes an
// unrelated change, under `commit -confirm`, and cannot confirm. The timer
// fires, and the rollback is not held to the commit's validation
// ("masquerade m: 65 from, at most 64"): the router runs what it booted on.
//
// A commit that leaves the problems in is refused (TestOrdinaryCommitsStayStrict),
// so the repair is in every confirmed commit such a router can take.
func TestUnconfirmedCommitGoesBackToTheConfigurationTheRouterBootedOn(t *testing.T) {
	g := restoreBoot(t, restoreText(true, ""))
	gen := g.e.ActiveConfig().Generation
	if n := g.masqueraded(); n != config.MaxMasqueradeFrom+1 {
		t.Fatalf("rig: the booted worker translates %d of the masquerade's ranges, want all %d", n, config.MaxMasqueradeFrom+1)
	}

	res, err := g.confirmed(restoreText(false, restoreUnrelated), 1)
	if err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	if res.Generation != gen+1 || !strings.Contains(g.e.ActiveConfig().Text, "203.0.113.0/24") {
		t.Fatalf("rig: the confirmed commit is not running (generation %d)", res.Generation)
	}
	if !slices.Contains(g.state(), "route 203.0.113.0/24 static via 10.1.0.2 if0") {
		t.Fatalf("rig: the confirmed commit's route is not in the table: %q", g.state())
	}
	if got := g.onDisk(); got != g.boot {
		t.Fatalf("the config file changed before the confirmation:\n%s", got)
	}
	if n := g.masqueraded(); n != 3 {
		t.Fatalf("rig: with the repair running the worker translates %d of the ranges, want the 3 it keeps", n)
	}

	g.expire()
	g.asBooted(gen + 2)

	// Each object is what the boot made of it: the route with the link-local
	// next hop is in no table, its neighbor is not installed, and the
	// masquerade translates every one of its ranges on the worker.
	for _, s := range g.dataplane() {
		if strings.Contains(s, "2001:db8:99::") || strings.Contains(s, "fe80::5") || strings.Contains(s, "203.0.113.0") {
			t.Errorf("after the rollback the dataplane holds %q", s)
		}
	}
	if n := len(g.e.ActiveConfig().Effective.NAT.Masquerade["m"].From); n != config.MaxMasqueradeFrom+1 {
		t.Errorf("the masquerade came back with %d from, want %d", n, config.MaxMasqueradeFrom+1)
	}
	if n := g.masqueraded(); n != config.MaxMasqueradeFrom+1 {
		t.Errorf("after the rollback the worker translates %d of the masquerade's ranges, want all %d", n, config.MaxMasqueradeFrom+1)
	}
	// The rollback is in the ring, on top of the commit it undid.
	if rec, err := g.e.CommitAt(0); err != nil || rec.Text != g.boot || rec.Generation != gen+2 {
		t.Errorf("rollback 0 is not the configuration the router went back to (generation %d, err %v)", rec.Generation, err)
	}
}

// The repair, confirmed in time, stands.
func TestConfirmedRepairStands(t *testing.T) {
	g := restoreBoot(t, restoreText(true, ""))
	res, err := g.confirmed(restoreText(false, ""), 300)
	if err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	if _, armed := g.e.PendingConfirm(); !armed {
		t.Fatal("the repair armed no timer")
	}
	if ok, _, err := g.e.ConfirmIf(&Precondition{Generation: res.Generation}); !ok || err != nil {
		t.Fatalf("confirm: ok=%v err=%v", ok, err)
	}
	a := g.e.ActiveConfig()
	if a.Generation != res.Generation || strings.Contains(a.Text, "fe80::5") {
		t.Errorf("the confirmed repair is not what runs (generation %d):\n%s", a.Generation, a.Text)
	}
	if err := config.Validate(a.Effective); err != nil {
		t.Errorf("the repaired configuration is still refused by a commit: %v", err)
	}
	if got := g.onDisk(); got != a.Text {
		t.Errorf("the config file is not the confirmed repair:\n%s", got)
	}
	if _, armed := g.e.PendingConfirm(); armed {
		t.Error("a timer is still armed after the confirmation")
	}
	if d := g.e.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
}

// The same repair, not confirmed: back to the configuration with the
// problems, the router as the boot left it.
func TestUnconfirmedRepairIsUndone(t *testing.T) {
	g := restoreBoot(t, restoreText(true, ""))
	gen := g.e.ActiveConfig().Generation
	if _, err := g.confirmed(restoreText(false, ""), 1); err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	g.expire()
	g.asBooted(gen + 2)
}

// A second confirmed commit while the first waits keeps the first one's way
// back: the configuration the router booted on, problems included.
func TestStackedConfirmedCommitsGoBackToTheBootedConfiguration(t *testing.T) {
	g := restoreBoot(t, restoreText(true, ""))
	gen := g.e.ActiveConfig().Generation
	if _, err := g.confirmed(restoreText(false, ""), 300); err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	if _, err := g.confirmed(restoreText(false, restoreUnrelated), 1); err != nil {
		t.Fatalf("the second confirmed commit was refused: %v", err)
	}
	if got := g.onDisk(); got != g.boot {
		t.Fatalf("the config file changed before anything was confirmed:\n%s", got)
	}
	g.expire()
	g.asBooted(gen + 3)
}

// An edit somebody staged while the confirmation was awaited is not committed
// by the rollback, and is not kept: the candidate is the configuration the
// router went back to, as it is after any rollback of a confirmed commit.
func TestRollbackDoesNotCommitAStagedEdit(t *testing.T) {
	g := restoreBoot(t, restoreText(true, ""))
	gen := g.e.ActiveConfig().Generation
	if _, err := g.confirmed(restoreText(false, ""), 1); err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	staged := netip.MustParsePrefix("192.0.2.0/24")
	stagePending(t, g.e, staged)

	g.expire()
	if _, ok := g.e.ActiveConfig().Effective.Routing.Tables["main"].Routes[staged]; ok {
		t.Error("the rollback committed an edit nobody committed")
	}
	if slices.ContainsFunc(g.state(), func(s string) bool { return strings.Contains(s, "192.0.2.0/24") }) {
		t.Error("the staged route is in the table")
	}
	g.asBooted(gen + 2) // the candidate is the restored configuration: the staged edit is gone
}

// What somebody asks for is checked as before. A candidate with the problems
// in it is refused, with or without -confirm, and so is the way back by hand:
// `rollback n` to the booted configuration, then `commit`.
func TestOrdinaryCommitsStayStrict(t *testing.T) {
	g := restoreBoot(t, restoreText(true, ""))
	gen := g.e.ActiveConfig().Generation
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "masquerade m: 65 from") {
			t.Errorf("%s: err = %v, want the masquerade refused", what, err)
		}
		if a := g.e.ActiveConfig(); a.Generation != gen || a.Text != g.boot {
			t.Errorf("%s: the refused commit changed what runs (generation %d)", what, a.Generation)
		}
		if _, armed := g.e.PendingConfirm(); armed {
			t.Errorf("%s: the refused commit armed a timer", what)
		}
	}
	// An unrelated change, the problems left in.
	refused("commit", g.commit(restoreText(true, restoreUnrelated)))
	_, err := g.confirmed(restoreText(true, restoreUnrelated), 300)
	refused("commit -confirm", err)
	if _, err := g.e.Validate(); err == nil {
		t.Error("commit check accepts the candidate")
	}

	// The repair, committed. Then back by hand.
	if err := g.commit(restoreText(false, "")); err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	gen = g.e.ActiveConfig().Generation
	repaired := g.e.ActiveConfig().Text
	rec, err := g.e.Rollback(1)
	if err != nil {
		t.Fatalf("rollback 1: %v", err)
	}
	if text, _ := g.e.Candidate(); text != g.boot {
		t.Fatalf("rig: rollback 1 (generation %d) is not the booted configuration", rec.Generation)
	}
	_, err = g.e.Commit(CommitOpts{})
	if err == nil || !strings.Contains(err.Error(), "masquerade m: 65 from") {
		t.Errorf("rollback 1 then commit: err = %v, want the masquerade refused", err)
	}
	if a := g.e.ActiveConfig(); a.Generation != gen || a.Text != repaired {
		t.Errorf("rollback 1 then commit changed what runs (generation %d)", a.Generation)
	}
}

// A rollback the dataplane refuses is reported as before. The booted
// configuration names a geo database that cannot be opened, which no check
// before the apply sees; the confirmed commit removes it with the problems,
// and the rollback's apply fails putting it back.
func TestRollbackThatFailsToApplyIsReported(t *testing.T) {
	g := restoreBoot(t, acBadGeo+restoreText(true, ""))
	if _, err := g.confirmed(restoreText(false, ""), 1); err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	unconfirmed := g.e.ActiveConfig()
	g.expire()

	if a := g.e.ActiveConfig(); a.Generation != unconfirmed.Generation || a.Text != unconfirmed.Text {
		t.Errorf("a rollback that failed changed what runs (generation %d)", a.Generation)
	}
	notes := g.e.Degraded()
	if len(notes) != 1 {
		t.Fatalf("degraded notes = %v, want the one failure", notes)
	}
	note := notes[0].Detail
	if !strings.Contains(note, "auto-rollback after confirm timeout failed") || !strings.Contains(note, "UNCONFIRMED") {
		t.Errorf("the note does not say the rollback failed and what runs: %q", note)
	}
	if strings.Contains(note, "65 from") || !strings.Contains(note, "apply system geoip") {
		t.Errorf("the rollback did not fail in the apply of the geo database: %q", note)
	}
	if log := g.log(); !strings.Contains(log, "auto-rollback failed") {
		t.Errorf("no error in the log:\n%s", log)
	}
	if got := g.onDisk(); got != g.boot {
		t.Errorf("the config file changed:\n%s", got)
	}
}

// restoreIRBBoot boots text, which has interface b in bridge domain bd with
// irb.10 as its gateway, and programs the gateway as a boot does.
func restoreIRBBoot(t *testing.T, text string) *restoreRig {
	t.Helper()
	g := restoreBoot(t, text)
	g.r.BdIDs = map[string]dataplane.BdID{}
	g.r.Exec(func(dp *dataplane.Dataplane) { dp.BdIndex(g.r.CreateBridge("bd")) })
	g.r.SetBridge("b", 0, "bd")
	g.r.SetBridgeIRB(g.e.ActiveConfig().Effective, "bd")
	if !g.r.IfPresent(irbUnit(10)) {
		t.Fatal("rig: the gateway has no interface")
	}
	g.again = restoreIRBBoot
	return g
}

func restoreIRBText(mtu string) string {
	return fmt.Sprintf(`interfaces {
    a { driver afpacket; address 198.51.100.1/24; }
    b { driver afpacket; bridge-domain bd; }
    irb { %s unit 10 { address 10.50.0.1/24; } }
}
bridge-domains { bd { l3-interface irb.10; mac 02:00:00:00:10:01; } }
routing { table main { } }`, mtu)
}

func (g *restoreRig) irbMTU() int {
	g.t.Helper()
	id, ok := g.r.IfID(irbUnit(10))
	if !ok {
		g.t.Fatal("the gateway has no interface")
	}
	var mtu uint16
	g.r.Exec(func(dp *dataplane.Dataplane) { mtu = dp.InterfaceMTU(id) })
	return int(mtu)
}

// One configuration a boot starts on cannot be put back on a running router:
// an irb mtu above what the packet buffers carry. A boot programs it as it is
// written; a live change to it is refused. A confirmed commit that lowers it
// could not be undone, so it is refused before anything is applied, naming
// the interface. Nothing is running that the operator did not have before.
func TestConfirmedCommitTheRollbackCouldNotUndoIsRefused(t *testing.T) {
	g := restoreIRBBoot(t, restoreIRBText("mtu 20000;"))
	gen := g.e.ActiveConfig().Generation
	if got := g.irbMTU(); got != 20000 {
		t.Fatalf("rig: the gateway booted with mtu %d", got)
	}

	repair := restoreIRBText("mtu 1500;")
	_, err := g.confirmed(repair, 300)
	if err == nil {
		t.Fatal("a confirmed commit whose rollback the dataplane would refuse was applied")
	}
	for _, want := range []string{"cannot arm confirmed commit", "the rollback of this commit would have to put mtu irb vlan 10 back at 20000",
		"cannot be made under -confirm", "commit it without -confirm"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	// One instruction, and one that can be followed: not the live commit's
	// own advice, and not to keep a setting every commit refuses.
	for _, not := range []string{"config file", "restart teraplane", "leave that setting"} {
		if strings.Contains(err.Error(), not) {
			t.Errorf("the refusal says %q: %v", not, err)
		}
	}
	if a := g.e.ActiveConfig(); a.Generation != gen || a.Text != g.boot {
		t.Errorf("the refused commit changed what runs (generation %d)", a.Generation)
	}
	if got := g.irbMTU(); got != 20000 {
		t.Errorf("the refused commit changed the gateway's mtu to %d", got)
	}
	if _, armed := g.e.PendingConfirm(); armed {
		t.Error("the refused commit armed a timer")
	}
	if d := g.e.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
	if text, _ := g.e.Candidate(); !strings.Contains(text, "mtu 1500") {
		t.Errorf("the refused commit threw the candidate away:\n%s", text)
	}

	// What the refusal says to do works: the same candidate, no -confirm.
	if _, err := g.e.Commit(CommitOpts{}); err != nil {
		t.Fatalf("the repair without -confirm: %v", err)
	}
	if got := g.irbMTU(); got != 1500 {
		t.Errorf("after the repair the gateway's mtu is %d", got)
	}
}

// And while one confirmed commit waits: the way back is still to the booted
// configuration, so a second one that lowers the mtu is refused too, and the
// first one's timer stays.
func TestStackedConfirmedCommitTheRollbackCouldNotUndoIsRefused(t *testing.T) {
	g := restoreIRBBoot(t, restoreIRBText("mtu 20000;"))
	withRoute := strings.Replace(restoreIRBText("mtu 20000;"), "table main { }",
		"table main { route 203.0.113.0/24 { next-hop 198.51.100.2; } }", 1)
	// Nothing a commit takes can be stacked under it while the mtu is in the
	// candidate, so the first timer is armed by hand, as a commit arms it.
	g.e.mu.Lock()
	g.e.armConfirmLocked(g.e.active.Load().Config, g.e.active.Load().Generation, time.Hour)
	g.e.mu.Unlock()
	first, _ := g.e.PendingConfirm()

	_, err := g.confirmed(strings.Replace(withRoute, "mtu 20000;", "mtu 1500;", 1), 300)
	if err == nil || !strings.Contains(err.Error(), "mtu irb vlan 10") {
		t.Fatalf("err = %v, want the commit refused for the gateway's mtu", err)
	}
	// It names where the rollback goes: not the running configuration.
	if want := fmt.Sprintf("to the configuration before generation %d, which is waiting to be confirmed", g.e.ActiveConfig().Generation); !strings.Contains(err.Error(), want) {
		t.Errorf("the refusal does not say %q: %v", want, err)
	}
	if got := g.irbMTU(); got != 20000 {
		t.Errorf("the refused commit changed the gateway's mtu to %d", got)
	}
	if d, armed := g.e.PendingConfirm(); !armed || !d.Equal(first) {
		t.Error("the refused commit took the first one's timer away")
	}
}

// A wireguard peer with no endpoint is one more thing a boot starts on: the
// peer is on the device and can never be reached. The repair gives it an
// endpoint. The device takes peer changes while it runs, and it has no way to
// be told that a peer's endpoint is gone again, so the rollback removes the
// peer and adds it again: it holds what the boot gave it, no endpoint, and
// not the endpoint of the commit nobody confirmed.
func TestUnconfirmedEndpointIsNotLeftOnAWireguardPeer(t *testing.T) {
	log := captureLog(t)
	boot := strings.Replace(wgConfText, "endpoint 198.51.100.20:51820;", "", 1)
	g := wrBoot(t, boot)
	if w, err := config.ValidateBoot(g.e.ActiveConfig().Effective); err != nil || len(w) != 1 {
		t.Fatalf("rig: boot warnings %q, err %v", w, err)
	}
	if err := g.e.StartWireguard(nil); err != nil {
		t.Fatalf("StartWireguard: %v", err)
	}
	endpoint := func() netip.AddrPort {
		t.Helper()
		st := g.e.WireguardStates()
		if len(st) != 1 || len(st[0].Peers) != 1 || st[0].LastError != "" {
			t.Fatalf("wireguard state: %+v", st)
		}
		return st[0].Peers[0].Endpoint
	}
	if ep := endpoint(); ep.IsValid() {
		t.Fatalf("rig: the peer booted with endpoint %s", ep)
	}
	node := wrNode(t, g)

	if err := g.e.SetCandidate(wgConfText); err != nil {
		t.Fatal(err)
	}
	if _, err := g.e.Commit(CommitOpts{ConfirmSeconds: 300}); err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	if ep := endpoint(); ep != netip.MustParseAddrPort("198.51.100.20:51820") {
		t.Fatalf("rig: the repair left the peer with endpoint %s", ep)
	}
	deadline, _ := g.e.PendingConfirm()
	g.e.autoRollback(deadline)

	if d := g.e.Degraded(); len(d) != 0 {
		t.Fatalf("degraded: %v", d)
	}
	if ep := endpoint(); ep.IsValid() {
		t.Errorf("after the rollback the peer holds endpoint %s, which no configuration that was confirmed gave it", ep)
	}
	if wrNode(t, g) != node {
		t.Error("the rollback restarted the wireguard node for a change to one peer")
	}
	if !strings.Contains(log(), "the rollback restored it as a boot") || !strings.Contains(log(), "peer site-b") {
		t.Errorf("the rollback did not say the peer is back without an endpoint:\n%s", log())
	}
}

// The rule both DPDK refusals share (dpdkStartBlocks): the environment is
// not running, the commit restarts the ports with a dpdk port in what it
// applies, and the rollback in question changes `system dpdk`. Here for a
// commit's own rollback, each row a commit from running to cand.
func TestDPDKStartBlocksOnlyARollbackThatChangesItsSettings(t *testing.T) {
	for _, c := range []struct {
		name          string
		running, cand string
		started, want bool
	}{
		{"the settings and the first dpdk port in one commit", dpdkKern, dpdkSys + dpdkPort, false, true},
		{"the settings on their own", dpdkKern, dpdkSys + dpdkKern, false, false},
		{"the settings with a dpdk port that is inactive", dpdkKern, dpdkSys + dpdkInactive, false, false},
		{"the port alone, the settings as they are", dpdkSys + dpdkKern, dpdkSys + dpdkPort, false, false},
		{"the port alone, no settings at all", dpdkKern, dpdkPort, false, false},
		{"the environment already running", dpdkKern, dpdkSys + dpdkPort, true, false},
	} {
		running, cand := dpdkParse(t, c.running), dpdkParse(t, c.cand)
		if got := dpdkStartBlocks(config.Diff(running, cand), cand, c.started, config.Diff(cand, running)); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

const (
	dpdkSys      = "system { dpdk { hugepages off; memory 256; } }\n"
	dpdkKern     = "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }"
	dpdkKernTwo  = "interfaces { a { driver afpacket; address 10.0.0.1/24; } b { driver afpacket; } }\nrouting { table main { } }"
	dpdkPort     = `interfaces { d0 { driver dpdk; dpdk { device "net_af_packet0,iface=a"; } address 10.0.0.1/24; } }` + "\nrouting { table main { } }"
	dpdkInactive = `interfaces { a { driver afpacket; address 10.0.0.1/24; } inactive: d0 { driver dpdk; dpdk { device "net_af_packet0,iface=a"; } } }` + "\nrouting { table main { } }"
)

func dpdkParse(t *testing.T, text string) *config.Config {
	t.Helper()
	c, err := config.Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	return c.Effective()
}

// The check every commit gets while a confirmed one waits
// (pendingRollbackBlockerLocked): refused when it would start DPDK's
// environment under a waiting rollback that changes `system dpdk`, and in no
// other row. The engine runs the `system dpdk` settings; what the timer
// restores, the candidate, the commit's plan and whether the environment is
// running are each row's.
func TestCommitUnderAWaitingRollbackIsRefusedOnlyForDPDKsFirstStart(t *testing.T) {
	restarts := []config.Change{{Kind: config.KindPort, PortRestart: true}}
	for _, c := range []struct {
		name    string
		restore string // what the timer restores; "": no commit is waiting
		cand    string
		forward []config.Change
		started bool
		refused bool
	}{
		{"the first dpdk port under a rollback that removes the settings", dpdkKern, dpdkSys + dpdkPort, restarts, false, true},
		{"the same, the settings taken out again by the commit", dpdkKern, dpdkPort, restarts, false, true},
		{"no commit is waiting", "", dpdkSys + dpdkPort, restarts, false, false},
		{"the environment is running", dpdkKern, dpdkSys + dpdkPort, restarts, true, false},
		{"the commit does not restart the ports", dpdkKern, dpdkSys + dpdkPort, nil, false, false},
		{"no dpdk port in the candidate", dpdkKern, dpdkSys + dpdkKernTwo, restarts, false, false},
		{"the waiting rollback leaves the settings as they are", dpdkSys + dpdkKernTwo, dpdkSys + dpdkPort, restarts, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := config.Parse("t", dpdkSys+dpdkKern)
			if err != nil {
				t.Fatal(err)
			}
			e := New(cfg, &runner.Runner{}, "", t.TempDir())
			t.Cleanup(e.Close)
			was := dpdkEALStarted
			dpdkEALStarted = func() bool { return c.started }
			t.Cleanup(func() { dpdkEALStarted = was })

			e.mu.Lock()
			defer e.mu.Unlock()
			if c.restore != "" {
				prev, err := config.Parse("t", c.restore)
				if err != nil {
					t.Fatal(err)
				}
				e.armConfirmLocked(prev, e.active.Load().Generation, time.Hour)
			}
			err = e.pendingRollbackBlockerLocked(dpdkParse(t, c.cand), c.forward)
			if (err != nil) != c.refused {
				t.Fatalf("err = %v, want refused %v", err, c.refused)
			}
			if err != nil {
				for _, want := range []string{"cannot commit: a commit is waiting to be confirmed", "`system dpdk`",
					"Confirm the waiting commit and commit this again, or let it expire and make the change again"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("the refusal does not say %q: %v", want, err)
					}
				}
			}
		})
	}
}

// What a refusal tells the operator to keep: the smallest interface mtu that
// gives packet buffers carrying the mtu a rollback restores, from the buffer
// sizes themselves.
func TestSmallestMTUCarrying(t *testing.T) {
	for _, c := range []struct {
		mtu, want int
		ok        bool
	}{
		{1500, 1, true}, {1966, 1, true},
		{1967, 1967, true}, {3000, 1967, true}, {4014, 1967, true},
		{4015, 4015, true}, {9216, 4015, true},
		{20000, 0, false},
	} {
		got, ok := smallestMTUCarrying(c.mtu)
		if got != c.want || ok != c.ok {
			t.Errorf("mtu %d: %d %v, want %d %v", c.mtu, got, ok, c.want, c.ok)
		}
		if ok && (config.PoolMTUCeiling(config.PoolBufSizeFor(got)) < c.mtu || (got > 1 && config.PoolMTUCeiling(config.PoolBufSizeFor(got-1)) >= c.mtu)) {
			t.Errorf("mtu %d: %d is not the smallest mtu whose buffers carry it", c.mtu, got)
		}
	}
}

// Two more things a boot starts on: an MPLS label route and a forwarding
// group member whose next hop is link-local. The label route has no path and
// the member has none either; both are programmed by the reconciles a boot
// uses. The repair gives them a next hop on a connected subnet, and after the
// timeout the worker's label table and the group are what the boot made:
// the labels that have a path, and each member's next hop and state.
func TestUnconfirmedCommitRestoresTheLabelRouteAndForwardingMemberABootStartsOn(t *testing.T) {
	text := func(nh string) string {
		return fmt.Sprintf(`interfaces {
    a { driver afpacket; address 10.1.0.1/24; address 2001:db8:1::1/64; }
    b { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { } }
mpls {
    interface a;
    label 16001 { swap 16002; next-hop %[1]s; }
    label 16010 { swap 16011; next-hop 10.1.0.2; }
}
forwarding {
    group g {
        member ll { next-hop %[1]s; }
        member v4 { next-hop 10.2.0.2; }
    }
}`, nh)
	}
	g := restoreBoot(t, text("fe80::5"))
	eff := g.e.ActiveConfig().Effective
	if w, err := config.ValidateBoot(eff); err != nil || len(w) != 2 {
		t.Fatalf("rig: boot warnings %q, err %v", w, err)
	}
	g.r.SetMPLS(eff)
	if err := g.r.SetForwarding(eff); err != nil {
		t.Fatal(err)
	}
	// The members' health as the engine holds it, pushed as it is when the
	// engine starts on a configuration with forwarding groups.
	g.e.mu.Lock()
	err := g.e.fwdPushLocked()
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	view := func() []string {
		t.Helper()
		var out []string
		g.r.Exec(func(dp *dataplane.Dataplane) {
			for key := range dp.MplsRoutes() { // label<<1 | bottom-of-stack
				out = append(out, fmt.Sprintf("label %d s=%d", key>>1, key&1))
			}
		})
		for _, grp := range g.r.ForwardingStats().Groups {
			for _, m := range grp.Members {
				out = append(out, fmt.Sprintf("member %s/%s next-hop %s interface %q state %v buckets %d/%d",
					grp.Name, m.Name, m.NextHop, m.Interface, m.State, m.Buckets, m.Buckets6))
			}
		}
		slices.Sort(out)
		return out
	}
	booted := view()
	if !slices.ContainsFunc(booted, func(s string) bool { return strings.HasPrefix(s, "label 16010 ") }) ||
		slices.ContainsFunc(booted, func(s string) bool { return strings.HasPrefix(s, "label 16001 ") }) {
		t.Fatalf("rig: the booted label table should hold 16010 and not 16001: %q", booted)
	}

	if _, err := g.confirmed(text("2001:db8:1::2"), 300); err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	repaired := view()
	if !slices.ContainsFunc(repaired, func(s string) bool { return strings.HasPrefix(s, "label 16001 ") }) || slices.Equal(repaired, booted) {
		t.Fatalf("rig: the repair did not give the label route a path: %q", repaired)
	}
	deadline, _ := g.e.PendingConfirm()
	g.e.autoRollback(deadline)

	if got := g.e.ActiveConfig().Text; got != g.boot {
		t.Fatalf("after the timeout the router does not run what it booted with:\n%s", got)
	}
	if d := g.e.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
	if got := view(); !slices.Equal(got, booted) {
		t.Errorf("the label table and the group are not what the boot made:\n got  %q\n want %q", got, booted)
	}
	for _, want := range []string{"mpls label 16001", "forwarding group g member ll"} {
		if !strings.Contains(g.log(), want) {
			t.Errorf("the rollback did not say again the boot's warning about %q", want)
		}
	}
}
