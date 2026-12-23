package engine

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/atoonk/teraplane/internal/bgp"
)

// The three BGP neighbors a boot starts on and a commit refuses: a
// link-local peer, an IPv4 peer written as an IPv4-mapped IPv6 address, and
// a link-local local-address. The speaker is a real one, on the host stack.
// Each is taken out of the configuration by a confirmed commit in three
// ways (the neighbor replaced by a form a commit takes, the neighbor removed
// beside one that stays, the whole bgp block removed), and after the timeout
// the speaker holds what it held after the boot: the neighbors, the address
// each session is sourced from, and one listener on each address it listened
// on.

func restoreBGPText(bgp string) string {
	if bgp != "" {
		bgp = "bgp { local-as 65001; router-id 10.0.0.1; " + bgp + " }"
	}
	return fmt.Sprintf(`interfaces {
    a { driver afpacket; address 10.0.0.1/24; address 2001:db8:1::1/64; address fe80::1/64; }
    b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } %s }`, bgp)
}

// bgpView is what the router's speakers hold: the neighbors with the address
// each session is sourced from, and the addresses listened on.
type bgpView struct {
	Speakers  int
	Neighbors []string
	Listens   []netip.Addr
}

func restoreBGPView(e *Engine) bgpView {
	v := bgpView{Listens: e.BGPListens()}
	for _, n := range e.BGPNeighbors() {
		v.Neighbors = append(v.Neighbors, fmt.Sprintf("%s as %d held=%q notstarted=%q", n.Address, n.PeerAS, n.Held, n.NotStarted))
	}
	e.mu.Lock()
	v.Speakers = len(e.bgpMgrs)
	for t := range e.bgpMgrs {
		for peer, src := range e.bgpSourcesLocked(t) {
			v.Neighbors = append(v.Neighbors, fmt.Sprintf("source of %s: %s", peer, src))
		}
	}
	e.mu.Unlock()
	sort.Strings(v.Neighbors)
	sort.Slice(v.Listens, func(i, j int) bool { return v.Listens[i].Less(v.Listens[j]) })
	return v
}

// bgpListeners counts the listeners the speakers hold open, by address.
type bgpListeners struct {
	mu   sync.Mutex
	open map[netip.AddrPort]int
}

func (l *bgpListeners) now() map[netip.AddrPort]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[netip.AddrPort]int{}
	for at, n := range l.open {
		if n != 0 {
			out[at] = n
		}
	}
	return out
}

// restoreBGPBoot boots text with a host stack that owns the router's
// addresses and starts the speaker on it, counting its listeners.
func restoreBGPBoot(t *testing.T, text string) (*acRig, *bgpListeners) {
	t.Helper()
	ls := &bgpListeners{open: map[netip.AddrPort]int{}}
	bgp.SetTestListen(func(opened bool, at netip.AddrPort) {
		ls.mu.Lock()
		defer ls.mu.Unlock()
		if opened {
			ls.open[at]++
		} else {
			ls.open[at]--
		}
	})
	t.Cleanup(func() { bgp.SetTestListen(nil) })
	g := acBoot(t, text)
	p := netip.MustParsePrefix
	g.e.mu.Lock()
	err := g.e.enableHostStackLocked([]netip.Prefix{p("10.0.0.1/24"), p("2001:db8:1::1/64"), p("fe80::1/64"), p("10.0.1.1/24")}, 1500, slog.Default(), false)
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// A speaker that does not start is the boot's to report (BootProblem);
	// the tests read it from there.
	_ = g.e.StartBGP(slog.Default())
	return g, ls
}

func TestUnconfirmedCommitRestoresTheBGPNeighborsABootStartsOn(t *testing.T) {
	const other = "neighbor 10.0.1.2 { peer-as 65003; }"
	for _, form := range []struct{ name, tolerated, valid, warn string }{
		{"link-local peer", "neighbor fe80::2 { peer-as 65002; }", "neighbor 2001:db8:1::2 { peer-as 65002; }", "bgp neighbor fe80::2"},
		{"ipv4-mapped peer", "neighbor ::ffff:10.0.0.2 { peer-as 65002; local-address 2001:db8:1::1; }", "neighbor 10.0.0.2 { peer-as 65002; }", "bgp neighbor ::ffff:10.0.0.2"},
		{"link-local local-address", "neighbor 2001:db8:1::2 { peer-as 65002; local-address fe80::1; }",
			"neighbor 2001:db8:1::2 { peer-as 65002; local-address 2001:db8:1::1; }", "local-address fe80::1"},
	} {
		for _, repair := range []struct{ name, text string }{
			{"changed", restoreBGPText(other + " " + form.valid)},
			{"removed", restoreBGPText(other)},
			{"bgp removed", restoreBGPText("")},
		} {
			t.Run(form.name+"/"+repair.name, func(t *testing.T) {
				log := captureLog(t)
				g, ls := restoreBGPBoot(t, restoreBGPText(other+" "+form.tolerated))
				boot := g.e.ActiveConfig().Text
				booted, listening := restoreBGPView(g.e), ls.now()
				if booted.Speakers != 1 || len(booted.Neighbors) != 4 || len(listening) == 0 || len(g.e.Degraded()) != 0 {
					t.Fatalf("rig: after the boot %+v, listening %v, degraded %v", booted, listening, g.e.Degraded())
				}
				if err := g.e.SetCandidate(repair.text); err != nil {
					t.Fatal(err)
				}
				if _, err := g.e.Commit(CommitOpts{ConfirmSeconds: 300}); err != nil {
					t.Fatalf("the repair was refused: %v", err)
				}
				if reflect.DeepEqual(restoreBGPView(g.e), booted) {
					t.Fatal("rig: the repair changed nothing in the speaker")
				}
				deadline, _ := g.e.PendingConfirm()
				g.e.autoRollback(deadline)

				if got := g.e.ActiveConfig().Text; got != boot {
					t.Fatalf("after the timeout the router does not run what it booted with:\n%s", got)
				}
				if d := g.e.Degraded(); len(d) != 0 {
					t.Errorf("degraded: %v", d)
				}
				if got := restoreBGPView(g.e); !reflect.DeepEqual(got, booted) {
					t.Errorf("the speaker is not as the boot left it:\n got  %+v\n want %+v", got, booted)
				}
				if got := ls.now(); !maps.Equal(got, listening) {
					t.Errorf("the speaker's listeners are not the boot's, one on each address:\n got  %v\n want %v", got, listening)
				}
				if l := log(); !strings.Contains(l, form.warn) {
					t.Errorf("the rollback did not say again that %q", form.warn)
				}
			})
		}
	}
}

// A table whose only neighbor is a link-local peer, on a router with no
// link-local interface address written, has no address to listen on, and its
// speaker does not start on the host stack: the boot says so in a degraded
// note. The rollback gives what the boot gives, that included: no speaker,
// and the same reason noted again. It is the start that fails, not a
// listener the stopped speaker left behind: none is open at any point.
func TestUnconfirmedCommitRestoresASpeakerTheBootCouldNotStart(t *testing.T) {
	text := func(bgp string) string {
		return strings.Replace(restoreBGPText(bgp), " address fe80::1/64;", "", 1)
	}
	g, ls := restoreBGPBoot(t, text("neighbor fe80::2 { peer-as 65002; }"))
	boot := g.e.ActiveConfig().Text
	notes := g.e.Degraded()
	if len(notes) != 1 || !strings.Contains(notes[0].Detail, "boot: bgp table main: the speaker did not start") {
		t.Fatalf("rig: after the boot, degraded %v", notes)
	}
	why := strings.TrimPrefix(notes[0].Detail, "boot: ")
	if v := restoreBGPView(g.e); v.Speakers != 0 || len(ls.now()) != 0 {
		t.Fatalf("rig: after the boot %+v, listening %v", v, ls.now())
	}

	if err := g.e.SetCandidate(text("")); err != nil {
		t.Fatal(err)
	}
	if _, err := g.e.Commit(CommitOpts{ConfirmSeconds: 300}); err != nil {
		t.Fatalf("the repair was refused: %v", err)
	}
	if n := len(ls.now()); n != 0 {
		t.Fatalf("rig: %d listeners open with bgp removed", n)
	}
	deadline, _ := g.e.PendingConfirm()
	g.e.autoRollback(deadline)

	if got := g.e.ActiveConfig().Text; got != boot {
		t.Fatalf("after the timeout the router does not run what it booted with:\n%s", got)
	}
	if v := restoreBGPView(g.e); v.Speakers != 0 || len(ls.now()) != 0 {
		t.Errorf("after the rollback %+v, listening %v; the boot had no speaker", v, ls.now())
	}
	notes = g.e.Degraded()
	if len(notes) != 2 || !strings.HasSuffix(notes[1].Detail, why) {
		t.Errorf("degraded after the rollback: %v\nwant the boot's note and the same reason again (%q)", notes, why)
	}
}
