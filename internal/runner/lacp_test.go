package runner

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/lacp"
)

// bondRig is a booted two-port runner with one bond (bond0 over eth0 and
// eth1), a partner that speaks LACP on the far end of both links, and a clock
// the test owns. The monitor goroutine is not running: the test takes its
// turns for it, so a three-second timeout costs nothing.
type bondRig struct {
	t    *testing.T
	r    *Runner
	ifID uint16
	now  time.Time

	mu   sync.Mutex
	up   map[string]bool // kernel link state per member
	sent []lacp.PDU      // every LACPDU the router sent, in order
	from []uint16        // and the port it left on

	peer    *lacp.Aggregator
	mute    map[uint16]bool // the partner's LACPDUs on this port are lost
	hooks   int
	checkTx bool // assert the gate is open before "collecting" is announced
}

func bondSrc(members, bond string) string {
	return "interfaces {\n    eth0 { driver afpacket; }\n    eth1 { driver afpacket; }\n" +
		"    bond0 { bond { " + members + " " + bond + " } address 10.0.9.1/24; }\n}\n" +
		"routing { table main { } }\n"
}

func bondParse(t *testing.T, members, bond string) *config.Config {
	t.Helper()
	cfg, err := config.Parse("t", bondSrc(members, bond))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	return cfg
}

const bothMembers = "member eth0; member eth1;"

func newBondRig(t *testing.T, bond string) *bondRig {
	t.Helper()
	return newBondRigMembers(t, bothMembers, bond)
}

func newBondRigMembers(t *testing.T, members, bond string) *bondRig {
	t.Helper()
	b := &bondRig{t: t, now: time.Unix(9000, 0), up: map[string]bool{"eth0": true, "eth1": true},
		mute: map[uint16]bool{}, checkTx: true}
	b.r = bondBoot(t, bondParse(t, members, bond))
	b.ifID = b.r.bonds["bond0"].ifID
	b.r.linkState = func(n string) bool { b.mu.Lock(); defer b.mu.Unlock(); return b.up[n] }
	b.r.clock = func() time.Time { return b.now }
	b.r.slowTx = b.tx
	b.r.SetBondHook(func() { b.hooks++ })
	// The partner: a second LACP system with a port on each link.
	b.peer = lacp.New(lacp.Config{System: [6]byte{2, 0xee, 0, 0, 0, 1}, SystemPriority: 32768, Key: 9, Fast: true})
	for p := uint16(0); p < 2; p++ {
		b.peer.AddPort(lacp.Port{ID: p, Number: p + 1, Priority: 32768, MAC: [6]byte{2, 0xee, 0, 0, 1, byte(p)}})
		b.peer.SetLink(p, true, b.now)
	}
	return b
}

// tx stands in for the workers' transmit: the router's LACPDUs go to the
// partner. It runs inside syncBond, after the member state was written.
func (b *bondRig) tx(frames []dataplane.RawFrame) {
	for _, f := range frames {
		pdu, err := lacp.Parse(f.Data)
		if err != nil {
			b.t.Errorf("the router sent a frame that is no LACPDU: %v", err)
			continue
		}
		b.sent = append(b.sent, pdu)
		b.from = append(b.from, f.Port)
		if b.checkTx && pdu.Actor.State&lacp.Collecting != 0 {
			for w, got := range b.collecting() {
				if !hasPort(got, f.Port) {
					b.t.Errorf("an LACPDU says port %d is collecting while worker %d accepts only on %v", f.Port, w, got)
				}
			}
		}
		b.mu.Lock()
		up := b.up[map[uint16]string{0: "eth0", 1: "eth1"}[f.Port]]
		b.mu.Unlock()
		if up {
			b.peer.Receive(f.Port, f.Data, b.now)
		}
	}
}

func hasPort(list []uint16, p uint16) bool {
	for _, x := range list {
		if x == p {
			return true
		}
	}
	return false
}

// step is one 100 ms turn: the partner's frames arrive through the workers'
// sink, the monitor takes a turn (reading links every other turn or so).
func (b *bondRig) step() {
	b.now = b.now.Add(100 * time.Millisecond)
	b.peer.Advance(b.now)
	for _, f := range b.peer.Drain() {
		b.mu.Lock()
		up := b.up[map[uint16]string{0: "eth0", 1: "eth1"}[f.Port]]
		b.mu.Unlock()
		if up && !b.mute[f.Port] {
			b.r.slow.SlowFrame(f.Port, f.Data)
		}
	}
	b.r.slow.refill()
	var frames []slowFrame
	select {
	case f := <-b.r.slow.ch:
		frames = b.r.slow.more(f)
	default:
	}
	b.r.bondStep(b.now, true, frames)
}

func (b *bondRig) run(d time.Duration) {
	for end := b.now.Add(d); b.now.Before(end); {
		b.step()
	}
}

func (b *bondRig) link(name string, up bool) {
	b.mu.Lock()
	b.up[name] = up
	b.mu.Unlock()
	port := map[string]uint16{"eth0": 0, "eth1": 1}[name]
	b.peer.SetLink(port, up, b.now)
}

// perWorker reads one bond list from every worker.
func (b *bondRig) perWorker(get func(dp *dataplane.Dataplane) []uint16) [][]uint16 {
	out := make([][]uint16, len(b.r.Workers))
	b.r.ExecEach(func(i int, dp *dataplane.Dataplane) { out[i] = append([]uint16{}, get(dp)...) })
	return out
}

func (b *bondRig) collecting() [][]uint16 {
	return b.perWorker(func(dp *dataplane.Dataplane) []uint16 { return dp.BondCollecting(b.ifID) })
}

// want asserts every worker's view of the bond: the members it accepts
// frames on (nil for a static bond, which accepts on all) and sends on.
func (b *bondRig) want(what string, collecting, active []uint16) {
	b.t.Helper()
	same := func(a, c []uint16) bool { return (len(a) == 0 && len(c) == 0) || reflect.DeepEqual(a, c) }
	for w, got := range b.collecting() {
		if !same(got, collecting) {
			b.t.Errorf("%s: worker %d accepts on %v, want %v", what, w, got, collecting)
		}
	}
	for w, got := range b.perWorker(func(dp *dataplane.Dataplane) []uint16 { return dp.BondActive(b.ifID) }) {
		if !same(got, active) {
			b.t.Errorf("%s: worker %d sends on %v, want %v", what, w, got, active)
		}
	}
}

// wantGated asserts, on every worker, whether the bond's members accept
// frames only once LACP has put them in the bundle.
func (b *bondRig) wantGated(what string, gated bool) {
	b.t.Helper()
	got := make([]bool, len(b.r.Workers))
	b.r.ExecEach(func(i int, dp *dataplane.Dataplane) { got[i] = dp.BondGated(b.ifID) })
	for w, g := range got {
		if g != gated {
			b.t.Errorf("%s: worker %d gated = %v, want %v", what, w, g, gated)
		}
	}
}

func (b *bondRig) wantMembers(what string, members []uint16) {
	b.t.Helper()
	for w, got := range b.perWorker(func(dp *dataplane.Dataplane) []uint16 { return dp.BondMembers(b.ifID) }) {
		if !reflect.DeepEqual(got, members) {
			b.t.Errorf("%s: worker %d has members %v, want %v", what, w, got, members)
		}
	}
}

func (b *bondRig) commit(members, bond string) {
	b.t.Helper()
	b.r.SetBond(bondParse(b.t, members, bond))
}

// wantGoodbyes asserts that the LACPDUs sent since index from begin with one
// out-of-sync LACPDU on each of the given ports, and that no other LACPDU
// left on those ports.
func (b *bondRig) wantGoodbyes(what string, from int, on ...uint16) {
	b.t.Helper()
	seen := map[uint16]int{}
	for i := from; i < len(b.sent); i++ {
		p := b.from[i]
		if !hasPort(on, p) {
			continue
		}
		seen[p]++
		if st := b.sent[i].Actor.State; st&(lacp.Synchronization|lacp.Collecting|lacp.Distributing) != 0 && seen[p] == 1 {
			b.t.Errorf("%s: the first LACPDU on port %d says %v, want out of sync", what, p, st)
		}
	}
	for _, p := range on {
		if seen[p] == 0 {
			b.t.Errorf("%s: no LACPDU told the partner on port %d", what, p)
		}
	}
}

func ports(p ...uint16) []uint16 { return p }

// An LACP bond carries nothing until the partner has agreed, on any worker,
// from the first instant; then both members join, and the partner was never
// told a member collects before it did.
func TestLACPBondNegotiates(t *testing.T) {
	b := newBondRig(t, "lacp active;")
	b.want("at boot", nil, nil)
	b.wantGated("at boot", true)
	b.run(200 * time.Millisecond)
	b.want("no agreement yet", nil, nil)
	b.wantGated("no agreement yet", true)
	if up, isLACP := b.r.BondLACPUp("bond0"); up || !isLACP {
		t.Errorf("BondLACPUp before agreement = %v, %v", up, isLACP)
	}
	b.run(5 * time.Second)
	b.want("negotiated", ports(0, 1), ports(0, 1))
	if up, isLACP := b.r.BondLACPUp("bond0"); !up || !isLACP {
		t.Errorf("BondLACPUp after agreement = %v, %v", up, isLACP)
	}
	if b.hooks != 2 { // first look: down; then up
		t.Errorf("the hook ran %d times, want 2 (down at first look, then up)", b.hooks)
	}
	if got := b.peer.Distributing(); !reflect.DeepEqual(got, ports(0, 1)) {
		t.Errorf("the partner distributes on %v", got)
	}

	// What went on the wire: our system ID is the bond MAC, one key on both
	// members, port numbers 1 and 2, fast rate, active.
	mac := b.r.bonds["bond0"].mac
	seen := map[uint16]bool{}
	for i, p := range b.sent {
		a := p.Actor
		if a.System != mac || a.SystemPriority != 32768 || a.Key != b.ifID+1 || a.PortPriority != 32768 {
			t.Fatalf("LACPDU %d actor = %+v", i, a)
		}
		if a.Port != b.from[i]+1 {
			t.Fatalf("LACPDU %d left port %d with port number %d", i, b.from[i], a.Port)
		}
		if a.State&(lacp.Activity|lacp.Timeout|lacp.Aggregation) != lacp.Activity|lacp.Timeout|lacp.Aggregation {
			t.Fatalf("LACPDU %d state %v", i, a.State)
		}
		seen[b.from[i]] = true
	}
	if !seen[0] || !seen[1] {
		t.Errorf("LACPDUs left on %v, want both members", seen)
	}

	st, ok := b.r.BondLACPState("bond0")
	if !ok || len(st.Members) != 2 || st.Members[0].Name != "eth0" || st.Members[1].Name != "eth1" {
		t.Fatalf("BondLACPState = %+v, %v", st, ok)
	}
	for _, m := range st.Members {
		if m.Mux != lacp.MuxDistributing || m.Partner.System != ([6]byte{2, 0xee, 0, 0, 0, 1}) || m.RxPDUs == 0 || m.TxPDUs == 0 {
			t.Errorf("member %s: %+v", m.Name, m.PortStatus)
		}
	}
	if st.Config.System != mac || st.Config.Passive || !st.Config.Fast {
		t.Errorf("config %+v", st.Config)
	}
}

// A static bond is none of LACP's business.
func TestStaticBondHasNoLACP(t *testing.T) {
	b := newBondRig(t, "")
	b.run(time.Second)
	b.want("static", nil, ports(0, 1))
	b.wantGated("static", false)
	if _, isLACP := b.r.BondLACPUp("bond0"); isLACP {
		t.Error("BondLACPUp calls a static bond LACP")
	}
	if _, ok := b.r.BondLACPState("bond0"); ok {
		t.Error("BondLACPState answers for a static bond")
	}
	if len(b.sent) != 0 {
		t.Errorf("a static bond sent %d LACPDUs", len(b.sent))
	}
}

// One member's partner goes silent with the link up. Link state cannot see
// it; the member leaves on every worker, and comes back when the partner does.
func TestLACPSilentMemberLeavesAndReturns(t *testing.T) {
	b := newBondRig(t, "lacp active;")
	b.run(5 * time.Second)
	b.want("negotiated", ports(0, 1), ports(0, 1))
	b.mute[1] = true
	b.run(2500 * time.Millisecond)
	b.want("2.5 s of silence", ports(0, 1), ports(0, 1))
	b.run(1 * time.Second)
	// Expired: we stop sending on it at once. (The partner still hears us and
	// stops sending to us when it reads that we are out of sync.)
	for w, got := range b.perWorker(func(dp *dataplane.Dataplane) []uint16 { return dp.BondActive(b.ifID) }) {
		if !reflect.DeepEqual(got, ports(0)) {
			t.Errorf("3.5 s of silence: worker %d sends on %v, want [0]", w, got)
		}
	}
	b.run(4 * time.Second)
	b.want("the silent member is out", ports(0), ports(0))
	if up, _ := b.r.BondLACPUp("bond0"); !up {
		t.Error("the bond went down with one member left")
	}
	b.mute[1] = false
	b.run(5 * time.Second)
	b.want("the partner is back", ports(0, 1), ports(0, 1))
}

// Link down removes a member within one turn of the monitor.
func TestLACPLinkDown(t *testing.T) {
	b := newBondRig(t, "lacp active;")
	b.run(5 * time.Second)
	b.link("eth1", false)
	b.step()
	b.want("eth1 down", ports(0), ports(0))
	b.link("eth0", false)
	b.step()
	b.want("both down", nil, nil)
	b.wantGated("both down", true)
	if up, _ := b.r.BondLACPUp("bond0"); up {
		t.Error("the bond is up with no member")
	}
	hooks := b.hooks
	b.link("eth0", true)
	b.link("eth1", true)
	b.run(4 * time.Second)
	b.want("both back", ports(0, 1), ports(0, 1))
	if b.hooks != hooks+1 {
		t.Errorf("the hook ran %d times for one change of state", b.hooks-hooks)
	}
}

// min-links with LACP: below it the bond sends nothing, but still accepts
// what the partner sends. A commit that changes min-links takes effect at once.
func TestLACPMinLinks(t *testing.T) {
	b := newBondRig(t, "lacp active; min-links 2;")
	b.run(5 * time.Second)
	b.want("two of two", ports(0, 1), ports(0, 1))
	b.link("eth1", false)
	b.step()
	// Nothing in or out, and the partner is told on the link that is left:
	// it stops sending to a bond that forwards nothing.
	b.want("one of two, min-links 2", nil, nil)
	if up, _ := b.r.BondLACPUp("bond0"); up {
		t.Error("below min-links the bond is up")
	}
	if last := b.sent[len(b.sent)-1]; b.from[len(b.from)-1] != 0 || last.Actor.State&lacp.Synchronization != 0 {
		t.Errorf("below min-links the last LACPDU is %v from port %d, want out of sync from port 0", last.Actor.State, b.from[len(b.from)-1])
	}
	if got := b.peer.Distributing(); len(got) != 0 {
		t.Errorf("below min-links the partner still sends on %v", got)
	}
	if br, ok := b.r.BondBriefOf("bond0"); !ok || br.State != BondStateBelowMin || !br.Link["eth0"] || br.Link["eth1"] ||
		br.Member["eth0"] != "waiting (below min-links)" && br.Member["eth0"] != "detached (below min-links)" {
		t.Errorf("below min-links the bond reports %+v", br)
	}
	b.run(10 * time.Second)
	b.want("it stays so", nil, nil)

	b.commit(bothMembers, "lacp active; min-links 1;")
	b.run(4 * time.Second)
	b.want("min-links lowered to 1", ports(0), ports(0))
	if up, _ := b.r.BondLACPUp("bond0"); !up {
		t.Error("at min-links the bond is down")
	}
	b.commit(bothMembers, "lacp active; min-links 2;")
	b.want("min-links raised to 2", nil, nil)
	b.commit(bothMembers, "lacp active;")
	b.run(4 * time.Second)
	b.want("min-links removed", ports(0), ports(0))
	if br, _ := b.r.BondBriefOf("bond0"); br.State != BondStateUp {
		t.Errorf("with min-links removed the bond reports %q", br.State)
	}
}

// Every change of a bond is reported once: the members that join and leave
// the set that carries traffic, and the bond itself.
func TestBondChangesAreReported(t *testing.T) {
	b := newBondRig(t, "lacp active;")
	b.step()
	b.r.DrainNotices()
	b.run(5 * time.Second)
	got := fmt.Sprint(b.r.DrainNotices())
	for _, want := range []string{"{bond0 eth0 waiting distributing}", "{bond0 eth1 waiting distributing}", "{bond0  down up}"} {
		if strings.Count(strings.ReplaceAll(got, "collecting distributing", "waiting distributing"), want) != 1 {
			t.Errorf("forming the bundle reported %s, want %s once", got, want)
		}
	}
	b.run(5 * time.Second)
	if n := b.r.DrainNotices(); len(n) != 0 {
		t.Errorf("a steady bundle reported %v", n)
	}
	b.link("eth1", false)
	b.step()
	if got := fmt.Sprint(b.r.DrainNotices()); got != "[{bond0 eth1 distributing attached (link down)}]" {
		t.Errorf("a member's link going down reported %s", got)
	}
	b.link("eth0", false)
	b.step()
	if got := fmt.Sprint(b.r.DrainNotices()); !strings.Contains(got, "{bond0  up down}") {
		t.Errorf("the last member going down reported %s", got)
	}
}

// The same for a static bond. Before this a min-links change was noticed by
// the commit and then skipped by the runner, which compared only the members.
func TestStaticBondMinLinksIsLive(t *testing.T) {
	b := newBondRig(t, "")
	b.link("eth1", false)
	b.run(time.Second)
	b.want("one link up", nil, ports(0))
	b.commit(bothMembers, "min-links 2;")
	b.want("min-links 2 with one link", nil, nil)
	b.run(time.Second)
	b.want("and it stays", nil, nil)
	b.commit(bothMembers, "")
	b.want("min-links removed", nil, ports(0))
	b.link("eth1", true)
	b.commit(bothMembers, "min-links 2;")
	b.want("min-links 2 with two links", nil, ports(0, 1))
}

// A member added to a static bond while its link is down must not be sent
// on. The member change resets the dataplane to "all members", and the
// monitor used to see the same up-set as before and write nothing: half the
// flows went out a dead link until some link changed state.
func TestStaticBondMemberAddedWhileDown(t *testing.T) {
	b := newBondRigMembers(t, "member eth0;", "")
	b.link("eth1", false)
	b.run(time.Second)
	b.want("one member", nil, ports(0))
	b.commit(bothMembers, "")
	b.wantMembers("after the add", ports(0, 1))
	b.want("the new member's link is down", nil, ports(0))
	b.run(time.Second)
	b.want("and still", nil, ports(0))
	b.link("eth1", true)
	b.run(300 * time.Millisecond)
	b.want("its link came up", nil, ports(0, 1))
	// Removing a member leaves the other alone.
	b.link("eth0", false)
	b.run(300 * time.Millisecond)
	b.commit("member eth0;", "")
	b.wantMembers("after the remove", ports(0))
	b.want("the remaining member is down", nil, nil)
}

// LACP on and off by commit, without a restart.
func TestBondLACPTurnedOnAndOffLive(t *testing.T) {
	b := newBondRig(t, "")
	b.run(time.Second)
	b.want("static", nil, ports(0, 1))

	b.commit(bothMembers, "lacp active;")
	// At once: no agreement yet, so nothing in or out.
	b.want("LACP just turned on", nil, nil)
	b.wantGated("LACP just turned on", true)
	b.run(5 * time.Second)
	b.want("negotiated", ports(0, 1), ports(0, 1))

	n := len(b.sent)
	b.commit(bothMembers, "")
	b.want("LACP turned off", nil, ports(0, 1))
	b.wantGated("LACP turned off", false)
	// The partner is told, once on each link, and then nothing more.
	b.wantGoodbyes("LACP turned off", n, 0, 1)
	n = len(b.sent)
	b.checkTx = false
	b.run(3 * time.Second)
	if len(b.sent) != n {
		t.Errorf("%d LACPDUs sent after LACP was turned off and its goodbyes", len(b.sent)-n)
	}
	if _, ok := b.r.BondLACPState("bond0"); ok {
		t.Error("LACP state survives LACP being turned off")
	}
}

// A rate or active/passive commit keeps the bundle; a new system priority is
// a new identity and starts over.
func TestLACPSettingsChangedLive(t *testing.T) {
	b := newBondRig(t, "lacp active;")
	b.run(5 * time.Second)
	b.want("negotiated", ports(0, 1), ports(0, 1))

	b.commit(bothMembers, "lacp active; lacp-rate slow;")
	b.want("rate slow: the bundle holds", ports(0, 1), ports(0, 1))
	for i := 0; i < 50; i++ {
		b.step()
		b.want("rate slow: the bundle holds", ports(0, 1), ports(0, 1))
	}
	last := b.sent[len(b.sent)-1]
	if last.Actor.State&lacp.Timeout != 0 {
		t.Errorf("after lacp-rate slow the router still asks for the short timeout: %v", last.Actor.State)
	}

	b.commit(bothMembers, "lacp passive; lacp-rate slow;")
	b.run(2 * time.Second)
	b.want("passive: the bundle holds", ports(0, 1), ports(0, 1))
	if st, _ := b.r.BondLACPState("bond0"); !st.Config.Passive || st.Config.Fast {
		t.Errorf("config after the commits: %+v", st.Config)
	}

	n := len(b.sent)
	b.commit(bothMembers, "lacp passive; lacp-rate slow; lacp-system-priority 100;")
	b.want("a new system priority starts over", nil, nil)
	// The old identity takes its leave before the new one speaks.
	b.wantGoodbyes("a new system priority", n, 0, 1)
	if got := b.sent[n].Actor.SystemPriority; got != 32768 {
		t.Errorf("the goodbye carries system priority %d, want the old one", got)
	}
	b.run(8 * time.Second)
	b.want("and negotiates again", ports(0, 1), ports(0, 1))
	if got := b.sent[len(b.sent)-1].Actor.SystemPriority; got != 100 {
		t.Errorf("system priority on the wire = %d, want 100", got)
	}
}

// Members of an LACP bond added and removed by commit.
func TestLACPMembersChangedLive(t *testing.T) {
	b := newBondRig(t, "lacp active;")
	b.run(5 * time.Second)
	n := len(b.sent)
	b.commit("member eth0;", "lacp active;")
	b.wantMembers("eth1 removed", ports(0))
	b.want("eth1 removed", ports(0), ports(0))
	// The partner is told on the link that left, and stops sending there now.
	b.wantGoodbyes("eth1 removed", n, 1)
	if got := b.peer.Distributing(); !reflect.DeepEqual(got, ports(0)) {
		t.Errorf("after eth1 was removed the partner sends on %v, want [0]", got)
	}
	n = len(b.sent)
	b.run(3 * time.Second)
	for i := n; i < len(b.sent); i++ {
		if b.from[i] == 1 {
			t.Fatal("an LACPDU left on a port that is no longer a member")
		}
	}
	b.want("the other member is untouched", ports(0), ports(0))

	b.commit(bothMembers, "lacp active;")
	b.wantMembers("eth1 added back", ports(0, 1))
	// It negotiates before it carries anything; eth0 is not disturbed.
	b.want("eth1 just added", ports(0), ports(0))
	b.run(6 * time.Second)
	b.want("eth1 negotiated", ports(0, 1), ports(0, 1))
}

// The workers' hand-off: bounded, per port, and never blocking.
func TestSlowSink(t *testing.T) {
	s := newSlowSink()
	big := make([]byte, 1500)
	big[0] = 0xab
	for i := 0; i < 1000; i++ {
		s.SlowFrame(3, big) // a flood on port 3
	}
	s.SlowFrame(4, []byte{1, 2, 3})
	if got := len(s.ch); got != slowPerPort+1 {
		t.Fatalf("%d frames queued, want %d from the flooding port and 1 from the other", got, slowPerPort)
	}
	if got := s.dropped.Load(); got != 1000-slowPerPort {
		t.Errorf("dropped = %d, want %d", got, 1000-slowPerPort)
	}
	frames := s.more(<-s.ch)
	if len(frames) != slowPerPort+1 {
		t.Fatalf("more returned %d frames", len(frames))
	}
	if f := frames[0]; f.port != 3 || len(f.data) != slowMaxLen || f.data[0] != 0xab {
		t.Errorf("first frame: port %d, %d bytes", f.port, len(f.data))
	}
	if f := frames[len(frames)-1]; f.port != 4 || len(f.data) != 3 {
		t.Errorf("last frame: port %d, %d bytes", f.port, len(f.data))
	}
	// The copy is the sink's own.
	big[0] = 0
	if frames[0].data[0] != 0xab {
		t.Error("the queued frame aliases the worker's buffer")
	}
	// The budget comes back with the tick.
	s.SlowFrame(3, big)
	if len(s.ch) != 0 {
		t.Error("a port over its budget queued a frame before the tick")
	}
	s.refill()
	s.SlowFrame(3, big)
	if len(s.ch) != 1 {
		t.Error("a port queued nothing after the tick")
	}
	// A full queue drops and counts; it does not block.
	s = newSlowSink()
	for p := 0; p < 200; p++ {
		for i := 0; i < 4; i++ {
			s.SlowFrame(uint16(p), big[:64])
		}
	}
	if len(s.ch) != slowQueue || s.dropped.Load() != 800-slowQueue {
		t.Errorf("queue %d, dropped %d", len(s.ch), s.dropped.Load())
	}
}

// A flood of slow-protocol frames on one member does not cost the other
// member its place: its LACPDUs still get through.
func TestLACPFloodOnOneMemberSparesTheOther(t *testing.T) {
	b := newBondRig(t, "lacp active;")
	b.run(5 * time.Second)
	junk := make([]byte, 64)
	copy(junk, lacp.SlowProtocolsMAC[:])
	junk[12], junk[13], junk[14] = 0x88, 0x09, 0x7f
	for end := b.now.Add(10 * time.Second); b.now.Before(end); {
		for i := 0; i < 2000; i++ {
			b.r.slow.SlowFrame(1, junk)
		}
		b.step()
		if got := b.perWorker(func(dp *dataplane.Dataplane) []uint16 { return dp.BondActive(b.ifID) }); !hasPort(got[0], 0) {
			t.Fatalf("eth0 left the bundle during a flood on eth1: %v", got[0])
		}
	}
	st, _ := b.r.BondLACPState("bond0")
	if st.Dropped == 0 || st.Members[1].RxBad == 0 {
		t.Errorf("the flood left no trace: dropped %d, bad %d", st.Dropped, st.Members[1].RxBad)
	}
}

// The real monitor, on the real clock: it starts once however often it is
// asked, applies link state to a static bond and LACP to an LACP bond, and
// Stop ends it.
func TestBondMonitorRuns(t *testing.T) {
	for _, bond := range []string{"", "lacp active;"} {
		t.Run(fmt.Sprintf("bond %q", bond), func(t *testing.T) {
			b := newBondRig(t, bond)
			b.link("eth1", false)
			var mu sync.Mutex
			sent := 0
			b.r.slowTx = func(f []dataplane.RawFrame) { mu.Lock(); sent += len(f); mu.Unlock() }
			b.r.startBondMonitor()
			first := b.r.bondStop
			b.r.startBondMonitor()
			if b.r.bondStop != first {
				t.Fatal("a second start replaced the monitor's stop channel")
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				act := b.perWorker(func(dp *dataplane.Dataplane) []uint16 { return dp.BondActive(b.ifID) })
				mu.Lock()
				n := sent
				mu.Unlock()
				if bond == "" && reflect.DeepEqual(act[0], ports(0)) && reflect.DeepEqual(act[1], ports(0)) {
					break
				}
				if bond != "" && n >= 2 && len(act[0]) == 0 {
					break // it speaks on the member whose link is up; nobody answers
				}
				if time.Now().After(deadline) {
					t.Fatalf("after 5 s: workers send on %v, %d LACPDUs sent", act, n)
				}
				time.Sleep(20 * time.Millisecond)
			}
			done := make(chan struct{})
			go func() { b.r.Stop(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("Stop did not return: the monitor is still running")
			}
		})
	}
}

// The source of what the tests above parse, so a syntax change shows here.
func TestBondRigConfig(t *testing.T) {
	if s := bondSrc(bothMembers, "lacp passive;"); !strings.Contains(s, "bond { member eth0; member eth1; lacp passive; }") {
		t.Fatal(s)
	}
}

// A router that stops tells its LACP partner, which takes the links out of
// use at once. Every worker had stopped sending on the bond by the time the
// partner was told.
func TestStopLeavesTheBundle(t *testing.T) {
	b := newBondRig(t, "lacp active; lacp-rate slow;")
	b.run(40 * time.Second)
	b.want("negotiated", ports(0, 1), ports(0, 1))
	if got := b.peer.Distributing(); !reflect.DeepEqual(got, ports(0, 1)) {
		t.Fatalf("the partner distributes on %v before the stop", got)
	}
	n := len(b.sent)
	b.r.slowTx = func(frames []dataplane.RawFrame) {
		for w, got := range b.perWorker(func(dp *dataplane.Dataplane) []uint16 { return dp.BondActive(b.ifID) }) {
			if len(got) != 0 {
				t.Errorf("the partner is told while worker %d still sends on %v", w, got)
			}
		}
		b.tx(frames)
	}
	b.r.Stop()
	if len(b.sent) != n+2 || b.from[n] != 0 || b.from[n+1] != 1 {
		t.Fatalf("Stop sent %d LACPDUs on ports %v, want one on each member", len(b.sent)-n, b.from[n:])
	}
	for i, p := range b.sent[n:] {
		if p.Actor.State&(lacp.Synchronization|lacp.Collecting|lacp.Distributing) != 0 {
			t.Errorf("LACPDU %d at the stop says %v", i, p.Actor.State)
		}
	}
	if c, d := b.peer.Collecting(), b.peer.Distributing(); len(c) != 0 || len(d) != 0 {
		t.Errorf("after the stop the partner collects on %v and distributes on %v", c, d)
	}
}

// A static bond has nobody to tell.
func TestStopStaticBondSaysNothing(t *testing.T) {
	b := newBondRig(t, "")
	b.run(time.Second)
	b.r.Stop()
	if len(b.sent) != 0 {
		t.Errorf("a static bond sent %d slow-protocol frames", len(b.sent))
	}
}

// A bond that comes up while a commit is applied announces when the commit
// has ended, and only if it is still up then: a commit that fails is undone,
// and may take the bundle down with it.
func TestBondAnnounceWaitsForTheCommit(t *testing.T) {
	b := newBondRig(t, "lacp active;")
	b.step()
	b.r.HoldBondAnnounce()
	b.run(5 * time.Second)
	if b.r.bondAnnounced != 0 {
		t.Fatalf("announced %d interfaces while a commit was being applied", b.r.bondAnnounced)
	}
	if got := b.r.ReleaseBondAnnounce(); len(got) != 1 || b.r.bondAnnounced != 1 {
		t.Fatalf("at the end of the commit: bonds %v, %d interfaces announced, want one of each", got, b.r.bondAnnounced)
	}
	// Up and down again inside one commit: nothing.
	b.link("eth0", false)
	b.link("eth1", false)
	b.run(5 * time.Second)
	b.r.HoldBondAnnounce()
	b.link("eth0", true)
	b.run(5 * time.Second)
	if !b.r.BondSends("bond0") {
		t.Fatal("the bond did not come back")
	}
	b.link("eth0", false)
	b.run(5 * time.Second)
	if got := b.r.ReleaseBondAnnounce(); len(got) != 0 || b.r.bondAnnounced != 1 {
		t.Fatalf("a bond that went down again before the commit ended: bonds %v, %d interfaces announced", got, b.r.bondAnnounced)
	}
	// And the hold is over.
	b.link("eth0", true)
	b.run(5 * time.Second)
	if b.r.bondAnnounced != 2 {
		t.Fatalf("after the commit the bond announced %d times in all, want 2", b.r.bondAnnounced)
	}
}

// A bond announces its addresses each time it comes up, and only then: a
// neighbor that holds an old MAC for them is corrected at once.
func TestBondAnnouncesItselfWhenItComesUp(t *testing.T) {
	b := newBondRig(t, "lacp active;")
	b.step()
	if b.r.bondAnnounced != 0 {
		t.Fatalf("a bond with no partner yet announced itself")
	}
	b.run(5 * time.Second)
	if b.r.bondAnnounced != 1 {
		t.Fatalf("announced %d interfaces when the bundle formed, want 1", b.r.bondAnnounced)
	}
	b.link("eth1", false)
	b.run(5 * time.Second)
	if b.r.bondAnnounced != 1 {
		t.Errorf("losing one of two links announced again (%d)", b.r.bondAnnounced)
	}
	b.link("eth0", false)
	b.run(2 * time.Second)
	b.link("eth0", true)
	b.run(5 * time.Second)
	if b.r.bondAnnounced != 2 {
		t.Errorf("announced %d interfaces after the bond came back, want 2", b.r.bondAnnounced)
	}
}
