package engine

import (
	"fmt"
	"maps"
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/runner"
)

// The router of the random test. Table main has neighbors 10.0.0.2 and
// 10.0.0.9 on interface a. Interface b is one of two things:
//
//   - in table red, with neighbor 10.0.1.2. It can have 10.0.0.5 as well, which
//     may be an address of a too, and a neighbor that is told to run from it.
//   - in table main, with other addresses of the subnet of a (wide): the
//     sources of a neighbor are then on two links.
//
// smConf is one configuration.
type smConf struct {
	wide    bool
	a, b    []string       // the addresses of a and b, by their last number, in the order they are listed
	as      map[string]int // the configured neighbors, with their AS
	local   bool           // 10.0.0.9 has local-address 10.0.0.3
	redAddr bool           // red has 10.0.0.5
	redNbr  bool           // and a neighbor with it as its local-address
	rid     int            // the router-id: another one restarts the speakers
	static  int            // a route that has nothing to do with BGP
}

const (
	smA      = "10.0.0.2"
	smA2     = "10.0.0.9"
	smB      = "10.0.1.2"
	smShared = "10.0.0.5" // the address that two tables can have
)

func smTable(ip string) string {
	if ip == smB {
		return "red"
	}
	return "main"
}

func (c smConf) text() string {
	with := func(net string, last []string) (out string) {
		for _, l := range last {
			out += net + l + "/24 "
		}
		return out
	}
	onB, nbrs := with("10.0.1.", c.b), []string{}
	if c.wide {
		onB = with("10.0.0.", c.b)
	}
	for _, ip := range slices.Sorted(maps.Keys(c.as)) {
		opt := ""
		if ip == smB {
			opt = "table red;"
		} else if ip == smA2 && c.local {
			opt = "local-address 10.0.0.3;"
		}
		nbrs = append(nbrs, fmt.Sprintf("neighbor %s { %s peer-as %d; import all; export all; }", ip, opt, c.as[ip]))
	}
	if c.redAddr {
		onB += smShared + "/32"
	}
	if c.redNbr {
		nbrs = append(nbrs, "neighbor 10.0.1.77 { table red; local-address "+smShared+"; peer-as 65077; import all; export all; }")
	}
	text := haRed(with("10.0.0.", c.a), onB, nbrs...)
	if c.wide {
		text = haText(with("10.0.0.", c.a), onB, nbrs...)
	}
	text = strings.Replace(text, "router-id 10.0.0.1", fmt.Sprintf("router-id 10.0.0.%d", 100+c.rid), 1)
	return strings.Replace(text, "table main { }", fmt.Sprintf("table main { route 198.51.%d.0/24 { discard; } }", c.static), 1)
}

// first is the first address of the neighbors on 10.0.0.0/24.
func (c smConf) first() string { return "10.0.0." + slices.Concat(c.a, c.b)[0] }

// planned is the source a start would choose for ip: its local-address, or the
// first address of its subnet, or the lower one another neighbor is told to run
// from (plannedSources).
func (c smConf) planned(ip string) string {
	switch {
	case ip == smB:
		return "10.0.1." + c.b[0]
	case ip == smA2 && c.local:
		return "10.0.0.3"
	}
	first := c.first()
	if c.as[smA2] != 0 && c.local {
		return min(first, "10.0.0.3")
	}
	return first
}

// listens is what the speaker of table is planned with: the planned sources,
// and the first address also where a neighbor is planned from the lower one.
func (c smConf) listens(table string) (out []string) {
	for ip := range c.as {
		if smTable(ip) == table {
			out = append(out, c.planned(ip))
			if ip == smA || ip == smA2 && !c.local {
				out = append(out, c.first())
			}
		}
	}
	if table == "red" && c.redNbr {
		out = append(out, smShared)
	}
	return out
}

// on is the interface that has both addr and neighbor ip's subnet, or "".
func (c smConf) on(ip, addr string) string {
	if addr == "" || !strings.HasPrefix(addr, ip[:len("10.0.0.")]) {
		return ""
	}
	last := addr[len("10.0.0."):]
	switch {
	case ip == smB && slices.Contains(c.b, last), ip != smB && c.wide && slices.Contains(c.b, last):
		return "b"
	case ip != smB && slices.Contains(c.a, last):
		return "a"
	}
	return ""
}

func (c smConf) valid() bool {
	if c.wide {
		if c.redAddr || c.redNbr || c.as[smB] != 0 || slices.ContainsFunc(c.a, func(l string) bool { return slices.Contains(c.b, l) }) {
			return false
		}
		return len(c.a)+len(c.b) > 0 && (!c.local || c.on(smA2, "10.0.0.3") != "")
	}
	return len(c.a) > 0 && len(c.b) > 0 && (!c.local || slices.Contains(c.a, "3")) && (!c.redNbr || c.redAddr)
}

func (c smConf) clone() smConf {
	c.a, c.b, c.as = slices.Clone(c.a), slices.Clone(c.b), maps.Clone(c.as)
	return c
}

// smNbr is what the model knows of a neighbor: the rules of bgphold.go.
type smNbr struct {
	src, worked string
	next        string // the source its next turn is for
	up          bool
	away        bool   // worked was not ready at the last decision
	held        bool   // for its links, or because its source is another table's
	heldOn      string // the interface it is held for
	in          bool   // the speaker has it
}

// The states of a link.
const (
	smUp = iota
	smLost
	smHoldUp
	smUnknown
)

// Commits, commits that are not confirmed, rollbacks, clears, links and turns
// in any order, over sources on one link or on two, and over two tables that
// both may ask for one address: after each step, every neighbor has the source
// the rules of bgphold.go say, and the only neighbors that were taken out of a
// speaker are those the step was about.
//
// The speakers are real, and the sessions are not: the test says which are up.
// SOURCE_MODEL_STEPS and SOURCE_MODEL_SEED make a run longer, or repeat one.
func TestSourceRulesAgainstAModel(t *testing.T) {
	steps, seeds := 300, []int64{1, 2, 3}
	if n, err := strconv.Atoi(os.Getenv("SOURCE_MODEL_STEPS")); err == nil {
		steps = n
	}
	if n, err := strconv.ParseInt(os.Getenv("SOURCE_MODEL_SEED"), 10, 64); err == nil {
		seeds = []int64{n}
	}
	for _, seed := range seeds {
		for _, wide := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/two links %v", seed, wide), func(t *testing.T) {
				smRun(t, rand.New(rand.NewSource(seed)), steps, wide)
			})
		}
	}
}

func smRun(t *testing.T, rnd *rand.Rand, steps int, wide bool) {
	peers := []string{smA, smA2, smB}
	conf := smConf{wide: wide, a: []string{"5"}, b: []string{"5"}, as: map[string]int{smA: 65002, smA2: 65009, smB: 65003}}
	if wide {
		peers, conf.b = peers[:2], nil
		delete(conf.as, smB)
	}
	var mu sync.Mutex // the speakers ask from goroutines of their own
	up, gone := map[string]bool{}, map[string]bool{}
	r := haStart(t, acBoot(t, conf.text()),
		bgp.WithTestUp(func(ip netip.Addr) bool { mu.Lock(); defer mu.Unlock(); return up[ip.String()] }),
		bgp.WithTestDeletePeer(func(ip netip.Addr) { mu.Lock(); defer mu.Unlock(); gone[ip.String()] = true; up[ip.String()] = false }))

	model := map[string]*smNbr{}
	for _, ip := range peers {
		model[ip] = &smNbr{src: conf.planned(ip), in: true}
	}
	links := map[string]int{"a": smUp, "b": smUp}
	owner := "main"                                     // the table that has the shared address
	runs := map[string]bool{"main": true, "red": !wide} // the tables with a speaker
	var out map[string]bool                             // the neighbors this step takes out of a speaker that stays

	// decide is the rules for one neighbor. anew: it has no source to keep.
	decide := func(ip string, anew, over bool) {
		n := model[ip]
		link := func(a string) (use, ready, held bool) {
			on := conf.on(ip, a)
			if on == "" || a == smShared && owner != smTable(ip) {
				return false, false, false
			}
			l := links[on]
			return true, l == smUp, l == smLost || l == smHoldUp || l == smUnknown && n.held && n.heldOn == on
		}
		was, planned := n.src, conf.planned(ip)
		if ip == smA2 && conf.local {
			n.src, n.next, n.away = planned, "", false
		} else {
			if anew {
				n.src = ""
			}
			wUse, wReady, wHeld := link(n.worked)
			_, pReady, _ := link(planned)
			use, _, _ := link(n.src)
			back := n.away && wReady && !n.up && n.src != n.worked
			n.away = n.worked != "" && !wReady && (!wUse || wHeld || n.away)
			if !use || back {
				switch {
				case wReady:
					n.src = n.worked
				case pReady:
					n.src = planned
				case wUse:
					n.src = n.worked
				default:
					n.src = planned
				}
			}
			next := func() string {
				if wReady && n.src != n.worked {
					return n.worked
				} else if pReady && n.src != planned {
					return planned
				}
				return ""
			}
			if o := next(); over && !n.up && o != "" {
				n.src = o
			}
			n.next = next()
		}
		use, _, held := link(n.src)
		n.held, n.heldOn = held || !use, ""
		if held {
			n.heldOn = conf.on(ip, n.src)
		}
		if n.held || n.src != was || anew {
			n.up = false
			out[ip] = out[ip] || n.in
			n.in = false
		}
	}
	// settle is what follows from the decisions: which speakers run, and which
	// neighbors they have.
	settle := func() {
		for _, t := range []string{"main", "red"} {
			may := false
			for _, a := range conf.listens(t) {
				may = may || a != smShared || owner == t
			}
			for ip, n := range model {
				if conf.as[ip] != 0 && smTable(ip) == t {
					may = may || !n.held || n.heldOn != "" || n.next != ""
				}
			}
			runs[t] = len(conf.listens(t)) > 0 && (runs[t] || may)
		}
		for ip, n := range model {
			n.in = conf.as[ip] != 0 && runs[smTable(ip)] && !n.held
		}
	}
	// listening says whether the speaker of table t listens on the shared
	// address: which one does is the state that decides who keeps it.
	listening := func(t string) bool {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		m := r.e.bgpMgrs[t]
		return m != nil && slices.ContainsFunc(m.Listens(), func(l netip.Prefix) bool { return l.Addr().String() == smShared })
	}
	// apply is the model of a commit. back is the table that had the shared
	// address before the commit that this one rolls back, "" for any other.
	apply := func(next smConf, back string) {
		was := conf
		conf = next.clone()
		for _, t := range []string{"main", "red"} {
			if was.rid != conf.rid || len(conf.listens(t)) == 0 {
				runs[t] = false
				for ip, n := range model { // its speaker is stopped, with all its neighbors
					if smTable(ip) == t {
						n.in, n.up = false, false
						mu.Lock()
						up[ip] = false
						mu.Unlock()
					}
				}
			}
		}
		main, red := slices.Contains(conf.listens("main"), smShared), slices.Contains(conf.listens("red"), smShared)
		switch {
		case back != "" && slices.Contains(conf.listens(back), smShared):
			owner = back
		case !red:
			owner = "main"
		case !main, runs["red"] && listening("red") && !(runs["main"] && listening("main")):
			owner = "red"
		default:
			owner = "main"
		}
		for _, ip := range peers {
			n := model[ip]
			if conf.as[ip] == 0 {
				out[ip] = n.in
				*n = smNbr{worked: n.worked}
				continue
			}
			decide(ip, !runs[smTable(ip)] || was.as[ip] != conf.as[ip] || ip == smA2 && was.local != conf.local, false)
		}
		settle()
	}
	random := func() smConf {
		for {
			c := conf.clone()
			for range 1 + rnd.Intn(2) {
				switch rnd.Intn(9) {
				case 0, 1, 2, 3: // the addresses of an interface, in any order
					some := func(least int) (s []string) {
						for _, i := range rnd.Perm(3)[:least+rnd.Intn(4-least)] {
							s = append(s, []string{"1", "3", "5"}[i])
						}
						return s
					}
					switch {
					case wide:
						c.a, c.b = some(0), some(0)
						c.b = slices.DeleteFunc(c.b, func(l string) bool { return slices.Contains(c.a, l) })
					case rnd.Intn(3) == 0:
						c.b = some(1)
					default:
						c.a = some(1)
					}
				case 4:
					ip := peers[rnd.Intn(len(peers))]
					if as := []int{0, 65002, 65003}[rnd.Intn(3)]; as == 0 {
						delete(c.as, ip)
					} else {
						c.as[ip] = as
					}
				case 5:
					c.local = !c.local
				case 6:
					c.redAddr = !c.redAddr && !wide
					c.redNbr = c.redNbr && c.redAddr
				case 7:
					c.redNbr = !c.redNbr && !wide
					c.redAddr = c.redAddr || c.redNbr
				case 8:
					if c.static++; rnd.Intn(4) == 0 {
						c.rid++
					}
				}
			}
			if c.valid() {
				return c
			}
		}
	}

	history := []smConf{conf.clone()}
	var before *smConf // what an unconfirmed commit goes back to
	var had string     // and the table that had the shared address then
	var log []string
	for step := range steps {
		out = map[string]bool{}
		mu.Lock()
		clear(gone)
		mu.Unlock()
		what, commits := "", false
		ip := peers[rnd.Intn(len(peers))]
		n := model[ip]
		switch e := rnd.Intn(20); {
		case e < 6: // a commit, of something new or of something old
			c := random()
			if what = "commit"; rnd.Intn(3) == 0 {
				c, what = history[rnd.Intn(len(history))], "roll back by hand"
			}
			b, hadNow := conf.clone(), owner
			commits = true
			_, waits := r.e.PendingConfirm()
			if apply(c, ""); rnd.Intn(3) == 0 {
				what += ", to be confirmed"
				r.confirmed(t, c.text())
			} else if err := r.commit(c.text()); err != nil {
				t.Fatal(err)
			}
			// A commit that changes nothing arms no timer and ends none.
			if _, pending := r.e.PendingConfirm(); !pending {
				before = nil
			} else if !waits {
				before, had = &b, hadNow
			}
			history = append(history, c)
		case e < 8 && before != nil:
			what, commits = "the confirm expires", true
			apply(*before, had)
			before = nil
			r.expire(t)
		case e < 12: // sessions come up
			what = "up " + ip
			if n.in && !n.up {
				n.up, n.worked, n.away = true, n.src, false
				if n.next != conf.planned(ip) { // it was the address that worked before
					n.next = ""
				}
				mu.Lock()
				up[ip] = true
				mu.Unlock()
				if rnd.Intn(2) == 0 { // the watch says so; or a commit finds it before the watch has
					r.e.bgpNoteWorked(smTable(ip))(netip.MustParseAddr(ip), netip.MustParseAddr(n.src))
				} else {
					r.e.mu.Lock()
					r.e.bgpMgrs[smTable(ip)].NoteRunning()
					r.e.mu.Unlock()
				}
			}
		case e < 14:
			what, n.up = "its peer goes "+ip, false
		case e < 15:
			what = "clear " + ip
			if n.in {
				out[ip], n.up = true, false
			}
			if conf.as[ip] != 0 && runs[smTable(ip)] {
				if _, err := r.e.ClearBGPPeer(ip, false); err != nil {
					t.Fatal(err)
				}
			}
		case e < 18:
			dev := []string{"a", "b"}[rnd.Intn(2)]
			links[dev] = []int{smUp, smUp, smUp, smLost, smLost, smHoldUp, smUnknown}[rnd.Intn(7)]
			what = fmt.Sprintf("link %s is %d", dev, links[dev])
			for _, ip := range peers {
				if conf.as[ip] != 0 {
					decide(ip, !runs[smTable(ip)], false)
				}
			}
			settle()
			st := map[string]runner.OperLink{}
			for d, l := range links {
				if l != smUp {
					st[d] = map[int]runner.OperLink{smLost: bhCarrier, smHoldUp: bhHoldUp, smUnknown: bhUnknown}[l]
				}
			}
			r.e.mu.Lock()
			r.e.operLinksOf = bhView(st)
			r.e.operSyncLocked(r.e.active.Load().Effective)
			r.e.mu.Unlock()
			bhSettle(r.e)
		default:
			what = "the turns are over"
			for _, ip := range peers {
				if n := model[ip]; (n.in || n.held) && !n.up && n.next != "" {
					decide(ip, false, true)
				}
			}
			settle()
			r.turnOver()
		}
		mu.Lock()
		for ip, n := range model {
			up[ip] = n.up
		}
		took := maps.Clone(gone)
		mu.Unlock()
		log = append(log, fmt.Sprintf("%d %s: a %v b %v as %v local %v red %v %v rid %d, links %v, %s of %s", step, what, conf.a, conf.b, conf.as, conf.local, conf.redAddr, conf.redNbr, conf.rid, links, smShared, owner))
		fail := func(f string, a ...any) {
			t.Helper()
			t.Fatalf("%s\n%s", fmt.Sprintf(f, a...), strings.Join(log[max(0, len(log)-12):], "\n"))
		}
		for _, ip := range peers {
			if out[ip] != took[ip] {
				fail("neighbor %s was taken out of its speaker: %v, want %v (%+v)", ip, took[ip], out[ip], *model[ip])
			}
		}
		for _, shown := range r.e.BGPNeighbors() {
			n := model[shown.Address]
			if n == nil {
				if shown.Address == "10.0.1.77" && (shown.Held != "") != (owner != "red" || links["b"] != smUp && shown.Held != "") {
					fail("red's neighbor on %s: held %q", smShared, shown.Held)
				}
				continue
			}
			next := ""
			if shown.NextSource.IsValid() {
				next = shown.NextSource.String()
			}
			if shown.Source.String() != n.src || (shown.Held != "") != n.held {
				fail("neighbor %s: source %v held %q, want %+v", shown.Address, shown.Source, shown.Held, *n)
			}
			if !n.up && next != n.next {
				fail("neighbor %s: %q is next, want %+v", shown.Address, next, *n)
			}
		}
		r.e.mu.Lock()
		for ip, n := range model {
			m := r.e.bgpMgrs[smTable(ip)]
			if (m != nil) != runs[smTable(ip)] {
				r.e.mu.Unlock()
				fail("table %s has a speaker: %v, want %v", smTable(ip), m != nil, runs[smTable(ip)])
			}
			if conf.as[ip] == 0 || m == nil {
				continue
			}
			if has, in := m.AddedSource(netip.MustParseAddr(ip)); in != n.in || in && has.String() != n.src {
				r.e.mu.Unlock()
				fail("the speaker has neighbor %s: %v, with %v; want %+v", ip, in, has, *n)
			}
			// A commit leaves the listeners as they are planned. What follows
			// it closes none: a source that is given up is listened on until the
			// next commit.
			want := m.Listens()
			if commits {
				want = r.e.bgpListensLocked(smTable(ip), bgpPlan(r.e.active.Load().Effective)[smTable(ip)])
			}
			if !m.ListensInSync(want) {
				r.e.mu.Unlock()
				fail("the speaker of table %s listens on %v, want %v", smTable(ip), m.Listens(), want)
			}
			for _, a := range []string{n.src, n.next} {
				if a != "" && (!n.held || a == n.next) && !n.up && !slices.ContainsFunc(m.Listens(), func(l netip.Prefix) bool { return l.Addr().String() == a }) {
					r.e.mu.Unlock()
					fail("the speaker of neighbor %s listens on %v, without %s", ip, m.Listens(), a)
				}
			}
		}
		r.e.mu.Unlock()
	}
}
