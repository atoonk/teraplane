package runner

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// sessWait polls until ok or two seconds have passed.
func sessWait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("%s: still not so after two seconds", what)
}

// TestSessionTablesAgeWithoutPackets: a connection through a DNAT VIP and a
// policy session exist, and then no packet arrives at all. The runner's timer
// alone removes them once they are past their idle limits: nothing in the
// packet path walks the tables, so nothing there needs to run for them to
// age. The backend's packet after that finds no session and leaves
// untranslated.
func TestSessionTablesAgeWithoutPackets(t *testing.T) {
	r, seen, stop := svcRunner(t, 1)
	defer stop()
	w := r.Workers[0]
	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	wantForward(t, svcSend(t, w, seen[0], svcUDP(svcClient, svcVIP, svcCliPort, svcPort)))
	reply := svcUDP(svcBackend, svcClient, svcTarget, svcCliPort)
	wantReply(t, svcSend(t, w, seen[0], reply), "while the session is fresh")

	pol := r.policyConntrack()
	if got := pol.Open(17, 1, 2, 3, 4, 0, 0, dataplane.SessionNowNS(), 64, 0); got != dataplane.PolOpenCreated {
		t.Fatalf("policy session: Open = %d", got)
	}
	dnat, _ := r.sessionTables()
	if dnat == nil || dnat.Active() != 1 || pol.Active() != 1 {
		t.Fatalf("before the timer: DNAT store %v, policy sessions %d, want one session in each", dnat, pol.Active())
	}

	// The timer running with the real clock leaves fresh sessions alone.
	r.startSessionExpiry()
	defer r.stopSessionExpiry()
	time.Sleep(3 * sessExpireInterval)
	if dnat.Active() != 1 || pol.Active() != 1 {
		t.Fatalf("the timer removed fresh sessions: DNAT %d, policy %d", dnat.Active(), pol.Active())
	}

	// Three hours later, by the timer's clock, and still not one packet.
	r.stopSessionExpiry()
	r.sessNow = func() int64 { return dataplane.SessionNowNS() + int64(3*time.Hour) }
	r.startSessionExpiry()
	sessWait(t, "both tables empty", func() bool { return dnat.Active() == 0 && pol.Active() == 0 })
	if d, p := dnat.Stats(), pol.Stats(); d.Expired != 1 || p.Expired != 1 || d.Evicted != 0 || p.Evicted != 0 {
		t.Fatalf("stats: DNAT %+v, policy %+v, want one session expired in each", d, p)
	}
	got := svcSend(t, w, seen[0], reply)
	if got.src != netip.MustParseAddr(svcBackend) || got.sport != svcTarget {
		t.Fatalf("after expiry the backend's packet left from %v:%d, want its own address %s:%d", got.src, got.sport, svcBackend, svcTarget)
	}
}

// TestSessionExpiryStopsAndJoins: the timer can be started, restarted and
// stopped from several goroutines while it ticks; a stop returns only after
// the tick in progress, and stopping twice or with nothing running is fine.
func TestSessionExpiryStopsAndJoins(t *testing.T) {
	r := &Runner{}
	// Sessions made now, and a timer whose clock is three hours on.
	r.sessNow = func() int64 { return dataplane.SessionNowNS() + int64(3*time.Hour) }
	pol := r.policyConntrack()
	for i := 0; i < 5000; i++ {
		pol.Open(17, uint32(i), 9, 3, 4, 0, 0, dataplane.SessionNowNS(), 64, 0)
	}
	r.stopSessionExpiry() // nothing running
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				r.startSessionExpiry()
				time.Sleep(time.Millisecond)
				r.stopSessionExpiry()
			}
		}()
	}
	wg.Wait()
	r.startSessionExpiry()
	sessWait(t, "the expired sessions gone", func() bool { return pol.Active() == 0 })
	r.stopSessionExpiry()
	r.stopSessionExpiry()
	r.mu.Lock()
	running := r.sessExpiry
	r.mu.Unlock()
	if running != nil {
		t.Fatal("a timer is still registered after the last stop")
	}
}

// fakeSessTable records what the timer asks of a table.
type fakeSessTable struct {
	active   int
	calls    []int
	deadline time.Time
}

func (f *fakeSessTable) Active() int { return f.active }
func (f *fakeSessTable) Expire(now int64, records int, deadline time.Time) (int, int) {
	f.calls = append(f.calls, records)
	f.deadline = deadline
	return records, 0
}

// TestExpireSessionsBudget: per tick a table is asked, in one call, for a
// hundredth of its sessions, so that a pass takes about a hundred ticks; at
// least sessExpireMin and at most sessExpireMax; and never for more than it
// holds, so that a table of one session is asked for one and an empty table
// is not asked at all. The tick's deadline goes with the call.
func TestExpireSessionsBudget(t *testing.T) {
	deadline := time.Now().Add(time.Hour)
	for _, tc := range []struct{ active, want int }{
		{0, 0},
		{1, 1},
		{2, 2},
		{10, 10},
		{100, 100},
		{1000, 1000},
		{sessExpireMin, sessExpireMin},
		{100_000, sessExpireMin},
		{1 << 20, 1<<20/sessExpirePassTicks + 1},
		{8 << 20, 8<<20/sessExpirePassTicks + 1},
		{64 << 20, sessExpireMax},
	} {
		f := &fakeSessTable{active: tc.active}
		visited, _ := expireSessions(f, 1, deadline)
		if visited != tc.want {
			t.Errorf("%d sessions: one tick looked at %d, want %d", tc.active, visited, tc.want)
		}
		switch {
		case tc.want == 0 && len(f.calls) != 0:
			t.Errorf("an empty table was asked to expire %v sessions", f.calls)
		case tc.want != 0 && (len(f.calls) != 1 || f.calls[0] != tc.want || f.deadline != deadline):
			t.Errorf("%d sessions: calls %v with deadline %v, want one call for %d with the tick's deadline", tc.active, f.calls, f.deadline, tc.want)
		}
	}
}

func sessLimitsCfg(t *testing.T, system string) *config.Config {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`+system)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// svcTry runs one packet through a worker and reports whether it left.
func svcTry(w *Worker, seen *[]svcSeen, pkt []byte) bool {
	sent := 0
	ask(w, func(dp *dataplane.Dataplane) {
		*seen = (*seen)[:0]
		id, ok := dp.Pool.Alloc()
		if !ok {
			return
		}
		copy(dp.Pool.Data(id)[dataplane.Headroom:], pkt)
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pkt)), 0)
		f := dp.GetFrame()
		f.Buffers[0] = id
		f.N = 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
		sent = len(*seen)
	})
	return sent == 1
}

func sessTableOf(t *testing.T, r *Runner, name string) SessionTable {
	t.Helper()
	for _, st := range r.SessionTables() {
		if st.Name == name {
			return st
		}
	}
	t.Fatalf("no table %s in %+v", name, r.SessionTables())
	return SessionTable{}
}

// TestSessionLimitsBelongToTheRunner: the limits are there before the tables
// are, a table is made with its limit, and a change of the limits reaches a
// table that exists without anything else being pushed: here the load
// balancer program is the same before and after, which a re-push would skip.
// Lowering a limit below what the table holds ends no session and admits no
// new one; raising it admits at once.
func TestSessionLimitsBelongToTheRunner(t *testing.T) {
	r, seen, stop := svcRunner(t, 1)
	defer stop()
	w := r.Workers[0]

	// No table yet: both are listed, absent, with the default limits.
	for _, name := range []string{SessionTableLBDNAT, SessionTableEndpointPolicy} {
		if st := sessTableOf(t, r, name); st.Present || st.Active != 0 || st.Limit != config.SessionLimitDefault {
			t.Fatalf("%s before any table: %+v, want absent with the default limit", name, st)
		}
	}
	r.SetSessionLimits(sessLimitsCfg(t, "system { session-limits { lb-dnat 2; endpoint-policy 3; } }"))
	if d, p := sessTableOf(t, r, SessionTableLBDNAT), sessTableOf(t, r, SessionTableEndpointPolicy); d.Present || p.Present || d.Limit != 2 || p.Limit != 3 {
		t.Fatalf("limits set with no table: %+v and %+v, want absent with limits 2 and 3", d, p)
	}

	// The tables are made with those limits.
	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	pol := r.policyConntrack()
	if d, p := sessTableOf(t, r, SessionTableLBDNAT), sessTableOf(t, r, SessionTableEndpointPolicy); !d.Present || !p.Present || d.Limit != 2 || p.Limit != 3 {
		t.Fatalf("new tables: %+v and %+v, want present with limits 2 and 3", d, p)
	}
	if got := pol.Stats().Limit; got != 3 {
		t.Fatalf("the policy conntrack was made with limit %d, want 3", got)
	}
	client := func(port uint16) []byte { return svcUDP(svcClient, svcVIP, port, svcPort) }
	for port := uint16(50000); port < 50002; port++ {
		if !svcTry(w, seen[0], client(port)) {
			t.Fatalf("connection from port %d was dropped with room in the table", port)
		}
	}
	if svcTry(w, seen[0], client(50002)) {
		t.Fatal("a third connection was admitted to a table of two young sessions")
	}
	if d := sessTableOf(t, r, SessionTableLBDNAT); d.Active != 2 || d.Unanswered != 2 || d.Refused != 1 || d.Created != 2 || d.HighWater != 2 {
		t.Fatalf("lb-dnat at its limit: %+v", d)
	}

	// Raised, with the load balancer program untouched: admitted at once.
	r.SetSessionLimits(sessLimitsCfg(t, "system { session-limits { lb-dnat 3; endpoint-policy 3; } }"))
	if !svcTry(w, seen[0], client(50002)) {
		t.Fatal("after raising the limit the third connection is still dropped")
	}
	// Lowered below what it holds: every session stays, none is admitted.
	r.SetSessionLimits(sessLimitsCfg(t, "system { session-limits { lb-dnat 1; } }"))
	if svcTry(w, seen[0], client(50003)) {
		t.Fatal("a table over its lowered limit admitted a connection")
	}
	for port := uint16(50000); port < 50003; port++ {
		if !svcTry(w, seen[0], client(port)) {
			t.Fatalf("the connection from port %d was ended by lowering the limit", port)
		}
	}
	d := sessTableOf(t, r, SessionTableLBDNAT)
	if d.Active != 3 || d.Limit != 1 || d.Evicted != 0 || d.Expired != 0 || d.Refused != 2 {
		t.Fatalf("lb-dnat over its lowered limit: %+v, want 3 sessions kept, limit 1, 2 refused", d)
	}
	// The endpoint-policy limit went back to the default with the block's line.
	if p := sessTableOf(t, r, SessionTableEndpointPolicy); p.Limit != config.SessionLimitDefault || pol.Stats().Limit != config.SessionLimitDefault {
		t.Fatalf("endpoint-policy after its limit was deleted: %+v", p)
	}
	if r.policyConntrack() != pol {
		t.Fatal("the policy conntrack was replaced")
	}
}

// TestDNATStoreReplacementKeepsItsCounters: the DNAT store goes with the
// last DNAT VIP and a new one comes with the next. What the runner reports
// for the table goes on counting through that: the sessions are gone, the
// history is not, and the new store has the configured limit.
func TestDNATStoreReplacementKeepsItsCounters(t *testing.T) {
	r, seen, stop := svcRunner(t, 1)
	defer stop()
	w := r.Workers[0]
	r.SetSessionLimits(sessLimitsCfg(t, "system { session-limits { lb-dnat 2; } }"))
	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	first, _ := r.sessionTables()
	for port := uint16(50000); port < 50003; port++ {
		svcTry(w, seen[0], svcUDP(svcClient, svcVIP, port, svcPort))
	}
	before := sessTableOf(t, r, SessionTableLBDNAT)
	if before.Created != 2 || before.Refused != 1 || before.HighWater != 2 || before.Active != 2 {
		t.Fatalf("before the store goes: %+v", before)
	}

	r.SetLBServices(nil)
	gone := sessTableOf(t, r, SessionTableLBDNAT)
	if gone.Present || gone.Active != 0 || gone.Unanswered != 0 {
		t.Fatalf("with no DNAT VIP: %+v, want absent and empty", gone)
	}
	if gone.Created != 2 || gone.Refused != 1 || gone.HighWater != 2 || gone.Limit != 2 {
		t.Fatalf("with no DNAT VIP the counters are %+v, want those of before: %+v", gone, before)
	}

	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	second, _ := r.sessionTables()
	if second == nil || second == first {
		t.Fatal("the DNAT store was not made anew")
	}
	if got := second.Stats().Limit; got != 2 {
		t.Fatalf("the new store has limit %d, want the configured 2", got)
	}
	if !svcTry(w, seen[0], svcUDP(svcClient, svcVIP, 50000, svcPort)) {
		t.Fatal("the new store refused a connection")
	}
	after := sessTableOf(t, r, SessionTableLBDNAT)
	if !after.Present || after.Active != 1 || after.Created != 3 || after.Refused != 1 || after.HighWater != 2 {
		t.Fatalf("with the new store: %+v, want 1 active, 3 created, 1 refused, high water 2", after)
	}
}

// TestProgramWithADNATVIPAlwaysHasTheSharedStore: a backend refresh has
// resolved a Service into its program when the Service is removed from the
// desired state; the removal waits for the refresh to finish its push. The
// program that goes out still has the Service, and must go out with the one
// shared store: both workers translate for each other, the configured limit
// holds, and the expiry timer sees the sessions. Asked of the desired state
// at that moment, the answer was "no DNAT VIP, no store", and each worker
// made a private store for the program instead.
func TestProgramWithADNATVIPAlwaysHasTheSharedStore(t *testing.T) {
	r, seen, stop := svcRunner(t, 2)
	defer stop()
	r.SetSessionLimits(sessLimitsCfg(t, "system { session-limits { lb-dnat 1; } }"))
	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	shared, _ := r.sessionTables()

	// The refresh: the Service's backend set changes, and while the new
	// program is being resolved the Service is taken out of the desired
	// state by its own removal, which then waits for this push.
	refreshed := apiserverSvc()
	refreshed.Backends[0].Weight = 5
	raced := false
	r.lbAfterSnapshot = func() {
		if !raced {
			raced = true
			r.mapMu.Lock()
			r.lbSvcs = nil
			r.mapMu.Unlock()
		}
	}
	r.SetLBServices([]ServiceVIP{refreshed})
	r.lbAfterSnapshot = nil
	if !raced {
		t.Fatal("the removal did not happen during the refresh")
	}
	r.lbPushMu.Lock()
	pushed := r.lbPushed
	r.lbPushMu.Unlock()
	if pushed == nil || !pushed.HasDNAT() {
		t.Fatalf("the refresh pushed %+v, want the program with the Service", pushed)
	}
	if pushed.DNATStore == nil || pushed.DNATStore != shared {
		t.Fatalf("the program with a DNAT VIP went out with store %p, want the shared store %p", pushed.DNATStore, shared)
	}
	if dnat, _ := r.sessionTables(); dnat != shared {
		t.Fatalf("the runner's store is %p while the workers run a DNAT program on %p", dnat, shared)
	}

	// One store for both workers: the reply on the other worker is
	// translated, and the limit of one holds across them.
	found := false
	for port := uint16(svcCliPort); port < svcCliPort+64 && !found; port++ {
		if !svcTry(r.Workers[0], seen[0], svcUDP(svcClient, svcVIP, port, svcPort)) {
			t.Fatalf("the first connection (port %d) was dropped", port)
		}
		backend := (*seen[0])[0].dst.String()
		got := svcSend(t, r.Workers[1], seen[1], svcUDP(backend, svcClient, svcTarget, port))
		wantReply(t, got, "on the other worker")
		found = true
		for w := range r.Workers {
			if svcTry(r.Workers[w], seen[w], svcUDP(svcClient, svcVIP, port+1000, svcPort)) {
				t.Fatalf("worker %d admitted a second connection past the limit of 1", w)
			}
		}
	}
	if d := sessTableOf(t, r, SessionTableLBDNAT); d.Active != 1 || d.Limit != 1 || d.Refused != 2 {
		t.Fatalf("lb-dnat: %+v, want 1 active, limit 1, 2 refused", d)
	}

	// The removal's own push: no DNAT VIP is left, and the store goes.
	r.pushLB(nil)
	if dnat, _ := r.sessionTables(); dnat != nil {
		t.Fatal("the store outlived the last DNAT VIP")
	}
	if d := sessTableOf(t, r, SessionTableLBDNAT); d.Present || d.Created != 1 || d.Refused != 2 {
		t.Fatalf("lb-dnat after the removal: %+v, want absent, 1 created, 2 refused", d)
	}
}

// TestDNATStoreIsRetiredAfterTheWorkersLetGo: the last DNAT VIP is removed.
// Until the new program has reached a worker, that worker still forwards on
// the old one: a connection it admits in that time, and one it refuses, are
// part of what the table did, and are in the counters the runner keeps.
func TestDNATStoreIsRetiredAfterTheWorkersLetGo(t *testing.T) {
	r, seen, stop := svcRunner(t, 1)
	defer stop()
	w := r.Workers[0]
	r.SetSessionLimits(sessLimitsCfg(t, "system { session-limits { lb-dnat 2; } }"))
	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	old, _ := r.sessionTables()
	if !svcTry(w, seen[0], svcUDP(svcClient, svcVIP, 50000, svcPort)) {
		t.Fatal("the first connection was dropped")
	}
	r.lbBeforeFanout = func() {
		// The program without the VIP is resolved and not yet on the worker.
		if !svcTry(w, seen[0], svcUDP(svcClient, svcVIP, 50001, svcPort)) {
			t.Error("a connection during the fan-out was dropped by the old program")
		}
		if svcTry(w, seen[0], svcUDP(svcClient, svcVIP, 50002, svcPort)) {
			t.Error("a third connection was admitted past the limit of 2")
		}
		if dnat, _ := r.sessionTables(); dnat != old {
			t.Error("the store was taken away before the workers had the new program")
		}
	}
	r.SetLBServices(nil)
	r.lbBeforeFanout = nil
	d := sessTableOf(t, r, SessionTableLBDNAT)
	if d.Present || d.Active != 0 {
		t.Fatalf("after the removal: %+v, want absent and empty", d)
	}
	if d.Created != 2 || d.Refused != 1 || d.HighWater != 2 {
		t.Fatalf("after the removal the counters are %+v, want 2 created, 1 refused, high water 2: what the workers did to the end", d)
	}
	if st := old.Stats(); d.Created != st.Created || d.Refused != st.Full {
		t.Fatalf("the runner kept %+v, the retired store ended at %+v", d, st)
	}
	// The two sessions that went with the store are counted, so that what
	// was created is accounted for: here and with the store that follows.
	if d.Retired != 2 || d.Created != uint64(d.Active)+d.Expired+d.Evicted+d.Replaced+d.Retired {
		t.Fatalf("after the removal: %+v, want the two sessions of the retired store counted as retired", d)
	}
	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	if !svcTry(w, seen[0], svcUDP(svcClient, svcVIP, 50003, svcPort)) {
		t.Fatal("a connection through the VIP that came back was dropped")
	}
	d = sessTableOf(t, r, SessionTableLBDNAT)
	if d.Active != 1 || d.Created != 3 || d.Retired != 2 || d.Created != uint64(d.Active)+d.Expired+d.Evicted+d.Replaced+d.Retired {
		t.Fatalf("with a new store: %+v, want created = active + expired + evicted + replaced + retired", d)
	}
}

// TestDNATStoreRetirementWaitsForAnExpiryTick: an expiry tick is walking the
// store when its last VIP is removed. The retirement waits for the tick, and
// what the tick removed is in the counters the runner keeps.
func TestDNATStoreRetirementWaitsForAnExpiryTick(t *testing.T) {
	for round := 0; round < 200; round++ {
		r, seen, stop := svcRunner(t, 1)
		w := r.Workers[0]
		r.SetLBServices([]ServiceVIP{apiserverSvc()})
		old, _ := r.sessionTables()
		for port := uint16(50000); port < 50040; port++ {
			svcTry(w, seen[0], svcUDP(svcClient, svcVIP, port, svcPort))
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); r.expireSessionTables(dataplane.SessionNowNS() + int64(3*time.Hour)) }()
		go func() { defer wg.Done(); r.SetLBServices(nil) }()
		wg.Wait()
		d, st := sessTableOf(t, r, SessionTableLBDNAT), old.Stats()
		if d.Expired != st.Expired || d.Created != 40 || (st.Expired != 0 && st.Expired != 40) {
			t.Fatalf("round %d: the runner kept %d expired of %d created, the retired store ended at %d expired",
				round, d.Expired, d.Created, st.Expired)
		}
		stop()
	}
}

// TestSessionLimitConstantsAgree: the configuration and the tables each have
// a default and a largest limit of their own (the packages do not import
// each other). The defaults are one number, and every limit the
// configuration accepts is one the tables can hold.
func TestSessionLimitConstantsAgree(t *testing.T) {
	dnat, pol := dataplane.NewLBDNATStore(), dataplane.NewPolConntrack(0, 0)
	if got := dnat.Stats().Limit; got != config.SessionLimitDefault {
		t.Errorf("a new DNAT store has a limit of %d, the configuration's default is %d", got, config.SessionLimitDefault)
	}
	if got := pol.Stats().Limit; got != config.SessionLimitDefault {
		t.Errorf("a new policy table has a limit of %d, the configuration's default is %d", got, config.SessionLimitDefault)
	}
	dnat.SetLimit(config.SessionLimitMax)
	pol.SetLimit(config.SessionLimitMax)
	if d, p := dnat.Stats().Limit, pol.Stats().Limit; d != config.SessionLimitMax || p != config.SessionLimitMax {
		t.Errorf("set to the configuration's largest limit %d, the tables hold %d and %d", config.SessionLimitMax, d, p)
	}
}

// TestSessionNodesAndTimerShareOneClock: packets through a worker's nodes in
// both directions and the expiry timer beside them, all on one session clock
// that the test moves, while the worker's wall clock is set back an hour and
// later forward two. A session the backend keeps answering stays; one idle
// past its limit by the session clock goes; neither step of the wall clock
// removes or keeps anything.
func TestSessionNodesAndTimerShareOneClock(t *testing.T) {
	r, seen, stop := svcRunner(t, 1)
	defer stop()
	w := r.Workers[0]
	var clock, wallOff atomic.Int64
	clock.Store(int64(time.Hour))
	ask(w, func(dp *dataplane.Dataplane) {
		dp.SessionClock = clock.Load
		dp.Clock = func() time.Time { return time.Now().Add(time.Duration(wallOff.Load())) }
	})
	r.sessNow = clock.Load
	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	query := svcUDP(svcClient, svcVIP, svcCliPort, svcPort)
	reply := svcUDP(svcBackend, svcClient, svcTarget, svcCliPort)
	wantForward(t, svcSend(t, w, seen[0], query))
	wantReply(t, svcSend(t, w, seen[0], reply), "while the session is fresh")
	dnat, _ := r.sessionTables()
	r.startSessionExpiry()
	defer r.stopSessionExpiry()
	ticks := func() { time.Sleep(3 * sessExpireInterval) }

	// The wall clock goes back an hour; the session clock goes on.
	wallOff.Store(-int64(time.Hour))
	clock.Add(int64(100 * time.Second))
	ticks()
	wantReply(t, svcSend(t, w, seen[0], reply), "100 s after the session's last packet")
	clock.Add(int64(100 * time.Second))
	ticks()
	if dnat.Active() != 1 {
		t.Fatalf("a session answered 100 s ago was removed: %+v", dnat.Stats())
	}
	wantReply(t, svcSend(t, w, seen[0], reply), "200 s after the first packet, 100 s after the last")

	// The wall clock goes forward two hours: nothing happens to the session.
	wallOff.Store(int64(time.Hour))
	clock.Add(int64(time.Second))
	ticks()
	if dnat.Active() != 1 {
		t.Fatalf("the session went when the wall clock leapt: %+v", dnat.Stats())
	}

	// 121 s of silence by the session clock, and it goes.
	clock.Add(int64(120 * time.Second))
	sessWait(t, "the idle session gone", func() bool { return dnat.Active() == 0 })
	if st := dnat.Stats(); st.Expired != 1 || st.Evicted != 0 {
		t.Fatalf("stats %+v, want one session expired", st)
	}
}

// TestSessionTableCarriesEveryCounter: what the runner reports for a table
// has every counter and gauge of the dataplane's statistics, each in its
// own field, and counters of two tables add up.
func TestSessionTableCarriesEveryCounter(t *testing.T) {
	st := dataplane.SessTableStats{
		Active: 1, Unanswered: 2, HalfOpen: 3, Finished: 4, AnsweredDatagrams: 5, HighWater: 7,
		Created: 8, Expired: 9, Evicted: 10, EvictedFinished: 11, EvictedUnanswered: 12, EvictedHalfOpen: 13,
		EvictedDatagrams: 14, Replaced: 15, Full: 16,
	}
	var got SessionTable
	got.count(st, 17)
	got.count(st, 17)
	got.gauges(st)
	want := SessionTable{
		Present: true, Active: 1, Unanswered: 2, HalfOpen: 3, Finished: 4, AnsweredDatagrams: 5, HighWater: 7,
		Created: 16, Expired: 18, Evicted: 20, EvictedFinished: 22, EvictedUnanswered: 24, EvictedHalfOpen: 26,
		EvictedDatagrams: 28, Replaced: 30, Refused: 32, Conflicts: 34,
	}
	if got != want {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
}
