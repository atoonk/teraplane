package dataplane

import (
	"math/rand"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The M6 hardening soak (docs/DESIGN-DPI.md §11 M6).
//
// The CGNAT campaign's lesson, applied: lifecycle bugs are found by traffic
// SHAPE and by lifecycle TRANSITIONS, not by table size. A UDP-only run at any
// scale was green on a binary whose timer wheel was leaking every live record.
// So this runs every actor that can touch a flow's life at once — both address
// families, all three protocols, new and established and still-classifying
// traffic, application permits and denies and a policer, TCP closes that
// expedite, idle expiry, operator clears, policy commits, and export draining
// underneath — and requires the invariants to hold throughout and everything
// to drain to zero afterwards.
//
// It is built in the PRODUCTION shape rather than the convenient one: N
// workers, each with its own graph state and its own classifier (which is not
// thread-safe, by nDPI's rules — dpi.go), sharing one flow table. A soak that
// serialized traffic through a single worker would prove nothing about the
// shared table, which is the only part that is actually concurrent.
//
// Run it under -race; that is where it earns its keep. TERAPLANE_SOAK=30s (or any
// duration) lengthens it for a real soak.
func TestFlowSoakMixedShapes(t *testing.T) {
	dur := 2 * time.Second
	if s := envDuration("TERAPLANE_SOAK"); s > 0 {
		dur = s
	}
	if testing.Short() {
		dur = 300 * time.Millisecond
	}

	const workers = 4
	names := map[string]string{".good.test": "GoodApp", ".bad.test": "BadApp"}
	reg := NewAppRegistry(NewTestClassifier(names).Catalog())
	good, _ := reg.Lookup("GoodApp")
	bad, _ := reg.Lookup("BadApp")

	// A policy exercising every M4 match shape at once: an app permit with a
	// policer, an app deny, a port-list term gated on `new`, an established
	// catch-all, and a plain deny that never involves the flow table.
	mkACL := func(withAppDeny bool) ACLConfig {
		rules := []ACLRuleSpec{
			{Name: "hard", Proto: uint16(protoTCP), DPLo: 4444, DPHi: 4444, MatchDP: true, Disp: ACLDeny},
			{Name: "good", Proto: aclAnyProto, Apps: []AppID{good}, Disp: ACLPermit, Policers: []string{"cap"}},
			{Name: "web", Proto: uint16(protoTCP),
				DstPortList: []ACLPortRange{{Lo: 80, Hi: 80}, {Lo: 443, Hi: 443}},
				StateMask:   aclStateNew, Disp: ACLPermit},
			{Name: "keep", Proto: aclAnyProto, StateMask: aclStateEstablished, Disp: ACLPermit},
		}
		if withAppDeny {
			rules = append([]ACLRuleSpec{
				{Name: "bad", Proto: aclAnyProto, Apps: []AppID{bad}, Disp: ACLDeny}}, rules...)
		}
		return ACLConfig{
			Filters:  []ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: true}},
			Policers: []ACLPolicerSpec{{Name: "cap", Rate: 1 << 22, Burst: 1 << 16}},
			Attach:   map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
			MaxIf:    1, HasIn: true, TrackFlows: true,
		}
	}

	h := NewFlowTable(8192, time.Now().Unix())
	h.SetTimeouts(FlowTimeoutSpec{TCPEstablished: 30, TCPTransitory: 5, TCPClosed: 2, UDP: 10, ICMP: 5})
	exp := NewFlowExporter(4096)
	h.SetExporter(exp)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 1024, PacketBudget: 6, TimeoutSec: 3}}

	type worker struct {
		dp   *Dataplane
		dpi  *dpiWorker
		mbox chan func() // the worker mailbox: control-plane work the WORKER runs
	}
	ws := make([]*worker, workers)
	for i := range ws {
		dp := aclRig(t, mkACL(true))
		dp.InitFlowsFromHandle(h)
		// One classifier per worker: the ownership rule in dpi.go, not an
		// optimization. Sharing one here would make the soak green on a
		// binary that violates it.
		cls := NewTestClassifier(names)
		cls.Bind(reg)
		w := newDPIWorker(cls, sh, 256, i)
		dp.InitDPI(w)
		ws[i] = &worker{dp: dp, dpi: w, mbox: make(chan func(), 8)}
	}

	stop := make(chan struct{})
	var traffic, control sync.WaitGroup
	var sent, commits atomic.Uint64

	for i, w := range ws {
		traffic.Add(1)
		go func(id int, w *worker) {
			defer traffic.Done()
			r := rand.New(rand.NewSource(int64(id) + 1))
			base := uint32(0x0a000000) | uint32(id+1)<<8
			var v6src IP6
			copy(v6src[:], v6A[:])
			v6src[9] = byte(id + 1)
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				case fn := <-w.mbox: // control-plane work, run BY the worker
					fn()
					continue
				default:
				}
				sp := uint16(10000 + r.Intn(20000))
				switch r.Intn(8) {
				case 0: // classifies as a PERMITTED app, then carries data
					soakInject(w.dp, 0, mkTCPFlagsPkt(base|1, 0xcb007101, sp, 443, tcpFlagSYN))
					soakInject(w.dp, 0, mkPayloadPkt(base|1, 0xcb007101, sp, 443, clientHelloBytes("a.good.test")))
					soakInject(w.dp, 0, mkPayloadPkt(base|1, 0xcb007101, sp, 443, []byte("payload")))
				case 1: // classifies as a DENIED app — enforcement mid-flow
					soakInject(w.dp, 0, mkTCPFlagsPkt(base|2, 0xcb007101, sp, 443, tcpFlagSYN))
					soakInject(w.dp, 0, mkPayloadPkt(base|2, 0xcb007101, sp, 443, clientHelloBytes("b.bad.test")))
					soakInject(w.dp, 0, mkPayloadPkt(base|2, 0xcb007101, sp, 443, []byte("payload")))
				case 2: // opens and closes: the expedited-teardown path
					soakInject(w.dp, 0, mkTCPFlagsPkt(base|3, 0xcb007101, sp, 80, tcpFlagSYN))
					soakInject(w.dp, 0, mkTCPFlagsPkt(0xcb007101, base|3, 80, sp, tcpFlagACK))
					soakInject(w.dp, 0, mkTCPFlagsPkt(base|3, 0xcb007101, sp, 80, tcpFlagRST))
				case 3: // UDP that never classifies — reaches unknown-final
					soakInject(w.dp, 0, mkL4(base|4, 0xcb007101, protoUDP, sp, 9999))
				case 4: // ICMP echo pair, the third key shape
					soakInject(w.dp, 0, mkICMPEchoID(base|5, 0xcb007101, 8, sp))
					soakInject(w.dp, 0, mkICMPEchoID(0xcb007101, base|5, 0, sp))
				case 5: // v6, classifying
					v6src[15] = byte(r.Intn(250) + 1)
					eval6(w.dp, mkV6TCP(v6src, v6B, sp, 443, tcpFlagSYN, nil))
					eval6(w.dp, mkV6TCP(v6src, v6B, sp, 443, 0x18, clientHelloBytes("c.good.test")))
				case 6: // v6 UDP with a reply — reverse lookup on the v6 table
					v6src[15] = byte(r.Intn(250) + 1)
					eval6(w.dp, mkV6UDP(v6src, v6B, sp, 53, []byte("q")))
					eval6(w.dp, mkV6UDP(v6B, v6src, 53, sp, []byte("a")))
				case 7: // denied before any flow state exists
					soakInject(w.dp, 0, mkTCPFlagsPkt(base|6, 0xcb007101, sp, 4444, tcpFlagSYN))
				}
				sent.Add(1)
			}
		}(i, w)
	}

	// The control plane: sweeps, clears, policy commits, classifier sweeps and
	// export drains, all against live traffic rather than a quiet table.
	control.Add(1)
	go func() {
		defer control.Done()
		var buf []FlowRecordEvent
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			now := time.Now().Unix()
			h.SweepBudget(now)
			h.SweepControlPlane(now)
			buf = exp.Drain(buf)
			switch {
			case i%37 == 0:
				h.Clear(FlowFilter{Proto: protoUDP}, now) // a scoped clear
			case i%53 == 0:
				h.Clear(FlowFilter{Family: 6}, now) // one family only
			case i%29 == 0:
				// A policy commit, delivered the way the runner delivers one:
				// posted to each worker and applied BY that worker. Writing
				// dp.acl from here would be a race the product does not have.
				cfg := mkACL(i%58 != 0)
				commits.Add(1)
				for _, w := range ws {
					w := w
					select {
					case w.mbox <- func() { w.dp.SetACL(cfg) }:
					default: // a worker behind on its mailbox: skip, not block
					}
				}
			case i%11 == 0:
				for _, w := range ws {
					w := w
					select {
					case w.mbox <- func() { w.dp.DPISweepFull() }:
					default:
					}
				}
			}
			runtime.Gosched()
		}
	}()

	// The invariants, checked continuously while all of the above runs.
	control.Add(1)
	go func() {
		defer control.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if v := h.VerifyLive(); len(v) != 0 {
				t.Errorf("invariant broken under load: %s", v[0].String())
				return
			}
			runtime.Gosched()
		}
	}()

	time.Sleep(dur)
	close(stop)
	traffic.Wait()
	control.Wait()

	// Quiescent: now every invariant is provable, including the cross-shard
	// ones VerifyLive has to skip (flow_verify.go).
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("invariants after the soak: %d violations, first: %s", len(v), v[0].String())
	}
	st := h.Stats()
	var classified, denied, unknown, gaveUp, fed, atCap uint64
	for _, w := range ws {
		classified += w.dpi.Classified
		denied += w.dpi.AppDenyFlows
		unknown += w.dpi.UnknownFinal
		gaveUp += w.dpi.GaveUp
		fed += w.dpi.Fed
		atCap += w.dpi.AtCapacity
	}
	// The preconditions. A soak that ran but exercised nothing is the green
	// harness the user warned about, so each of these is a hard failure.
	if st.Created == 0 {
		t.Fatal("the soak created no flows")
	}
	if classified == 0 {
		t.Fatal("nothing was classified — the DPI path was never exercised")
	}
	if denied == 0 {
		t.Fatal("no application deny fired — enforcement was never exercised")
	}
	if h.Table6().created.Load() == 0 {
		t.Fatal("no IPv6 flows were ever created — the soak was single-family")
	}
	// Gate G6, counter-asserted rather than assumed: a flow is fed only while
	// it is classifying, at most PacketBudget times. Feeding a CLASSIFIED or
	// UNKNOWN-FINAL flow — the thing that would quietly put nDPI back on the
	// hot path — makes this arithmetic impossible.
	if maxFeeds := (classified + unknown) * uint64(sh.cfg.PacketBudget); fed > maxFeeds {
		t.Fatalf("G6: %d packets fed for %d finished flows at a %d-packet budget — "+
			"something is feeding flows that already have an answer",
			fed, classified+unknown, sh.cfg.PacketBudget)
	}
	es := exp.Stats()
	t.Logf("soak %v: %d bursts, %d flows created (%d v4 / %d v6 live), %d classified, "+
		"%d unknown-final, %d app-denied, %d commits, %d exported (%d dropped)",
		dur, sent.Load(), st.Created, st.V4Active, st.V6Active, classified, unknown,
		denied, commits.Load(), es.Emitted, es.Dropped)
	t.Logf("       classifier: %d fed packets, %d gave up, %d at capacity", fed, gaveUp, atCap)

	// Everything must drain. Walk the clock past every timeout class; nothing
	// may survive, in either table or in any classifier.
	// The sweeper is budgeted per call by design — a control-plane pass may
	// not stall the box — so the drain runs until it stops making progress,
	// not for a fixed number of calls. A fixed count would be measuring the
	// budget rather than whether anything leaks.
	base := h.Table().epoch
	stall, last := 0, h.Stats().Active
	for s := int64(0); s < 200000 && h.Stats().Active > 0; s++ {
		h.SweepControlPlane(base + 600 + s)
		if n := h.Stats().Active; n < last {
			last, stall = n, 0
		} else if stall++; stall > 20000 {
			t.Fatalf("the drain stalled with %d flows still live", n)
		}
	}
	for _, w := range ws {
		for i := 0; i < 64; i++ {
			w.dp.DPISweepFull()
		}
	}
	if n := h.Stats().Active; n != 0 {
		t.Fatalf("%d flows survived the drain", n)
	}
	for i, w := range ws {
		if n := w.dpi.inFlight(); n != 0 {
			t.Errorf("worker %d: %d classifier slots survived the drain", i, n)
		}
	}
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("invariants after the drain: %s", v[0].String())
	}
	// Per-protocol gauges back to zero — the check that catches a decrement
	// path taken twice, or not at all.
	if st := h.Stats(); st.TCP != 0 || st.UDP != 0 || st.ICMP != 0 {
		t.Fatalf("gauges did not drain: tcp=%d udp=%d icmp=%d", st.TCP, st.UDP, st.ICMP)
	}
	// Every flow that ever lived is accounted for: exported, or dropped from a
	// full buffer, or still buffered. A record that is none of those is a flow
	// nobody will ever have an answer about.
	es = exp.Stats()
	if got := es.Emitted + es.Dropped; got != uint64(h.Stats().Created) {
		t.Fatalf("export accounting: %d flows created but %d emitted + %d dropped",
			h.Stats().Created, es.Emitted, es.Dropped)
	}
}

func envDuration(key string) time.Duration {
	v, ok := os.LookupEnv(key)
	if !ok {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0
	}
	return d
}
