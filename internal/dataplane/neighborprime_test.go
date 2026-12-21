package dataplane

// Priming (neighborprime.go): the next hops of a port's routes are asked for
// while its link waits out the up hold. The rig is two workers of the ldRig
// shape, A (interface 0) out of routing and its routes withdrawn, each
// worker's learns published to the other as the runner does.

import (
	"fmt"
	"testing"
	"time"
)

type primeRig struct {
	t  *testing.T
	w  [2]*ldRig
	gw IP6 // a next hop on A of the IPv6 family; ldGw is the IPv4 one
}

func newPrimeRig(t *testing.T) *primeRig {
	t.Helper()
	p := &primeRig{t: t, gw: ldGw6}
	for i := range p.w {
		r := &ldRig{t: t, dp: NewForwarder(Config{Routes: -1, Outputs: 2}), now: time.Unix(1000, 0)}
		dp := r.dp
		dp.Clock = func() time.Time { return r.now }
		for id := range uint16(2) {
			dp.SetPortMAC(id, ldMAC)
		}
		dp.SetInterfaceAddr(0, soAddr)
		dp.AddConnectedV4(soNet, 24, 0)
		dp.SetInterfaceAddr(1, ldAddrB)
		dp.AddConnectedV4(ldNetB, 24, 1)
		dp.SetInterfaceAddr6(0, soAddr6)
		dp.AddConnected6(mask6(soAddr6, 64), 64, 0)
		dp.SetInterfaceAddr6(1, ldAddrB6)
		dp.AddConnected6(mask6(ldAddrB6, 64), 64, 1)
		dp.ReconcileConnected(r.plan(true)) // A is in its up hold: not usable
		p.w[i] = r
	}
	// The runner's fan-out: a learn on one worker reaches the other.
	p.w[0].dp.NeighborPublish = func(ev NeighborEvent) { p.w[1].dp.ApplyNeighborEvent(ev) }
	p.w[1].dp.NeighborPublish = func(ev NeighborEvent) { p.w[0].dp.ApplyNeighborEvent(ev) }
	return p
}

// prime is the runner's create call: every worker makes the entries, worker
// 0 asks. It returns what worker 0 transmitted, and what worker 1 did.
func (p *primeRig) prime(v4 []uint32, v6 []IP6) (pending int, tx0, tx1 [][]byte) {
	p.t.Helper()
	tx1 = capture(p.w[1].dp, func() { p.w[1].dp.PrimeNeighbors(0, v4, v6, true, false) })
	tx0 = capture(p.w[0].dp, func() { pending = p.w[0].dp.PrimeNeighbors(0, v4, v6, true, true) })
	return pending, tx0, tx1
}

// again is the runner's retry: worker 0 asks for what is still unanswered.
func (p *primeRig) again(v4 []uint32, v6 []IP6) (pending int, tx [][]byte) {
	tx = capture(p.w[0].dp, func() { pending = p.w[0].dp.PrimeNeighbors(0, v4, v6, false, true) })
	return pending, tx
}

func (p *primeRig) advance(d time.Duration) {
	for _, r := range p.w {
		r.now = r.now.Add(d)
	}
}

// capture runs fn and returns the frames dp transmitted meanwhile.
func capture(dp *Dataplane, fn func()) (tx [][]byte) {
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { tx = append(tx, append([]byte(nil), b...)) }
	fn()
	dp.RunPending()
	dp.TxHook = nil
	return tx
}

func asks(tx [][]byte) (n int) {
	for _, b := range tx {
		if ldKind(b) == ldAsk {
			n++
		}
	}
	return n
}

// The questions go out once, from worker 0; the answers land on worker 1;
// both workers resolve; the route that comes back afterwards forwards its
// first packet. IPv6 included, where an advertisement creates nothing on a
// worker with no entry: priming put one on every worker.
func TestPrimeAnswerOnAnotherWorker(t *testing.T) {
	p := newPrimeRig(t)
	pending, tx0, tx1 := p.prime([]uint32{ldGw}, []IP6{p.gw})
	if pending != 2 || asks(tx0) != 2 || len(tx0) != 2 || len(tx1) != 0 {
		t.Fatalf("prime: pending %d, worker 0 sent %d frames (%d questions), worker 1 sent %d; want 2, 2 questions from worker 0 alone",
			pending, len(tx0), asks(tx0), len(tx1))
	}
	for i, r := range p.w {
		if nb, ok := r.dp.LookupNeighbor(0, ldGw); !ok || nb.State != NeighborIncomplete {
			t.Fatalf("worker %d: IPv4 entry %v %+v, want an incomplete one", i, ok, nb)
		}
		if nb, ok := r.dp.LookupNeighbor6(0, p.gw); !ok || nb.State != NeighborIncomplete {
			t.Fatalf("worker %d: IPv6 entry %v %+v, want an incomplete one", i, ok, nb)
		}
		if r.dp.learnedPerIf[0] != 0 || r.dp.PrimedOn(0) != 2 {
			t.Fatalf("worker %d: learn budget %d, primed %d; want 0 and 2", i, r.dp.learnedPerIf[0], r.dp.PrimedOn(0))
		}
	}

	// The answers come in on worker 1.
	w1 := p.w[1]
	w1.send(0, mkArp(0, arpOpReply, ldNewMAC, ldGw, soAddr, ldMAC))
	w1.send(0, mkNA(0, p.gw, ldNewMAC, soAddr6))
	for i, r := range p.w {
		if nb, _ := r.dp.LookupNeighbor(0, ldGw); nb.State != NeighborReachable || nb.MAC != ldNewMAC {
			t.Errorf("worker %d: IPv4 next hop %+v, want reachable at %x", i, nb, ldNewMAC)
		}
		if nb, _ := r.dp.LookupNeighbor6(0, p.gw); nb.State != NeighborReachable || nb.MAC != ldNewMAC {
			t.Errorf("worker %d: IPv6 next hop %+v, want reachable at %x", i, nb, ldNewMAC)
		}
		if r.dp.PrimedOn(0) != 0 || r.dp.Prime.Answered != 2 || r.dp.learnedPerIf[0] != 2 {
			t.Errorf("worker %d: primed %d, answered %d, learned %d; want 0, 2, 2 (an answer is a learn)",
				i, r.dp.PrimedOn(0), r.dp.Prime.Answered, r.dp.learnedPerIf[0])
		}
	}
	if w1.dp.Nd.AdvHandedOn != 0 || w1.dp.Nd.AdvLearned != 1 {
		t.Errorf("worker 1: advertisement handed on %d, learned %d; want taken where it landed (0, 1)",
			w1.dp.Nd.AdvHandedOn, w1.dp.Nd.AdvLearned)
	}

	// Retries stop: nothing is pending, nothing is sent.
	if n, tx := p.again([]uint32{ldGw}, []IP6{p.gw}); n != 0 || len(tx) != 0 {
		t.Errorf("retry after the answers: pending %d, sent %d frames; want 0 and 0", n, len(tx))
	}

	// The routes come back: their first packets forward, nothing asks.
	for i, r := range p.w {
		r.dp.ReconcileConnected(r.plan(false))
		r.dp.AddRouteV4(0x01000000, 16, ldGw, 0)
		r.dp.AddRoute6(mask6(ldFar6[0], 16), 16, p.gw, 0)
		r.one(r.send(1, mkVlanPacket(0, 0x01000007)), ldData, fmt.Sprintf("worker %d: first IPv4 packet", i))
		r.one(r.send(1, mkV6(0, ldSrc6, ldFar6[0], 17, make([]byte, 8), 64)), ldData, fmt.Sprintf("worker %d: first IPv6 packet", i))
	}
}

// Without priming an advertisement that reaches a worker with no entry
// creates nothing there: the rule priming works with, not around.
func TestPrimeAdvertWithoutEntryCreatesNothing(t *testing.T) {
	p := newPrimeRig(t)
	w1 := p.w[1]
	w1.send(0, mkNA(0, p.gw, ldNewMAC, soAddr6))
	for i, r := range p.w {
		if nb, ok := r.dp.LookupNeighbor6(0, p.gw); ok {
			t.Errorf("worker %d: an unprimed advertisement made an entry %+v", i, nb)
		}
	}
	if w1.dp.Nd.AdvNoEntry != 1 {
		t.Errorf("worker 1: AdvNoEntry %d, want 1", w1.dp.Nd.AdvNoEntry)
	}
}

// What is still unanswered is asked for again, but one entry not twice
// within primeProbeGap, however often it is primed; a resolved one never.
func TestPrimeRetriesRateLimitedAndStop(t *testing.T) {
	p := newPrimeRig(t)
	v4 := []uint32{ldGw, ldSilent}
	if _, tx, _ := p.prime(v4, nil); asks(tx) != 2 {
		t.Fatalf("prime: %d questions, want 2", asks(tx))
	}
	if n, tx := p.again(v4, nil); n != 2 || len(tx) != 0 {
		t.Fatalf("retry at once: pending %d, sent %d; want 2 pending and nothing sent (rate limit)", n, len(tx))
	}
	if _, tx, _ := p.prime(v4, nil); len(tx) != 0 {
		t.Fatalf("a second prime at once sent %d frames, want none (rate limit)", len(tx))
	}
	p.advance(100 * time.Millisecond)
	p.w[0].send(0, mkArp(0, arpOpReply, ldNewMAC, ldGw, soAddr, ldMAC))
	n, tx := p.again(v4, nil)
	if n != 1 || asks(tx) != 1 {
		t.Fatalf("retry after one answer: pending %d, %d questions; want 1 and 1", n, asks(tx))
	}
	if string(tx[0][EthHeaderLen+24:EthHeaderLen+28]) != string([]byte{0x0a, 0x02, 0, 0x03}) {
		t.Errorf("the retry asked for %x, want the silent next hop", tx[0][EthHeaderLen+24:EthHeaderLen+28])
	}
	if p.w[0].dp.Prime.Probes != 3 {
		t.Errorf("probes %d, want 3", p.w[0].dp.Prime.Probes)
	}
}

// The entries priming makes are bounded per interface apart from the learn
// budget, go after primeTTL when nothing answers and no route claims them,
// and stay as a route's when one does. A configured or kernel neighbor, and
// one learned already, are neither asked for nor touched.
func TestPrimeBoundedAndExpiring(t *testing.T) {
	p := newPrimeRig(t)
	dp := p.w[0].dp
	dp.AddNeighborStatic(0, ldPinned, ldPinMAC)
	dp.AddNeighbor6Static(0, ldPinned6, ldPinMAC)
	var v4 []uint32
	for i := range MaxPrimedPerIf + 10 {
		v4 = append(v4, soNet|uint32(0x100+i)) // past A's /24: priming does not check, the engine does
	}
	v4 = append(v4, ldPinned)
	tx := capture(dp, func() { dp.PrimeNeighbors(0, v4, []IP6{ldPinned6}, true, true) })
	if dp.PrimedOn(0) != MaxPrimedPerIf || dp.Prime.Created != MaxPrimedPerIf || dp.Prime.Refused != 10 {
		t.Fatalf("primed %d, created %d, refused %d; want %d, %d, 10", dp.PrimedOn(0), dp.Prime.Created, dp.Prime.Refused,
			MaxPrimedPerIf, MaxPrimedPerIf)
	}
	if asks(tx) != MaxPrimedPerIf || dp.learnedPerIf[0] != 0 {
		t.Fatalf("%d questions (want %d: none for the refused or the pinned), learn budget %d (want 0)",
			asks(tx), MaxPrimedPerIf, dp.learnedPerIf[0])
	}
	if nb, _ := dp.LookupNeighbor(0, ldPinned); nb.State != NeighborStatic || nb.MAC != ldPinMAC {
		t.Errorf("the configured IPv4 neighbor %+v, want untouched", nb)
	}
	if nb, _ := dp.LookupNeighbor6(0, ldPinned6); nb.State != NeighborStatic || nb.MAC != ldPinMAC {
		t.Errorf("the configured IPv6 neighbor %+v, want untouched", nb)
	}
	// Another interface has a bound of its own.
	if dp.PrimeNeighbors(1, []uint32{ldHostB}, nil, true, false) != 1 || dp.PrimedOn(1) != 1 {
		t.Fatalf("interface B: primed %d, want 1", dp.PrimedOn(1))
	}

	// One answers, one is claimed by a route; then the time runs out.
	answered, claimed := v4[0], v4[1]
	p.w[0].send(0, mkArp(0, arpOpReply, ldNewMAC, answered, soAddr, ldMAC))
	dp.AddRouteV4(0x05000000, 16, claimed, 0)
	p.advance(primeTTL - time.Millisecond)
	dp.NeighborTick(p.w[0].now)
	if dp.PrimedOn(0) != MaxPrimedPerIf-1 {
		t.Fatalf("before primeTTL: primed %d, want %d (only the answered one left the count)", dp.PrimedOn(0), MaxPrimedPerIf-1)
	}
	p.advance(2 * time.Millisecond)
	dp.NeighborTick(p.w[0].now)
	if dp.PrimedOn(0) != 0 || dp.Prime.Expired != MaxPrimedPerIf-2+1 {
		t.Errorf("after primeTTL: primed %d, expired %d; want 0 and %d (B's one too)", dp.PrimedOn(0), dp.Prime.Expired, MaxPrimedPerIf-1)
	}
	if _, ok := dp.LookupNeighbor(0, v4[2]); ok {
		t.Error("an unanswered, unclaimed entry outlived primeTTL")
	}
	if nb, ok := dp.LookupNeighbor(0, answered); !ok || nb.State != NeighborReachable {
		t.Errorf("the answered entry: %v %+v, want reachable", ok, nb)
	}
	if nb, ok := dp.LookupNeighbor(0, claimed); !ok || nb.State != NeighborIncomplete || len(nb.adjs) != 1 {
		t.Errorf("the entry a route claimed: %v %+v, want it kept, incomplete, as the route's", ok, nb)
	}
	if dp.PrimedOn(1) != 0 {
		t.Errorf("interface B: primed %d after primeTTL, want 0", dp.PrimedOn(1))
	}
	// Nothing is left on the count, so a new hold may prime as many again.
	if dp.PrimeNeighbors(0, v4[2:MaxPrimedPerIf+2], nil, true, false) != MaxPrimedPerIf {
		t.Errorf("a new hold primed less than the bound")
	}
}

// Another loss of the link ends the asking: the entries priming made and
// nothing answered go, and one a route claimed stays as the route's.
func TestPrimeCancelledByLoss(t *testing.T) {
	p := newPrimeRig(t)
	dp, r := p.w[0].dp, p.w[0]
	p.prime([]uint32{ldGw, ldSilent}, []IP6{p.gw})
	dp.AddRouteV4(0x03000000, 16, ldSilent, 0)
	plan := r.plan(true)
	plan.LossRev = map[uint16]uint64{0: 7}
	dp.ReconcileConnected(plan)
	if _, ok := dp.LookupNeighbor(0, ldGw); ok {
		t.Error("a primed IPv4 entry outlived a new loss")
	}
	if _, ok := dp.LookupNeighbor6(0, p.gw); ok {
		t.Error("a primed IPv6 entry outlived a new loss")
	}
	if nb, ok := dp.LookupNeighbor(0, ldSilent); !ok || len(nb.adjs) != 1 || nb.primedUntil != 0 {
		t.Errorf("the entry a route claimed: %v %+v, want it kept as the route's", ok, nb)
	}
	if dp.PrimedOn(0) != 0 || dp.Prime.Expired != 2 {
		t.Errorf("primed %d, expired %d; want 0 and 2", dp.PrimedOn(0), dp.Prime.Expired)
	}
}

// The learn budget holds for priming: an answer to a primed entry that no
// route claims yet is a learn like any other, refused once the interface has
// learned its maxLearnedPerIf, and the entry stays incomplete. Once a route
// claims it (the hold is over and its routes are back) it is the route's
// next hop, which the budget never refuses, and the answer is taken.
func TestPrimeAnswersWithinTheLearnBudget(t *testing.T) {
	p := newPrimeRig(t)
	d := p.w[0].dp
	d.NeighborPublish = nil
	exp := p.w[0].now.Add(time.Minute)
	for i := 0; i < maxLearnedPerIf; i++ {
		if !d.neighborUpdate(0, uint32(0x0a000000+i), ldMAC, NeighborReachable, exp) {
			t.Fatal("rig: fill the budget")
		}
	}
	d.PrimeNeighbors(0, []uint32{ldGw}, []IP6{p.gw}, true, false)
	refused := d.Arp.LearnRefused + d.Nd.LearnRefused
	if d.neighborUpdate(0, ldGw, ldNewMAC, NeighborReachable, exp) {
		t.Error("an ARP answer to a primed entry was taken past the budget")
	}
	if d.neighbor6Advert(0, p.gw, ldNewMAC, exp, true) == advertApplied {
		t.Error("an advertisement for a primed entry was taken past the budget")
	}
	if got := d.learnedPerIf[0]; got != maxLearnedPerIf {
		t.Fatalf("learned %d, want the budget %d", got, maxLearnedPerIf)
	}
	if got := d.Arp.LearnRefused + d.Nd.LearnRefused - refused; got != 2 {
		t.Errorf("refusals counted %d, want 2", got)
	}
	nb, _ := d.LookupNeighbor(0, ldGw)
	nb6, _ := d.LookupNeighbor6(0, p.gw)
	if nb.State != NeighborIncomplete || nb6.State != NeighborIncomplete {
		t.Fatalf("refused: entries %+v %+v, want incomplete", nb, nb6)
	}

	// The routes come back and claim them: the answers are taken.
	d.ReconcileConnected(p.w[0].plan(false))
	d.AddRouteV4(0x01000000, 16, ldGw, 0)
	d.AddRoute6(mask6(ldFar6[0], 16), 16, p.gw, 0)
	if !d.neighborUpdate(0, ldGw, ldNewMAC, NeighborReachable, exp) {
		t.Error("the answer for a route's next hop was refused")
	}
	if d.neighbor6Advert(0, p.gw, ldNewMAC, exp, true) != advertApplied {
		t.Error("the advertisement for a route's next hop was refused")
	}
}
