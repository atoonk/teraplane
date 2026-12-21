package dataplane

import "time"

// Priming: the next hops of a port's routes are asked for while its link
// waits out the up hold, so the routes that come back with it find them
// resolved.
//
// A lost link takes its routes out and the neighbors learned there with them
// (forgetLearnedNeighbors): whoever answers when it returns may be another
// station. Without priming the first packet routed there once the hold ends
// is the one that asks, and when that question is lost (a link that reads up
// before it carries anything, a first transmit lost on a socket that has just
// come back) nothing asks again for arpRetryEvery: a second of a route in the
// FIB that forwards nothing.
//
// The control plane says what to ask for (the engine selects the next hops,
// the runner says when: Runner.PrimeNeighbors), and PrimeNeighbors runs on
// every worker:
//
//   - an address with no entry gets an incomplete one, on every worker. IPv6
//     needs that: an advertisement may only update an entry (RFC 4861
//     7.2.5, neighbor6Advert), so one that reaches a worker holding none
//     creates nothing there. With an entry on every worker the answer is
//     taken wherever it lands, and published to the others as any learn is;
//   - one worker sends the questions (send), so one goes on the wire however
//     many workers there are; the caller asks again for what is still
//     unanswered (create false), and each entry is asked at most once per
//     primeProbeGap however often it is primed;
//   - an entry that was there already is left as it is: a static, a kernel
//     import or a learned one needs no question, and an incomplete one a
//     route made is asked for and otherwise its route's;
//   - the entries made are bounded per interface (MaxPrimedPerIf), apart from
//     the learn budget: an incomplete entry consumes none (setNeighborState).
//     An answer that makes one reachable is a learn like any other, and is
//     refused like a new learn once the interface has learned its
//     maxLearnedPerIf (primeOverBudget): what priming made is a cache entry
//     until a route claims it. The entry stays incomplete, and expires
//     unanswered, or is claimed by its route when the hold ends, which asks
//     again as for any unresolved next hop (the glean path); an answer then
//     is the route's, which the budget never refuses, as for an incomplete
//     entry a route made;
//   - an entry made here that nothing answers and no route claims goes again
//     after primeTTL (primeExpired), or when the link is lost again
//     (primeCancelled). The glean reap does not apply: it is for host
//     routes, and these have none.
//
// No route is installed by any of it: the routes come back when routing may
// use the link again, and only then.

const (
	// MaxPrimedPerIf bounds the entries PrimeNeighbors makes on one
	// interface, both families together. The engine selects no more.
	MaxPrimedPerIf = 256
	// primeTTL is how long an entry made by PrimeNeighbors waits for an
	// answer: past the retries, and the default up hold.
	primeTTL = 3 * time.Second
	// primeProbeGap is the shortest time between two questions for one entry.
	primeProbeGap = 50 * time.Millisecond
)

// PrimeStats counts what priming did on this replica.
type PrimeStats struct {
	Created  uint64 // entries made
	Probes   uint64 // questions sent (ARP requests and solicitations)
	Refused  uint64 // addresses not primed: the interface at MaxPrimedPerIf
	Answered uint64 // made entries that resolved
	Expired  uint64 // made entries dropped unanswered (primeTTL, or a new loss)
}

// PrimeNeighbors primes the next hops v4 and v6 on interface ifID: an
// incomplete entry for each that has none (create), and a question for each
// still incomplete (send). It reports how many of them are incomplete. See
// the top of this file.
func (dp *Dataplane) PrimeNeighbors(ifID uint16, v4 []uint32, v6 []IP6, create, send bool) (pending int) {
	if int(ifID) >= len(dp.ifs.entries) {
		return 0
	}
	now := dp.now().UnixNano()
	for _, ip := range v4 {
		if ip == 0 {
			continue
		}
		if dp.neighbors == nil {
			dp.neighbors = make(map[neighborKey]*Neighbor)
		}
		k := neighborKey{ifID, ip}
		nb := dp.primeEntry(ifID, dp.neighbors[k], create, now)
		if nb == nil {
			continue
		}
		if dp.neighbors[k] == nil {
			dp.putNeighbor(k, nb)
		}
		pending++
		if send && dp.primeDue(nb, now) {
			dp.sendArpRequest(ifID, ip)
		}
	}
	for _, ip := range v6 {
		if dp.neighbors6 == nil {
			dp.neighbors6 = make(map[neighbor6Key]*Neighbor)
		}
		k := neighbor6Key{ifID, ip}
		nb := dp.primeEntry(ifID, dp.neighbors6[k], create, now)
		if nb == nil {
			continue
		}
		if dp.neighbors6[k] == nil {
			dp.putNeighbor6(k, nb)
		}
		pending++
		if send && dp.primeDue(nb, now) {
			dp.sendNS(ifID, ip)
		}
	}
	return pending
}

// primeEntry is the entry to ask for, nb or a new one, or nil for none: nb is
// resolved (or pinned), or there is none and none may be made.
func (dp *Dataplane) primeEntry(ifID uint16, nb *Neighbor, create bool, now int64) *Neighbor {
	if nb != nil {
		if nb.State != NeighborIncomplete {
			return nil
		}
		return nb
	}
	if !create {
		return nil
	}
	if dp.primedPerIf[ifID] >= MaxPrimedPerIf {
		dp.Prime.Refused++
		return nil
	}
	if dp.primedPerIf == nil {
		dp.primedPerIf = map[uint16]int{}
	}
	dp.primedPerIf[ifID]++
	dp.Prime.Created++
	return &Neighbor{State: NeighborIncomplete, primedUntil: now + int64(primeTTL)}
}

// primeOverBudget reports whether an update to state of the existing entry
// nb is a learn the budget refuses: nb is an incomplete entry priming made,
// no route claims it, the update makes it reachable, and the interface has
// learned its maxLearnedPerIf. See the top of this file.
func (dp *Dataplane) primeOverBudget(ifID uint16, nb *Neighbor, state uint8) bool {
	return state == NeighborReachable && nb.State == NeighborIncomplete && nb.primedUntil != 0 &&
		len(nb.adjs) == 0 && dp.learnedPerIf[ifID] >= maxLearnedPerIf
}

// primeDue says whether nb may be asked for now, and records that it is.
func (dp *Dataplane) primeDue(nb *Neighbor, now int64) bool {
	if nb.probedAt != 0 && now-nb.probedAt < int64(primeProbeGap) {
		return false
	}
	nb.probedAt = now
	dp.Prime.Probes++
	return true
}

// primeRelease ends what priming holds of nb: it no longer counts against
// its interface's bound. Reports whether it held anything.
func (dp *Dataplane) primeRelease(ifID uint16, nb *Neighbor) bool {
	if nb.primedUntil == 0 {
		return false
	}
	nb.primedUntil = 0
	if n := dp.primedPerIf[ifID]; n <= 1 {
		delete(dp.primedPerIf, ifID)
	} else {
		dp.primedPerIf[ifID] = n - 1
	}
	return true
}

// primeAnswered is a made entry leaving the incomplete state: answered, or
// pinned by a static or a kernel import. From here it is an entry like any
// other (setNeighborState).
func (dp *Dataplane) primeAnswered(ifID uint16, nb *Neighbor) {
	if dp.primeRelease(ifID, nb) {
		dp.Prime.Answered++
	}
}

// primeForget is a made entry leaving the table (dropNeighbor,
// dropNeighbor6), whoever removes it.
func (dp *Dataplane) primeForget(ifID uint16, nb *Neighbor) {
	dp.primeRelease(ifID, nb)
}

// primeExpired reports whether nb is a made entry nothing answered within
// primeTTL and no route claimed, which the caller drops. One a route claimed
// meanwhile stays, as the route's (its glean or its next hop), and is no
// longer counted as primed.
func (dp *Dataplane) primeExpired(ifID uint16, nb *Neighbor, now time.Time) bool {
	if nb.primedUntil == 0 || now.UnixNano() < nb.primedUntil {
		return false
	}
	return dp.primeCancelled(ifID, nb)
}

// primeCancelled ends a made entry that is still waiting: true when it is to
// be dropped (no route claimed it), false when it stays as its route's or
// was never made here.
func (dp *Dataplane) primeCancelled(ifID uint16, nb *Neighbor) bool {
	if nb.primedUntil == 0 || nb.State != NeighborIncomplete {
		return false
	}
	if len(nb.adjs) != 0 {
		dp.primeRelease(ifID, nb)
		return false
	}
	dp.Prime.Expired++
	return true // dropNeighbor releases it
}

// PrimedOn is how many entries PrimeNeighbors made on ifID are waiting for an
// answer, for tests in other packages.
func (dp *Dataplane) PrimedOn(ifID uint16) int { return dp.primedPerIf[ifID] }
