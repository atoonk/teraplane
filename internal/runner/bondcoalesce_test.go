package runner

import (
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Several transitions of a member between two looks of the bond: what the
// bond makes of them (syncBond), and what its machine is given (bondFeed).
// The bond keeps each member's loss count from its last look, and a count
// that moved is a loss, whatever the member reads now.

// unreadable makes eth0's next read fail, and returns once the link monitor
// has made it.
func (b *bondFollow) unreadable() {
	b.t.Helper()
	b.k.set(func() { b.k.err[7] = unix.EMFILE })
	b.k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
	b.k.processed(b.t)
}

// An LACP member lost and back between two looks: the partner's agreement on
// it is from before the loss, and the member is not sent on again until the
// partner has agreed anew. Given only the final reading, the aggregator
// never saw the loss and went on distributing on it.
func TestBondCoalescedLossLACPAgreesAgain(t *testing.T) {
	b := newBondFollow(t, bothMembers, "lacp active;", true, true)
	b.look()
	b.run(5 * time.Second)
	b.want("negotiated", ports(0, 1), ports(0, 1))
	b.clk.advance(time.Second)
	b.look()
	b.mute[0] = true // the partner's answers on eth0 are lost from here
	b.member("eth0", false)
	b.member("eth0", true)
	b.look()
	if b.r.BondActiveMembers("bond0")[0] {
		t.Fatal("eth0 lost and back unseen: still sent on, on the partner's agreement from before the loss")
	}
	if !b.r.BondActiveMembers("bond0")[1] || !b.bond().Eligible {
		t.Fatalf("eth1 carried the bond throughout: active %v, bond %+v", b.r.BondActiveMembers("bond0"), b.bond())
	}
}

// A loss recorded of a member whose read then fails: the member is down
// until a read says up again. Before, the failed read had the bond keep the
// member's reading from before the loss, and consume the loss with it: the
// bond stayed routed on a member known down.
func TestBondLossThenUnreadableIsDown(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", true, false)
	b.look()
	b.member("eth0", false)
	b.unreadable()
	b.look()
	b.clk.advance(20 * time.Second)
	b.look()
	if b.bond().Eligible || b.r.BondSends("bond0") {
		t.Fatalf("its only member lost, then unreadable: sends %v, %+v", b.r.BondSends("bond0"), b.status())
	}
	// A read that works again, up: the member is back, by its hold.
	b.k.set(func() { delete(b.k.err, 7) })
	b.member("eth0", true)
	b.look()
	if !b.r.BondSends("bond0") {
		t.Fatal("its member read up again: not sent on")
	}
}

// The same with a recovery in between: lost, back, unreadable. The loss is
// the bond's to see: its stamp moves.
func TestBondLossBackThenUnreadableStamps(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", true, false)
	b.look()
	old := b.bond()
	b.member("eth0", false)
	b.member("eth0", true)
	b.unreadable()
	b.look()
	b.k.set(func() { delete(b.k.err, 7) })
	b.member("eth0", true)
	b.look()
	if b.bond().LossRev == old.LossRev {
		t.Fatalf("its only member lost and back, then unreadable: no loss stamp (%+v)", b.bond())
	}
}

// min-links 2 over two members: one of them lost and back between two looks
// took the bundle below its minimum, though the other was up throughout. Its
// loss stamp moves. With no min-links the other member carried the bond, and
// it does not.
func TestBondCoalescedLossBelowMinLinks(t *testing.T) {
	for _, tc := range []struct {
		cfg   string
		stamp bool
	}{{"min-links 2;", true}, {"", false}} {
		t.Run(tc.cfg, func(t *testing.T) {
			b := newBondFollow(t, bothMembers, tc.cfg, true, true)
			b.look()
			old := b.bond()
			b.member("eth0", false)
			b.member("eth0", true)
			b.look()
			if got := b.bond().LossRev != old.LossRev; got != tc.stamp {
				t.Fatalf("eth0 lost and back unseen: stamp moved %v, want %v (%+v)", got, tc.stamp, b.bond())
			}
		})
	}
}

// A bond in its up hold whose member is lost and back between two looks: the
// hold it was in is over, and a new one begins, with a new stamp (PrimeRev)
// for the next hops to be asked for again.
func TestBondCoalescedLossRestartsTheHold(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", true, false)
	b.look()
	b.member("eth0", false)
	b.look()
	b.member("eth0", true)
	b.look()
	hold := b.bond()
	if hold.Eligible || hold.PrimeRev == 0 {
		t.Fatalf("its member back: %+v, want in its up hold", hold)
	}
	b.clk.advance(operLossCoalesce) // past the last loss's window: this one is stamped at once
	b.member("eth0", false)
	b.member("eth0", true)
	b.look()
	l := b.bond()
	if l.Eligible || l.PrimeRev == 0 || l.PrimeRev == hold.PrimeRev || l.LossRev == hold.LossRev {
		t.Fatalf("lost and back unseen in the hold: %+v, was %+v; want a new hold and a new loss stamp", l, hold)
	}
}

// The bond's hold ends with the bundle as the bond monitor last worked it
// out, unless a member changed since: then the machine waits for the bond to
// look again, and is not granted on a reading that is no longer so.
func TestBondHoldEndWaitsForAFreshLook(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", false, false)
	b.look()
	b.member("eth0", true)
	b.look()
	if b.bond().Eligible || b.bond().PrimeRev == 0 {
		t.Fatalf("its member up: %+v, want in its up hold", b.bond())
	}
	b.member("eth0", false) // the bond has not looked
	b.clk.advance(time.Second)
	b.r.operService(nil)
	if b.bond().Eligible {
		t.Fatal("the hold ended on the bundle from before its member was lost")
	}
	b.look()
	if s := b.status(); s.Eligible || s.Observed != OperDown {
		t.Fatalf("the bond looked: %+v, want down", s)
	}
	// Nothing changed since the last look: the hold ends on the bundle.
	b.member("eth0", true)
	b.look()
	b.clk.advance(5 * time.Second)
	b.r.operService(nil)
	if !b.bond().Eligible {
		t.Fatalf("nothing changed since the look: %+v, want granted at the end of the hold", b.status())
	}
}

// The same with the link monitor's own clock: the end of the hold wakes it,
// it finds the bond's bundle stale and waits for the bond's look; once the
// bond has looked and nothing has changed, the bond is routed, without
// another wake.
func TestBondHoldEndOwedThenAnswered(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", false, false)
	b.look()
	b.member("eth0", true)
	b.look()
	owed := func() bool {
		b.r.linkMu.Lock()
		defer b.r.linkMu.Unlock()
		return b.r.linkWatches["bond0"].owed
	}
	b.unreadable() // a read of its member fails: the bundle is stale
	b.clk.advance(time.Second)
	eventually(t, "the hold's end waiting for the bond", owed)
	if b.bond().Eligible {
		t.Fatal("granted on a stale bundle")
	}
	b.k.set(func() { delete(b.k.err, 7) })
	b.member("eth0", true)
	b.look()
	eventually(t, "the bond routed once it looked", func() bool { return b.bond().Eligible })
}
