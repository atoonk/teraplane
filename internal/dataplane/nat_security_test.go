package dataplane

// Security-review regressions (docs/SECURITY-CGNAT.md). Each test pins a
// finding that the CGNAT store had and now does not; each fails on the code
// before its fix.

import (
	"encoding/binary"
	"sync"
	"testing"
)

const protoGRE = 47

// S1 — portless protocols (GRE/ESP) carry no port to demux by, so their reverse
// key is (proto, remote, external) alone. Two inside hosts behind ONE external
// address, running GRE, cannot both be represented: a return packet could not be
// told apart. The store used to let the second silently overwrite the first's
// reverse entry — cross-subscriber misdelivery. It must now refuse the second
// and count it, leaving the first intact.
func TestSecPortlessCollisionRefused(t *testing.T) {
	// One pool address, so paired pooling puts both inside hosts behind it.
	st := newTestStore(t, 1024)
	const hostA, hostB = lanHost, uint32(0x0a000006)

	seA, idxA := st.create(mkReq(protoGRE, hostA, 0, wanHost, 0, 100))
	if seA == nil {
		t.Fatal("first GRE flow was refused")
	}
	extA := seA.extAddr

	// Second host, same external address, same remote: no field left to tell
	// their return traffic apart. Refuse it.
	seB, _ := st.create(mkReq(protoGRE, hostB, 0, wanHost, 0, 100))
	if seB != nil {
		t.Fatalf("a second inside host was given a colliding portless mapping on %08x — "+
			"its return traffic would be indistinguishable from the first's", extA)
	}
	if (&CGStoreHandle{st}).Refusals().PortlessCollision == 0 {
		t.Fatal("the portless collision was refused silently; an operator sizing a pool " +
			"for GRE subscribers could not see it")
	}

	// The first flow is untouched and still resolves in both directions.
	if _, _, ok := st.lookup(cgMakeKey(protoGRE, hostA, wanHost, 0, 0, 0)); !ok {
		t.Fatal("the first GRE flow's forward entry was disturbed by the refused second")
	}
	gotIdx, rev, ok := st.lookup(cgMakeKey(protoGRE, wanHost, extA, 0, 0, 0))
	if !ok || gotIdx != idxA || !rev {
		t.Fatalf("the first GRE flow's return path was corrupted: idx=%d rev=%v ok=%v (want %d,true,true)",
			gotIdx, rev, ok, idxA)
	}
}

// The same inside host running GRE to two different remotes is NOT a collision:
// it reuses one mapping (one external identity), which is the EIM property. This
// guards against the refusal being over-eager.
func TestSecPortlessSameHostTwoRemotesReuses(t *testing.T) {
	st := newTestStore(t, 1024)
	const remoteA, remoteB = wanHost, uint32(0xcb007130)

	seA, _ := st.create(mkReq(protoGRE, lanHost, 0, remoteA, 0, 100))
	seB, _ := st.create(mkReq(protoGRE, lanHost, 0, remoteB, 0, 100))
	if seA == nil || seB == nil {
		t.Fatal("one inside host's two GRE flows should both succeed")
	}
	if seA.extAddr != seB.extAddr {
		t.Fatalf("one host's GRE flows got two external addresses (%08x, %08x)", seA.extAddr, seB.extAddr)
	}
	if (&CGStoreHandle{st}).Refusals().PortlessCollision != 0 {
		t.Fatal("one host's second GRE flow was wrongly counted as a collision")
	}
	if st.mappings.live() != 1 {
		t.Fatalf("one inside host holds %d portless mappings, want 1", st.mappings.live())
	}
}

// Two portless subscribers on DIFFERENT pool addresses do not collide — the
// reverse keys differ by external address.
func TestSecPortlessDifferentAddressesCoexist(t *testing.T) {
	st := newTestStore(t, 4096, natExt, natExt+1, natExt+2, natExt+3)
	seen := map[uint32]uint32{} // extAddr -> inAddr
	for host := uint32(0); host < 4; host++ {
		in := lanHost | host<<8
		se, _ := st.create(mkReq(protoGRE, in, 0, wanHost, 0, 100))
		if se == nil {
			continue // a collision on a shared address is fine; we only check the ones that got in
		}
		if prev, ok := seen[se.extAddr]; ok && prev != in {
			t.Fatalf("two inside hosts (%08x, %08x) share external %08x for a portless proto",
				prev, in, se.extAddr)
		}
		seen[se.extAddr] = in
	}
	if len(seen) < 2 {
		t.Fatalf("expected portless flows spread across addresses, got %d", len(seen))
	}
}

// S7 — the per-subscriber PORT quota is exact under concurrency, the same way
// the session quota is. Many workers open new sockets for one subscriber at once
// against a small port cap; the subscriber must never end up holding more ports
// than its limit (check-then-increment let two workers at limit-1 both pass).
func TestSecPortQuotaExactUnderConcurrency(t *testing.T) {
	const limit = 16
	h := quotaStore(t, 0, limit)
	st := h.st

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				// Each (host, port) is a distinct inside socket → a new mapping →
				// a port. All contend on one subscriber's port quota.
				st.create(mkReq(protoUDP, lanHost, uint16(1024+w*200+i), wanHost, 53, 0))
			}
		}(w)
	}
	wg.Wait()

	info, _ := h.Subscriber(lanHost)
	if info.Ports > limit {
		t.Fatalf("subscriber holds %d ports against a limit of %d: the port quota is not exact",
			info.Ports, limit)
	}
	if info.Ports != limit {
		t.Fatalf("subscriber holds %d ports, want exactly the limit %d", info.Ports, limit)
	}
}

// S2 — a non-first fragment of a masqueraded TCP/UDP datagram must translate its
// source ADDRESS only. It used to flow into PAT and allocate an external port
// for a phantom "port-0 socket", burning a port and a session per remote — a
// cheap exhaustion vector. The address is rewritten to the same external its
// first fragment used, so the far end reassembles; no port is consumed.
func TestSecNonFirstFragmentAllocatesNoPort(t *testing.T) {
	dp, h := cgRig(t, 1024)
	st := h.st

	// The subscriber's first fragment establishes the flow and its pairing.
	first := mkTCP(lanHost, wanHost, 5000, 80)
	out, _ := natInject(t, dp, 0, first)
	if out == nil {
		t.Fatalf("first fragment dropped: %v", dp.Drops)
	}
	extAddr, _, _, _ := tuple(out)
	portsAfterFirst := st.ports.used()[extAddr].Used
	sessAfterFirst := st.Active()

	// A run of non-first fragments to different remotes. Each used to mint a
	// port-0 mapping + a session; now each is an address-only rewrite.
	for i := 0; i < 50; i++ {
		frag := mkTCP(lanHost, wanHost+uint32(i), 6000, 80)
		setFragOffset(frag, 0x0100) // non-first: offset != 0, MF clear
		fout, _ := natInject(t, dp, 0, frag)
		if fout == nil {
			t.Fatalf("non-first fragment %d dropped: %v", i, dp.Drops)
		}
		// Source is translated to the subscriber's external; no port rewrite.
		src, _, _, _ := tuple(fout)
		if src != extAddr {
			t.Fatalf("non-first fragment source %08x, want the paired external %08x", src, extAddr)
		}
	}

	if got := st.ports.used()[extAddr].Used; got != portsAfterFirst {
		t.Fatalf("non-first fragments allocated %d extra ports (a port-exhaustion vector)",
			got-portsAfterFirst)
	}
	if got := st.Active(); got != sessAfterFirst {
		t.Fatalf("non-first fragments created %d phantom sessions", got-sessAfterFirst)
	}
}

// A non-first fragment for a POOL subscriber the store has never seen (its
// first fragment was lost or reordered after it) is dropped: with a pool there
// is no single external address to fall back on, and translating to a guessed
// one — or forwarding the private source — is worse than making the sender
// retransmit. (A single-address masquerade has one unambiguous external and
// correctly translates even an orphan, so this only applies to pools.)
func TestSecOrphanPoolFragmentDropped(t *testing.T) {
	dp, _ := poolRig(t, 1024)

	frag := mkTCP(lanHost, wanHost, 6000, 80)
	setFragOffset(frag, 0x0100)
	out, _ := natInject(t, dp, 0, frag)
	if out != nil {
		src, _, _, _ := tuple(out)
		t.Fatalf("an orphan non-first fragment escaped with source %08x; behind a pool it must "+
			"be dropped rather than leak a private address or guess an external one", src)
	}
	if dp.Nat.FragNoSession == 0 {
		t.Fatal("the dropped orphan fragment was not counted")
	}
}

// Guard against a silent regression of the S2 fix leaving the port field in the
// non-first fragment's payload rewritten (there is no port to rewrite).
func TestSecNonFirstFragmentSourcePortBytesUntouched(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	// Establish the flow.
	natInject(t, dp, 0, mkTCP(lanHost, wanHost, 5000, 80))

	frag := mkTCP(lanHost, wanHost, 5000, 80)
	setFragOffset(frag, 0x0100)
	// Stamp a recognizable value where the "source port" bytes sit.
	binary.BigEndian.PutUint16(frag[EthHeaderLen+IPv4HeaderLen:], 0xBEEF)
	out, _ := natInject(t, dp, 0, frag)
	if out == nil {
		t.Fatalf("non-first fragment dropped: %v", dp.Drops)
	}
	if got := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:]); got != 0xBEEF {
		t.Fatalf("the payload bytes of a non-first fragment were rewritten as a port: %04x", got)
	}
}
