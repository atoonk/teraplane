package dataplane

// Unit tests for the M3 policy conntrack (pol_conntrack.go): dual-key
// insert/lookup, scope symmetry, idle sweeping, single-sweeper coordination,
// and concurrent access (run with -race). All clocks are explicit so the
// tests are deterministic.

import (
	"math/rand"
	"sync"
	"testing"
)

func polKey(proto uint8, src, dst uint32, sp, dp uint16, scope uint32) natSessKey {
	return natSessKey{proto: proto, srcA: src, dstA: dst, srcP: sp, dstP: dp, scope: scope}
}

// TestPolConntrackEstablished: a created flow is established in BOTH
// directions (the reverse key is what the reply packet builds); an unrelated
// tuple is not.
func TestPolConntrackEstablished(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	now := int64(1e9)
	if !ct.Create(protoTCP, 0x0a2a0010, 0x0a2a0105, 40000, 80, 0, 3, now) {
		t.Fatal("create failed")
	}
	// forward: the same tuple the creating packet presented
	if !ct.Established(polKey(protoTCP, 0x0a2a0010, 0x0a2a0105, 40000, 80, 0), now, 100) {
		t.Error("forward key not established")
	}
	// reverse: the reply packet's own src/dst (mirrored tuple)
	if !ct.Established(polKey(protoTCP, 0x0a2a0105, 0x0a2a0010, 80, 40000, 0), now, 200) {
		t.Error("reverse key not established")
	}
	// unrelated flows miss: different port, different peer
	if ct.Established(polKey(protoTCP, 0x0a2a0010, 0x0a2a0105, 40001, 80, 0), now, 0) {
		t.Error("unrelated sport hit")
	}
	if ct.Established(polKey(protoUDP, 0x0a2a0010, 0x0a2a0105, 40000, 80, 0), now, 0) {
		t.Error("unrelated proto hit")
	}
	if ct.Active() != 1 {
		t.Errorf("active = %d, want 1", ct.Active())
	}
}

// TestPolConntrackScopeSymmetric: the same tuple in two VRF scopes is two
// sessions, and the reverse key carries the scope (unlike NAT, which zeroes
// it) — a reply in scope 2 must not match a scope-1 session.
func TestPolConntrackScopeSymmetric(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	now := int64(1e9)
	if !ct.Create(protoUDP, 1, 2, 100, 200, 1, 0, now) {
		t.Fatal("scope-1 create failed")
	}
	if !ct.Create(protoUDP, 1, 2, 100, 200, 2, 0, now) {
		t.Fatal("scope-2 create failed (same tuple, distinct scope)")
	}
	if ct.Active() != 2 {
		t.Fatalf("active = %d, want 2 (distinct scopes)", ct.Active())
	}
	if !ct.Established(polKey(protoUDP, 2, 1, 200, 100, 1), now, 0) {
		t.Error("scope-1 reverse not established")
	}
	if !ct.Established(polKey(protoUDP, 2, 1, 200, 100, 2), now, 0) {
		t.Error("scope-2 reverse not established")
	}
	if ct.Established(polKey(protoUDP, 2, 1, 200, 100, 3), now, 0) {
		t.Error("scope-3 reverse hit — scope not honored on reverse key")
	}
}

// TestPolConntrackIdempotentCreate: a duplicate forward create is a no-op.
func TestPolConntrackIdempotentCreate(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	now := int64(1e9)
	if !ct.Create(protoTCP, 1, 2, 10, 20, 0, 0, now) {
		t.Fatal("first create failed")
	}
	if ct.Create(protoTCP, 1, 2, 10, 20, 0, 0, now+1) {
		t.Error("duplicate create reported created=true")
	}
	if ct.Active() != 1 {
		t.Errorf("active = %d, want 1", ct.Active())
	}
}

// TestPolConntrackSweep: an idle session is reaped (both keys); a session
// kept alive by Established refreshes — in either direction — survives.
func TestPolConntrackSweep(t *testing.T) {
	ct := NewPolConntrack(int64(100e9), int64(100e9)) // 100s idle both protos
	t0 := int64(1e9)
	ct.Create(protoUDP, 1, 2, 10, 20, 0, 0, t0) // will idle out
	ct.Create(protoUDP, 3, 4, 30, 40, 0, 0, t0) // kept alive via reverse touches

	// touch the second flow's REVERSE direction at t0+60s (within idle)
	if !ct.Established(polKey(protoUDP, 4, 3, 40, 30, 0), t0+int64(60e9), 50) {
		t.Fatal("refresh lookup missed")
	}
	// sweep at t0+120s: flow 1 idle 120s > 100s dies; flow 2 idle 60s lives
	if n := ct.sweep(t0 + int64(120e9)); n != 1 {
		t.Fatalf("sweep reaped %d, want 1", n)
	}
	if ct.Active() != 1 {
		t.Fatalf("active = %d, want 1 after sweep", ct.Active())
	}
	// the dead flow is gone in BOTH directions
	if ct.Established(polKey(protoUDP, 1, 2, 10, 20, 0), t0+int64(121e9), 0) {
		t.Error("swept flow still established (forward)")
	}
	if ct.Established(polKey(protoUDP, 2, 1, 20, 10, 0), t0+int64(121e9), 0) {
		t.Error("swept flow still established (reverse)")
	}
	// the live flow survives in both directions
	if !ct.Established(polKey(protoUDP, 3, 4, 30, 40, 0), t0+int64(121e9), 0) {
		t.Error("refreshed flow was swept")
	}
	if ct.Expired() != 1 {
		t.Errorf("expired = %d, want 1", ct.Expired())
	}
}

// TestPolConntrackTCPIdle: TCP uses the TCP idle timeout, not the UDP one.
func TestPolConntrackTCPIdle(t *testing.T) {
	ct := NewPolConntrack(int64(100e9), int64(300e9)) // UDP 100s, TCP 300s
	t0 := int64(1e9)
	ct.Create(protoUDP, 1, 2, 10, 20, 0, 0, t0)
	ct.Create(protoTCP, 1, 2, 10, 20, 0, 0, t0)
	// at t0+200s: UDP (idle 200 > 100) dies, TCP (200 < 300) lives
	if n := ct.sweep(t0 + int64(200e9)); n != 1 {
		t.Fatalf("sweep reaped %d, want 1 (UDP only)", n)
	}
	if !ct.Established(polKey(protoTCP, 1, 2, 10, 20, 0), t0+int64(201e9), 0) {
		t.Error("TCP flow swept before its idle timeout")
	}
}

// TestPolConntrackSweepInterval: MaybeSweep runs at most once per natSweepNs
// (the CAS single-sweeper), and a second call inside the window is a no-op.
func TestPolConntrackSweepInterval(t *testing.T) {
	ct := NewPolConntrack(int64(1e9), int64(1e9)) // 1s idle
	t0 := int64(10e9)
	ct.Create(protoUDP, 1, 2, 10, 20, 0, 0, t0)
	ct.Create(protoUDP, 3, 4, 30, 40, 0, 0, t0)
	// first MaybeSweep past the idle deadline reaps both
	if n := ct.MaybeSweep(t0 + int64(5e9)); n != 2 {
		t.Fatalf("first MaybeSweep reaped %d, want 2", n)
	}
	// a session created now, instantly idle-eligible via a 0-length window,
	// is NOT reaped by a MaybeSweep inside the sweep interval
	ct.Create(protoUDP, 5, 6, 50, 60, 0, 0, t0)
	if n := ct.MaybeSweep(t0 + int64(5e9) + int64(5e8)); n != 0 {
		t.Errorf("MaybeSweep inside the interval swept %d, want 0", n)
	}
}

// TestPolConntrackManyReverse: for a large random session population the
// reverse lookup must hit for every one — this exercises shard spread (keys
// of one session landing in different shards) broadly.
func TestPolConntrackManyReverse(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	r := rand.New(rand.NewSource(42))
	now := int64(1e9)
	type tup struct {
		src, dst uint32
		sp, dp   uint16
	}
	seen := map[tup]bool{}
	var flows []tup
	for len(flows) < 1000 {
		f := tup{r.Uint32(), r.Uint32(), uint16(r.Intn(65536)), uint16(r.Intn(65536))}
		mirror := tup{f.dst, f.src, f.dp, f.sp}
		if seen[f] || seen[mirror] {
			continue // a mirrored duplicate would collide with an earlier flow's reverse key
		}
		seen[f] = true
		flows = append(flows, f)
		if !ct.Create(protoTCP, f.src, f.dst, f.sp, f.dp, 0, 0, now) {
			t.Fatalf("create %d failed", len(flows))
		}
	}
	if ct.Active() != 1000 {
		t.Fatalf("active = %d, want 1000", ct.Active())
	}
	// verify the sessions actually spread across shards
	used := 0
	for i := range ct.shards {
		if len(ct.shards[i].m) > 0 {
			used++
		}
	}
	if used < natStoreShards/2 {
		t.Errorf("only %d/%d shards used — hash spread suspect", used, natStoreShards)
	}
	for i, f := range flows {
		if !ct.Established(polKey(protoTCP, f.dst, f.src, f.dp, f.sp, 0), now, 0) {
			t.Fatalf("flow %d: reverse lookup missed", i)
		}
	}
}

// TestPolConntrackConcurrency: concurrent creates, lookups from both
// directions, and sweeps. Run under -race; assertions are liveness-only
// (every created flow must be established while being refreshed).
func TestPolConntrackConcurrency(t *testing.T) {
	ct := NewPolConntrack(int64(3600e9), int64(3600e9)) // no idling during the test
	const workers = 4
	const flowsPer = 2500
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			base := uint32(w+1) << 24
			now := int64(1e9)
			for i := 0; i < flowsPer; i++ {
				src, dst := base+uint32(i), base+uint32(i)+0x10000
				sp, dp := uint16(1000+i%60000), uint16(80)
				ct.Create(protoTCP, src, dst, sp, dp, 0, uint16(w), now)
				if !ct.Established(polKey(protoTCP, src, dst, sp, dp, 0), now+1, 64) {
					t.Errorf("w%d flow %d: forward not established", w, i)
					return
				}
				if !ct.Established(polKey(protoTCP, dst, src, dp, sp, 0), now+2, 64) {
					t.Errorf("w%d flow %d: reverse not established", w, i)
					return
				}
				ct.MaybeSweep(now + int64(i))
			}
		}(w)
	}
	wg.Wait()
	if got := ct.Active(); got != workers*flowsPer {
		t.Errorf("active = %d, want %d", got, workers*flowsPer)
	}
}

// TestPolConntrackSnapshot: counters accumulate per direction and the
// snapshot reports the sum plus identity fields.
func TestPolConntrackSnapshot(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	t0 := int64(1e9)
	ct.Create(protoTCP, 7, 8, 70, 80, 5, 9, t0)
	ct.Established(polKey(protoTCP, 7, 8, 70, 80, 5), t0+1, 100) // fwd +100
	ct.Established(polKey(protoTCP, 8, 7, 80, 70, 5), t0+2, 60)  // rev +60
	ct.Established(polKey(protoTCP, 7, 8, 70, 80, 5), t0+3, 40)  // fwd +40
	snap := ct.Snapshot(t0 + 10)
	if len(snap) != 1 {
		t.Fatalf("snapshot len = %d, want 1", len(snap))
	}
	s := snap[0]
	if s.Proto != protoTCP || s.SrcA != 7 || s.DstA != 8 || s.SrcP != 70 || s.DstP != 80 || s.Scope != 5 || s.Endpoint != 9 {
		t.Errorf("identity fields wrong: %+v", s)
	}
	if s.Pkts != 3 || s.Bytes != 200 {
		t.Errorf("counters = %d pkts / %d bytes, want 3 / 200", s.Pkts, s.Bytes)
	}
	if s.AgeNs != 7 { // now(t0+10) - lastSeen(t0+3)
		t.Errorf("age = %d, want 7", s.AgeNs)
	}
}

// BenchmarkPolConntrackEstablished measures the steady-state per-packet cost
// of the policy path: one established consult on a warm table.
func BenchmarkPolConntrackEstablished(b *testing.B) {
	ct := NewPolConntrack(0, 0)
	now := int64(1e9)
	const flows = 4096
	for i := 0; i < flows; i++ {
		ct.Create(protoTCP, uint32(i), uint32(i)+0x10000, uint16(i%60000+1000), 80, 0, 0, now)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f := uint32(i % flows)
		if !ct.Established(polKey(protoTCP, f, f+0x10000, uint16(f%60000+1000), 80, 0), now, 64) {
			b.Fatal("miss on warm table")
		}
	}
}

// BenchmarkPolConntrackMiss measures the cost of a consult that misses (the
// unpolicied / first-packet path before program evaluation).
func BenchmarkPolConntrackMiss(b *testing.B) {
	ct := NewPolConntrack(0, 0)
	now := int64(1e9)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ct.Established(polKey(protoTCP, uint32(i), 1, 2, 3, 0), now, 64) {
			b.Fatal("unexpected hit")
		}
	}
}
