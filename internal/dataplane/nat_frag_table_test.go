package dataplane

import (
	"sync"
	"testing"
	"time"
)

func TestNATFragTableExpiry(t *testing.T) {
	ft := NewNATFragTable()
	k := natFragKey{src: 1, dst: 2, id: 3, proto: protoUDP}
	t0 := int64(1_000_000_000)
	ft.record(natFragEntry{key: k, src: 9, dst: 2, at: t0, ruleS: -1, ruleD: -1})

	if e, ok := ft.lookup(k, t0+int64(time.Second)); !ok || e.src != 9 {
		t.Fatalf("lookup after 1 s: ok=%v src=%d, want a hit with src 9", ok, e.src)
	}
	if _, ok := ft.lookup(k, t0+3*int64(time.Second)); ok {
		t.Fatal("an entry 3 s old still matched: a reused Identification would inherit a dead translation")
	}
	for _, other := range []natFragKey{
		{src: 1, dst: 2, id: 4, proto: protoUDP},
		{src: 1, dst: 2, id: 3, proto: protoTCP},
		{src: 1, dst: 2, id: 3, proto: protoUDP, vrf: 1},
		{src: 7, dst: 2, id: 3, proto: protoUDP},
	} {
		if _, ok := ft.lookup(other, t0); ok {
			t.Fatalf("key %+v matched the entry for %+v", other, k)
		}
	}
}

// A full bucket gives up its oldest entry, and a datagram recorded twice (a
// retransmitted first fragment) takes one slot, not two.
func TestNATFragTableReplacement(t *testing.T) {
	ft := NewNATFragTable()
	base := natFragKey{src: 0x0a000001, dst: 0x0a000002, proto: protoUDP}
	want := base.bucket()
	var keys []natFragKey
	for id := 1; len(keys) < natFragWays+1 && id < 1<<16; id++ {
		k := base
		k.id = uint16(id)
		if k.bucket() == want {
			keys = append(keys, k)
		}
	}
	if len(keys) != natFragWays+1 {
		t.Fatalf("found %d colliding keys", len(keys))
	}
	t0 := int64(1_000_000_000)
	for i, k := range keys[:natFragWays] {
		ft.record(natFragEntry{key: k, src: uint32(i), at: t0 + int64(i)})
	}
	ft.record(natFragEntry{key: keys[1], src: 100, at: t0 + 10}) // same datagram again
	for i, k := range keys[:natFragWays] {
		e, ok := ft.lookup(k, t0+20)
		if !ok {
			t.Fatalf("key %d lost when another was recorded twice", i)
		}
		if i == 1 && e.src != 100 {
			t.Fatalf("key 1 holds src %d, want the newer 100", e.src)
		}
	}
	ft.record(natFragEntry{key: keys[natFragWays], src: 200, at: t0 + 30})
	if _, ok := ft.lookup(keys[natFragWays], t0+40); !ok {
		t.Fatal("the newest entry was not stored in a full bucket")
	}
	live := 0
	for _, k := range keys[:natFragWays] {
		if _, ok := ft.lookup(k, t0+40); ok {
			live++
		}
	}
	if live != natFragWays-1 {
		t.Fatalf("%d of the %d older entries survive, want %d", live, natFragWays, natFragWays-1)
	}
	// An expired entry is reused before a live one is evicted.
	late := t0 + 3*int64(time.Second)
	ft.record(natFragEntry{key: keys[1], src: 300, at: late})
	ft.record(natFragEntry{key: keys[2], src: 301, at: late})
	for _, k := range keys[1:3] {
		if _, ok := ft.lookup(k, late); !ok {
			t.Fatal("recording into a bucket of expired entries evicted a fresh one")
		}
	}
}

// Workers share the table. Run under -race.
func TestNATFragTableConcurrent(t *testing.T) {
	ft := NewNATFragTable()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 20000; i++ {
				k := natFragKey{src: uint32(i % 97), dst: 5, id: uint16(i), proto: protoUDP}
				now := int64(i + 1)
				if (i+w)%2 == 0 {
					ft.record(natFragEntry{key: k, src: k.src + 1000, dst: 5, at: now})
				} else if e, ok := ft.lookup(k, now); ok && e.src != k.src+1000 {
					t.Errorf("key %+v returned another datagram's translation (src %d)", k, e.src)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}

// The table outlives a commit. A later fragment that arrives after the rule
// set changed is still rewritten like its first fragment, and the rule index it
// recorded is not used against a rule set it does not belong to.
func TestFragRuleIndexFromBeforeACommit(t *testing.T) {
	ft := NewNATFragTable()
	cfg := NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "one", Internal: lanHost, External: natExt}},
		PortForward: []NATPortForwardRule{{Name: "dns", Proto: protoUDP,
			ExtAddr: isPFExt, ExtPort: 5353, IntAddr: isServer, IntPort: 53}},
		Frags: ft,
	}
	dp := natRig(t, cfg)
	dp.AddNeighborStatic(0, isServer, [6]byte{2, 2, 2, 2, 2, 6})
	if in, _ := natInject(t, dp, 1, asFragment(mkUDPPol(wanHost, isPFExt, 4000, 5353), 0x5151, fragMF)); in == nil {
		t.Fatalf("first fragment dropped: %v", dp.Drops)
	}

	dp.SetNAT(NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "one", Internal: lanHost, External: natExt}},
		Frags:  ft,
	})
	before := dp.Nat.DNAT
	_, dst := fragOut(t, dp, 1, laterFragment(wanHost, isPFExt, protoUDP, 0x5151, false), "later fragment after the commit")
	if dst != isServer {
		t.Fatalf("later fragment addressed to %08x, want %08x", dst, isServer)
	}
	if dp.Panics != 0 {
		t.Fatalf("%d panics", dp.Panics)
	}
	if dp.Nat.DNAT != before+1 {
		t.Fatalf("DNAT counter moved by %d, want 1", dp.Nat.DNAT-before)
	}
	if len(dp.nat.rules) != 1 || dp.nat.rules[0].Hits != 0 {
		t.Fatalf("the fragment was counted on a rule of the new set: %+v", dp.nat.rules)
	}
}
