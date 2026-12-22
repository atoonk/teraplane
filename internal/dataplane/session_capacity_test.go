package dataplane

import "testing"

func TestDNATShardLimitAllowsRefresh(t *testing.T) {
	s := NewLBDNATStore()
	s.maxPerShard = 1
	key := natSessKey{proto: protoUDP, srcA: 1, dstA: 2}
	other := key
	for other.srcA++; s.shard(other) != s.shard(key); other.srcA++ {
	}
	if !s.forward(key, 3, 0, 0, 1) || s.forward(other, 4, 0, 0, 2) || !s.forward(key, 3, 0, 0, 3) {
		t.Fatal("expected first key and its refresh only")
	}
	s.maybeSweep(lbDNATIdleNs + 4)
	if !s.forward(other, 4, 0, 0, lbDNATIdleNs+5) {
		t.Fatal("expiry did not release capacity")
	}
}

func TestPolicyShardLimitIsAtomic(t *testing.T) {
	s := NewPolConntrack(10, 10)
	k := natSessKey{proto: protoUDP, srcA: 1, dstA: 2}
	r := natSessKey{proto: protoUDP, srcA: 2, dstA: 1}
	for s.shard(k) != s.shard(r) {
		k.dstA++
		r.srcA = k.dstA
	}
	open := func() bool { return s.Open(protoUDP, k.srcA, k.dstA, 0, 0, 0, 0, 1, 0) }
	s.maxKeysPerShard = 1
	if open() || s.Established(k, 2, 64) || s.Established(r, 2, 64) {
		t.Fatal("partial session at capacity")
	}
	s.maxKeysPerShard = 2
	if !open() || !s.Established(k, 2, 64) || !s.Established(r, 2, 64) {
		t.Fatal("expected both keys")
	}
	if n := s.sweep(20); n != 1 || !open() {
		t.Fatal("expiry did not release both keys")
	}
}
