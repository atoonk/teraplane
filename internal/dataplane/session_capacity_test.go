package dataplane

import "testing"

func TestDNATLimitAllowsRefresh(t *testing.T) {
	s := NewLBDNATStore()
	s.SetLimit(1)
	key := natSessKey{proto: protoUDP, srcA: 1, dstA: 2}
	other := natSessKey{proto: protoUDP, srcA: 1, dstA: 3}
	if s.forward(key, 3, 0, 0, 1) != lbDNATOK || s.forward(other, 4, 0, 0, 2) != lbDNATFull || s.forward(key, 3, 0, 0, 3) != lbDNATOK {
		t.Fatal("expected first key and its refresh only")
	}
	s.sweep(lbDNATIdleNs + 4)
	if s.forward(other, 4, 0, 0, lbDNATIdleNs+5) != lbDNATOK {
		t.Fatal("expiry did not release capacity")
	}
}

func TestPolicyLimitIsAtomic(t *testing.T) {
	s := NewPolConntrack(10, 10)
	s.SetLimit(1)
	k := natSessKey{proto: protoUDP, srcA: 1, dstA: 2}
	r := natSessKey{proto: protoUDP, srcA: 2, dstA: 1}
	other := natSessKey{proto: protoUDP, srcA: 3, dstA: 4}
	open := func(k natSessKey) bool {
		return s.Open(protoUDP, k.srcA, k.dstA, 0, 0, 0, 0, 1, 0, 0) == PolOpenCreated
	}
	if !open(other) {
		t.Fatal("the first session was not created")
	}
	if open(k) || s.Established(k, 2, 64) || s.Established(r, 2, 64) {
		t.Fatal("partial session at capacity")
	}
	s.SetLimit(2)
	if !open(k) || !s.Established(k, 2, 64) || !s.Established(r, 2, 64) {
		t.Fatal("expected both keys")
	}
	if n := s.sweep(20); n != 2 || !open(k) {
		t.Fatal("expiry did not release both keys")
	}
}
