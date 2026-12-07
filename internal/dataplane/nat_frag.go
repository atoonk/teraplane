package dataplane

// Fragments through the NAT.
//
// Only the first fragment of a datagram carries the L4 header, so only the
// first fragment can be matched to a session, a port forward or an ICMP
// Identifier. The later fragments have to be translated the same way, and all
// they carry to say which datagram they belong to is (source, destination,
// protocol, IP Identification).
//
// So the first fragment's translation is remembered under that key for a few
// seconds, and a later fragment that finds it is rewritten to the same
// addresses: no session lookup, no port, no rule match of its own. That is
// what makes a reply larger than the path MTU reach a masqueraded host or a
// port-forwarded server; before it, every later fragment arrived with "ports"
// 0 and 0, matched nothing, and was delivered to the router itself.
//
// A later fragment that finds nothing (its first fragment was lost, or was
// handled after it) falls back to the address-only rules, which is what every
// later fragment got before this table existed.
//
// The table is shared by all workers: a NIC may hash the first fragment of a
// datagram on its ports and the rest on addresses alone, which puts them on
// different queues. It is small and fixed in size. A flood of first fragments
// can push live entries out, and the datagrams they belonged to are then lost
// the way they were always lost; it cannot grow, and it holds no session.

import (
	"encoding/binary"
	"math/bits"
	"sync"
	"time"
)

const (
	natFragBuckets = 1024 // power of two
	natFragWays    = 4
	// natFragTTL is how long a first fragment's translation is kept. The later
	// fragments of a datagram follow it within microseconds on any real path;
	// the allowance is for a slow link, not for reassembly.
	natFragTTL = int64(2 * time.Second)
)

// natFragKey names one datagram as its fragments present it on arrival.
type natFragKey struct {
	src, dst uint32
	vrf, id  uint16
	proto    uint8
}

func (k natFragKey) bucket() uint32 {
	h := k.src*0x9e3779b1 ^ bits.RotateLeft32(k.dst*0x85ebca6b, 13)
	h ^= (uint32(k.id)<<16 | uint32(k.vrf)<<8 | uint32(k.proto)) * 0xc2b2ae35
	h ^= h >> 15
	h *= 0x2c1b3c6d
	h ^= h >> 13
	return h & (natFragBuckets - 1)
}

// natFragEntry is what the first fragment was turned into.
type natFragEntry struct {
	key      natFragKey
	src, dst uint32 // the addresses the first fragment left with
	at       int64  // wall nanoseconds; 0 = empty
	// ruleS and ruleD are the rules that rewrote the source and the destination
	// (-1 for none), so later fragments are counted where the first one was.
	ruleS, ruleD int32
	steerTo      uint16 // the interface whose table the lookup was steered to
	steer        bool
}

type natFragBucket struct {
	mu   sync.Mutex
	next uint8
	e    [natFragWays]natFragEntry
}

// NATFragTable remembers how the first fragment of a datagram was translated.
// One is shared by every worker of a runner.
type NATFragTable struct {
	b [natFragBuckets]natFragBucket
}

// NewNATFragTable builds an empty fragment table.
func NewNATFragTable() *NATFragTable { return &NATFragTable{} }

// record stores a first fragment's translation, replacing an entry for the
// same datagram, else an expired one, else the oldest in the bucket.
func (ft *NATFragTable) record(e natFragEntry) {
	b := &ft.b[e.key.bucket()]
	b.mu.Lock()
	slot := -1
	for i := range b.e {
		if b.e[i].at != 0 && b.e[i].key == e.key {
			slot = i
			break
		}
		if slot < 0 && (b.e[i].at == 0 || e.at-b.e[i].at > natFragTTL) {
			slot = i
		}
	}
	if slot < 0 {
		slot = int(b.next)
		b.next = (b.next + 1) % natFragWays
	}
	b.e[slot] = e
	b.mu.Unlock()
}

// lookup finds the translation a later fragment should follow.
func (ft *NATFragTable) lookup(k natFragKey, now int64) (natFragEntry, bool) {
	b := &ft.b[k.bucket()]
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.e {
		if e := &b.e[i]; e.at != 0 && e.key == k {
			if now-e.at > natFragTTL {
				return natFragEntry{}, false
			}
			return *e, true
		}
	}
	return natFragEntry{}, false
}

// natTranslateFragment is natTranslate for a packet that is part of a
// fragmented datagram (More Fragments set, or a nonzero offset). The caller has
// checked that the IPv4 header is there.
func (dp *Dataplane) natTranslateFragment(id BufferID, m *PacketBuffer, role uint8, t *natTable, now int64, nowSec uint32) int {
	data := dp.Pool.Bytes(id, m)
	l3 := int(m.L3Off)
	ihl := int(data[l3]&0x0f) * 4
	proto := data[l3+9]
	key := natFragKey{
		src:   binary.BigEndian.Uint32(data[l3+12:]),
		dst:   binary.BigEndian.Uint32(data[l3+16:]),
		vrf:   dp.v4FibIdx(m.InputIf),
		id:    binary.BigEndian.Uint16(data[l3+4:]),
		proto: proto,
	}
	if now == 0 {
		now = time.Now().UnixNano() // static-only NAT keeps no per-frame clock
	}

	if !ipv4FirstFragment(data, l3) {
		e, ok := t.frags.lookup(key, now)
		if !ok {
			// No first fragment on record: the address-only rules decide.
			return dp.natTranslateWhole(id, m, role, t, now, nowSec)
		}
		if proto == protoTCP || proto == protoUDP {
			dp.FragNoL4++
		}
		partial := m.GSOType != 0
		if e.dst != key.dst {
			dp.natRewrite(data, l3, ihl, proto, true, natTarget{addr: e.dst}, partial)
			dp.natFragCount(t, e.ruleD, m, false)
		}
		if e.src != key.src {
			dp.natRewrite(data, l3, ihl, proto, false, natTarget{addr: e.src}, partial)
			dp.natFragCount(t, e.ruleS, m, true)
		}
		if e.steer {
			dp.Pool.steerLookup(m, e.steerTo)
		}
		return natDone
	}

	// The first fragment: translated like any packet, then remembered.
	inIf := m.InputIf
	dp.natRuleS, dp.natRuleD = -1, -1
	r := dp.natTranslateWhole(id, m, role, t, now, nowSec)
	if r != natDone {
		return r
	}
	t.frags.record(natFragEntry{
		key:     key,
		src:     binary.BigEndian.Uint32(data[l3+12:]),
		dst:     binary.BigEndian.Uint32(data[l3+16:]),
		at:      now,
		ruleS:   dp.natRuleS,
		ruleD:   dp.natRuleD,
		steerTo: m.InputIf,
		steer:   m.InputIf != inIf,
	})
	return natDone
}

// natTranslateWhole runs natTranslate on a fragment as if it were a whole
// packet. The flag is cleared by defer: a worker recovers from a panic in a
// node, and a flag left set would switch fragment handling off for good.
func (dp *Dataplane) natTranslateWhole(id BufferID, m *PacketBuffer, role uint8, t *natTable, now int64, nowSec uint32) int {
	dp.natInFrag = true
	defer func() { dp.natInFrag = false }()
	return dp.natTranslate(id, m, role, t, now, nowSec)
}

// natFragCount counts a later fragment against the rule its first fragment
// used. The table outlives a commit, so a rule index recorded before one is
// checked against the rule set of now.
func (dp *Dataplane) natFragCount(t *natTable, rule int32, m *PacketBuffer, snat bool) {
	if rule >= 0 && int(rule) < len(t.rules) {
		dp.natCount(t, int(rule), m, snat)
		return
	}
	if snat {
		dp.Nat.SNAT++
	} else {
		dp.Nat.DNAT++
	}
}
