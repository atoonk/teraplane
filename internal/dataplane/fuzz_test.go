package dataplane

// Phase 1 of the robustness program (docs/DESIGN-ROBUSTNESS.md): packet-parsing
// fuzz + a deterministic malformed-packet corpus. Every parser consumes
// attacker-controlled wire bytes; none may panic, over-read past the packet, or
// leak a buffer, on any input.
//
// These harnesses drive the dataplane graph DIRECTLY (RunVector/RunScalar) with
// NO recover — the production recover backstop (runner) is deliberately absent
// here, so a parser panic surfaces as a test failure to be fixed at the root,
// not masked. The oracle for any frame: (1) no panic, (2) the buffer pool is
// whole afterwards (NumFree == Cap — no leak), on BOTH the vector and scalar
// paths (they are separate parse implementations).

import (
	"testing"
	"time"
)

// fuzzRig builds a dual-stack dp that reaches as many parsers as possible from
// one frame: local v4+v6 addresses (→ ip*-local, icmp, ND/ARP), routes and
// neighbors (→ validate/lookup/rewrite/ttl/mtu), on two ports.
func fuzzRig(t testing.TB, bufSize int) *Dataplane {
	// small pool: a single-frame inject needs few buffers, and a fresh rig per
	// fuzz exec makes the default 8192-buffer pool the throughput bottleneck.
	// NumFree()==Cap() leak-checks correctly at any size.
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, PoolSize: 128, BufSize: bufSize})
	// Ownership checks + poison-on-free: a double-free or use-after-free found
	// by the fuzzer panics at the bug (no recover here), instead of surfacing
	// later as an unexplained leak-check failure.
	dp.Pool.EnableDebug()
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr(0, 0x0a000001) // 10.0.0.1 (local v4)
	dp.SetInterfaceAddr6(0, lanGw6)    // 2001:db8:1::1 (local v6)
	dp.AddNeighborStatic(1, 0xcb000002, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddRouteV4(0xcb000000, 8, 0xcb000002, 1)
	dp.AddNeighbor6Static(1, nh6, [6]byte{0x02, 0, 0, 0, 0, 0x98})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	return dp
}

// feedFrame runs one raw frame through a path (RunVector or RunScalar) on a
// fresh rig, with buffers that hold it if there are such, and asserts the buffer pool is whole afterwards. A panic in the
// parse propagates (no recover) and fails the test — which is the point.
func feedFrame(t testing.TB, vector bool, port uint16, frame []byte) {
	bufSize, rx := fuzzBufSize(frame)
	dp := fuzzRig(t, bufSize)
	src := &rawSource{pkts: [][]byte{append([]byte(nil), frame...)}, port: port}
	if vector {
		dp.RunVector(src, 64, 64)
	} else {
		dp.RunScalar(src, 64, 64)
	}
	dp.RunPending()
	if dp.RxPackets != rx {
		t.Fatalf("%d packets went in, want %d (path vector=%v, %d-byte frame)", dp.RxPackets, rx, vector, len(frame))
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: NumFree %d != Cap %d (path vector=%v, %d-byte frame % x)",
			dp.Pool.NumFree(), dp.Pool.Cap(), vector, len(frame), frame)
	}
}

// fuzzBufSize is the least size of a buffer that holds frame, and how many packets the
// router then gets: none if there is no such size.
func fuzzBufSize(frame []byte) (bufSize int, packets uint64) {
	for _, bufSize = range poolTiers {
		if len(frame) <= bufSize-Headroom {
			return bufSize, 1
		}
	}
	return bufSize, 0
}

// survives feeds a frame through both the vector and scalar parse paths on two
// ingress ports (routed and, via port 0, local/bridge-adjacent).
func survives(t testing.TB, frame []byte) {
	for _, vec := range []bool{true, false} {
		for _, port := range []uint16{0, 1} {
			feedFrame(t, vec, port, frame)
		}
	}
}

// --- the malformed corpus (deterministic; always runs, incl. in `make robustness`)

// malformedCorpus is a table of adversarial frames. Each MUST be survived (no
// panic, no leak). Named so a failure points at the class. Also used to seed the
// fuzzers.
func malformedCorpus() map[string][]byte {
	c := map[string][]byte{}
	add := func(name string, b []byte) { c[name] = b }

	// truncations at every boundary
	add("empty", []byte{})
	add("one-byte", []byte{0x08})
	add("eth-only", make([]byte, 14))
	add("eth-vlan-truncated", []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x00})
	add("ipv4-1byte", append(make([]byte, 14), 0x45))
	add("ipv4-truncated-header", append(ethV4Prefix(), 0x45, 0, 0, 20)) // claims 20 but header cut
	add("ipv6-truncated", append(ethV6Prefix(), 0x60, 0, 0, 0))

	// IPv4 header abuse
	add("ipv4-ihl-0", ipv4Raw(0x40, 20, 6, 0, 0))  // IHL=0
	add("ipv4-ihl-15", ipv4Raw(0x4f, 60, 6, 0, 0)) // IHL=15 (options — rejected)
	add("ipv4-totlen-huge", ipv4Raw(0x45, 0xffff, 6, 0, 0))
	add("ipv4-totlen-under", ipv4Raw(0x45, 10, 6, 0, 0)) // totlen < header

	// IPv6 payload-length abuse — the icmpLocal6 crasher and its neighbors
	for _, plen := range []uint16{0, 1, 4, 7, 8, 0xffff} {
		add("icmp6-plen-"+itoa(int(plen)), icmp6ToLocal(plen))
	}
	// ND with an option that under-runs the real packet length
	add("nd-option-overrun", ndShortOption())

	// fragments (non-first) claiming TCP/UDP — must not read garbage ports
	add("ipv4-frag-nonfirst-tcp", ipv4FragTCP(0x0100)) // frag offset != 0
	add("ipv4-frag-first-mf-tcp", ipv4FragTCP(0x2000)) // MF set, offset 0

	// IPv6 extension header in front of "TCP"
	add("ipv6-hopbyhop-tcp", ipv6HopByHopTCP())
	return c
}

func TestMalformedCorpus(t *testing.T) {
	for name, frame := range malformedCorpus() {
		t.Run(name, func(t *testing.T) { survives(t, frame) })
	}
}

// TestFuzzSourceRefusesWhatDoesNotFit: a frame may fill its buffer to the last byte. One
// that is longer is used up and nothing else happens.
func TestFuzzSourceRefusesWhatDoesNotFit(t *testing.T) {
	for _, bufSize := range poolTiers {
		room := bufSize - Headroom
		dp := fuzzRig(t, bufSize)
		src := &rawSource{pkts: [][]byte{make([]byte, room+1), make([]byte, room), make([]byte, room+1)}}
		f := dp.GetFrame()
		if n := src.Read(dp, f, MaxFrame); n != 1 || f.N != 1 || len(src.pkts) != 0 {
			t.Fatalf("buffers of %d: %d packets in, %d left, want 1 and 0", bufSize, n, len(src.pkts))
		}
		if m := dp.Pool.Meta(f.Buffers[0]); int(m.Length) != room {
			t.Errorf("buffers of %d: took %d bytes, want %d", bufSize, m.Length, room)
		}
		if free := dp.Pool.NumFree(); free != dp.Pool.Cap()-1 {
			t.Errorf("buffers of %d: %d of %d free", bufSize, free, dp.Pool.Cap()-1)
		}
	}
}

// --- fuzzers (run under `go test -fuzz`; the seed corpus runs in normal mode)

func FuzzDataplaneVector(f *testing.F) {
	for _, frame := range malformedCorpus() {
		f.Add(frame)
	}
	// a couple of well-formed seeds so the mutator has valid structure to chew
	f.Add(mkIP4([6]byte{0x02, 0, 0, 0, 0, 1}, [6]byte{0x02, 0, 0, 0, 0, 9}, 0, 0x0a000009, 0xcb000009, 17, []byte{1, 2, 3, 4}))
	f.Add(mkV6(0, nh6, IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}, protoUDP, []byte{0, 1, 0, 2, 0, 8, 0, 0}, 64))
	f.Fuzz(func(t *testing.T, frame []byte) {
		feedFrame(t, true, 0, frame)
		feedFrame(t, true, 1, frame)
	})
}

func FuzzDataplaneScalar(f *testing.F) {
	for _, frame := range malformedCorpus() {
		f.Add(frame)
	}
	f.Fuzz(func(t *testing.T, frame []byte) {
		feedFrame(t, false, 0, frame)
		feedFrame(t, false, 1, frame)
	})
}
