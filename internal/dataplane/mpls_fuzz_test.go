package dataplane

// MPLS parsing robustness (docs/DESIGN-ROBUSTNESS.md phase 1, extended to the
// label stack): mpls-input walks attacker-controlled label words, and both the
// flow hash and the TTL-expiry bottom-of-stack search follow the S bit through
// them. None of it may panic, over-read, loop, or leak a buffer on any input.
//
// MPLS is vector-only (RunScalar panics by design), so this harness drives the
// vector path alone — the rest of the oracle is the same as fuzz_test.go: no
// panic (no recover here), and the pool whole afterwards.

import (
	"encoding/binary"
	"testing"
	"time"
)

// mplsFuzzRig is a small MPLS-enabled rig reaching every label disposition:
// swap, PHP (both EOS states), pop-to-v4, pop-to-v6, and a labelled IP route
// so imposition is reachable from the same frame stream.
func mplsFuzzRig(t testing.TB, bufSize int) *Dataplane {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, PoolSize: 128, BufSize: bufSize})
	dp.Pool.EnableDebug()
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.SetInterfaceAddr(1, 0xc6336401) // 198.51.100.1
	dp.AddNeighborStatic(1, 0xc6336402, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddNeighborStatic(0, 0x0a000009, [6]byte{0x02, 0, 0, 0, 0, 0x98})
	dp.AddRouteV4(0x0a000009, 32, 0x0a000009, 0)
	dp.AddNeighbor6Static(1, nh6, [6]byte{0x02, 0, 0, 0, 0, 0x97})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)
	dp.SetInterfaceMpls(0, true)
	dp.SetInterfaceMpls(1, true)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: 0xc6336402, IfID: 1, Out: []uint32{16002}}})
	dp.AddMplsSwap(16003, []MplsPath{{NextHop: 0xc6336402, IfID: 1, Out: []uint32{17000, 16002}}})
	dp.AddMplsSwap(16010, []MplsPath{{NextHop: 0x0a000009, IfID: 0}}) // PHP, v4 payload
	dp.AddMplsSwap(16011, []MplsPath{{NextHop6: nh6, V6: true, IfID: 1}})
	dp.AddMplsPop(16020, MplsPayloadV4, 0, true)
	dp.AddMplsPop(16021, MplsPayloadV6, 0, true)
	dp.AddRouteV4Labels(0xcb000000, 8, 0xc6336402, 1, []uint32{16101}) // 203.0.0.0/8 labelled
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	return dp
}

// mplsSurvives feeds one frame through the vector path on both ports and
// asserts the pool is whole afterwards.
func mplsSurvives(t testing.TB, frame []byte) {
	for _, port := range []uint16{0, 1} {
		bufSize, rx := fuzzBufSize(frame)
		dp := mplsFuzzRig(t, bufSize)
		src := &rawSource{pkts: [][]byte{append([]byte(nil), frame...)}, port: port}
		dp.RunVector(src, 64, 64)
		dp.RunPending()
		if dp.RxPackets != rx {
			t.Fatalf("%d packets went in, want %d (port %d, %d-byte frame)", dp.RxPackets, rx, port, len(frame))
		}
		if dp.Pool.NumFree() != dp.Pool.Cap() {
			t.Fatalf("buffer leak: NumFree %d != Cap %d (port %d, %d-byte frame % x)",
				dp.Pool.NumFree(), dp.Pool.Cap(), port, len(frame), frame)
		}
	}
}

// mplsEthFrame wraps label words (already encoded) + payload in an 0x8847
// Ethernet header.
func mplsEthFrame(words []uint32, payload []byte) []byte {
	f := make([]byte, EthHeaderLen+4*len(words)+len(payload))
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(f[6:12], []byte{0x02, 0xaa, 0, 0, 0, 9})
	binary.BigEndian.PutUint16(f[12:14], EtherTypeMPLS)
	for i, w := range words {
		binary.BigEndian.PutUint32(f[EthHeaderLen+i*4:], w)
	}
	copy(f[EthHeaderLen+4*len(words):], payload)
	return f
}

// mplsMalformedCorpus is the deterministic adversarial label-stack table.
// Each frame MUST be survived (no panic, no leak, no loop).
func mplsMalformedCorpus() map[string][]byte {
	c := map[string][]byte{}
	add := func(name string, b []byte) { c[name] = b }
	v4 := mplsPayload4(0x0a000005, 0x0a000009, 64, 1234)
	v6 := mplsPayload6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}, 64)

	// truncations at every boundary of the stack and the payload
	add("mpls-no-stack", mplsEthFrame(nil, nil))
	add("mpls-1byte", append(mplsEthFrame(nil, nil), 0x03))
	add("mpls-3bytes", append(mplsEthFrame(nil, nil), 0x03, 0xe8, 0x11))
	add("mpls-word-then-nothing", mplsEthFrame([]uint32{mplsWord(16001, 0, true, 64)}, nil))
	add("mpls-word-then-1byte", mplsEthFrame([]uint32{mplsWord(16020, 0, true, 64)}, []byte{0x45}))
	add("mpls-neos-truncated", mplsEthFrame([]uint32{mplsWord(16001, 0, false, 64)}, nil))
	add("mpls-v4-header-cut", mplsEthFrame([]uint32{mplsWord(16020, 0, true, 64)}, v4[:10]))
	add("mpls-v6-header-cut", mplsEthFrame([]uint32{mplsWord(16021, 0, true, 64)}, v6[:20]))

	// no bottom-of-stack anywhere: the walk must terminate on its own bound
	var noBos []uint32
	for i := 0; i < 40; i++ {
		noBos = append(noBos, mplsWord(16001, 0, false, 64))
	}
	add("mpls-no-bos-40-labels", mplsEthFrame(noBos, v4))
	add("mpls-no-bos-deep-known", mplsEthFrame(noBos[:20], nil))

	// TTL edges on every operation
	for _, lbl := range []uint32{16001, 16003, 16010, 16011, 16020, 16021} {
		for _, ttl := range []uint8{0, 1, 2, 255} {
			add("mpls-ttl-"+itoa(int(ttl))+"-label-"+itoa(int(lbl)),
				mplsEthFrame([]uint32{mplsWord(lbl, 0, true, ttl)}, v4))
		}
	}
	// TTL expiry with no IP under the stack (the BoS walk finds nothing usable)
	add("mpls-ttl1-garbage-payload", mplsEthFrame([]uint32{mplsWord(16001, 0, true, 1)}, []byte{0xff, 0xee, 0xdd}))
	add("mpls-ttl1-neos-no-bos", mplsEthFrame(noBos[:12], nil))

	// payload/label family mismatches (a v6 packet under a v4 disposition, etc.)
	add("mpls-pop4-with-v6-payload", mplsEthFrame([]uint32{mplsWord(16020, 0, true, 64)}, v6))
	add("mpls-pop6-with-v4-payload", mplsEthFrame([]uint32{mplsWord(16021, 0, true, 64)}, v4))
	add("mpls-php-with-garbage", mplsEthFrame([]uint32{mplsWord(16010, 0, true, 64)}, []byte{0x99, 0x88}))
	add("mpls-php-neos-then-nothing", mplsEthFrame([]uint32{mplsWord(16010, 0, false, 64)}, nil))

	// reserved labels, unknown labels, and explicit-null chains
	for _, lbl := range []uint32{0, 1, 2, 3, 7, 13, 14, 15} {
		add("mpls-reserved-"+itoa(int(lbl))+"-eos", mplsEthFrame([]uint32{mplsWord(lbl, 0, true, 64)}, v4))
		add("mpls-reserved-"+itoa(int(lbl))+"-neos", mplsEthFrame([]uint32{mplsWord(lbl, 0, false, 64)}, v4))
	}
	add("mpls-unknown-label", mplsEthFrame([]uint32{mplsWord(999999, 0, true, 64)}, v4))
	add("mpls-max-label", mplsEthFrame([]uint32{mplsWord(0xfffff, 0, true, 64)}, v4))
	// a long chain of non-BoS explicit nulls: each pops and re-looks-up, so this
	// is the self-arc's loop bound under test
	var nullChain []uint32
	for i := 0; i < 30; i++ {
		nullChain = append(nullChain, mplsWord(0, 0, false, 64))
	}
	add("mpls-null-chain-30", mplsEthFrame(append(nullChain, mplsWord(16020, 0, true, 64)), v4))
	add("mpls-null-chain-no-end", mplsEthFrame(nullChain, nil))

	// deep-but-valid stacks (headroom pressure on swap-and-push)
	var deep []uint32
	for i := 0; i < 11; i++ {
		deep = append(deep, mplsWord(16001, 0, false, 64))
	}
	add("mpls-deep-then-swap-push", mplsEthFrame(append([]uint32{mplsWord(16003, 0, false, 64)}, deep...), v4))
	return c
}

func TestMplsMalformedCorpus(t *testing.T) {
	for name, frame := range mplsMalformedCorpus() {
		t.Run(name, func(t *testing.T) { mplsSurvives(t, frame) })
	}
}

func FuzzMplsInput(f *testing.F) {
	for _, frame := range mplsMalformedCorpus() {
		f.Add(frame)
	}
	f.Fuzz(func(t *testing.T, frame []byte) { mplsSurvives(t, frame) })
}
