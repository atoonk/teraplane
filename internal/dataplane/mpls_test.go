package dataplane

import (
	"encoding/binary"
	"testing"
	"time"
)

// The MPLS rig: a PE/P hybrid with one IP access interface and two
// MPLS-enabled core interfaces. Documentation prefixes throughout
// (192.0.2.0/24 access, 198.51.100.0/24 and 203.0.113.0/24 core links).
//
//	if0  access: 192.0.2.1/24, host 192.0.2.5 + 2001:db8:1::5 resolved
//	if1  core A: 198.51.100.1/24, next hop 198.51.100.2 resolved, mpls on
//	if2  core B: 203.0.113.1/24, next hop 203.0.113.2 resolved, mpls on

const (
	mAccessIP = uint32(0xC0000201) // 192.0.2.1
	mHostIP   = uint32(0xC0000205) // 192.0.2.5
	mCoreAIP  = uint32(0xC6336401) // 198.51.100.1
	mCoreANH  = uint32(0xC6336402) // 198.51.100.2
	mCoreBIP  = uint32(0xCB007101) // 203.0.113.1
	mCoreBNH  = uint32(0xCB007102) // 203.0.113.2
)

var (
	mIf0MAC   = [6]byte{2, 0, 0, 0, 0, 1}
	mIf1MAC   = [6]byte{2, 0, 0, 0, 0, 2}
	mIf2MAC   = [6]byte{2, 0, 0, 0, 0, 3}
	mHostMAC  = [6]byte{2, 0xaa, 0, 0, 0, 5}
	mCoreAMAC = [6]byte{2, 0xbb, 0, 0, 0, 2}
	mCoreBMAC = [6]byte{2, 0xcc, 0, 0, 0, 2}
)

func mplsRig(t testing.TB) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(0, mIf0MAC)
	dp.SetPortMAC(1, mIf1MAC)
	dp.SetPortMAC(2, mIf2MAC)
	dp.SetInterfaceAddr(0, mAccessIP)
	dp.AddNeighborStatic(0, mHostIP, mHostMAC)
	dp.AddRouteV4(mHostIP, 32, mHostIP, 0)
	host6 := mkIP6(0x2001, 0x0db8, 1)
	host6[15] = 5
	dp.SetInterfaceAddr6(0, mkIP6(0x2001, 0x0db8, 1))
	dp.AddNeighbor6Static(0, host6, mHostMAC)
	dp.AddRoute6(host6, 128, host6, 0)
	dp.SetInterfaceAddr(1, mCoreAIP)
	dp.AddNeighborStatic(1, mCoreANH, mCoreAMAC)
	dp.SetInterfaceAddr(2, mCoreBIP)
	dp.AddNeighborStatic(2, mCoreBNH, mCoreBMAC)
	dp.SetInterfaceMpls(1, true)
	dp.SetInterfaceMpls(2, true)
	return dp
}

// mplsWord builds one label-stack word.
func mplsWord(label uint32, exp uint8, bos bool, ttl uint8) uint32 {
	w := label<<12 | uint32(exp&7)<<9 | uint32(ttl)
	if bos {
		w |= 0x100
	}
	return w
}

// mkMplsFrame builds an Ethernet 0x8847 frame carrying the label words and
// payload, addressed to dstMAC (the rig interface being injected on).
func mkMplsFrame(dstMAC [6]byte, words []uint32, payload []byte) []byte {
	f := make([]byte, EthHeaderLen+4*len(words)+len(payload))
	copy(f[0:6], dstMAC[:])
	copy(f[6:12], mCoreAMAC[:]) // the upstream LSR
	binary.BigEndian.PutUint16(f[12:14], EtherTypeMPLS)
	for i, w := range words {
		binary.BigEndian.PutUint32(f[EthHeaderLen+i*4:], w)
	}
	copy(f[EthHeaderLen+4*len(words):], payload)
	return f
}

// mplsPayload4 builds a bare IPv4/UDP packet (src/dst ports vary the flow).
func mplsPayload4(src, dst uint32, ttl uint8, sport uint16) []byte {
	ip := make([]byte, IPv4HeaderLen+8)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = ttl
	ip[9] = 17
	binary.BigEndian.PutUint32(ip[12:16], src)
	binary.BigEndian.PutUint32(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	binary.BigEndian.PutUint16(ip[20:22], sport)
	binary.BigEndian.PutUint16(ip[22:24], 4789)
	return ip
}

func mplsPayload6(dst IP6, hop uint8) []byte {
	ip := make([]byte, IPv6HeaderLen+8)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], 8)
	ip[6] = 17
	ip[7] = hop
	src := mkIP6(0x2001, 0x0db8, 9)
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst[:])
	binary.BigEndian.PutUint16(ip[40:42], 1234)
	binary.BigEndian.PutUint16(ip[42:44], 4789)
	return ip
}

// parseMplsOut decodes an egress 0x8847 frame: label words to BoS + payload.
func parseMplsOut(t *testing.T, out []byte) (words []uint32, payload []byte) {
	t.Helper()
	if et := binary.BigEndian.Uint16(out[12:14]); et != EtherTypeMPLS {
		t.Fatalf("egress EtherType = %#x, want 0x8847", et)
	}
	off := EthHeaderLen
	for {
		if off+4 > len(out) {
			t.Fatal("no bottom-of-stack in egress frame")
		}
		w := binary.BigEndian.Uint32(out[off : off+4])
		words = append(words, w)
		off += 4
		if w&0x100 != 0 {
			return words, out[off:]
		}
	}
}

func checkNoLeak(t *testing.T, dp *Dataplane) {
	t.Helper()
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d free of %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// --- LFIB structure ----------------------------------------------------------

func TestMplsFibReservedDefaults(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	f := dp.EnsureMplsFib()
	if l := f.lookup(mplsKey(0, true)); l.next != MplsNextIP4 || l.fibIdx != mplsDispIfBound {
		t.Fatalf("explicit-null v4 eos leaf = %+v", l)
	}
	if l := f.lookup(mplsKey(2, true)); l.next != MplsNextIP6 {
		t.Fatalf("explicit-null v6 eos leaf = %+v", l)
	}
	if l := f.lookup(mplsKey(0, false)); l.next != MplsNextLookup {
		t.Fatalf("explicit-null v4 neos leaf = %+v", l)
	}
	if l := f.lookup(mplsKey(1, true)); l.next != MplsNextDrop || l.errc != ErrMPLSReserved {
		t.Fatalf("router-alert leaf = %+v", l)
	}
	if l := f.lookup(mplsKey(3, false)); l.next != MplsNextDrop || l.errc != ErrMPLSReserved {
		t.Fatalf("implicit-null leaf = %+v", l)
	}
	// unconfigured space: zero leaf = drop
	if l := f.lookup(mplsKey(500000, true)); l.next != MplsNextDrop || l.errc != 0 {
		t.Fatalf("empty slot leaf = %+v", l)
	}
}

func TestMplsFibInstallReplaceDelete(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
	usedObj, _ := dp.MplsLblInUse()
	if usedObj != 2 { // one object per EOS state
		t.Fatalf("label objects after install = %d, want 2", usedObj)
	}
	// replace with a PHP (no objects)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2}})
	if used, _ := dp.MplsLblInUse(); used != 0 {
		t.Fatalf("label objects after PHP replace = %d, want 0", used)
	}
	dp.DeleteMplsLabel(16001)
	if len(dp.MplsRoutes()) != 0 {
		t.Fatalf("routes after delete: %v", dp.MplsRoutes())
	}
	if l := dp.mplsFib.lookup(mplsKey(16001, false)); l.next != MplsNextDrop {
		t.Fatalf("leaf survives delete: %+v", l)
	}
	// reserved / out-of-range labels refuse installation
	dp.AddMplsSwap(3, []MplsPath{{NextHop: mCoreBNH, IfID: 2}})
	dp.AddMplsPop(1<<20, MplsPayloadV4, 0, true)
	if len(dp.MplsRoutes()) != 0 {
		t.Fatalf("reserved/out-of-range labels installed: %v", dp.MplsRoutes())
	}
}

// --- transit ----------------------------------------------------------------

func TestMplsSwap(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 5, true, 60)}, mplsPayload4(mHostIP, 0x08080808, 64, 1000))
	out, meta := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatalf("not switched: drops %v", dp.Drops)
	}
	if meta.OutputIf != 2 {
		t.Fatalf("egress port = %d, want 2", meta.OutputIf)
	}
	if [6]byte(out[0:6]) != mCoreBMAC {
		t.Fatalf("egress dst MAC = %x, want core-B next hop", out[0:6])
	}
	words, payload := parseMplsOut(t, out)
	if len(words) != 1 {
		t.Fatalf("egress stack depth = %d, want 1", len(words))
	}
	if lbl := words[0] >> 12; lbl != 16002 {
		t.Fatalf("egress label = %d, want 16002", lbl)
	}
	if ttl := uint8(words[0]); ttl != 59 {
		t.Fatalf("egress label TTL = %d, want 59 (decremented)", ttl)
	}
	if exp := (words[0] >> 9) & 7; exp != 5 {
		t.Fatalf("egress TC = %d, want 5 (carried)", exp)
	}
	if payload[8] != 64 {
		t.Fatalf("inner IP TTL touched by transit: %d", payload[8])
	}
	if pk, _ := dp.MplsLabelCounter(16001, true); pk != 1 {
		t.Fatalf("per-label counter = %d, want 1", pk)
	}
	checkNoLeak(t, dp)
}

func TestMplsSwapNonBottom(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
	inner := mplsWord(26000, 0, true, 42)
	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, false, 60), inner}, mplsPayload4(mHostIP, 0x08080808, 64, 1))
	out, _ := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatalf("not switched: drops %v", dp.Drops)
	}
	words, _ := parseMplsOut(t, out)
	if len(words) != 2 {
		t.Fatalf("stack depth = %d, want 2", len(words))
	}
	if words[0]>>12 != 16002 || words[0]&0x100 != 0 {
		t.Fatalf("top word = %#x, want label 16002 non-BoS", words[0])
	}
	if words[1] != inner {
		t.Fatalf("inner label modified: %#x != %#x", words[1], inner)
	}
}

func TestMplsSwapAndPush(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{17000, 16002}}})
	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 3, true, 60)}, mplsPayload4(mHostIP, 0x08080808, 64, 1))
	out, _ := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatalf("not switched: drops %v", dp.Drops)
	}
	words, _ := parseMplsOut(t, out)
	if len(words) != 2 || words[0]>>12 != 17000 || words[1]>>12 != 16002 {
		t.Fatalf("egress stack = %#x, want [17000 16002]", words)
	}
	if words[1]&0x100 == 0 {
		t.Fatal("bottom word lost its S bit")
	}
	for _, w := range words {
		if uint8(w) != 59 || (w>>9)&7 != 3 {
			t.Fatalf("pushed word %#x: want TTL 59, TC 3 on the whole stack", w)
		}
	}
}

func TestMplsPHPBottom(t *testing.T) {
	dp := mplsRig(t)
	// PHP: pop and forward the exposed IPv4 packet toward core B
	dp.AddMplsSwap(16010, []MplsPath{{NextHop: mCoreBNH, IfID: 2}})
	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16010, 0, true, 60)}, mplsPayload4(mHostIP, 0x08080808, 64, 1))
	out, meta := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatalf("not forwarded: drops %v", dp.Drops)
	}
	if et := binary.BigEndian.Uint16(out[12:14]); et != EtherTypeIPv4 {
		t.Fatalf("PHP egress EtherType = %#x, want 0x0800 (label gone)", et)
	}
	if meta.OutputIf != 2 || [6]byte(out[0:6]) != mCoreBMAC {
		t.Fatalf("PHP egress wrong: port %d mac %x", meta.OutputIf, out[0:6])
	}
	ip := out[EthHeaderLen:]
	// uniform: min(ip 64, popped 60) = 60, then the IP hop decrements -> 59
	if ip[8] != 59 {
		t.Fatalf("PHP egress IP TTL = %d, want 59", ip[8])
	}
	if !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatal("PHP egress IP checksum invalid after TTL merge")
	}
	checkNoLeak(t, dp)
}

func TestMplsPHPNonBottom(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsSwap(16010, []MplsPath{{NextHop: mCoreBNH, IfID: 2}})
	pkt := mkMplsFrame(mIf1MAC,
		[]uint32{mplsWord(16010, 0, false, 60), mplsWord(26000, 0, true, 64)},
		mplsPayload4(mHostIP, 0x08080808, 64, 1))
	out, _ := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatalf("not forwarded: drops %v", dp.Drops)
	}
	words, _ := parseMplsOut(t, out)
	if len(words) != 1 || words[0]>>12 != 26000 {
		t.Fatalf("exposed stack = %#x, want [26000]", words)
	}
	// exposed label clamped to popped-1 (uniform, never inflate)
	if uint8(words[0]) != 59 {
		t.Fatalf("exposed label TTL = %d, want 59", uint8(words[0]))
	}
}

// --- disposition ------------------------------------------------------------

func TestMplsPopToIPv4(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsPop(16020, MplsPayloadV4, 0, true) // pop, look up in the ingress-bound table
	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16020, 0, true, 60)}, mplsPayload4(0x08080808, mHostIP, 64, 1))
	out, meta := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatalf("not disposed: drops %v", dp.Drops)
	}
	if meta.OutputIf != 0 || [6]byte(out[0:6]) != mHostMAC {
		t.Fatalf("disposed packet egress wrong: port %d mac %x", meta.OutputIf, out[0:6])
	}
	ip := out[EthHeaderLen:]
	if ip[8] != 59 { // min(64, 60) then the IP hop's decrement
		t.Fatalf("disposed IP TTL = %d, want 59", ip[8])
	}
	if !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatal("disposed IP checksum invalid")
	}
	if dp.Mpls.Disposed4 != 1 {
		t.Fatalf("Disposed4 = %d, want 1", dp.Mpls.Disposed4)
	}
	checkNoLeak(t, dp)
}

func TestMplsPopIntoVRF(t *testing.T) {
	dp := mplsRig(t)
	dp.BindInterfaceV4Fib(0, 7) // if0 lives in VRF 7
	// The destination must exist ONLY in VRF 7. Using the rig's own host
	// address would pass whichever table the disposition consulted, since the
	// rig already routes it in table 0 through the same interface and next
	// hop: the test would prove the packet forwarded, not that it forwarded
	// via the right table.
	const vrfOnly = uint32(0xC6120707)            // 198.18.7.7, reachable only in VRF 7
	dp.AddRouteV4(vrfOnly, 32, mHostIP, 0)        // if0 is bound to 7, so this lands in 7
	dp.AddMplsPop(16021, MplsPayloadV4, 7, false) // pop into VRF 7 explicitly
	dp.AddMplsPop(16022, MplsPayloadV4, 0, false) // pop into the default table

	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16021, 0, true, 60)}, mplsPayload4(0x08080808, vrfOnly, 64, 1))
	out, meta := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatalf("VRF disposition failed: drops %v", dp.Drops)
	}
	if meta.OutputIf != 0 || [6]byte(out[0:6]) != mHostMAC {
		t.Fatalf("VRF disposition egress wrong: port %d mac %x", meta.OutputIf, out[0:6])
	}
	if ip := out[EthHeaderLen:]; ip[8] != 59 || !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatalf("VRF disposition TTL/checksum wrong: ttl %d", ip[8])
	}

	// The discriminator: the same packet popped into the DEFAULT table must
	// miss, because that table has no route to a VRF-7-only destination.
	pkt = mkMplsFrame(mIf1MAC, []uint32{mplsWord(16022, 0, true, 60)}, mplsPayload4(0x08080808, vrfOnly, 64, 1))
	if out, _ := inject(t, dp, 1, pkt); out != nil {
		t.Fatalf("pop into the default table forwarded a destination only VRF 7 can reach")
	}
	if dp.Drops[ErrNoRoute] == 0 {
		t.Fatalf("want no-route for the default-table pop, drops = %v", dp.Drops)
	}
	checkNoLeak(t, dp)
}

func TestMplsExplicitNull(t *testing.T) {
	dp := mplsRig(t)
	// v4 explicit null (label 0, eos) terminates into the ingress table
	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(0, 0, true, 60)}, mplsPayload4(0x08080808, mHostIP, 64, 1))
	out, _ := inject(t, dp, 1, pkt)
	if out == nil || [6]byte(out[0:6]) != mHostMAC {
		t.Fatalf("v4 explicit-null not disposed: drops %v", dp.Drops)
	}
	// v6 explicit null (label 2, eos)
	host6 := mkIP6(0x2001, 0x0db8, 1)
	host6[15] = 5
	pkt = mkMplsFrame(mIf1MAC, []uint32{mplsWord(2, 0, true, 60)}, mplsPayload6(host6, 64))
	out, _ = inject(t, dp, 1, pkt)
	if out == nil || [6]byte(out[0:6]) != mHostMAC {
		t.Fatalf("v6 explicit-null not disposed: drops %v", dp.Drops)
	}
	if ip := out[EthHeaderLen:]; ip[7] != 59 { // min(64,60)-1
		t.Fatalf("v6 explicit-null hop limit = %d, want 59", ip[7])
	}
	// explicit null NOT at bottom: pop it, look up the next label
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
	pkt = mkMplsFrame(mIf1MAC,
		[]uint32{mplsWord(0, 0, false, 60), mplsWord(16001, 0, true, 60)},
		mplsPayload4(0x08080808, mHostIP, 64, 1))
	out, _ = inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatalf("null-over-label not switched: drops %v", dp.Drops)
	}
	if words, _ := parseMplsOut(t, out); words[0]>>12 != 16002 {
		t.Fatalf("inner label not switched after null pop: %#x", words)
	}
}

// --- imposition -------------------------------------------------------------

func TestMplsImposeV4(t *testing.T) {
	dp := mplsRig(t)
	dp.AddRouteV4Labels(0x08080000, 16, mCoreANH, 1, []uint32{16001})
	// an IP packet from the access host toward the labelled prefix
	f := make([]byte, EthHeaderLen)
	copy(f[0:6], mIf0MAC[:])
	copy(f[6:12], mHostMAC[:])
	binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
	f = append(f, mplsPayload4(mHostIP, 0x08080808, 64, 1000)...)
	out, meta := inject(t, dp, 0, f)
	if out == nil {
		t.Fatalf("not imposed: drops %v", dp.Drops)
	}
	if meta.OutputIf != 1 || [6]byte(out[0:6]) != mCoreAMAC {
		t.Fatalf("imposed egress wrong: port %d mac %x", meta.OutputIf, out[0:6])
	}
	words, payload := parseMplsOut(t, out)
	if len(words) != 1 || words[0]>>12 != 16001 {
		t.Fatalf("imposed stack = %#x, want [16001]", words)
	}
	if uint8(words[0]) != 63 { // IP TTL decremented at this hop, copied out
		t.Fatalf("imposed label TTL = %d, want 63", uint8(words[0]))
	}
	if payload[8] != 63 || !ChecksumValid(payload[:IPv4HeaderLen]) {
		t.Fatalf("inner TTL/checksum wrong after imposition: ttl %d", payload[8])
	}
	if dp.Mpls.Imposed != 1 {
		t.Fatalf("Imposed = %d, want 1", dp.Mpls.Imposed)
	}
	checkNoLeak(t, dp)
}

func TestMplsImposeTwoLabels(t *testing.T) {
	dp := mplsRig(t)
	dp.AddRouteV4Labels(0x08080000, 16, mCoreANH, 1, []uint32{17000, 24001})
	f := make([]byte, EthHeaderLen)
	copy(f[0:6], mIf0MAC[:])
	copy(f[6:12], mHostMAC[:])
	binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
	f = append(f, mplsPayload4(mHostIP, 0x08080808, 64, 1)...)
	out, _ := inject(t, dp, 0, f)
	if out == nil {
		t.Fatalf("not imposed: drops %v", dp.Drops)
	}
	words, _ := parseMplsOut(t, out)
	if len(words) != 2 || words[0]>>12 != 17000 || words[1]>>12 != 24001 {
		t.Fatalf("imposed stack = %#x, want [17000 24001]", words)
	}
	if words[0]&0x100 != 0 || words[1]&0x100 == 0 {
		t.Fatalf("S bits wrong: %#x", words)
	}
}

func TestMplsImposeV6(t *testing.T) {
	dp := mplsRig(t)
	dst6 := mkIP6(0x2001, 0x0db8, 0x99)
	dp.AddRoute6Labels(dst6, 64, IP6{}, 1, nil) // placeholder replaced below
	// install for real: next hop is v4-family core A? Use a v6 next hop on if1.
	nh6 := mkIP6(0x2001, 0x0db8, 0x51)
	nh6[15] = 2
	dp.SetInterfaceAddr6(1, mkIP6(0x2001, 0x0db8, 0x51))
	dp.AddNeighbor6Static(1, nh6, mCoreAMAC)
	dp.AddRoute6Labels(dst6, 64, nh6, 1, []uint32{16050})
	target := dst6
	target[15] = 9
	f := make([]byte, EthHeaderLen)
	copy(f[0:6], mIf0MAC[:])
	copy(f[6:12], mHostMAC[:])
	binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv6)
	f = append(f, mplsPayload6(target, 64)...)
	out, meta := inject(t, dp, 0, f)
	if out == nil {
		t.Fatalf("v6 not imposed: drops %v", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress port = %d, want 1", meta.OutputIf)
	}
	words, payload := parseMplsOut(t, out)
	if len(words) != 1 || words[0]>>12 != 16050 {
		t.Fatalf("imposed stack = %#x, want [16050]", words)
	}
	if uint8(words[0]) != 63 || payload[7] != 63 {
		t.Fatalf("v6 TTLs: label %d inner %d, want 63/63", uint8(words[0]), payload[7])
	}
}

func TestMplsImposeECMP(t *testing.T) {
	dp := mplsRig(t)
	dp.AddRouteV4MultiLabels(0x08080000, 16,
		[]uint32{mCoreANH, mCoreBNH}, []uint16{1, 2},
		[][]uint32{{16001}, {16002}}, nil)
	seen := map[uint32]int{}
	for sport := uint16(0); sport < 64; sport++ {
		f := make([]byte, EthHeaderLen)
		copy(f[0:6], mIf0MAC[:])
		copy(f[6:12], mHostMAC[:])
		binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
		f = append(f, mplsPayload4(mHostIP, 0x08080808, 64, 20000+sport)...)
		out, _ := inject(t, dp, 0, f)
		if out == nil {
			t.Fatalf("flow %d not imposed: drops %v", sport, dp.Drops)
		}
		words, _ := parseMplsOut(t, out)
		seen[words[0]>>12]++
	}
	if seen[16001] == 0 || seen[16002] == 0 {
		t.Fatalf("ECMP did not spread across labelled paths: %v", seen)
	}
	// cleanup releases the LB, both label objects, and their adjacencies
	dp.DeleteRouteV4(0x08080000, 16, 1)
	if used, _ := dp.MplsLblInUse(); used != 0 {
		t.Fatalf("label objects leak after route delete: %d", used)
	}
	if used, _ := dp.LBInUse(); used != 0 {
		t.Fatalf("LB leak after route delete: %d", used)
	}
	checkNoLeak(t, dp)
}

// --- errors / TTL ------------------------------------------------------------

func TestMplsErrors(t *testing.T) {
	dp := mplsRig(t)
	// unknown label
	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(40000, 0, true, 60)}, mplsPayload4(1, 2, 64, 1))
	if out, _ := inject(t, dp, 1, pkt); out != nil {
		t.Fatal("unknown label forwarded")
	}
	if dp.Drops[ErrMPLSNoLabel] != 1 {
		t.Fatalf("mpls-no-label = %d, want 1", dp.Drops[ErrMPLSNoLabel])
	}
	// reserved label (router alert)
	pkt = mkMplsFrame(mIf1MAC, []uint32{mplsWord(1, 0, true, 60)}, mplsPayload4(1, 2, 64, 1))
	inject(t, dp, 1, pkt)
	if dp.Drops[ErrMPLSReserved] != 1 {
		t.Fatalf("mpls-reserved = %d, want 1", dp.Drops[ErrMPLSReserved])
	}
	// TTL 0 on arrival
	pkt = mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, true, 0)}, mplsPayload4(1, 2, 64, 1))
	inject(t, dp, 1, pkt)
	if dp.Drops[ErrMPLSTTLExpired] != 1 {
		t.Fatalf("mpls-ttl-expired = %d, want 1", dp.Drops[ErrMPLSTTLExpired])
	}
	// MPLS on an interface without mpls enabled (if0)
	pkt = mkMplsFrame(mIf0MAC, []uint32{mplsWord(16001, 0, true, 60)}, mplsPayload4(1, 2, 64, 1))
	inject(t, dp, 0, pkt)
	if dp.Drops[ErrMPLSDisabled] != 1 {
		t.Fatalf("mpls-disabled = %d, want 1", dp.Drops[ErrMPLSDisabled])
	}
	// truncated stack
	pkt = mkMplsFrame(mIf1MAC, nil, []byte{0x00, 0x01})
	inject(t, dp, 1, pkt)
	if dp.Drops[ErrMPLSBadHeader] != 1 {
		t.Fatalf("mpls-bad-header = %d, want 1", dp.Drops[ErrMPLSBadHeader])
	}
	// MPLS multicast EtherType
	pkt = mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, true, 60)}, mplsPayload4(1, 2, 64, 1))
	binary.BigEndian.PutUint16(pkt[12:14], etherTypeMPLSMcast)
	inject(t, dp, 1, pkt)
	if dp.Drops[ErrMPLSUnsupported] != 1 {
		t.Fatalf("mpls-unsupported = %d, want 1", dp.Drops[ErrMPLSUnsupported])
	}
	checkNoLeak(t, dp)
}

func TestMplsTTLExpiryICMP(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
	// swap with TTL 1: this hop's decrement would zero it -> ICMP Time
	// Exceeded quoting the inner IP, returned toward the MPLS ingress.
	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, true, 1)}, mplsPayload4(0x08080808, mHostIP, 64, 1))
	out, meta := inject(t, dp, 1, pkt)
	if dp.Drops[ErrMPLSTTLExpired] != 1 {
		t.Fatalf("expired swap not dropped: %v", dp.Drops)
	}
	if out == nil {
		t.Fatal("no ICMP Time Exceeded emitted")
	}
	if meta.OutputIf != 1 {
		t.Fatalf("ICMP egress port = %d, want 1 (back toward ingress)", meta.OutputIf)
	}
	ip := out[EthHeaderLen:]
	if ip[9] != 1 || ip[IPv4HeaderLen] != 11 {
		t.Fatalf("not an ICMP Time Exceeded: proto %d type %d", ip[9], ip[IPv4HeaderLen])
	}
	if got := binary.BigEndian.Uint32(ip[16:20]); got != 0x08080808 {
		t.Fatalf("ICMP addressed to %08x, want the inner source", got)
	}
	if dp.TimeExceeded != 1 {
		t.Fatalf("TimeExceeded counter = %d", dp.TimeExceeded)
	}
	checkNoLeak(t, dp)
}

// --- ARP interplay -----------------------------------------------------------

func TestMplsArpParkAndFlap(t *testing.T) {
	dp := mplsRig(t)
	unresolved := uint32(0xCB007163) // 203.0.113.99: no static neighbor
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: unresolved, IfID: 2, Out: []uint32{16002}}})

	// first packet parks on the incomplete MPLS adjacency (post-mutation);
	// the only tx is the ARP request the park triggered
	pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, true, 60)}, mplsPayload4(0x08080808, mHostIP, 64, 1))
	if out, _ := inject(t, dp, 1, pkt); out != nil && binary.BigEndian.Uint16(out[12:14]) != etherTypeARP {
		t.Fatalf("forwarded through an unresolved adjacency (EtherType %#x)", out[12:14])
	}
	// resolution releases it through mpls-output with the label ON
	var out []byte
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
	dp.neighborUpdate(2, unresolved, mCoreBMAC, NeighborReachable, dp.now().Add(time.Minute))
	dp.RunPending()
	dp.TxHook = nil
	if out == nil {
		t.Fatalf("parked packet not released on resolution: drops %v", dp.Drops)
	}
	words, _ := parseMplsOut(t, out)
	if len(words) != 1 || words[0]>>12 != 16002 || uint8(words[0]) != 59 {
		t.Fatalf("released packet stack = %#x, want [16002] TTL 59", words)
	}

	// expiry flips the adjacency incomplete; re-resolution must restore the
	// MPLS link type (EtherType 0x8847), not degrade it to IPv4.
	dp.NeighborTick(dp.now().Add(2 * time.Minute))
	dp.neighborUpdate(2, unresolved, mCoreBMAC, NeighborReachable, dp.now().Add(time.Hour))
	pkt = mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, true, 60)}, mplsPayload4(0x08080808, mHostIP, 64, 2))
	out2, _ := inject(t, dp, 1, pkt)
	if out2 == nil {
		t.Fatalf("not forwarded after flap: drops %v", dp.Drops)
	}
	if et := binary.BigEndian.Uint16(out2[12:14]); et != EtherTypeMPLS {
		t.Fatalf("EtherType after re-resolution = %#x, want 0x8847", et)
	}
	checkNoLeak(t, dp)
}

func TestMplsAdjacencySiblings(t *testing.T) {
	dp := mplsRig(t)
	// an IP route and a labelled route through the SAME next hop must hold
	// distinct adjacencies (different EtherTypes) on one neighbor entry.
	dp.AddRouteV4(0x01010000, 16, mCoreANH, 1)
	dp.AddRouteV4Labels(0x08080000, 16, mCoreANH, 1, []uint32{16001})
	ipAdj := dp.adjacencyForNexthop(mCoreANH, 1)
	mplsAdj := dp.adjacencyForNexthopMpls(mCoreANH, 1)
	if ipAdj == mplsAdj {
		t.Fatal("IP and MPLS paths share one adjacency")
	}
	a, b := &dp.Adj[ipAdj], &dp.Adj[mplsAdj]
	if a.Mpls || !b.Mpls {
		t.Fatalf("Mpls flags wrong: ip=%v mpls=%v", a.Mpls, b.Mpls)
	}
	etOf := func(x *Adjacency) uint16 {
		rw := x.rw()
		return binary.BigEndian.Uint16(rw[len(rw)-2:])
	}
	if etOf(a) != EtherTypeIPv4 || etOf(b) != EtherTypeMPLS {
		t.Fatalf("EtherTypes wrong: ip %#x mpls %#x", etOf(a), etOf(b))
	}
}

// --- scalar-mode stance ------------------------------------------------------

func TestMplsScalarPanics(t *testing.T) {
	dp := mplsRig(t)
	defer func() {
		if recover() == nil {
			t.Fatal("RunScalar with MPLS configured did not panic")
		}
	}()
	dp.RunScalar(nil, 1, 1)
}
