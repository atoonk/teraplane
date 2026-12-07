package dataplane_test

// Capstone end-to-end for ECMP: config TEXT -> RIB best-path/resolution -> FIB
// ops -> dataplane multipath install -> forwarding. Threads the whole control ->
// data path (this test lives in an external package so it can import config and
// rib without an import cycle).

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	dp "github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
)

// ifIndex maps a config device name "ethN" to dataplane ifID N.
func ifIndex(lif config.LogicalIf) uint16 {
	n, _ := strconv.Atoi(strings.TrimPrefix(lif.Device, "eth"))
	return uint16(n)
}

func be32(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

// buildMirrors derives the connected+local RIB entries from the config's
// interface addresses (what the engine's SyncConnected does).
func buildMirrors(cfg *config.Config) []rib.Entry {
	var out []rib.Entry
	for name, ifc := range cfg.Interfaces {
		lif := config.LogicalIf{Device: name}
		for _, a := range ifc.Addrs {
			out = append(out,
				rib.Entry{Table: "main", Prefix: a.Masked(), Source: rib.SourceConnected, If: lif},
				rib.Entry{Table: "main", Prefix: netip.PrefixFrom(a.Addr(), a.Addr().BitLen()), Source: rib.SourceLocal, If: lif})
		}
	}
	return out
}

func TestECMPConfigToForwarding(t *testing.T) {
	src := `interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; }
    eth1 { driver afpacket; address 10.0.1.1/24; }
    eth2 { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main {
        route 1.0.0.0/8 {
            next-hop 10.0.0.2;
            next-hop 10.0.1.2;
            next-hop 10.0.2.2;
        }
    }
}
`
	cfg, err := config.Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}

	// control plane: RIB resolves the three next hops to three on-link paths.
	r := rib.New()
	r.SyncConnected(buildMirrors(cfg.Effective()))
	statics := []rib.Entry{}
	for _, rt := range cfg.Routing.Tables["main"].Routes {
		statics = append(statics, rib.Entry{Table: "main", Prefix: netip.MustParsePrefix("1.0.0.0/8"),
			NextHop: rt.NextHop, NextHops: rt.NextHops, Source: rib.SourceStatic})
	}
	ops, err := r.SyncSource(rib.SourceStatic, statics)
	if err != nil {
		t.Fatalf("sync static: %v", err)
	}
	var add *rib.Op
	for i := range ops {
		if ops[i].Add && ops[i].Prefix.Bits() == 8 {
			add = &ops[i]
		}
	}
	if add == nil || len(add.Paths) != 3 {
		t.Fatalf("RIB did not produce a 3-path ECMP op: %v", ops)
	}

	// data plane: set up matching interfaces + static neighbors, then apply the op
	// exactly as runner.ApplyRoutes does.
	d := dp.NewForwarder(dp.Config{Routes: -1, Outputs: 4})
	macs := map[uint16][6]byte{}
	for i := uint16(0); i < 3; i++ {
		d.SetPortMAC(i, [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
		d.SetInterfaceAddr(i, 0x0a000001+uint32(i)<<8)
		macs[i] = [6]byte{2, 0xaa, 0, 0, 0, byte(i + 1)}
		d.AddNeighborStatic(i, 0x0a000002+uint32(i)<<8, macs[i])
	}
	nh := make([]uint32, len(add.Paths))
	ifs := make([]uint16, len(add.Paths))
	for i, p := range add.Paths {
		nh[i] = be32(p.NextHop)
		ifs[i] = ifIndex(p.If)
	}
	d.AddRouteV4Multi(be32(add.Prefix.Addr())&0xff000000, 8, nh, ifs)

	// forward: flows spread across all three configured next hops.
	seen := map[[6]byte]int{}
	const N = 300
	for i := 0; i < N; i++ {
		pkt := mkFlow(0x01020304, flowSrc(i), uint16(1024+i))
		out := forward(t, d, 0, pkt)
		if out == nil {
			t.Fatalf("flow %d dropped", i)
		}
		var m [6]byte
		copy(m[:], out[0:6])
		seen[m]++
	}
	for i := uint16(0); i < 3; i++ {
		if seen[macs[i]] == 0 {
			t.Fatalf("configured next hop %d received no traffic: %v", i, seen)
		}
	}
}

// TestWeightedECMPConfigToForwarding: `next-hop <ip> weight <n>` in config text
// threads through parse -> HopWeights -> RIB (Path.Weight) -> dataplane weighted LB
// -> forwarding, and the on-wire per-path share tracks the configured weights.
func TestWeightedECMPConfigToForwarding(t *testing.T) {
	src := `interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; }
    eth1 { driver afpacket; address 10.0.1.1/24; }
    eth2 { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main {
        route 1.0.0.0/8 {
            next-hop 10.0.0.2 weight 1;
            next-hop 10.0.1.2 weight 1;
            next-hop 10.0.2.2 weight 6;
        }
    }
}
`
	cfg, err := config.Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	rt := cfg.Routing.Tables["main"].Routes[netip.MustParsePrefix("1.0.0.0/8")]

	r := rib.New()
	r.SyncConnected(buildMirrors(cfg.Effective()))
	ops, err := r.SyncSource(rib.SourceStatic, []rib.Entry{{
		Table: "main", Prefix: netip.MustParsePrefix("1.0.0.0/8"),
		NextHop: rt.NextHop, NextHops: rt.NextHops, Weights: rt.HopWeights(), Source: rib.SourceStatic,
	}})
	if err != nil {
		t.Fatalf("sync static: %v", err)
	}
	var add *rib.Op
	for i := range ops {
		if ops[i].Add && ops[i].Prefix.Bits() == 8 {
			add = &ops[i]
		}
	}
	if add == nil || len(add.Paths) != 3 {
		t.Fatalf("RIB did not produce a 3-path ECMP op: %v", ops)
	}

	d := dp.NewForwarder(dp.Config{Routes: -1, Outputs: 4})
	macs := map[uint16][6]byte{}
	for i := uint16(0); i < 3; i++ {
		d.SetPortMAC(i, [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
		d.SetInterfaceAddr(i, 0x0a000001+uint32(i)<<8)
		macs[i] = [6]byte{2, 0xaa, 0, 0, 0, byte(i + 1)}
		d.AddNeighborStatic(i, 0x0a000002+uint32(i)<<8, macs[i])
	}
	nh := make([]uint32, len(add.Paths))
	ifs := make([]uint16, len(add.Paths))
	weights := make([]uint16, len(add.Paths))
	for i, p := range add.Paths {
		nh[i] = be32(p.NextHop)
		ifs[i] = ifIndex(p.If)
		weights[i] = p.Weight
	}
	d.AddRouteV4MultiW(be32(add.Prefix.Addr())&0xff000000, 8, nh, ifs, weights)

	// path-3 (weight 6, 75% share) must carry far more than the two weight-1 paths.
	seen := map[[6]byte]int{}
	const N = 4000
	byIf := map[uint16][6]byte{}
	for i := uint16(0); i < 3; i++ {
		byIf[i] = macs[i]
	}
	for i := 0; i < N; i++ {
		out := forward(t, d, 0, mkFlow(0x01020304, flowSrc(i), uint16(1024+i)))
		if out == nil {
			t.Fatalf("flow %d dropped", i)
		}
		var m [6]byte
		copy(m[:], out[0:6])
		seen[m]++
	}
	share := func(i uint16) float64 { return float64(seen[macs[i]]) / float64(N) }
	if s := share(2); s < 0.68 || s > 0.82 { // ideal 75%
		t.Errorf("weight-6 path share %.1f%%, want ~75%%", s*100)
	}
	if seen[macs[0]] == 0 || seen[macs[1]] == 0 {
		t.Fatalf("a weight-1 path was black-holed: %v", seen)
	}
}

// TestRecursiveECMPForwardsLikeDirect: a route recursing through a multipath
// underlay, after RIB flattening, forwards BYTE-FOR-BYTE identically to a direct
// multipath route over the same on-link hops — for every flow (path selection and
// rewrite are identical). This is the Phase-3 differential at the forwarding layer.
func TestRecursiveECMPForwardsLikeDirect(t *testing.T) {
	// Build the RIB directly: recursion is a control-plane construct fed by dynamic
	// sources (BGP/ephemeral), so static config-file recursive next-hops are rejected
	// by config validation — we exercise the RIB→dataplane flattening here.
	lifA := config.LogicalIf{Device: "eth0"}
	lifB := config.LogicalIf{Device: "eth1"}
	r := rib.New()
	r.SyncConnected([]rib.Entry{
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.0.0/24"), Source: rib.SourceConnected, If: lifA},
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.0.1/32"), Source: rib.SourceLocal, If: lifA},
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.1.0/24"), Source: rib.SourceConnected, If: lifB},
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.1.1/32"), Source: rib.SourceLocal, If: lifB},
	})
	ops, err := r.SyncSource(rib.SourceStatic, []rib.Entry{
		{Table: "main", Prefix: netip.MustParsePrefix("10.9.0.0/16"), // underlay ECMP over both links
			NextHops: []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.1.2")},
			Source:   rib.SourceStatic},
		{Table: "main", Prefix: netip.MustParsePrefix("6.6.0.0/16"), // recursive through the underlay
			NextHop: netip.MustParseAddr("10.9.0.5"), Source: rib.SourceStatic},
	})
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	recPfx := netip.MustParsePrefix("6.6.0.0/16")
	var recOp *rib.Op
	for i := range ops {
		if ops[i].Add && ops[i].Prefix == recPfx {
			recOp = &ops[i]
		}
	}
	if recOp == nil || len(recOp.Paths) != 2 {
		t.Fatalf("recursive route did not flatten to the 2-path underlay: %v", ops)
	}

	// two dataplanes with identical topology: one programmed from the recursive
	// route's flattened paths, one with a DIRECT multipath over the same hops.
	build := func() *dp.Dataplane {
		d := dp.NewForwarder(dp.Config{Routes: -1, Outputs: 4})
		for i := uint16(0); i < 2; i++ {
			d.SetPortMAC(i, [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
			d.SetInterfaceAddr(i, 0x0a000001+uint32(i)<<8) // 10.0.i.1
			d.AddNeighborStatic(i, 0x0a000002+uint32(i)<<8, [6]byte{2, 0xaa, 0, 0, 0, byte(i + 1)})
		}
		return d
	}
	dRec := build()
	nh := make([]uint32, len(recOp.Paths))
	ifs := make([]uint16, len(recOp.Paths))
	for i, p := range recOp.Paths {
		nh[i] = be32(p.NextHop)
		ifs[i] = ifIndex(p.If)
	}
	dRec.AddRouteV4Multi(be32(recPfx.Addr())&0xffff0000, 16, nh, ifs)

	dDir := build()
	dDir.AddRouteV4Multi(be32(recPfx.Addr())&0xffff0000, 16,
		[]uint32{0x0a000002, 0x0a000102}, []uint16{0, 1})

	for i := 0; i < 1000; i++ {
		pkt := func() []byte {
			return mkFlow(0x06060000|uint32(i&0xffff), flowSrc(i), uint16(1024+i))
		}
		a := forward(t, dRec, 0, pkt())
		b := forward(t, dDir, 0, pkt())
		if a == nil || b == nil {
			t.Fatalf("flow %d dropped (rec=%v dir=%v)", i, a != nil, b != nil)
		}
		if string(a) != string(b) {
			t.Fatalf("flow %d: recursive output != direct output\n rec %x\n dir %x", i, a, b)
		}
	}
}

// flowSrc is the i-th of a set of well-spread source addresses in 20.0.0.0/8
// (see the helper of the same name in fwd_test.go).
func flowSrc(i int) uint32 { return 0x14000000 | uint32(i)*2654435761>>8 }

// mkFlow / forward are minimal helpers local to this external test package.
func mkFlow(dst, src uint32, sport uint16) []byte {
	p := make([]byte, 14+20+8)
	copy(p[0:6], []byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	copy(p[6:12], []byte{0x02, 0xf1, 0, 0, 0, 9})
	binary.BigEndian.PutUint16(p[12:14], 0x0800)
	h := p[14:34]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], 28)
	h[8] = 64
	h[9] = 6
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], dp.ChecksumIPv4(h))
	binary.BigEndian.PutUint16(p[34:36], sport)
	binary.BigEndian.PutUint16(p[36:38], 80)
	return p
}

func forward(t *testing.T, d *dp.Dataplane, port uint16, pkt []byte) (out []byte) {
	t.Helper()
	id, ok := d.Pool.Alloc()
	if !ok {
		t.Fatal("pool exhausted")
	}
	copy(d.Pool.Data(id)[dp.Headroom:], pkt)
	d.Pool.Meta(id).Reset(dp.Headroom, uint16(len(pkt)), port)
	d.TxHook = func(_ dp.BufferID, _ *dp.PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
	f := d.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	d.SendFrame(d.EthernetInput, f)
	d.RunPending()
	d.TxHook = nil
	return out
}
