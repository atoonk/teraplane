package dataplane

import (
	"encoding/binary"
	"github.com/atoonk/teraplane/internal/wire"
	"math/rand"
	"testing"
)

// benchRoutedRig is the two-port router of the VRRP tests, with the LAN side
// optionally on a VLAN subinterface of port 0. It returns the dataplane and
// the interface the LAN frames come in on.
func benchRoutedRig(b *testing.B, lanVLAN wire.VLAN) (*Dataplane, uint16) {
	b.Helper()
	strictMAC(b)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, vrIfMAC)
	dp.SetPortMAC(1, vrUpMAC)
	lan := uint16(0)
	if lanVLAN != 0 {
		lan = dp.AddInterface(0, lanVLAN)
	}
	dp.SetInterfaceAddr(lan, vrOwn)
	dp.AddConnectedV4(0xc0000200, 24, lan)
	dp.SetInterfaceAddr6(lan, vrOwn6)
	dp.AddConnected6(mask6(vrOwn6, 64), 64, lan)
	dp.SetInterfaceAddr(1, vrUp)
	dp.AddConnectedV4(0xc6336400, 24, 1)
	dp.SetInterfaceAddr6(1, vrUp6)
	dp.AddConnected6(mask6(vrUp6, 64), 64, 1)
	dp.AddNeighborStatic(lan, vrHost, vrHostMAC)
	dp.AddNeighborStatic(1, vrFar, vrFarMAC)
	dp.AddNeighbor6Static(lan, vrHost6, vrHostMAC)
	dp.AddNeighbor6Static(1, vrFar6, vrFarMAC)
	return dp, lan
}

// benchFrames pushes pkt through the graph b.N times in bursts of 256.
func benchFrames(b *testing.B, dp *Dataplane, pkt []byte, wantTx bool) {
	b.Helper()
	const burst = 256
	b.ResetTimer()
	for n := 0; n < b.N; n += burst {
		f := dp.GetFrame()
		for i := 0; i < burst; i++ {
			id, ok := dp.Pool.Alloc()
			if !ok {
				b.Fatal("pool exhausted")
			}
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
			f.Buffers[i] = id
		}
		f.N = burst
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	b.StopTimer()
	if wantTx && dp.TxPackets == 0 {
		b.Fatalf("nothing forwarded: %v", dropNames(dp))
	}
}

// BenchmarkRoutedUntaggedIPv6 is the untagged IPv6 routed path, the one
// classifyEthSlow takes for everything that is not untagged IPv4.
func BenchmarkRoutedUntaggedIPv6(b *testing.B) {
	dp, _ := benchRoutedRig(b, 0)
	benchFrames(b, dp, vrFwd6(vrIfMAC), true)
}

// BenchmarkRoutedVLAN4 is a routed IPv4 frame arriving on a single-tag unit.
func BenchmarkRoutedVLAN4(b *testing.B) {
	dp, _ := benchRoutedRig(b, 100)
	pkt := mkIP4(vrIfMAC, vrHostMAC, 100, vrHost, vrFar, protoUDP, make([]byte, 8))
	benchFrames(b, dp, pkt, true)
}

// BenchmarkRoutedARPSlow is an ARP request for our address: the ARP node, off
// the fast path.
func BenchmarkRoutedARPSlow(b *testing.B) {
	dp, _ := benchRoutedRig(b, 0)
	p := make([]byte, 42)
	for i := 0; i < 6; i++ {
		p[i] = 0xff
	}
	copy(p[6:12], vrHostMAC[:])
	binary.BigEndian.PutUint16(p[12:14], 0x0806)
	binary.BigEndian.PutUint16(p[14:16], 1)
	binary.BigEndian.PutUint16(p[16:18], 0x0800)
	p[18], p[19] = 6, 4
	binary.BigEndian.PutUint16(p[20:22], 1)
	copy(p[22:28], vrHostMAC[:])
	binary.BigEndian.PutUint32(p[28:32], vrHost)
	binary.BigEndian.PutUint32(p[38:42], vrOwn)
	benchFrames(b, dp, p, false)
}

// qinqFrame is a routed IPv4 frame from vrHost to vrFar behind the S-tag outer
// and the C-tag inner.
func qinqFrame(outer, inner uint16) []byte {
	one := mkIP4(vrIfMAC, vrHostMAC, 100, vrHost, vrFar, protoUDP, make([]byte, 8))
	f := append([]byte(nil), one[:12]...)
	f = binary.BigEndian.AppendUint16(f, 0x88a8)
	f = binary.BigEndian.AppendUint16(f, outer)
	f = binary.BigEndian.AppendUint16(f, 0x8100)
	f = binary.BigEndian.AppendUint16(f, inner)
	return append(f, one[16:]...)
}

// benchFramesMany is benchFrames over a list of frames taken in turn, so the
// demux lookups do not hit one cache line.
func benchFramesMany(b *testing.B, dp *Dataplane, pkts [][]byte) {
	b.Helper()
	const burst = 256
	k := 0
	b.ResetTimer()
	for n := 0; n < b.N; n += burst {
		f := dp.GetFrame()
		for i := 0; i < burst; i++ {
			id, ok := dp.Pool.Alloc()
			if !ok {
				b.Fatal("pool exhausted")
			}
			pkt := pkts[k%len(pkts)]
			k++
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
			f.Buffers[i] = id
		}
		f.N = burst
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	b.StopTimer()
	if dp.TxPackets == 0 {
		b.Fatalf("nothing forwarded: %v", dropNames(dp))
	}
}

// BenchmarkRoutedQinQ is a routed IPv4 frame arriving behind two tags: on the
// only pair of the port, then on 4096 pairs (64 outer x 64 inner) met in
// scattered order, then on 4096 pairs spread over every service tag (4094 of
// them with one pair, two with two) where a table per tag would not fit a cache.
func BenchmarkRoutedQinQ(b *testing.B) {
	b.Run("1pair", func(b *testing.B) {
		dp, _ := benchRoutedRig(b, 0)
		dp.AddInterface(0, wire.Stacked(100, 20))
		benchFrames(b, dp, qinqFrame(100, 20), true)
	})
	b.Run("4096pairs", func(b *testing.B) {
		dp, _ := benchRoutedRig(b, 0)
		var pkts [][]byte
		for s := uint16(1); s <= 64; s++ {
			for c := uint16(1); c <= 64; c++ {
				dp.AddInterface(0, wire.Stacked(s, c))
				pkts = append(pkts, qinqFrame(s, c))
			}
		}
		rand.New(rand.NewSource(1)).Shuffle(len(pkts), func(i, j int) { pkts[i], pkts[j] = pkts[j], pkts[i] })
		benchFramesMany(b, dp, pkts)
	})
	b.Run("4096pairs-4094svc", func(b *testing.B) {
		dp, _ := benchRoutedRig(b, 0)
		var pkts [][]byte
		for i := 0; i < 4096; i++ {
			s, c := uint16(1+i%4094), uint16(1+i/4094)
			dp.AddInterface(0, wire.Stacked(s, c))
			pkts = append(pkts, qinqFrame(s, c))
		}
		rand.New(rand.NewSource(1)).Shuffle(len(pkts), func(i, j int) { pkts[i], pkts[j] = pkts[j], pkts[i] })
		benchFramesMany(b, dp, pkts)
	})
}

// BenchmarkRoutedVLAN4Beside is BenchmarkRoutedVLAN4 on a port that also has
// double-tagged units: the single-tag frame reads no more than it does on a
// port that has none, whichever protocol the service tag is of.
func BenchmarkRoutedVLAN4Beside(b *testing.B) {
	pkt := mkIP4(vrIfMAC, vrHostMAC, 100, vrHost, vrFar, protoUDP, make([]byte, 8))
	for _, c := range []struct {
		name string
		pair wire.VLAN
	}{
		{"none", 0},
		{"802.1ad", wire.Stacked(200, 5)},
		{"802.1q", wire.Stacked(300, 5).WithOuter8021Q()},
	} {
		b.Run(c.name, func(b *testing.B) {
			dp, _ := benchRoutedRig(b, 100)
			if c.pair != 0 {
				dp.AddInterface(0, c.pair)
			}
			benchFrames(b, dp, pkt, true)
		})
	}
}
