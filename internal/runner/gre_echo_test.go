package runner

import (
	"encoding/binary"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// A ping of the router's own address that arrives through a GRE tunnel, on a
// running worker. The worker contains a panic in packet processing and counts
// it, so the batch is simply lost and nothing fails: the reply went to tx with
// the tunnel interface's port, 0xffff, and tx indexed its per-port counters
// with it. This test reads the counter the operator would.
func TestWorkerAnswersPingThroughGRE(t *testing.T) {
	const (
		local  = uint32(0x0a000001) // 10.0.0.1, the underlay address on port 1
		remote = uint32(0x0a000009) // 10.0.0.9, the tunnel's far end
		tunV4  = uint32(0x0aff0001) // 10.255.0.1, on the tunnel interface
		peerV4 = uint32(0x0aff0002) // 10.255.0.2, the far end's tunnel address
	)
	tunV6 := dataplane.IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0xfe, 15: 1}
	peerV6 := dataplane.IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0xfe, 15: 2}
	portMAC, nbrMAC := [6]byte{2, 0, 0, 0, 0xff, 1}, [6]byte{2, 0xdd, 0, 0, 0, 9}

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2, PoolSize: 256})
	w, stop := runWorker(dp, &stubIO{})
	defer stop()
	ask(w, func(dp *dataplane.Dataplane) {
		dp.SetPortMAC(1, portMAC)
		dp.SetInterfaceAddr(1, local)
		dp.AddNeighborStatic(1, remote, nbrMAC)
		dp.AddRouteV4(remote, 32, remote, 1)
		tun := dp.AddGRETunnel(local, remote, dataplane.GREOptions{})
		dp.SetInterfaceAddr(tun, tunV4)
		dp.SetInterfaceAddr6(tun, tunV6)
	})

	// sum16 is the one's-complement sum of b on top of sum, folded.
	sum16 := func(sum uint32, b []byte) uint16 {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		for sum > 0xffff {
			sum = (sum & 0xffff) + (sum >> 16)
		}
		return uint16(sum)
	}

	// echo4 / echo6: a bare echo request for the tunnel address, as a host
	// would send it (internal/dataplane/gre_echo_test.go holds the reply to
	// its request; this test is about the worker).
	echo4 := make([]byte, dataplane.IPv4HeaderLen+16)
	echo4[0] = 0x45
	binary.BigEndian.PutUint16(echo4[2:4], uint16(len(echo4)))
	echo4[8], echo4[9] = 64, 1
	binary.BigEndian.PutUint32(echo4[12:16], peerV4)
	binary.BigEndian.PutUint32(echo4[16:20], tunV4)
	binary.BigEndian.PutUint16(echo4[10:12], dataplane.ChecksumIPv4(echo4[:dataplane.IPv4HeaderLen]))
	icmp4 := echo4[dataplane.IPv4HeaderLen:]
	icmp4[0] = 8 // echo request
	binary.BigEndian.PutUint16(icmp4[4:6], 0x1d)
	binary.BigEndian.PutUint16(icmp4[6:8], 1)
	binary.BigEndian.PutUint16(icmp4[2:4], ^sum16(0, icmp4))

	echo6 := make([]byte, dataplane.IPv6HeaderLen+16)
	echo6[0] = 0x60
	binary.BigEndian.PutUint16(echo6[4:6], 16)
	echo6[6], echo6[7] = 58, 64
	copy(echo6[8:24], peerV6[:])
	copy(echo6[24:40], tunV6[:])
	icmp6 := echo6[dataplane.IPv6HeaderLen:]
	icmp6[0] = 128 // echo request
	binary.BigEndian.PutUint16(icmp6[4:6], 0x1d)
	binary.BigEndian.PutUint16(icmp6[6:8], 1)
	// the pseudo-header: both addresses, the ICMPv6 length, next header 58
	binary.BigEndian.PutUint16(icmp6[2:4], ^sum16(uint32(sum16(0, echo6[8:40]))+uint32(len(icmp6))+58, icmp6))
	if sum16(uint32(sum16(0, echo6[8:40]))+uint32(len(icmp6))+58, icmp6) != 0xffff || sum16(0, icmp4) != 0xffff {
		t.Fatal("the test's own echo requests do not checksum")
	}

	// arrival wraps one of them as the far end sends it: Ethernet, outer IPv4
	// with protocol 47, a GRE header with no options.
	arrival := func(inner []byte, greType uint16) []byte {
		const outer = dataplane.EthHeaderLen + dataplane.IPv4HeaderLen + 4
		p := make([]byte, outer+len(inner))
		copy(p[0:6], portMAC[:])
		copy(p[6:12], nbrMAC[:])
		binary.BigEndian.PutUint16(p[12:14], dataplane.EtherTypeIPv4)
		ip := p[dataplane.EthHeaderLen:]
		ip[0] = 0x45
		binary.BigEndian.PutUint16(ip[2:4], uint16(len(p)-dataplane.EthHeaderLen))
		ip[8], ip[9] = 64, 47
		binary.BigEndian.PutUint32(ip[12:16], remote)
		binary.BigEndian.PutUint32(ip[16:20], local)
		binary.BigEndian.PutUint16(ip[10:12], dataplane.ChecksumIPv4(ip[:dataplane.IPv4HeaderLen]))
		binary.BigEndian.PutUint16(ip[dataplane.IPv4HeaderLen+2:dataplane.IPv4HeaderLen+4], greType)
		copy(p[outer:], inner)
		return p
	}

	for _, tc := range []struct {
		name    string
		inner   []byte
		greType uint16
	}{
		{"ipv4-inner", echo4, 0x0800},
		{"ipv6-inner", echo6, 0x86dd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := arrival(tc.inner, tc.greType)
			var replies, outPort int
			// The command returns by a deferred close, not after the packet:
			// a panic in the graph ends the closure where it happened, and a
			// close after it would never run.
			done := make(chan struct{})
			w.post(func(dp *dataplane.Dataplane) {
				defer close(done)
				defer func() { dp.TxHook = nil }()
				dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, _ []byte) {
					replies++
					outPort = int(m.OutputIf)
				}
				id, ok := dp.Pool.Alloc()
				if !ok {
					t.Error("pool exhausted")
					return
				}
				copy(dp.Pool.Data(id)[dataplane.Headroom:], pkt)
				dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pkt)), 1)
				f := dp.GetFrame()
				f.Buffers[0] = id
				f.N = 1
				dp.SendFrame(dp.EthernetInput, f)
				dp.RunPending()
			})
			<-done
			var panics uint64
			ask(w, func(dp *dataplane.Dataplane) { panics = dp.Panics })
			if panics != 0 {
				t.Fatalf("the worker recovered %d panic(s) answering a ping through the tunnel", panics)
			}
			if replies != 1 || outPort != 1 {
				t.Fatalf("%d reply frame(s) left, the last on port %d: want 1 on port 1 (the underlay)", replies, outPort)
			}
		})
	}
}
