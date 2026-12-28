package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// A claimed UDP port must receive the datagrams the PEER SENT, even when the
// kernel coalesced them into one super-datagram on the way in.
//
// This is the round-29 bug. With rx-udp-gro-forwarding on (the tuning
// tailscaled itself recommends on startup) an inbound WireGuard train arrives
// as one blob; delivering that blob whole means the tunnel tries to decrypt a
// train as a single packet and every packet of a sustained flow dies. TCP
// through the tunnel measured 3 Mbit/s against 4.7 Gbit/s with the offload off.
// There was no dataplane-level test of the claimed-port path at all, which is
// exactly how it shipped.

type capturingSink struct {
	got  [][]byte
	srcs []uint32
	dsts []uint32
	spor []uint16
}

func (c *capturingSink) Deliver(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int) {
	c.got = append(c.got, append([]byte(nil), payload...))
	c.srcs = append(c.srcs, srcIP)
	c.dsts = append(c.dsts, dstIP)
	c.spor = append(c.spor, srcPort)
}

type capturingSink6 struct{ got [][]byte }

func (c *capturingSink6) Deliver6(payload []byte, src IP6, srcPort uint16, dst IP6, worker int) {
	c.got = append(c.got, append([]byte(nil), payload...))
}

// udpGROFrame builds an Ethernet/IPv4/UDP frame whose payload is n datagrams of
// dgram bytes (the last optionally short), as the kernel hands one up with
// VIRTIO_NET_HDR_GSO_UDP_L4 set.
func udpGROFrame(dgram, n, lastLen int) (frame []byte, want [][]byte) {
	payLen := (n-1)*dgram + lastLen
	frame = make([]byte, 14+20+8+payLen)
	binary.BigEndian.PutUint16(frame[12:14], EtherTypeIPv4)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+payLen))
	ip[8], ip[9] = 64, protoUDP
	binary.BigEndian.PutUint32(ip[12:16], 0x0a000005)
	binary.BigEndian.PutUint32(ip[16:20], 0x0a000001)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:20]))
	udp := frame[34:]
	binary.BigEndian.PutUint16(udp[0:2], 41641)
	binary.BigEndian.PutUint16(udp[2:4], 42101)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+payLen))
	pay := frame[42:]
	for i := 0; i < n; i++ {
		l := dgram
		if i == n-1 {
			l = lastLen
		}
		d := make([]byte, l)
		for j := range d {
			d[j] = byte(i*31 + j) // each datagram distinguishable
		}
		copy(pay[i*dgram:], d)
		want = append(want, d)
	}
	return frame, want
}

// udpGRODeliver runs one frame through udpLocalDeliver with the GSO descriptor
// set, as an offloaded arrival would carry it.
func udpGRODeliver(t *testing.T, dp *Dataplane, frame []byte, gsoSize int) {
	t.Helper()
	id, ok := dp.Pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("AllocChainFrom failed")
	}
	m := dp.Pool.Meta(id)
	m.L3Off = EthHeaderLen
	m.Length = uint16(len(frame))
	if dp.Pool.hasChain(id) {
		m.Length = uint16(dp.Pool.Capacity() - Headroom)
	}
	m.GSOType = gsoTypeUDPL4
	dp.Pool.SetGSO(id, 0, gsoSize, 14+20+8, 34, 6)
	if !dp.udpLocalDeliver(id, m) {
		t.Fatal("udpLocalDeliver did not consume a claimed-port datagram")
	}
	dp.Pool.FreeChain(id)
}

// The core fix: a coalesced train is delivered as its constituent datagrams.
func TestUDPGROSplitsCoalescedTrain(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	sink := &capturingSink{}
	dp.ClaimUDPPort(42101, sink)

	const dgram, n = 300, 12
	frame, want := udpGROFrame(dgram, n, dgram)
	udpGRODeliver(t, dp, frame, dgram)

	if len(sink.got) != n {
		t.Fatalf("sink saw %d datagrams, want %d: a coalesced train delivered whole "+
			"makes the tunnel decrypt %d packets as one", len(sink.got), n, n)
	}
	for i := range want {
		if !bytes.Equal(sink.got[i], want[i]) {
			t.Fatalf("datagram %d differs from what the peer sent", i)
		}
	}
	if dp.TunnelGRO.SplitDgrams != uint64(n) || dp.TunnelGRO.SplitTrains != 1 {
		t.Errorf("counters split=%d trains=%d, want %d/1", dp.TunnelGRO.SplitDgrams, dp.TunnelGRO.SplitTrains, n)
	}
	// Addressing must survive the split: every datagram is from the same peer.
	for i := range sink.srcs {
		if sink.srcs[i] != 0x0a000005 || sink.dsts[i] != 0x0a000001 || sink.spor[i] != 41641 {
			t.Fatalf("datagram %d lost its addressing", i)
		}
	}
}

// A train whose last datagram is short (the normal case: a flow rarely ends on
// an exact multiple) must deliver that short one intact, not padded.
func TestUDPGROShortFinalDatagram(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	sink := &capturingSink{}
	dp.ClaimUDPPort(42101, sink)

	const dgram, n, last = 400, 5, 137
	frame, want := udpGROFrame(dgram, n, last)
	udpGRODeliver(t, dp, frame, dgram)

	if len(sink.got) != n {
		t.Fatalf("sink saw %d datagrams, want %d", len(sink.got), n)
	}
	if got := len(sink.got[n-1]); got != last {
		t.Fatalf("final datagram is %dB, want %d: a short tail must not be padded", got, last)
	}
	if !bytes.Equal(sink.got[n-1], want[n-1]) {
		t.Fatal("final datagram contents differ")
	}
}

// A train long enough to span a buffer chain must still be recovered whole:
// the payload is gathered across buffers, not truncated at the head.
func TestUDPGROSplitsAcrossBufferChain(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	sink := &capturingSink{}
	dp.ClaimUDPPort(42101, sink)

	const dgram, n = 1200, 20 // 24000B: several buffers
	frame, want := udpGROFrame(dgram, n, dgram)
	if len(frame) <= dp.Pool.Capacity() {
		t.Fatalf("test frame %dB does not exceed one %dB buffer", len(frame), dp.Pool.Capacity())
	}
	udpGRODeliver(t, dp, frame, dgram)

	if len(sink.got) != n {
		t.Fatalf("sink saw %d datagrams, want %d (the chain tail was lost)", len(sink.got), n)
	}
	for i := range want {
		if !bytes.Equal(sink.got[i], want[i]) {
			t.Fatalf("datagram %d differs: chain gather is wrong", i)
		}
	}
}

// An ordinary (non-coalesced) datagram is untouched by the split path.
func TestUDPGROPlainDatagramUnchanged(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	sink := &capturingSink{}
	dp.ClaimUDPPort(42101, sink)

	frame, want := udpGROFrame(500, 1, 500)
	id, ok := dp.Pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("alloc failed")
	}
	m := dp.Pool.Meta(id)
	m.L3Off, m.Length, m.GSOType = EthHeaderLen, uint16(len(frame)), 0
	if !dp.udpLocalDeliver(id, m) {
		t.Fatal("plain datagram not consumed")
	}
	dp.Pool.FreeChain(id)

	if len(sink.got) != 1 || !bytes.Equal(sink.got[0], want[0]) {
		t.Fatalf("plain datagram mangled: got %d payloads", len(sink.got))
	}
	if dp.TunnelGRO.SplitTrains != 0 {
		t.Errorf("plain datagram counted as a train")
	}
}

// A descriptor that cannot be trusted consumes the packet and counts, rather
// than delivering something the peer never sent.
func TestUDPGROBadDescriptorDropsNotDelivers(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	sink := &capturingSink{}
	dp.ClaimUDPPort(42101, sink)

	frame, _ := udpGROFrame(300, 4, 300)
	id, ok := dp.Pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("alloc failed")
	}
	m := dp.Pool.Meta(id)
	m.L3Off, m.Length, m.GSOType = EthHeaderLen, uint16(len(frame)), gsoTypeUDPL4
	dp.Pool.SetGSO(id, 0, 0, 14+20+8, 34, 6) // gso_size 0: unusable
	if !dp.udpLocalDeliver(id, m) {
		t.Fatal("a bad descriptor must still consume the packet")
	}
	dp.Pool.FreeChain(id)

	if len(sink.got) != 0 {
		t.Errorf("delivered %d payloads from an unusable descriptor", len(sink.got))
	}
	if dp.TunnelGRO.SplitBadDesc != 1 {
		t.Errorf("SplitBadDesc=%d, want 1", dp.TunnelGRO.SplitBadDesc)
	}
}

// The IPv6 twin splits too: the tunnel's outer transport runs on either family.
func TestUDPGROSplitsIPv6(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	sink := &capturingSink6{}
	dp.ClaimUDPPort6(42101, sink)

	const dgram, n = 250, 6
	payLen := dgram * n
	frame := make([]byte, 14+40+8+payLen)
	binary.BigEndian.PutUint16(frame[12:14], EtherTypeIPv6)
	ip := frame[14:]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(8+payLen))
	ip[6], ip[7] = protoUDP, 64
	ip[8], ip[23] = 0xfd, 0x01
	ip[24], ip[39] = 0xfd, 0x02
	udp := frame[54:]
	binary.BigEndian.PutUint16(udp[0:2], 41641)
	binary.BigEndian.PutUint16(udp[2:4], 42101)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+payLen))
	for i := 0; i < payLen; i++ {
		frame[62+i] = byte(i)
	}

	id, ok := dp.Pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("alloc failed")
	}
	m := dp.Pool.Meta(id)
	m.L3Off = EthHeaderLen
	m.Length = uint16(len(frame))
	if dp.Pool.hasChain(id) {
		m.Length = uint16(dp.Pool.Capacity() - Headroom)
	}
	m.GSOType = gsoTypeUDPL4
	dp.Pool.SetGSO(id, 0, dgram, 14+40+8, 54, 6)
	if !dp.udp6LocalDeliver(id, m) {
		t.Fatal("udp6LocalDeliver did not consume a claimed-port datagram")
	}
	dp.Pool.FreeChain(id)

	if len(sink.got) != n {
		t.Fatalf("v6 sink saw %d datagrams, want %d", len(sink.got), n)
	}
}
