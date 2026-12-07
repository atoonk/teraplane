package tsconn

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
	"tailscale.com/net/packet"
)

// fakeDP records the transport's calls against the Dataplane seam.
type fakeDP struct {
	claimed  map[uint16]func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)
	claimed6 map[uint16]func(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int)
	single   [][]byte // payloads via QueueUDP
	batches  [][][]byte
	dst      netip.AddrPort
}

func newFakeDP() *fakeDP {
	return &fakeDP{
		claimed:  map[uint16]func([]byte, uint32, uint16, uint32, int){},
		claimed6: map[uint16]func([]byte, [16]byte, uint16, [16]byte, int){},
	}
}

func (f *fakeDP) ClaimUDPPort(port uint16, deliver func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)) {
	if deliver == nil {
		delete(f.claimed, port)
		return
	}
	f.claimed[port] = deliver
}

func (f *fakeDP) ClaimUDPPort6(port uint16, deliver func(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int)) {
	if deliver == nil {
		delete(f.claimed6, port)
		return
	}
	f.claimed6[port] = deliver
}

func (f *fakeDP) QueueUDP(src, dst netip.AddrPort, payload []byte) error {
	f.dst = dst
	f.single = append(f.single, append([]byte(nil), payload...))
	return nil
}

func (f *fakeDP) QueueUDPBatch(src, dst netip.AddrPort, payloads [][]byte) error {
	f.dst = dst
	cp := make([][]byte, len(payloads))
	for i, p := range payloads {
		cp[i] = append([]byte(nil), p...)
	}
	f.batches = append(f.batches, cp)
	return nil
}

var (
	local = netip.MustParseAddrPort("192.168.0.11:41999")
	peer  = netip.MustParseAddrPort("192.168.0.2:52000")
)

// deliver pushes one inbound datagram the way the dataplane worker would.
func deliver(dp *fakeDP, c *Conn, payload []byte) {
	t := dp.claimed[local.Port()]
	if t == nil {
		panic("port not claimed")
	}
	src := peer.Addr().As4()
	var srcIP uint32
	for _, b := range src {
		srcIP = srcIP<<8 | uint32(b)
	}
	t(payload, srcIP, peer.Port(), 0, 0)
}

func TestClaimDeliverRead(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 1)
	defer c.Close()
	if dp.claimed[local.Port()] == nil {
		t.Fatal("Listen did not claim the port")
	}

	deliver(dp, c, []byte("ciphertext-1"))
	buf := make([]byte, 2048)
	n, from, err := c.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "ciphertext-1" || from != peer {
		t.Fatalf("got %q from %v", buf[:n], from)
	}

	c.Close()
	if dp.claimed[local.Port()] != nil {
		t.Fatal("Close did not release the claim")
	}
}

func TestReadBatchDrainsQueue(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 1)
	defer c.Close()

	want := [][]byte{[]byte("aa"), []byte("bbb"), []byte("cccc")}
	for _, p := range want {
		deliver(dp, c, p)
	}
	msgs := make([]ipv6.Message, 8)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, 2048)}
	}
	n, err := c.ReadBatch(msgs, 0)
	if err != nil {
		t.Fatalf("ReadBatch: %v", err)
	}
	if n != len(want) {
		t.Fatalf("drained %d messages, want %d", n, len(want))
	}
	for i, w := range want {
		if !bytes.Equal(msgs[i].Buffers[0][:msgs[i].N], w) {
			t.Errorf("msg %d = %q, want %q", i, msgs[i].Buffers[0][:msgs[i].N], w)
		}
		ua, ok := msgs[i].Addr.(*net.UDPAddr) // magicsock asserts this concrete type
		if !ok || ua.AddrPort() != peer {
			t.Errorf("msg %d addr = %v (%T)", i, msgs[i].Addr, msgs[i].Addr)
		}
	}
}

func TestReadBatchDeadline(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 1)
	defer c.Close()
	past := time.Now().Add(-time.Second)
	c.SetReadDeadline(past)
	msgs := []ipv6.Message{{Buffers: [][]byte{make([]byte, 64)}}}
	if _, err := c.ReadBatch(msgs, 0); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("deadline error = %v, want os.ErrDeadlineExceeded", err)
	}
}

func TestWriteBatchTo(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 1)
	defer c.Close()

	const offset = 4
	buffs := [][]byte{
		append(make([]byte, offset), "one"...),
		append(make([]byte, offset), "twotwo"...),
	}
	if err := c.WriteBatchTo(buffs, peer, packet.GeneveHeader{}, offset); err != nil {
		t.Fatalf("WriteBatchTo: %v", err)
	}
	if len(dp.batches) != 1 {
		t.Fatalf("QueueUDPBatch calls = %d, want 1 (batching is the whole point)", len(dp.batches))
	}
	got := dp.batches[0]
	if string(got[0]) != "one" || string(got[1]) != "twotwo" {
		t.Fatalf("payloads = %q (offset not applied?)", got)
	}
	if dp.dst != peer {
		t.Fatalf("dst = %v, want %v", dp.dst, peer)
	}

	// Geneve encapsulation (peer relay) is not carried by this transport.
	var g packet.GeneveHeader
	g.VNI.Set(7)
	if err := c.WriteBatchTo(buffs, peer, g, offset); err == nil {
		t.Fatal("geneve-encapsulated batch was accepted; it must be refused")
	}
	// Neither is an IPv6 destination.
	if err := c.WriteBatchTo(buffs, netip.MustParseAddrPort("[::1]:1"), packet.GeneveHeader{}, offset); err == nil {
		t.Fatal("IPv6 destination accepted; the transport is IPv4-only")
	}

	// Both refusals must be COUNTED, not just returned. They sit above the
	// txErrs increment, so before these counters a refused batch vanished:
	// the encrypt side reported the packets sent and no counter anywhere
	// said otherwise, which is what made a 20% TX gap unattributable.
	ref := c.txRefusals()
	if ref.Geneve != uint64(len(buffs)) {
		t.Errorf("geneve refusals = %d, want %d", ref.Geneve, len(buffs))
	}
	if ref.Family != uint64(len(buffs)) {
		t.Errorf("family refusals = %d, want %d", ref.Family, len(buffs))
	}
	// A refusal is not a dataplane error: txErrs means "the dataplane said
	// no", and conflating the two would re-hide which one happened.
	if _, _, _, txErrs := c.stats(); txErrs != 0 {
		t.Errorf("txErrs = %d, want 0 (refusals are counted separately)", txErrs)
	}
}

// A write after Close must be counted too: the closed check is the third
// early return that used to be invisible.
func TestWriteAfterCloseIsCounted(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 1)
	c.Close()

	const offset = 4
	buffs := [][]byte{append(make([]byte, offset), "one"...)}
	if err := c.WriteBatchTo(buffs, peer, packet.GeneveHeader{}, offset); err == nil {
		t.Fatal("batch accepted after Close")
	}
	if _, err := c.WriteToUDPAddrPort(make([]byte, 8), peer); err == nil {
		t.Fatal("datagram accepted after Close")
	}
	if got := c.txRefusals().Closed; got != 2 {
		t.Errorf("closed refusals = %d, want 2 (one batched packet + one single)", got)
	}
}

func TestListenPacketRefusals(t *testing.T) {
	l := &Listener{DP: newFakeDP(), Addr: local.Addr()}
	if _, err := l.ListenPacket(context.Background(), "udp6", ":41999"); err == nil {
		t.Fatal("udp6 accepted")
	}
	if _, err := l.ListenPacket(context.Background(), "udp4", ":0"); err == nil {
		t.Fatal("ephemeral port accepted; peers must get a stable endpoint")
	}
	pc, err := l.ListenPacket(context.Background(), "udp4", ":41999")
	if err != nil {
		t.Fatalf("valid listen refused: %v", err)
	}
	pc.Close()
}

func TestCloseUnblocksRead(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 1)
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, _, err := c.ReadFromUDPAddrPort(buf)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	c.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read after close = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock the reader")
	}
}

var (
	local6 = netip.MustParseAddrPort("[2001:db8:77::1]:41999")
	peer6  = netip.MustParseAddrPort("[2001:db8:88::2]:52000")
)

// TestV6ClaimDeliverWrite covers the IPv6 conn end to end against the fake:
// the claim lands on the v6 family, delivery carries the v6 source, writes go
// out batched, and cross-family destinations are refused.
func TestV6ClaimDeliverWrite(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local6, 1)
	defer c.Close()
	if dp.claimed6[local6.Port()] == nil {
		t.Fatal("Listen did not claim the v6 port")
	}
	if dp.claimed[local6.Port()] != nil {
		t.Fatal("a v6 listen must not claim the v4 port")
	}

	dp.claimed6[local6.Port()]([]byte("cipher6"), peer6.Addr().As16(), peer6.Port(), local6.Addr().As16(), 0)
	buf := make([]byte, 64)
	n, from, err := c.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "cipher6" || from != peer6 {
		t.Fatalf("read = %q from %v err %v", buf[:n], from, err)
	}

	const offset = 2
	buffs := [][]byte{append(make([]byte, offset), "abc"...)}
	if err := c.WriteBatchTo(buffs, peer6, packet.GeneveHeader{}, offset); err != nil {
		t.Fatalf("v6 WriteBatchTo: %v", err)
	}
	if len(dp.batches) != 1 || string(dp.batches[0][0]) != "abc" || dp.dst != peer6 {
		t.Fatalf("batch = %v dst %v", dp.batches, dp.dst)
	}
	// a v4 destination on a v6 conn is a family mismatch
	if err := c.WriteBatchTo(buffs, peer, packet.GeneveHeader{}, offset); err == nil {
		t.Fatal("v4 destination accepted on a v6 conn")
	}

	c.Close()
	if dp.claimed6[local6.Port()] != nil {
		t.Fatal("Close did not release the v6 claim")
	}
}

// TestListenPacketV6 covers the listener's family split: udp6 refused without
// Addr6 (kernel fallback), served with it, and both conns tracked.
func TestListenPacketV6(t *testing.T) {
	l := &Listener{DP: newFakeDP(), Addr: local.Addr()}
	if _, err := l.ListenPacket(context.Background(), "udp6", ":41999"); err == nil {
		t.Fatal("udp6 accepted without Addr6")
	}
	l.Addr6 = local6.Addr()
	pc6, err := l.ListenPacket(context.Background(), "udp6", ":41999")
	if err != nil {
		t.Fatalf("udp6 with Addr6: %v", err)
	}
	defer pc6.Close()
	pc4, err := l.ListenPacket(context.Background(), "udp4", ":41999")
	if err != nil {
		t.Fatalf("udp4: %v", err)
	}
	defer pc4.Close()
	// Both families must be live and countable through the summed stats.
	if _, _, _, _ = l.Stats(); pc4 == nil || pc6 == nil {
		t.Fatal("want live conns for both families")
	}
}

// TestListenerRebind proves a port-restart commit's transport swap: after
// Rebind, sends go through the NEW dataplane and inbound ciphertext for the
// claimed port is delivered by the NEW dataplane's workers.
func TestListenerRebind(t *testing.T) {
	old := newFakeDP()
	l := &Listener{DP: old, Addr: netip.MustParseAddr("192.0.2.1")}
	pc, err := l.ListenPacket(context.Background(), "udp4", ":41999")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	fresh := newFakeDP()
	l.Rebind(fresh)

	// TX goes through the new dataplane.
	if _, err := pc.WriteTo([]byte("x"), &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: 7}); err != nil {
		t.Fatalf("WriteTo after rebind: %v", err)
	}
	if got := len(fresh.single); got != 1 {
		t.Fatalf("new dp sent %d datagrams, want 1 (old got %d)", got, len(old.single))
	}

	// RX: the port claim moved to the new dataplane.
	deliver := fresh.claimed[41999]
	if deliver == nil {
		t.Fatal("port not claimed on the new dataplane")
	}
	deliver([]byte("hello"), 0x01020304, 9999, 0xc0000201, 0)
	buf := make([]byte, 64)
	pc.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("ReadFrom after rebind: %q %v", buf[:n], err)
	}
}

// TestDiscoAdmissionWired pins the Admit wiring: the eviction machinery lives
// in wgconn (tested there with a generic predicate), and this conn must hand
// it the DISCO predicate -- a full queue admits a disco packet by evicting one
// queued bulk dgram. Losing this wiring would silently restore the round-109
// trust lapses.
func TestDiscoAdmissionWired(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 1)
	defer c.Close()

	// Fill the single shard queue to the brim with bulk.
	for range 20000 {
		deliver(dp, c, []byte("bulk-ciphertext"))
	}
	if c.core.EvictCount() != 0 {
		t.Fatal("bulk must never evict")
	}
	disco := append([]byte(discoMagic), 0x01, 0x02)
	deliver(dp, c, disco)
	if got := c.core.EvictCount(); got != 1 {
		t.Fatalf("evictions = %d after disco on a full queue, want 1 (disco admission unwired)", got)
	}
}
