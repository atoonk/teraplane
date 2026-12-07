package trafficgen

import (
	"context"
	"encoding/binary"
	"testing"
	"time"
)

// churnTx records every frame it is handed, so a test can ask what tuples the
// generator actually put on the wire.
type churnTx struct {
	tuples map[[3]uint32]int
	frames int
	flags  map[byte]int
	max    int
}

func newChurnTx(max int) *churnTx {
	return &churnTx{tuples: map[[3]uint32]int{}, flags: map[byte]int{}, max: max}
}

func (c *churnTx) SendBatch(bufs [][]byte) (int, error) {
	for _, b := range bufs {
		l2 := l2len(b)
		proto := b[l2+9]
		src := binary.BigEndian.Uint32(b[l2+12 : l2+16])
		var ident uint16
		if proto == protoICMP {
			ident = binary.BigEndian.Uint16(b[l2+ipLen+4 : l2+ipLen+6])
		} else {
			ident = binary.BigEndian.Uint16(b[l2+ipLen : l2+ipLen+2])
		}
		c.tuples[[3]uint32{src, uint32(ident), uint32(proto)}]++
		if proto == protoTCP {
			c.flags[b[l2+ipLen+13]]++
		}
		c.frames++
	}
	return len(bufs), nil
}
func (c *churnTx) Close() error { return nil }
func (c *churnTx) done() bool   { return c.frames >= c.max }

// TestChurnProducesUnseenTuples is the property the whole soak rests on.
//
// Without NewFlowsPerSec the tuple is a pure function of a packet counter, so
// the set of tuples ever produced is exactly Flows x SrcPortScatter and the
// sequence is periodic — a stateful device meets every session once in the
// first cycle and sees nothing but refreshes for the rest of the run. That is
// correct for a fixed-table-size forwarding measurement and worthless for
// measuring churn.
func TestChurnProducesUnseenTuples(t *testing.T) {
	run := func(churn float64) int {
		tx := newChurnTx(200000)
		g := NewGenerator(GenConfig{
			PacketSize: 64, Flows: 8, SrcPortScatter: 4,
			SrcIP: 0x0a000001, DstIP: 0x0a000002, SrcPort: 1024, DstPort: 53,
			NewFlowsPerSec: churn, Batch: 32, Duration: 250 * time.Millisecond,
		}, tx)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = g.Run(ctx)
		return len(tx.tuples)
	}

	fixed := run(0)
	if fixed != 8*4 {
		t.Fatalf("without churn the generator produced %d distinct tuples, want "+
			"exactly Flows x SrcPortScatter = 32", fixed)
	}
	churned := run(5000)
	if churned <= fixed {
		t.Fatalf("with churn the generator still produced only %d distinct tuples "+
			"(%d without): the tuple space is not advancing, so a NAT downstream "+
			"would create its sessions once and then only refresh them",
			churned, fixed)
	}
	t.Logf("tuples: %d fixed, %d churned", fixed, churned)
}

// TestChurnDefaultsOff: every existing benchmark must be unmoved.
func TestChurnDefaultsOff(t *testing.T) {
	tx := newChurnTx(50000)
	g := NewGenerator(GenConfig{
		PacketSize: 64, Flows: 4, SrcPortScatter: 2,
		SrcIP: 0x0a000001, DstIP: 0x0a000002, SrcPort: 1024, DstPort: 53,
		Batch: 16, Duration: 100 * time.Millisecond,
	}, tx)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = g.Run(ctx)
	if len(tx.tuples) != 8 {
		t.Fatalf("a zero-value config produced %d tuples, want 8: the default "+
			"must be the pre-existing fixed set", len(tx.tuples))
	}
	for k := range tx.tuples {
		if k[2] != protoUDP {
			t.Fatalf("a zero-value config emitted protocol %d, want UDP", k[2])
		}
	}
}

// TestTCPWalksAConnectionLifecycle: a NAT that only ever sees ACKs keeps every
// session in one state and reclaims on the idle timeout. SYN and FIN are what
// make it transition, and FIN is what takes the much shorter close timeout —
// the path that decides how fast a pool recycles under churn.
func TestTCPWalksAConnectionLifecycle(t *testing.T) {
	tx := newChurnTx(20000)
	g := NewGenerator(GenConfig{
		Proto: protoTCP, PacketSize: 64, Flows: 4,
		SrcIP: 0x0a000001, DstIP: 0x0a000002, SrcPort: 1024, DstPort: 80,
		Batch: 16, Duration: 100 * time.Millisecond,
	}, tx)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = g.Run(ctx)

	for _, want := range []struct {
		flag byte
		name string
	}{{tcpSYN, "SYN"}, {tcpACK, "ACK"}, {tcpFIN | tcpACK, "FIN|ACK"}} {
		if tx.flags[want.flag] == 0 {
			t.Errorf("no %s packet was generated; flags seen: %v", want.name, tx.flags)
		}
	}
	// Roughly one SYN and one FIN per eight packets.
	if syn := tx.flags[tcpSYN]; syn < tx.frames/16 {
		t.Errorf("only %d SYNs in %d frames; the lifecycle is not cycling", syn, tx.frames)
	}
}

// TestICMPChurnsTheIdentifier: a NAT keys ICMP sessions on the echo identifier,
// so that is the field churn has to move.
func TestICMPChurnsTheIdentifier(t *testing.T) {
	tx := newChurnTx(100000)
	g := NewGenerator(GenConfig{
		Proto: protoICMP, PacketSize: 64, Flows: 4, SrcPortScatter: 2,
		SrcIP: 0x0a000001, DstIP: 0x0a000002, SrcPort: 1024,
		NewFlowsPerSec: 5000, Batch: 32, Duration: 250 * time.Millisecond,
	}, tx)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = g.Run(ctx)
	if len(tx.tuples) <= 8 {
		t.Fatalf("ICMP produced %d tuples, want more than the fixed 8: the echo "+
			"identifier is not being churned", len(tx.tuples))
	}
	for k := range tx.tuples {
		if k[2] != protoICMP {
			t.Fatalf("expected ICMP, got protocol %d", k[2])
		}
	}
}

// TestStampParseRoundTripsEveryProtocol: the sink's parser derives the payload
// offset from the L4 header length, which differs per protocol. Assuming UDP —
// which it did — makes every TCP frame parse 12 bytes short, the magic check
// fail, and the sink count perfectly good packets as corrupt.
func TestStampParseRoundTripsEveryProtocol(t *testing.T) {
	for _, proto := range []byte{protoUDP, protoTCP, protoICMP} {
		for _, vlan := range []uint16{0, 2043} {
			tmpl := buildTemplateProto(proto, 128, [6]byte{1}, [6]byte{2},
				0x0a000002, 64, 1024, 53, vlan)
			buf := make([]byte, len(tmpl))
			stampPacket(buf, tmpl, 7, 42, 0x0a000001, 0x0a000002, 0)
			magic, flow, seq, ttl, _, ok := parsePacket(buf)
			if !ok {
				t.Errorf("proto %d vlan %d: parse failed", proto, vlan)
				continue
			}
			if magic != benchMag {
				t.Errorf("proto %d vlan %d: magic %#x, want %#x — the payload "+
					"offset does not match the L4 header length", proto, vlan, magic, benchMag)
			}
			if flow != 7 || seq != 42 || ttl != 64 {
				t.Errorf("proto %d vlan %d: flow=%d seq=%d ttl=%d, want 7/42/64",
					proto, vlan, flow, seq, ttl)
			}
		}
	}
}

// TestSubscriberChurnSlidesTheAddressWindow is the axis that makes a CGNAT
// soak mean anything.
//
// Churning ports alone produces new sessions from a fixed set of source
// addresses that are never idle, so every per-HOST resource — a subscriber
// record, its paired external address, its port block — is allocated once and
// held for the whole run. The allocate/use/expire/reclaim cycle never turns.
// Only when an address stops sending does its subscriber drain and its blocks
// reach the hold-down.
func TestSubscriberChurnSlidesTheAddressWindow(t *testing.T) {
	seen := func(subRate float64) (map[uint32]bool, map[uint32]bool) {
		tx := newChurnTx(400000)
		g := NewGenerator(GenConfig{
			PacketSize: 64, Flows: 16, SrcPortScatter: 2,
			SrcIP: 0x64400000, DstIP: 0x0a000002, SrcPort: 1024, DstPort: 53,
			NewSubscribersPerSec: subRate, Batch: 32, Duration: 400 * time.Millisecond,
		}, tx)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = g.Run(ctx)
		addrs := map[uint32]bool{}
		for k := range tx.tuples {
			addrs[k[0]] = true
		}
		return addrs, nil
	}

	fixed, _ := seen(0)
	if len(fixed) != 16 {
		t.Fatalf("without subscriber churn the generator used %d source addresses, "+
			"want exactly Flows = 16", len(fixed))
	}
	slid, _ := seen(200)
	if len(slid) <= len(fixed) {
		t.Fatalf("with subscriber churn the generator still used only %d source "+
			"addresses (%d without): the window is not sliding, so no subscriber "+
			"ever goes idle and no block is ever released",
			len(slid), len(fixed))
	}
	t.Logf("source addresses: %d fixed, %d sliding", len(fixed), len(slid))
}

// TestBothChurnAxesCompose: ports and addresses move independently, so a run can
// ask for many sessions per subscriber AND a moving subscriber population.
func TestBothChurnAxesCompose(t *testing.T) {
	tx := newChurnTx(300000)
	g := NewGenerator(GenConfig{
		PacketSize: 64, Flows: 8, SrcPortScatter: 4,
		SrcIP: 0x64400000, DstIP: 0x0a000002, SrcPort: 1024, DstPort: 53,
		NewFlowsPerSec: 20000, NewSubscribersPerSec: 100,
		Batch: 32, Duration: 300 * time.Millisecond,
	}, tx)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = g.Run(ctx)

	addrs, ports := map[uint32]bool{}, map[uint32]bool{}
	for k := range tx.tuples {
		addrs[k[0]] = true
		ports[k[1]] = true
	}
	if len(addrs) <= 8 {
		t.Errorf("source addresses did not advance: %d", len(addrs))
	}
	if len(ports) <= 4 {
		t.Errorf("source ports did not advance: %d", len(ports))
	}
	if len(tx.tuples) <= 32 {
		t.Errorf("only %d distinct tuples; the two axes are not multiplying", len(tx.tuples))
	}
	t.Logf("%d addresses x %d ports = %d distinct tuples",
		len(addrs), len(ports), len(tx.tuples))
}
