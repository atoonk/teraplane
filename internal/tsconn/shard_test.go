package tsconn

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
)

// deliverFrom is deliver() for an arbitrary sender, which is the whole point of
// sharding: which shard a datagram lands in is a function of its source.
func deliverFrom(dp *fakeDP, from netip.AddrPort, payload []byte) {
	t := dp.claimed[local.Port()]
	if t == nil {
		panic("port not claimed")
	}
	a := from.Addr().As4()
	var srcIP uint32
	for _, b := range a {
		srcIP = srcIP<<8 | uint32(b)
	}
	t(payload, srcIP, from.Port(), 0, 0)
}

func msgBuf(n int) []ipv6.Message {
	msgs := make([]ipv6.Message, n)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{make([]byte, 2048)}
	}
	return msgs
}

// TestReadBatchShardOnlyDrainsItsOwnShard pins the contract magicsock relies
// on: N goroutines, one per shard, never take each other's packets.
func TestReadBatchShardOnlyDrainsItsOwnShard(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 4)
	defer c.Close()

	// One sender per shard, found by probing the hash.
	senders := map[int]netip.AddrPort{}
	for i := 0; len(senders) < 4 && i < 10000; i++ {
		from := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.7"), uint16(20000+i))
		idx := c.core.ShardIndexFor(from)
		if _, dup := senders[idx]; !dup {
			senders[idx] = from
		}
	}
	if len(senders) != 4 {
		t.Fatalf("could not find a sender for each of 4 shards (got %d)", len(senders))
	}

	for idx, from := range senders {
		deliverFrom(dp, from, fmt.Appendf(nil, "shard-%d", idx))
	}
	for idx := range 4 {
		msgs := msgBuf(8)
		n, err := c.ReadBatchShard(idx, msgs, 0)
		if err != nil {
			t.Fatalf("ReadBatchShard(%d): %v", idx, err)
		}
		if n != 1 {
			t.Fatalf("shard %d drained %d messages, want exactly its own 1", idx, n)
		}
		want := fmt.Sprintf("shard-%d", idx)
		if got := string(msgs[0].Buffers[0][:msgs[0].N]); got != want {
			t.Errorf("shard %d read %q, want %q", idx, got, want)
		}
		ua, ok := msgs[0].Addr.(*net.UDPAddr) // magicsock asserts this type
		if !ok || ua.AddrPort() != senders[idx] {
			t.Errorf("shard %d addr = %v (%T), want %v", idx, msgs[0].Addr, msgs[0].Addr, senders[idx])
		}
	}
}

func TestReadBatchShardRejectsBadIndex(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 4)
	defer c.Close()
	for _, bad := range []int{-1, 4, 99} {
		if _, err := c.ReadBatchShard(bad, msgBuf(1), 0); err != errBadShard {
			t.Errorf("ReadBatchShard(%d) err = %v, want errBadShard", bad, err)
		}
	}
}

// TestReadBatchDrainsEveryShard: the whole-conn read must still see everything,
// so a consumer that has NOT been taught about shards is never silently served
// 1/N of the traffic.
func TestReadBatchDrainsEveryShard(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 4)
	defer c.Close()

	const peers = 40
	for i := range peers {
		from := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.7"), uint16(20000+i))
		deliverFrom(dp, from, fmt.Appendf(nil, "p%d", i))
	}
	msgs := msgBuf(peers * 2)
	n, err := c.ReadBatch(msgs, 0)
	if err != nil {
		t.Fatalf("ReadBatch: %v", err)
	}
	if n != peers {
		t.Fatalf("whole-conn ReadBatch drained %d of %d datagrams", n, peers)
	}
}

// TestShardedDeliveryLosesNothing runs the production shape: one reader
// goroutine per shard, many senders, and every datagram must come out exactly
// once. Run with -race this is also the concurrency check on the per-shard
// address cache, which used to be a single conn-wide field.
func TestShardedDeliveryLosesNothing(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 4)
	defer c.Close()

	const peers, each = 32, 50
	var mu sync.Mutex
	seen := map[string]int{}

	var wg sync.WaitGroup
	for shard := range c.RxShards() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msgs := msgBuf(16)
			for {
				c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				n, err := c.ReadBatchShard(shard, msgs, 0)
				if err != nil {
					return // deadline: the senders are done
				}
				mu.Lock()
				for i := range n {
					seen[string(msgs[i].Buffers[0][:msgs[i].N])]++
				}
				mu.Unlock()
			}
		}()
	}

	for i := range peers {
		from := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.7"), uint16(20000+i))
		for j := range each {
			deliverFrom(dp, from, fmt.Appendf(nil, "p%d-%d", i, j))
		}
	}
	wg.Wait()

	if len(seen) != peers*each {
		t.Fatalf("saw %d distinct datagrams, want %d", len(seen), peers*each)
	}
	for k, n := range seen {
		if n != 1 {
			t.Fatalf("datagram %q delivered %d times, want exactly once", k, n)
		}
	}
	if _, drops := c.core.Stats(); drops != 0 {
		t.Errorf("rxDrops = %d, want 0 (queues were never near full)", drops)
	}
}

// TestShardedPerPeerOrderPreserved: within one peer's flow the reader must see
// the packets in the order the dataplane delivered them.
func TestShardedPerPeerOrderPreserved(t *testing.T) {
	dp := newFakeDP()
	c := listen(dp, local, 4)
	defer c.Close()

	from := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.7"), 20001)
	const n = 200
	for i := range n {
		deliverFrom(dp, from, fmt.Appendf(nil, "%d", i))
	}
	// Find the peer's shard and drain only it.
	shard := c.core.ShardIndexFor(from)
	got := make([]string, 0, n)
	msgs := msgBuf(64)
	for len(got) < n {
		c.SetReadDeadline(time.Now().Add(time.Second))
		k, err := c.ReadBatchShard(shard, msgs, 0)
		if err != nil {
			t.Fatalf("ReadBatchShard: %v after %d", err, len(got))
		}
		for i := range k {
			got = append(got, string(msgs[i].Buffers[0][:msgs[i].N]))
		}
	}
	for i := range n {
		if got[i] != fmt.Sprint(i) {
			t.Fatalf("packet %d of the flow is %q: sharding must not reorder a peer", i, got[i])
		}
	}
}
