package tsconn

// /debug/rxqueue: the inbound mirror of the runner's /debug/txqueue.
//
// Round 84 measured pongs arriving at magicsock 8-15s stale under a 4M-pps TX
// load while every outbound stage is sub-millisecond. The remaining fork in
// the road: is inbound disco DELAYED INSIDE the router (shard queue depth or
// drain starvation between this enqueue and magicsock's handler), or does it
// arrive at the router already late (client slow to pong)? This records, at
// the earliest router touchpoint (Conn.enqueue), when disco was last seen and
// how much sits queued -- compared against magicsock's pong age, the delta
// names the segment.

import (
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

var rxDebug struct {
	mu    sync.Mutex
	conns []*Conn

	discoRxCount  atomic.Uint64
	lastDiscoRxNS atomic.Int64 // unix nanos of the newest inbound disco
}

const discoMagic = "TS\xf0\x9f\x92\xac" // disco.Magic, 6 bytes

// noteInboundDisco is called from enqueue for every datagram that carries the
// disco magic. Cheap: one compare on the first 6 bytes, two atomics on match,
// and disco is ~tens of pps.
func noteInboundDisco(payload []byte) {
	if len(payload) >= 6 && string(payload[:6]) == discoMagic {
		rxDebug.discoRxCount.Add(1)
		rxDebug.lastDiscoRxNS.Store(time.Now().UnixNano())
	}
}

func registerRxDebug(c *Conn) {
	rxDebug.mu.Lock()
	rxDebug.conns = append(rxDebug.conns, c)
	rxDebug.mu.Unlock()
}

// unregisterRxDebug drops a closed conn so the registry (and /debug/rxqueue)
// do not accumulate dead conns across magicsock rebinds.
func unregisterRxDebug(c *Conn) {
	rxDebug.mu.Lock()
	for i, x := range rxDebug.conns {
		if x == c {
			rxDebug.conns = append(rxDebug.conns[:i], rxDebug.conns[i+1:]...)
			break
		}
	}
	rxDebug.mu.Unlock()
}

func init() {
	http.HandleFunc("/debug/rxqueue", func(w http.ResponseWriter, _ *http.Request) {
		age := int64(-1)
		if ns := rxDebug.lastDiscoRxNS.Load(); ns > 0 {
			age = (time.Now().UnixNano() - ns) / 1e6
		}
		fmt.Fprintf(w, "disco_rx=%d last_disco_rx_age_ms=%d\n", rxDebug.discoRxCount.Load(), age)
		rxDebug.mu.Lock()
		conns := append([]*Conn(nil), rxDebug.conns...)
		rxDebug.mu.Unlock()
		var evict uint64
		for ci, c := range conns {
			evict += c.core.EvictCount()
			rx, drops := c.core.Stats()
			fmt.Fprintf(w, "conn%d port=%d rx_queued=%d rx_dropped=%d arrivals=%d\n",
				ci, c.local.Port(), rx, drops, rx+drops)
			for si := 0; si < c.core.NumShards(); si++ {
				depth, capn := c.core.ShardDepth(si)
				fmt.Fprintf(w, "conn%d shard%d depth=%d cap=%d\n", ci, si, depth, capn)
			}
		}
		fmt.Fprintf(w, "disco_evict=%d\n", evict)
	})
}
