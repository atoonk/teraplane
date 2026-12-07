package engine

// Router-originated ping (troubleshooting): the engine arms a ping session
// on every worker over the command mailbox, sends each echo request from
// worker 0 through the FIB (triggering ARP resolution if needed) and polls
// for the reply the ip4-local node matched — on whichever worker the NIC's
// RSS hash delivered it to. RTT is measured control-plane side and is
// therefore approximate (mailbox + polling granularity, ~ms) — right for
// "is it reachable", not for latency benchmarking.

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/atoonk/teraplane/api"
)

var pingMu sync.Mutex // one router-originated ping at a time

// Ping sends count IPv4 echo requests toward dst through table.
func (e *Engine) Ping(table string, dst netip.Addr, count, timeoutMs int) (api.PingResult, error) {
	if !dst.Is4() {
		return api.PingResult{}, fmt.Errorf("ping supports IPv4 destinations (hosts can ping the router's v6 addresses)")
	}
	if table == "" {
		table = "main"
	}
	if count < 1 {
		count = 3
	}
	if count > 20 {
		count = 20
	}
	timeout := time.Duration(timeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = time.Second
	}
	run := e.Runner()
	if _, ok := run.FibID(table); !ok {
		return api.PingResult{}, fmt.Errorf("table %q does not exist", table)
	}

	pingMu.Lock()
	defer pingMu.Unlock()
	id := uint16(time.Now().UnixNano()) | 0x8000
	run.PingStart(id)
	defer run.PingStop()

	res := api.PingResult{IP: dst.String(), Table: table}
	for seq := uint16(1); int(seq) <= count; seq++ {
		deadline := time.Now().Add(timeout)
		reply := api.PingReply{Seq: int(seq)}

		// send — retrying while ARP resolves (PingSend triggers it)
		note := run.PingSend(table, dst, seq)
		for note != "" && strings.Contains(note, "resolving") && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			note = run.PingSend(table, dst, seq)
		}
		if note != "" {
			reply.Note = note
			res.Replies = append(res.Replies, reply)
			continue
		}
		res.Sent++

		for time.Now().Before(deadline) {
			if rtt, ok := run.PingReceived(seq); ok {
				reply.OK = true
				reply.RTTMs = float64(rtt.Microseconds()) / 1000
				res.Received++
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !reply.OK {
			reply.Note = "timeout"
		}
		res.Replies = append(res.Replies, reply)
	}
	return res, nil
}
