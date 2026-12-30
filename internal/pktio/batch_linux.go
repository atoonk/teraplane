package pktio

import (
	"errors"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// Where a driver can copy packets between its frames and the graph's buffers itself,
// a port gives it a batch of buffers in one call. No frame crosses over, so there is
// none to hand back. A driver may do this for one direction only.

// lightTurn is how many packets a turn must bring for the next one to go this way.
// Describing buffers of which few are used costs more than the copy in C saves.
const lightTurn = 16

// recheckTurns is how many turns go this way, at most, before the port has to see again
// that its driver stops at 32 packets.
const recheckTurns = 64

// seesMore is the least a port must ask for to see that its driver gives more than 32:
// packetio asks a DPDK driver for a multiple of eight.
const seesMore = driverBurst + 8

// ReceiveInto calls a driver that stops at 32 packets as often as it takes. Others, such as
// mlx5, fill the whole vector in one call of Receive and must go on doing so. No driver says
// which kind it is, so the port has to see it, in an ordinary turn:
//
//   - More than 32 packets from one call: the port stays with Receive for good.
//   - Exactly 32 when asked for more, and others from a second call: the driver stops there.
//     That is good for one turn by ReceiveInto, then for two after it is seen again, for
//     four and so on, up to recheckTurns. For the packets of the second call may also have
//     come in between.
//   - Anything else says nothing. The port was not asked for more than 32, because others
//     had filled the vector, or it had no more. Then the last sight counts for as many turns
//     as are left of it, and with none left the turns stay ordinary.
//
// With more than moreCallPorts ports each gets one call a turn. Then only the last port of a
// sweep makes the second call, so it takes no room that another would have had. Each port is
// last once in as many sweeps as there are ports. If the others leave it fewer than seesMore
// places every time, its turns stay ordinary.
//
// So a port takes no more than recheckTurns turns by ReceiveInto for a driver that fills the
// vector, whatever the other ports do, and an ordinary turn is never the worse one for it.

// watch is what the port learns from an ordinary turn: the driver was asked for asked
// packets, gave taken, and in a second call more.
func (p *Port) watch(asked, taken, more int) {
	if taken > driverBurst {
		p.into = nil
		return
	}
	if taken == driverBurst && asked >= seesMore && more > 0 {
		p.trust = min(max(1, 2*p.trust), recheckTurns)
		p.intoLeft = p.trust
	}
	p.light = p.intoLeft == 0 || taken < lightTurn
	if taken < lightTurn {
		p.ask = rxVector
	}
}

// nextAsk is how many packets a turn may ask ReceiveInto for after one that asked for asked
// and took so many out of the ring: twice as many if it was full, half if it was no more than
// half full, and rxVector to start with and after a light one. So a port with little traffic
// seldom prepares many buffers for a few packets.
func nextAsk(asked, took int) int {
	next := asked
	switch {
	case took < lightTurn:
		return rxVector
	case took >= asked:
		next = 2 * asked
	case took <= asked/2:
		next = asked / 2
	}
	return min(max(next, rxVector), dataplane.MaxFrame)
}

// readInto is readBatch with ReceiveInto. It asks for what nextAsk says, up to the port's
// part of the vector.
func (p *Port) readInto(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	// max is the room that is left, so f.N+max is the size of this vector. The last one of a
	// worker's round may be smaller.
	want := min(max, dataplane.MaxFrame-f.N, p.ask, p.part(min(f.N+max, dataplane.MaxFrame)))
	if want > rxVector {
		// Whole bursts. DPDK is asked for a multiple of eight, so of 71 it would leave 7 empty,
		// as if no more packets waited, and the port would never ask for more.
		want -= want % driverBurst
	}
	if want > driverBurst && (p.oneCall || !p.mayTakeMore(dp, f)) {
		want = driverBurst
	}
	if want <= 0 {
		return 0
	}
	pool := dp.Pool
	ids := f.Buffers[f.N : f.N+want]
	have := pool.AllocN(ids)
	if have < want {
		// Too few buffers. The other way takes the packets out of the ring all
		// the same, and counts those that find none.
		pool.Unalloc(ids[:have])
		return p.readOrdinary(dp, f, max, false) // it has turns left, so it does not look
	}
	into := p.intoDescs[:want]
	describe(into, ids, pool.Capacity(), pool.Stride())
	// An error is what the queue's Err says, for as long as the port is open; what
	// came with it is good.
	n, tooLong, err := p.into.ReceiveInto(pool.Arena(), into)
	if err != nil {
		p.rxFailed = errors.Is(err, packetio.ErrQueueFailed)
	}
	p.intoLeft--
	p.light = p.intoLeft == 0 || n+tooLong < lightTurn
	p.ask = nextAsk(want, n+tooLong)
	bytes := arrived(pool.Metas(), ids[:n], into, p.Port)
	pool.Unalloc(ids[n:])
	f.N += n
	p.RxBytes += bytes
	p.RxPackets += uint64(n)
	p.RxOversize += uint64(tooLong)
	return n
}

// describe, arrived and leaving are functions of their own, so that everything in their loops
// stays in registers.

// describe is where packets may go in free buffers: what Arrival gives for each.
//
//go:noinline
func describe(into []packetio.Desc, ids []dataplane.BufferID, capacity, stride int) {
	into = into[:len(ids)]
	apart, room := uint64(stride), uint32(capacity-dataplane.Headroom)
	for i, id := range ids {
		into[i] = packetio.Desc{Addr: uint64(id)*apart + dataplane.Headroom, Len: room}
	}
}

// arrived writes the metadata of packets that were received into ids, and returns
// how many bytes they are.
//
//go:noinline
func arrived(meta []dataplane.PacketBuffer, ids []dataplane.BufferID, into []packetio.Desc, port uint16) (bytes uint64) {
	into = into[:len(ids)]
	for i, id := range ids {
		ln := into[i].Len
		meta[id].Reset(dataplane.Headroom, uint16(ln), port)
		bytes += uint64(ln)
	}
	return bytes
}

// leaving is PlainRun, and writes where each of those packets is.
//
//go:noinline
func leaving(ids []dataplane.BufferID, from []packetio.Desc, meta []dataplane.PacketBuffer, stride int, maxLen uint16) (n int, bytes uint64) {
	from = from[:len(ids)]
	for i, id := range ids {
		m := &meta[id]
		if m.GSOType != 0 || m.Length > maxLen {
			return i, bytes
		}
		from[i] = departure(id, m, stride)
		bytes += uint64(m.Length)
	}
	return len(ids), bytes
}

// departure is where a packet is in the pool's memory.
func departure(id dataplane.BufferID, m *dataplane.PacketBuffer, stride int) packetio.Desc {
	return packetio.Desc{Addr: uint64(id)*uint64(stride) + uint64(m.DataOff), Len: uint32(m.Length)}
}
