// Package afpacket is a real-I/O backend for the dataplane: an AF_PACKET
// socket per port, receiving through a TPACKET_V3 mmap ring (the
// kernel fills shared memory and the reader walks whole blocks
// with no per-packet syscall) and transmitting with one batched sendmmsg per
// vector. A kernel without V3, or a failed mmap, falls back to recvmmsg.
//
// PACKET_VNET_HDR offload passthrough is on by default (tpacket_linux.go): the
// kernel hands over TSO super-frames and checksum-offloaded frames whole, the
// graph carries them as buffer chains, and TX hands them back for the kernel
// to segment. That is what makes bulk TCP through this driver fast: round 23
// measured twice the kernel's TCP forwarding.
//
// A TX ring was implemented and measured SLOWER than batched sendmmsg (one
// syscall already amortizes over 256 packets, while a ring adds per-slot
// status management and still copies), so TX deliberately has none.
//
// Requires CAP_NET_RAW (root). Linux only.
package afpacket

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/envknob"
	"log/slog"
	"net"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

const (
	solPacket            = 263
	packetAuxdata        = 8
	packetQdiscBypass    = 20
	packetIgnoreOutgoing = 23
	packetOutgoing       = 4 // sll_pkttype for our own transmissions

	msgWaitForOne = 0x10000 // recvmmsg: block for the first packet, take the rest opportunistically
	msgDontWait   = syscall.MSG_DONTWAIT

	// tpacket_auxdata.tp_status bits
	tpStatusVlanValid     = 1 << 4
	tpStatusVlanTpidValid = 1 << 6
)

// tpacketAuxdata mirrors struct tpacket_auxdata: the kernel strips 802.1Q
// tags from AF_PACKET RX data and reports them here instead, so VLAN
// subinterfaces only work if we reinsert the tag (readBatch does).
type tpacketAuxdata struct {
	status   uint32
	len      uint32
	snaplen  uint32
	mac      uint16
	net      uint16
	vlanTCI  uint16
	vlanTPID uint16
}

// mmsghdr is struct mmsghdr from socket(7).
type mmsghdr struct {
	hdr syscall.Msghdr
	n   uint32
	_   [4]byte
}

// sockaddrLL mirrors struct sockaddr_ll; received as msg_name so we can
// check sll_pkttype.
type sockaddrLL struct {
	family   uint16
	protocol uint16
	ifindex  int32
	hatype   uint16
	pkttype  uint8
	halen    uint8
	addr     [8]byte
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// vlanFromAux walks msg i's control messages for PACKET_AUXDATA and
// returns the stripped VLAN tag, if any.
func (h *Handle) vlanFromAux(i int) (tci, tpid uint16, ok bool) {
	ctrlLen := int(h.rxMsgs[i].hdr.Controllen)
	if ctrlLen <= 0 || ctrlLen > len(h.rxCtrl[i]) {
		return 0, 0, false
	}
	buf := h.rxCtrl[i][:ctrlLen]
	for len(buf) >= syscall.SizeofCmsghdr {
		cm := (*syscall.Cmsghdr)(unsafe.Pointer(&buf[0]))
		clen := int(cm.Len)
		if clen < syscall.SizeofCmsghdr || clen > len(buf) {
			return 0, 0, false
		}
		if cm.Level == solPacket && cm.Type == packetAuxdata &&
			clen >= syscall.SizeofCmsghdr+int(unsafe.Sizeof(tpacketAuxdata{})) {
			aux := (*tpacketAuxdata)(unsafe.Pointer(&buf[syscall.SizeofCmsghdr]))
			if aux.status&tpStatusVlanValid != 0 {
				tpid := aux.vlanTPID
				if aux.status&tpStatusVlanTpidValid == 0 || tpid == 0 {
					tpid = 0x8100
				}
				return aux.vlanTCI, tpid, true
			}
			return 0, 0, false
		}
		// advance to the next aligned cmsg
		next := (clen + 7) &^ 7
		if next >= len(buf) {
			break
		}
		buf = buf[next:]
	}
	return 0, 0, false
}

// Handle is one AF_PACKET port. It implements both dataplane.Source (Read =
// the mmap ring, or one batched recvmmsg when no ring is mapped) and
// dataplane.Sink (Write = one batched sendmmsg), so the same port can be used
// for RX, TX, or both.
type Handle struct {
	fd      int
	closed  bool
	ifName  string
	ifIndex int
	Port    uint16 // logical input-interface id stamped on received packets

	// preallocated syscall scratch, one slot per frame element
	rxMsgs  [dataplane.MaxFrame]mmsghdr
	rxIov   [dataplane.MaxFrame]syscall.Iovec
	rxNames [dataplane.MaxFrame]sockaddrLL
	rxCtrl  [dataplane.MaxFrame][64]byte // PACKET_AUXDATA cmsg space
	txMsgs  [dataplane.MaxFrame]mmsghdr
	txIov   [dataplane.MaxFrame]syscall.Iovec

	// Stats
	RxPackets uint64
	RxBytes   uint64
	TxPackets uint64
	TxBytes   uint64
	// RxOversize counts frames the kernel delivered larger than one buffer,
	// which means a receive-side offload (GRO/LRO) is coalescing. With offload
	// passthrough on (the default) those frames ride the GSO ring instead and
	// this stays zero; a nonzero value means passthrough is off or fell back,
	// and then the fix is ethtool -K <if> gro off lro off.
	RxOversize uint64

	// TxDrops counts packets abandoned because sendmmsg failed permanently
	// (see writeIDs); TxLastErrno keeps the errno that caused the most recent
	// one, which is what turns "packets are missing" into a diagnosis.
	TxDrops     uint64
	TxLastErrno int32

	// NetDown counts the ENETDOWN reports the kernel left on the socket, one
	// each time the interface was set down; RxSocketErrors counts the waits
	// that found the descriptor reporting anything else. See socketEvents.
	NetDown        uint64
	RxSocketErrors uint64

	// kernelDrops accumulates tp_drops deltas (the kernel resets its counter
	// on read), so KernelDrops can return a cumulative total.
	kernelDrops uint64

	// TPACKET_V3 mmap RX ring (tpacket_linux.go). When rxRing is non-nil the
	// receive path reads from the ring instead of recvmmsg. rxBlock is the
	// block the reader is on; rxPending/rxNumPkts/rxFrameOff resume a block
	// left half-drained (out of pool buffers or the frame filled). Owned by
	// the reader goroutine, no lock.
	rxRing      []byte
	rxBlockSize uint32
	rxBlockNr   uint32
	vnetHdr     bool // PACKET_VNET_HDR: offload passthrough, RX and TX (default on; see Open)
	// VNET_HDR TX scaffolding: every message carries its 10-byte virtio header
	// in txHdrs[i] as iovec [0], then one iovec per pool buffer (txIovG is the
	// flat backing array, gsoMaxIov slots per message). Allocated only in GSO
	// mode; ~140 KB per port.
	txHdrs     [][10]byte
	txIovG     []syscall.Iovec
	rxBlock    uint32
	rxPending  bool
	rxNumPkts  uint32
	rxFrameOff uint32
}

var (
	_ dataplane.Source = (*Handle)(nil)
	_ dataplane.Sink   = (*Handle)(nil)
)

// Open binds an AF_PACKET socket to the named interface.
func Open(ifName string) (*Handle, error) {
	ifi, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("afpacket: %w", err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("afpacket: socket: %w (need root/CAP_NET_RAW)", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{
		Protocol: htons(syscall.ETH_P_ALL),
		Ifindex:  ifi.Index,
	}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("afpacket: bind %s: %w", ifName, err)
	}
	// Promiscuous for as long as the socket lives: the dataplane joins no
	// multicast group on the NIC, so the hardware filter would otherwise drop
	// IPv6 neighbour solicitations (solicited-node multicast), OSPF hellos and
	// bridged frames before the socket saw them; mlx5 and dpdk are promiscuous
	// by construction. Refcounted and released by the kernel with the socket.
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP,
		&unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_PROMISC}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("afpacket: promiscuous mode on %s: %w", ifName, err)
	}
	// Don't loop our own transmissions back into RX (4.20+; best effort —
	// Read also filters on sll_pkttype for older kernels).
	syscall.SetsockoptInt(fd, solPacket, packetIgnoreOutgoing, 1)
	// Skip the qdisc on TX (best effort). QDISC_BYPASS hands frames straight
	// to the driver; the tradeoff is that a momentarily full device TX ring
	// drops the frame silently instead of queueing it. Measured on the veth
	// rig: toggling this changed nothing observable (round 17), so there is
	// no knob — it is simply on, like the other socket options here.
	syscall.SetsockoptInt(fd, solPacket, packetQdiscBypass, 1)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 8<<20)
	// the kernel strips 802.1Q tags from packet data; ask for them as
	// ancillary data so readBatch can reinsert them
	syscall.SetsockoptInt(fd, solPacket, packetAuxdata, 1)

	h := &Handle{fd: fd, ifName: ifName, ifIndex: ifi.Index}
	for i := range h.rxMsgs {
		h.rxMsgs[i].hdr.Name = (*byte)(unsafe.Pointer(&h.rxNames[i]))
		h.rxMsgs[i].hdr.Namelen = uint32(unsafe.Sizeof(h.rxNames[i]))
		h.rxMsgs[i].hdr.Iov = &h.rxIov[i]
		h.rxMsgs[i].hdr.Iovlen = 1
		h.txMsgs[i].hdr.Iov = &h.txIov[i]
		h.txMsgs[i].hdr.Iovlen = 1
	}
	// The mmap RX ring is the fast path (tpacket_linux.go); on any failure
	// (old kernel, no memlock) fall back to the recvmmsg path already wired
	// above by leaving rxRing nil.
	if ringEnabled() {
		// Offload passthrough (PACKET_VNET_HDR): carry TSO super-frames and
		// checksum-offloaded traffic through the graph instead of dropping or
		// truncating them (the round-22 offloads-on failure; round 23 measured
		// it at 2x the kernel's TCP forwarding). ON by default;
		// TERAPLANE_AFPACKET_GSO=0 restores the plain socket, and any setup
		// failure falls back automatically.
		h.vnetHdr = GSOConfigured()
		if err := h.setupRxRing(); err != nil {
			if h.vnetHdr { // GSO ring failed: retry the ordinary ring before recvmmsg
				h.vnetHdr = false
				// Clear VNET_HDR if it was already set (allowed while no ring is
				// mapped); the plain ring and recvmmsg expect unprefixed frames.
				syscall.SetsockoptInt(fd, solPacket, packetVnetHdr, 0)
				err = h.setupRxRing()
			}
			if err != nil {
				slog.Warn("afpacket: RX ring unavailable, using recvmmsg", "interface", ifName, "err", err)
			}
		}
		if h.vnetHdr {
			h.txHdrs = make([][10]byte, dataplane.MaxFrame)
			h.txIovG = make([]syscall.Iovec, dataplane.MaxFrame*gsoMaxIov)
			for i := range h.txMsgs { // each message owns gsoMaxIov iovec slots
				h.txMsgs[i].hdr.Iov = &h.txIovG[i*gsoMaxIov]
			}
		}
	}
	return h, nil
}

// GSOConfigured reports whether VNET_HDR offload passthrough is configured on
// (the default; TERAPLANE_AFPACKET_GSO=0 disables it). This is the CONFIGURED
// state, read before any socket exists — the runner sizes buffer pools with it.
// A given Handle may still end up without GSO if ring setup fell back
// (GSOEnabled reports the actual state).
func GSOConfigured() bool { return envknob.Get("AFPACKET_GSO") != "0" }

// GSOEnabled reports whether the handle runs in VNET_HDR offload-passthrough
// mode (the runner marks the port GSO-capable in every worker's dataplane).
func (h *Handle) GSOEnabled() bool { return h.vnetHdr }

func (h *Handle) Name() string { return h.ifName }

// Close releases the socket. Idempotent: a Handle serving as both a
// Dataplane's Source and Sink may be closed through either interface.
func (h *Handle) Close() error {
	if h.closed {
		return nil
	}
	h.closed = true
	if h.rxRing != nil {
		syscall.Munmap(h.rxRing)
		h.rxRing = nil
	}
	return syscall.Close(h.fd)
}

// SetTimeout arms SO_RCVTIMEO so a blocked Read returns 0 after d, letting
// callers check stop conditions instead of hanging forever.
func (h *Handle) SetTimeout(d time.Duration) error {
	tv := syscall.NsecToTimeval(d.Nanoseconds())
	return syscall.SetsockoptTimeval(h.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
}

// Read implements dataplane.Source: one recvmmsg call receives up to max
// packets directly into pool buffers. Blocks for the first packet (bounded
// by SetTimeout), then takes whatever else is already queued: the
// "largest available vector" rule every input node follows.
func (h *Handle) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return h.readBatch(dp, f, max, msgWaitForOne)
}

func (h *Handle) readBatch(dp *dataplane.Dataplane, f *dataplane.Frame, max, flags int) int {
	if h.rxRing != nil {
		return h.readRing(dp, f, max) // mmap fast path (tpacket_linux.go)
	}
	pool := dp.Pool
	if room := dataplane.MaxFrame - f.N; max > room {
		max = room
	}
	var ids [dataplane.MaxFrame]dataplane.BufferID
	n := 0
	for n < max {
		id, ok := pool.Alloc()
		if !ok {
			break
		}
		buf := pool.Data(id)
		// receive at Headroom so ip4-rewrite can prepend a longer L2 header
		// (and VLAN reinsertion below can shift the MACs back 4 bytes)
		h.rxIov[n].Base = &buf[dataplane.Headroom]
		h.rxIov[n].SetLen(len(buf) - dataplane.Headroom)
		h.rxNames[n].pkttype = 0
		h.rxMsgs[n].hdr.Control = &h.rxCtrl[n][0]
		h.rxMsgs[n].hdr.SetControllen(len(h.rxCtrl[n]))
		ids[n] = id
		n++
	}
	if n == 0 {
		return 0
	}
	// MSG_TRUNC: report the packet's REAL size even when it did not fit, so a
	// frame larger than a buffer is detectable here instead of surfacing as a
	// mangled packet the parser rejects downstream (see RxOversize).
	got, _, errno := syscall.Syscall6(sysRecvmmsg, uintptr(h.fd),
		uintptr(unsafe.Pointer(&h.rxMsgs[0])), uintptr(n), uintptr(flags|syscall.MSG_TRUNC), 0, 0)
	if errno != 0 { // EAGAIN (timeout/nonblocking) or EINTR: report idle
		pool.FreeN(ids[:n])
		return 0
	}
	out, bytes := 0, uint64(0)
	for i := 0; i < int(got); i++ {
		id := ids[i]
		if h.rxNames[i].pkttype == packetOutgoing { // our own TX echoed back
			pool.Free(id)
			continue
		}
		plen := h.rxMsgs[i].n
		if int(plen) > len(pool.Data(id))-dataplane.Headroom {
			// The kernel handed us a frame bigger than a buffer. In practice
			// this means GRO/LRO is on: the stack coalesced several segments
			// into a super-frame (measured on a 100G mlx5: 2948- and
			// 4396-byte frames from 1448-byte segments). Copying it in would
			// truncate the payload while the IP header still claimed the full
			// length, and the parser would drop it as bad-length with no clue
			// why -- 300x throughput loss that no counter explained.
			pool.Free(id)
			h.RxOversize++
			continue
		}
		off := uint16(dataplane.Headroom)
		if tci, tpid, ok := h.vlanFromAux(i); ok {
			// reinsert the kernel-stripped 802.1Q tag: MACs move back 4
			buf := pool.Data(id)
			copy(buf[off-4:off+8], buf[off:off+12])
			buf[off+8], buf[off+9] = byte(tpid>>8), byte(tpid)
			buf[off+10], buf[off+11] = byte(tci>>8), byte(tci)
			off -= 4
			plen += 4
		}
		pool.Meta(id).Reset(off, uint16(plen), h.Port)
		f.Buffers[f.N] = id
		f.N++
		out++
		bytes += uint64(plen)
	}
	pool.FreeN(ids[got:n]) // buffers recvmmsg didn't fill
	h.RxPackets += uint64(out)
	h.RxBytes += bytes
	return out
}

// Write implements dataplane.Sink: one sendmmsg call (looped on partial
// send) transmits the whole frame, then buffers return to the pool.
func (h *Handle) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	h.writeIDs(dp, f.Buffers[:f.N])
}

// writeIDs transmits and frees a run of buffers (also used by MultiPort to
// send per-output-port runs of a mixed frame).
func (h *Handle) writeIDs(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	if h.vnetHdr { // socket carries a virtio header (PACKET_VNET_HDR) both ways
		h.writeIDsGSO(dp, ids)
		return
	}
	pool := dp.Pool
	bytes := uint64(0)
	// This socket carries no virtio header, so it can only send one contiguous
	// buffer per packet: a chain would go out as its head alone, a half packet
	// on the wire. The graph software-segments super-frames at every
	// chain-incapable egress and never marks a non-VNET_HDR port GSO-capable,
	// so none should reach here — this is the same backstop the afxdp, memif
	// and tundev writers carry, for the same reason.
	w := 0
	for _, id := range ids {
		if pool.Meta(id).GSOType != 0 {
			h.TxDrops++
			pool.FreeChain(id)
			continue
		}
		ids[w] = id
		w++
	}
	ids = ids[:w]
	for i, id := range ids {
		m := pool.Meta(id)
		b := pool.Bytes(id, m)
		h.txIov[i].Base = &b[0]
		h.txIov[i].SetLen(len(b))
		bytes += uint64(len(b))
	}
	sent := h.sendAll(len(ids))
	h.TxPackets += uint64(sent)
	h.TxBytes += bytes
	pool.FreeN(ids)
}

// sendAll transmits msgs[0:n] with sendmmsg, retrying transient failures a
// BOUNDED number of times, and returns how many messages the kernel accepted.
//
// The bound is the point. Each of the three transmit paths used to `continue`
// forever on EINTR/EAGAIN/ENOBUFS, and to loop without progress if sendmmsg
// ever returned zero messages with no error. A device queue that stays full, or
// a frame the kernel will not take, then pins the worker at 100% CPU inside
// this loop — and because the worker never returns to poll its mailbox, the
// entire control plane goes silent: `show interfaces`, `show counters` and
// every config commit hang, while `status` (which needs no worker) still
// answers. That is a far worse failure than losing a batch. Drop it, count it,
// record the errno, and keep the router answerable.
func (h *Handle) sendAll(n int) int {
	// Generous: a real transient clears in a handful of attempts, so reaching
	// this many means the condition is not transient.
	const maxStall = 4096
	sent, stall := 0, 0
	for sent < n {
		got, _, errno := syscall.Syscall6(sysSendmmsg, uintptr(h.fd),
			uintptr(unsafe.Pointer(&h.txMsgs[sent])), uintptr(n-sent), 0, 0, 0)
		if errno == 0 && got > 0 {
			sent += int(got)
			stall = 0
			continue
		}
		// No progress on this attempt.
		stall++
		fatal := errno != 0 && errno != syscall.EINTR &&
			errno != syscall.EAGAIN && errno != syscall.ENOBUFS
		if fatal || stall >= maxStall {
			// Interface gone, frame too large for its MTU, a queue that never
			// drains: the rest of this batch is lost. Count it. Uncounted, it is
			// invisible loss with no drop reason anywhere, and it looks exactly
			// like a lossy link to whoever is sending through us.
			h.TxDrops += uint64(n - sent)
			if errno != 0 {
				h.TxLastErrno = int32(errno)
			}
			break
		}
	}
	return sent
}

// Send transmits raw pre-built packets (for traffic generators; bypasses the
// buffer pool entirely — iovecs point straight at the templates). In VNET_HDR
// mode each packet is prefixed with an all-zero virtio header (it is already
// complete on the wire), via the per-message header iovec.
func (h *Handle) Send(pkts [][]byte) int {
	n := len(pkts)
	if n > dataplane.MaxFrame {
		n = dataplane.MaxFrame
	}
	if h.vnetHdr {
		for i := 0; i < n; i++ {
			h.txHdrs[i] = [10]byte{}
			iov := h.txIovG[i*gsoMaxIov:]
			iov[0].Base = &h.txHdrs[i][0]
			iov[0].SetLen(VirtioHdrLen)
			iov[1].Base = &pkts[i][0]
			iov[1].SetLen(len(pkts[i]))
			h.txMsgs[i].hdr.Iovlen = 2
		}
	} else {
		for i := 0; i < n; i++ {
			h.txIov[i].Base = &pkts[i][0]
			h.txIov[i].SetLen(len(pkts[i]))
		}
	}
	sent := h.sendAll(n)
	h.TxPackets += uint64(sent)
	return sent
}

// Receive reads up to len(bufs) raw packets into caller buffers (for
// counters/receivers that don't need the dataplane). Returns packet lengths.
func (h *Handle) Receive(bufs [][]byte, lens []int) int {
	return h.ReceiveAt(bufs, lens, nil)
}

// ReceiveAt is Receive plus, when ts is non-nil, the kernel's arrival timestamp
// for each frame in unix nanoseconds. A measurement that reads its own clock
// after this returns instead measures the ring's block batching, which is
// milliseconds; the kernel's stamp is taken when the frame arrived. ts entries
// are 0 on the recvmmsg fallback path, which carries no per-frame timestamp.
func (h *Handle) ReceiveAt(bufs [][]byte, lens []int, ts []int64) int {
	// A socket with PACKET_RX_RING set delivers to the ring, not to recvmmsg,
	// so once the ring is up this is the only path that gets packets.
	if h.rxRing != nil {
		return h.receiveRing(bufs, lens, ts)
	}
	n := len(bufs)
	if n > dataplane.MaxFrame {
		n = dataplane.MaxFrame
	}
	for i := 0; i < n; i++ {
		h.rxIov[i].Base = &bufs[i][0]
		h.rxIov[i].SetLen(len(bufs[i]))
		h.rxNames[i].pkttype = 0
	}
	got, _, errno := syscall.Syscall6(sysRecvmmsg, uintptr(h.fd),
		uintptr(unsafe.Pointer(&h.rxMsgs[0])), uintptr(n), msgWaitForOne, 0, 0)
	if errno != 0 {
		return 0
	}
	out := 0
	for i := 0; i < int(got); i++ {
		if h.rxNames[i].pkttype == packetOutgoing {
			continue
		}
		if i != out {
			bufs[out], bufs[i] = bufs[i], bufs[out]
		}
		lens[out] = int(h.rxMsgs[i].n)
		if ts != nil {
			ts[out] = 0 // no per-frame timestamp here; clear, don't leave stale
		}
		out++
	}
	h.RxPackets += uint64(out)
	return out
}

// packetStatistics is SOL_PACKET's PACKET_STATISTICS option.
const packetStatistics = 6

// KernelDrops returns how many packets the KERNEL discarded on this socket's
// receive path because we did not read them fast enough (tp_drops from
// PACKET_STATISTICS).
//
// This loss is otherwise completely invisible: it happens before any dataplane
// counter, it does not appear in the netdev's rx_dropped, and it looks exactly
// like loss on the wire. A forwarding path that starves its own RX (for example
// a worker busy draining a userspace tunnel queue) shows up only here.
//
// CUMULATIVE since the handle was opened: the kernel resets tp_drops on every
// read, so the handle accumulates the deltas itself. Same contract as the
// afxdp Port's kernel counters, so the runner treats both uniformly.
func (h *Handle) KernelDrops() (uint64, error) {
	if h.closed {
		return h.kernelDrops, nil
	}
	// struct tpacket_stats { unsigned int tp_packets, tp_drops; }
	var buf [8]byte
	l := uint32(len(buf))
	_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(h.fd),
		uintptr(solPacket), uintptr(packetStatistics),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&l)), 0)
	if e != 0 {
		return h.kernelDrops, e
	}
	h.kernelDrops += uint64(*(*uint32)(unsafe.Pointer(&buf[4])))
	return h.kernelDrops, nil
}

// socketEvents deals with what poll reported on the socket besides readable
// data, and reports whether the descriptor stays in the rest of the wait.
//
// When the interface is set down the kernel leaves ENETDOWN pending on the
// socket, and poll reports POLLERR until it is read. Taken for readiness, that
// made the worker poll, find nothing, and poll again: a whole core for as long
// as the link stayed down. Reading SO_ERROR clears it, and a link going down is
// not an error of the socket: the wait goes on. An error read and cleared the
// same way is counted and the descriptor stays. What reading does not clear --
// a hung-up or invalid socket, or an error that cannot be read -- leaves the
// descriptor out of the rest of the wait rather than spin on it.
func (h *Handle) socketEvents(revents int16) bool {
	if revents&(unix.POLLHUP|unix.POLLNVAL) != 0 {
		h.noteSocketError(revents, nil)
		return false
	}
	if revents&unix.POLLERR == 0 {
		return true
	}
	soErr, err := unix.GetsockoptInt(h.fd, unix.SOL_SOCKET, unix.SO_ERROR)
	switch {
	case err != nil:
		h.noteSocketError(revents, err)
		return false
	case unix.Errno(soErr) == unix.ENETDOWN:
		h.NetDown++
	case soErr != 0:
		h.noteSocketError(revents, unix.Errno(soErr))
	}
	// soErr 0: a transmit took the error first. Nothing is left to read.
	return true
}

func (h *Handle) noteSocketError(revents int16, err error) {
	h.RxSocketErrors++
	if h.RxSocketErrors == 1 {
		slog.Warn("afpacket: the socket reports an error", "interface", h.ifName,
			"revents", revents, "err", err)
	}
}
