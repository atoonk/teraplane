// Package vhostuser implements the backend (server) side of the vhost-user
// protocol: it lets a KVM/QEMU virtual machine, using a standard virtio-net NIC,
// use this process as its network backend over a UNIX socket — no TAP device and
// no kernel bridge. QEMU (the "frontend") shares the guest's RAM with us via file
// descriptors passed over the socket; we map that memory, poll the guest's
// virtqueues (split-ring layout), and move Ethernet frames in and out.
//
// STATUS: the backend is wired into the router as a first-class port (port.go /
// runner), so a VM's virtio-net interface participates in routing, bridging, ACLs
// and NAT like any other. Implemented: split-virtqueue RX/TX with bounds-checked
// guest-memory translation, MULTIQUEUE (one worker per queue pair), CHECKSUM
// OFFLOAD (VIRTIO_NET_F_CSUM), and GSO SEGMENTATION (HOST_TSO4/6), plus a frozen
// post-publish control-plane state machine (see device.go). Still pending:
// real-QEMU interop validation, VM-to-VM GSO passthrough, packed rings, vIOMMU,
// live migration, zero-copy. See docs/DESIGN-VHOST-USER.md.
//
// SECURITY: every address, length, ring index, and virtio-net header field below
// originates in the guest (or QEMU) and is UNTRUSTED. All guest-memory access
// funnels through the single bounds-checked translator in memory.go; a hostile or
// buggy frontend must never be able to make us read or write out of bounds, loop
// forever, unmap memory under a running worker, or leak.
package vhostuser

import "encoding/binary"

// A vhost-user message is a 12-byte little-endian header followed by `Size`
// payload bytes; some messages also carry file descriptors in SCM_RIGHTS.
const (
	hdrSize     = 12
	maxPayload  = 1 << 16 // reject absurd sizes before allocating (spec messages are small)
	maxRegions  = 8       // VHOST_MEMORY_MAX_REGIONS (no F_CONFIGURE_MEM_SLOTS)
	maxFDs      = maxRegions
	maxRingSize = 32768 // vring size is a power of two <= this
)

// Request types (subset needed for a single-queue-pair split-ring net backend).
type request uint32

const (
	reqNone                request = 0
	reqGetFeatures         request = 1
	reqSetFeatures         request = 2
	reqSetOwner            request = 3
	reqResetOwner          request = 4
	reqSetMemTable         request = 5
	reqSetLogBase          request = 6
	reqSetLogFd            request = 7
	reqSetVringNum         request = 8
	reqSetVringAddr        request = 9
	reqSetVringBase        request = 10
	reqGetVringBase        request = 11
	reqSetVringKick        request = 12
	reqSetVringCall        request = 13
	reqSetVringErr         request = 14
	reqGetProtocolFeatures request = 15
	reqSetProtocolFeatures request = 16
	reqGetQueueNum         request = 17
	reqSetVringEnable      request = 18
	reqNetSetMTU           request = 20
	reqSetBackendReqFd     request = 21
	reqMax                 request = 40 // reject anything at/above this
)

func (r request) String() string {
	if n, ok := reqNames[r]; ok {
		return n
	}
	return "req(?)"
}

var reqNames = map[request]string{
	reqGetFeatures: "GET_FEATURES", reqSetFeatures: "SET_FEATURES",
	reqSetOwner: "SET_OWNER", reqResetOwner: "RESET_OWNER",
	reqSetMemTable: "SET_MEM_TABLE", reqSetVringNum: "SET_VRING_NUM",
	reqSetVringAddr: "SET_VRING_ADDR", reqSetVringBase: "SET_VRING_BASE",
	reqGetVringBase: "GET_VRING_BASE", reqSetVringKick: "SET_VRING_KICK",
	reqSetVringCall: "SET_VRING_CALL", reqSetVringErr: "SET_VRING_ERR",
	reqGetProtocolFeatures: "GET_PROTOCOL_FEATURES",
	reqSetProtocolFeatures: "SET_PROTOCOL_FEATURES",
	reqGetQueueNum:         "GET_QUEUE_NUM", reqSetVringEnable: "SET_VRING_ENABLE",
}

// Header flags.
const (
	flagVersion1   = 0x1 // protocol version in bits [1:0]
	flagReply      = 0x4 // set on our replies
	flagNeedReply  = 0x8 // frontend wants an ack (REPLY_ACK protocol feature)
	flagVersionMsk = 0x3
)

// virtio feature bits we care about. VERSION_1 is mandatory for modern virtio;
// F_PROTOCOL_FEATURES enables the vhost-user protocol-feature handshake;
// MRG_RXBUF (mergeable rx buffers) fixes the 12-byte net header and is what most
// Linux guests expect. CSUM/GUEST_CSUM are checksum offload; HOST_TSO4/6 let the
// guest send large TCP super-frames we segment (see csum.go / gso.go). We
// advertise no GUEST_TSO, so frames we hand the guest stay one-per-buffer.
const (
	featVirtioNetCsum       = 0  // guest may offload L4 TX checksums to us (NEEDS_CSUM)
	featVirtioNetGuestCsum  = 1  // guest accepts partial/validated checksums from us
	featVirtioNetMTU        = 3  // VIRTIO_NET_F_MTU: the device names the guest's MTU (QEMU host_mtu=)
	featVirtioNetGuestTSO4  = 7  // guest ACCEPTS large TSOv4 frames from us (GSO passthrough egress)
	featVirtioNetGuestTSO6  = 8  // guest ACCEPTS large TSOv6 frames from us
	featVirtioNetHostTSO4   = 11 // guest may send us large TSOv4 super-frames
	featVirtioNetHostTSO6   = 12 // guest may send us large TSOv6 super-frames
	featVirtioNetMrgRxbuf   = 15 // mergeable RX buffers: a frame may span N guest RX descriptors
	featVirtioNetMQ         = 22 // multiqueue: negotiate N virtio-net queue pairs
	featRingEventIdx        = 29 // VIRTIO_RING_F_EVENT_IDX: precise notification suppression
	featVhostUserProtoFeats = 30
	featVirtioF1            = 32
)

// virtio-net header flags (byte 0). NEEDS_CSUM is the guest asking us to finish
// an L4 checksum; DATA_VALID (device→guest) is deliberately never set — see the
// TX note in device.go.
const (
	virtioNetHdrFNeedsCsum = 0x1
	virtioNetHdrFDataValid = 0x2
)

// gso_type (byte 1) values. We accept TCPv4/TCPv6 (HOST_TSO4/6) and segment them
// on ingress; NONE is a plain frame. UDP (UFO) is not negotiated and refused. ECN
// is a flag OR'd onto the type; we mask it off (HOST_ECN not advertised).
const (
	virtioNetHdrGSONone  = 0x0
	virtioNetHdrGSOTCPV4 = 0x1
	virtioNetHdrGSOUDP   = 0x3
	virtioNetHdrGSOTCPV6 = 0x4
	virtioNetHdrGSOECN   = 0x80
)

// maxQueuePairs is the multiqueue cap (a queue pair = one guest-RX +
// one guest-TX vring). We advertise this as the max in GET_QUEUE_NUM; the config
// `queues N` picks how many workers actually drive it.
const (
	maxQueuePairs = 16
	maxVrings     = 2 * maxQueuePairs
)

// backendFeatures is the exact virtio feature set we advertise in GET_FEATURES.
// CSUM lets a guest offload its L4 TX checksums to us (we complete them on RX);
// GUEST_CSUM lets the guest accept partial checksums from us (we don't send any —
// TX stays fully checksummed — but advertising it keeps offload-happy guests
// content). HOST_TSO4/6 let the guest hand us large TCP super-frames, which we
// segment into MTU-sized frames on ingress (see gso.go). GUEST_TSO4/6 let us
// hand the guest a super-frame whole (GSO passthrough egress). F_MTU lets QEMU
// pass `host_mtu=` through to the guest's config space -- the value reaches us
// as NET_SET_MTU, which is recorded for `show interfaces` and otherwise
// informational: the dataplane's own MTU is the configured one.
const backendFeatures = (1 << featVirtioF1) | (1 << featVhostUserProtoFeats) |
	(1 << featVirtioNetMrgRxbuf) | (1 << featVirtioNetMQ) | (1 << featVirtioNetMTU) |
	(1 << featVirtioNetCsum) | (1 << featVirtioNetGuestCsum) |
	(1 << featVirtioNetHostTSO4) | (1 << featVirtioNetHostTSO6) |
	(1 << featVirtioNetGuestTSO4) | (1 << featVirtioNetGuestTSO6) |
	(1 << featRingEventIdx)

// vhost-user protocol features: REPLY_ACK (per-message ack), MQ (enables
// GET_QUEUE_NUM) and NET_MTU (the frontend may send NET_SET_MTU; QEMU only
// does so when both this and VIRTIO_NET_F_MTU are offered). No LOG_SHMFD
// (migration), etc.
const (
	protoMQ       = 0
	protoReplyAck = 3
	protoNetMTU   = 4
)

const backendProtocolFeatures = (1 << protoReplyAck) | (1 << protoMQ) | (1 << protoNetMTU)

// vring descriptor flags.
const (
	descNext     = 0x1 // buffer continues in desc.next
	descWrite    = 0x2 // device-writable (an RX buffer the guest offered us)
	descIndirect = 0x4 // indirect descriptor table (we negotiate this OFF; reject)
)

// avail/used ring flags (interrupt suppression).
const (
	usedNoNotify     = 0x1 // guest: don't kick me
	availNoInterrupt = 0x1 // guest: don't interrupt me
)

// header is a decoded 12-byte message header.
type header struct {
	req   request
	flags uint32
	size  uint32
}

func decodeHeader(b []byte) header {
	return header{
		req:   request(binary.LittleEndian.Uint32(b[0:4])),
		flags: binary.LittleEndian.Uint32(b[4:8]),
		size:  binary.LittleEndian.Uint32(b[8:12]),
	}
}

func encodeHeader(h header) []byte {
	b := make([]byte, hdrSize)
	binary.LittleEndian.PutUint32(b[0:4], uint32(h.req))
	binary.LittleEndian.PutUint32(b[4:8], h.flags)
	binary.LittleEndian.PutUint32(b[8:12], h.size)
	return b
}

func (h header) version() uint32 { return h.flags & flagVersionMsk }

// le is a shorthand used throughout for reading guest little-endian fields.
var le = binary.LittleEndian
