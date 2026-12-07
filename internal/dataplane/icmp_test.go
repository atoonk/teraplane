package dataplane

import (
	"encoding/binary"
	"testing"
	"time"
)

func mkEcho4(dst uint32, id, seq uint16) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+16)
	copy(p[0:6], []byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}) // to router
	copy(p[6:12], []byte{0x02, 0xee, 0, 0, 0, 0x02})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+16))
	h[8], h[9] = 64, protoICMP
	binary.BigEndian.PutUint32(h[12:16], 0x0a020002)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	icmp := p[EthHeaderLen+IPv4HeaderLen:]
	icmp[0] = icmp4EchoReq
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	var sum uint32
	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(icmp[2:4], ^uint16(sum))
	return p
}

// TestICMPEchoResponder: pings to the router's own address are answered
// in place with valid checksums; other local traffic still drops.
func TestICMPEchoResponder(t *testing.T) {
	dp := lcRig(t) // 10.2.0.1/24 on if 0

	out, meta := inject(t, dp, 0, mkEcho4(0x0a020001, 0x1234, 7))
	if out == nil {
		t.Fatalf("no echo reply (drops %v)", dp.Drops)
	}
	// L2 turned around
	if [6]byte(out[0:6]) != [6]byte{0x02, 0xee, 0, 0, 0, 0x02} ||
		[6]byte(out[6:12]) != [6]byte{0x02, 0x0d, 0x57, 0, 0, 1} {
		t.Fatalf("reply MACs wrong: %x", out[:12])
	}
	h := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(h[12:16]) != 0x0a020001 ||
		binary.BigEndian.Uint32(h[16:20]) != 0x0a020002 {
		t.Fatalf("reply IPs not swapped: %x", h[12:20])
	}
	if !ChecksumValid(h) {
		t.Fatal("reply IP checksum invalid")
	}
	icmp := out[EthHeaderLen+IPv4HeaderLen:]
	if icmp[0] != icmp4EchoReply {
		t.Fatalf("reply type %d", icmp[0])
	}
	var sum uint32
	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if uint16(sum) != 0xffff {
		t.Fatal("reply ICMP checksum invalid")
	}
	if binary.BigEndian.Uint16(icmp[4:6]) != 0x1234 || binary.BigEndian.Uint16(icmp[6:8]) != 7 {
		t.Fatal("id/seq not preserved")
	}
	if meta.OutputIf != 0 {
		t.Fatalf("reply out wrong port %d", meta.OutputIf)
	}

	// non-ICMP traffic to our address still drops as local-delivery
	drops := dp.Drops[ErrLocal]
	if out, _ := inject(t, dp, 0, mkVlanPacket(0, 0x0a020001)); out != nil {
		t.Fatal("UDP to our address was answered")
	}
	if dp.Drops[ErrLocal] != drops+1 {
		t.Fatalf("local-delivery drop not counted: %v", dp.Drops)
	}
}

// TestPingOrigination: PingSend emits a well-formed echo request via the
// FIB; a crafted reply marks the session.
func TestPingOrigination(t *testing.T) {
	dp := lcRig(t)
	dp.AddNeighborStatic(0, 0x0a020002, [6]byte{0x02, 0xee, 0, 0, 0, 0x02})
	dp.AddRouteV4(0x0a630000, 16, 0x0a020002, 0) // 10.99/16 via resolved NH

	dp.PingStart(0xBEEF)
	var sent []byte
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) { sent = append([]byte(nil), b...) }
	if note := dp.PingSend(0, 0x0a630007, 1); note != "" {
		t.Fatalf("PingSend: %s", note)
	}
	dp.RunPending()
	dp.TxHook = nil
	if sent == nil {
		t.Fatal("no echo request emitted")
	}
	h := sent[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if !ChecksumValid(h) || h[9] != protoICMP ||
		binary.BigEndian.Uint32(h[16:20]) != 0x0a630007 {
		t.Fatalf("request malformed: %x", h)
	}
	if [6]byte(sent[0:6]) != [6]byte{0x02, 0xee, 0, 0, 0, 0x02} {
		t.Fatalf("request dst MAC: %x", sent[0:6])
	}

	// craft the reply and feed it back in
	if _, got := dp.PingReceived(1); got {
		t.Fatal("received before reply")
	}
	reply := mkEcho4(0x0a020001, 0xBEEF, 1)
	// make it a reply from the target
	rh := reply[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	binary.BigEndian.PutUint32(rh[12:16], 0x0a630007)
	rh[10], rh[11] = 0, 0
	binary.BigEndian.PutUint16(rh[10:12], ChecksumIPv4(rh))
	icmp := reply[EthHeaderLen+IPv4HeaderLen:]
	old := binary.BigEndian.Uint16(icmp[0:2])
	icmp[0] = icmp4EchoReply
	binary.BigEndian.PutUint16(icmp[2:4],
		ChecksumUpdate32(binary.BigEndian.Uint16(icmp[2:4]), uint32(old), uint32(binary.BigEndian.Uint16(icmp[0:2]))))
	inject(t, dp, 0, reply)
	if rtt, got := dp.PingReceived(1); !got || rtt <= 0 {
		t.Fatalf("reply not matched to session (rtt %v, got %v)", rtt, got)
	}
	dp.PingStop()

	// The reply lands on whichever worker RSS picks: a worker that did not
	// send must still stamp the match (the runner pairs it with worker 0's
	// send stamp), and must not claim a single-worker RTT it cannot know.
	other := lcRig(t)
	other.PingStart(0xBEEF)
	inject(t, other, 0, reply)
	if _, ok := other.PingMatchedAt(1); !ok {
		t.Fatal("reply on a non-sending worker not matched to the session")
	}
	if _, ok := other.PingReceived(1); ok {
		t.Fatal("non-sending worker reported an RTT without a send stamp")
	}
	other.PingStop()

	// unresolved next hop: send reports resolution in progress + ARPs
	dp.Clock = func() time.Time { return time.Unix(2000, 0) }
	dp.PingStart(0xBEE0)
	dp.AddRouteV4(0x0a640000, 16, 0x0a020009, 0) // unresolved NH
	if note := dp.PingSend(0, 0x0a640001, 1); note == "" ||
		note != "resolving (ARP in progress)" {
		t.Fatalf("unresolved note: %q", note)
	}
	if note := dp.PingSend(0, 0x0b000001, 1); note != "no route to destination" {
		t.Fatalf("no-route note: %q", note)
	}
}
