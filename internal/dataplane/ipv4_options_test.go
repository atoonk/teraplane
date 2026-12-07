package dataplane

// IPv4 packets whose header carries options. ip4-input used to accept only the
// 20-byte header and counted everything else as bad-version, which dropped
// record-route pings, RSVP and IGMP in transit, and anything a middlebox had
// stamped. They are forwarded now, so every node that reads past the IP header
// has to find the transport header where the IHL says it is.

import (
	"bytes"
	"encoding/binary"
	"testing"
)

var (
	optRecordRoute = []byte{7, 7, 4, 0, 0, 0, 0}     // one empty slot
	optRouterAlert = []byte{148, 4, 0, 0}            // RFC 2113
	optTimestamp   = []byte{68, 8, 5, 0, 0, 0, 0, 0} // one empty timestamp
	optLSRR        = []byte{131, 7, 4, 192, 0, 2, 1} // loose source route
	optSSRR        = []byte{137, 7, 4, 192, 0, 2, 1} // strict source route
	optNops        = []byte{1, 1, 1, 1}              // padding only
	optLooksLike22 = []byte{1, 1, 0, 22}             // NOP NOP EOL, then a byte: reads as "dport 22" at the 20-byte offset
	optMax         = bytes.Repeat([]byte{1}, 40)     // IHL 15
	// A record-route option whose pointer and first slot byte read as "UDP
	// destination port 4789" to a parser that assumes a 20-byte header.
	optLooksLikeVXLAN = []byte{7, 8, 0x12, 0xb5, 0, 0, 0, 0}
)

// withIPv4Options inserts opts (padded to four bytes with end-of-list) after
// the base header of an untagged Ethernet+IPv4 frame and fixes the IHL, the
// total length and the header checksum. The transport checksum does not cover
// the IP header, so it stays right.
func withIPv4Options(pkt []byte, opts ...byte) []byte {
	opts = append([]byte(nil), opts...)
	for len(opts)%4 != 0 {
		opts = append(opts, 0)
	}
	const base = EthHeaderLen + IPv4HeaderLen
	out := make([]byte, 0, len(pkt)+len(opts))
	out = append(out, pkt[:base]...)
	out = append(out, opts...)
	out = append(out, pkt[base:]...)
	h := out[EthHeaderLen : base+len(opts)]
	h[0] = 0x40 | byte(len(h)/4)
	binary.BigEndian.PutUint16(h[2:4], binary.BigEndian.Uint16(h[2:4])+uint16(len(opts)))
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	return out
}

// ip4Parts splits an untagged frame into its IP header (options included) and
// what follows it.
func ip4Parts(t *testing.T, frame []byte) (h, l4 []byte) {
	t.Helper()
	ihl := int(frame[EthHeaderLen]&0x0f) * 4
	if ihl < IPv4HeaderLen || len(frame) < EthHeaderLen+ihl {
		t.Fatalf("frame has no whole IPv4 header (ihl %d, %d bytes)", ihl, len(frame))
	}
	return frame[EthHeaderLen : EthHeaderLen+ihl], frame[EthHeaderLen+ihl:]
}

// l4ChecksumOK verifies a TCP or UDP checksum against the pseudo-header.
func l4ChecksumOK(h, l4 []byte) bool {
	var sum uint32
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i : i+2]))
	}
	sum += uint32(h[9]) + uint32(len(l4))
	for i := 0; i+1 < len(l4); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(l4[i : i+2]))
	}
	if len(l4)%2 == 1 {
		sum += uint32(l4[len(l4)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return sum == 0xffff
}

// tcpUntouched reports whether a translated TCP segment is the original but
// for what a NAT may rewrite: the checksum, and the ports when ports is set. A
// checksum that verifies is not enough. An incremental update applied 8 bytes
// early lands in the acknowledgement number, and the sum still comes out right.
func tcpUntouched(got, orig []byte, ports bool) bool {
	if len(got) != len(orig) {
		return false
	}
	for i := range got {
		if i == 16 || i == 17 || (ports && i < 4) {
			continue
		}
		if got[i] != orig[i] {
			return false
		}
	}
	return true
}

func TestIPv4OptionsForwardedInTransit(t *testing.T) {
	const host, far = 0x0a000002, 0xc6336407
	for _, c := range []struct {
		name string
		opts []byte
	}{
		{"record route", optRecordRoute},
		{"router alert", optRouterAlert},
		{"timestamp", optTimestamp},
		{"padding only", optNops},
		{"record route then timestamp", append(append([]byte{}, optRecordRoute...), optTimestamp...)},
		{"forty bytes of options", optMax},
		// Nothing after end-of-list is an option, whatever it looks like.
		{"bytes after end-of-list", []byte{0, 131, 7, 4, 192, 0, 2, 1}},
	} {
		dp := martianRig4(t)
		in := withIPv4Options(mkTCP(host, far, 1234, 80), c.opts...)
		want := append([]byte(nil), in...)
		out, meta := inject(t, dp, 0, in)
		if out == nil {
			t.Errorf("%s: dropped (%v), want forwarded", c.name, dropNames(dp))
			continue
		}
		if meta.OutputIf != 1 {
			t.Errorf("%s: left on interface %d, want 1", c.name, meta.OutputIf)
		}
		h, l4 := ip4Parts(t, out)
		wh, wl4 := ip4Parts(t, want)
		if len(h) != len(wh) || !bytes.Equal(h[IPv4HeaderLen:], wh[IPv4HeaderLen:]) {
			t.Errorf("%s: options changed in transit: %x, want %x", c.name, h[IPv4HeaderLen:], wh[IPv4HeaderLen:])
		}
		if h[8] != wh[8]-1 {
			t.Errorf("%s: TTL %d, want %d", c.name, h[8], wh[8]-1)
		}
		if !ChecksumValid(h) {
			t.Errorf("%s: header checksum wrong over the %d-byte header", c.name, len(h))
		}
		if !bytes.Equal(l4, wl4) {
			t.Errorf("%s: transport bytes changed", c.name)
		}
	}
}

func TestIPv4OptionsDropped(t *testing.T) {
	const host, far = 0x0a000002, 0xc6336407
	opt := func(o ...byte) func() []byte {
		return func() []byte { return withIPv4Options(mkTCP(host, far, 1234, 80), o...) }
	}
	raw := func(mut func(h []byte)) func() []byte {
		return func() []byte {
			p := withIPv4Options(mkTCP(host, far, 1234, 80), optRecordRoute...)
			mut(p[EthHeaderLen:])
			return p
		}
	}
	fix := func(h []byte) { // recompute the checksum over the header the IHL names
		n := int(h[0]&0x0f) * 4
		if n > len(h) {
			n = len(h)
		}
		h[10], h[11] = 0, 0
		binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h[:n]))
	}
	for _, c := range []struct {
		name string
		pkt  func() []byte
		want ErrorCode
	}{
		// Source routing lets the sender pick the path and bounce packets off
		// the router; it is refused wherever it sits in the list.
		{"loose source route", opt(optLSRR...), ErrIPv4Options},
		{"strict source route", opt(optSSRR...), ErrIPv4Options},
		{"source route after padding", opt(append([]byte{1}, optLSRR...)...), ErrIPv4Options},
		{"source route after record route", opt(append(append([]byte{}, optRecordRoute...), optSSRR...)...), ErrIPv4Options},
		// A list that cannot be walked.
		{"option length 0", opt(7, 0, 0, 0), ErrIPv4Options},
		{"option length 1", opt(7, 1, 0, 0), ErrIPv4Options},
		{"option runs past the header", opt(7, 9, 4, 0), ErrIPv4Options},
		{"option type with no length byte", opt(1, 1, 1, 7), ErrIPv4Options},

		{"version 5", raw(func(h []byte) { h[0] = 0x57; fix(h) }), ErrBadVersion},
		{"IHL 4", raw(func(h []byte) { h[0] = 0x44; fix(h) }), ErrBadVersion},
		{"IHL 0", raw(func(h []byte) { h[0] = 0x40; fix(h) }), ErrBadVersion},
		{"total length shorter than the header", raw(func(h []byte) { binary.BigEndian.PutUint16(h[2:4], 24); fix(h) }), ErrBadLength},
		{"total length longer than the frame", raw(func(h []byte) { binary.BigEndian.PutUint16(h[2:4], 2000); fix(h) }), ErrBadLength},
		{"checksum does not cover the options", raw(func(h []byte) { h[22] ^= 0x10 }), ErrBadChecksum},
		{"TTL 0", raw(func(h []byte) { h[8] = 0; fix(h) }), ErrTTLExpired},
		{"martian source", raw(func(h []byte) { h[12] = 127; fix(h) }), ErrMartianSrc},
		{"multicast destination", raw(func(h []byte) { h[16] = 224; fix(h) }), ErrMulticast},
	} {
		dp := martianRig4(t)
		if out, _ := inject(t, dp, 0, c.pkt()); out != nil {
			t.Errorf("%s: forwarded, want dropped as %s", c.name, ErrorNames[c.want])
		}
		if dp.Drops[c.want] != 1 {
			t.Errorf("%s: %s counted %d, want 1 (drops: %v)", c.name, ErrorNames[c.want], dp.Drops[c.want], dropNames(dp))
		}
	}

	// A header that says it is longer than the frame.
	dp := martianRig4(t)
	p := mkTCP(host, far, 1234, 80)[:EthHeaderLen+IPv4HeaderLen+4]
	p[EthHeaderLen] = 0x4f
	if out, _ := inject(t, dp, 0, p); out != nil || dp.Drops[ErrBadLength] != 1 {
		t.Errorf("IHL 15 in a 24-byte packet: forwarded=%v, drops %v; want bad-length", out != nil, dropNames(dp))
	}
}

// The quote in an ICMP error is the whole offending header and the first eight
// bytes after it, so the sender can tell which socket the error is for.
func TestIPv4OptionsQuotedInICMPError(t *testing.T) {
	dp := ttlRig4(t)
	in := withIPv4Options(mkL4(0x0a000005, wan4, protoUDP, 4321, 53), optRecordRoute...)
	h, _ := ip4Parts(t, in)
	h[8] = 1
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	want := append([]byte(nil), in[EthHeaderLen:]...)

	out, _ := inject(t, dp, 0, in)
	if out == nil {
		t.Fatalf("no Time Exceeded for a packet with options (drops: %v)", dropNames(dp))
	}
	oh, icmp := ip4Parts(t, out)
	if len(oh) != IPv4HeaderLen || oh[9] != protoICMP || icmp[0] != 11 {
		t.Fatalf("not a Time Exceeded: header %d bytes, proto %d, type %d", len(oh), oh[9], icmp[0])
	}
	if !icmpChecksumValid(icmp) {
		t.Fatal("ICMP checksum wrong")
	}
	quote := icmp[8:]
	if len(quote) != len(h)+8 {
		t.Fatalf("quote is %d bytes, want the %d-byte header and 8 more", len(quote), len(h))
	}
	if !bytes.Equal(quote, want[:len(quote)]) {
		t.Fatalf("quote\n %x\nwant\n %x", quote, want[:len(quote)])
	}
	if sp, dpt := binary.BigEndian.Uint16(quote[len(h):]), binary.BigEndian.Uint16(quote[len(h)+2:]); sp != 4321 || dpt != 53 {
		t.Fatalf("quoted ports %d -> %d, want 4321 -> 53", sp, dpt)
	}
}

// An ACL reads the ports where the header ends, not at byte 20. The second
// packet is the evasion: its option bytes read as "destination port 22" to a
// parser that assumes a 20-byte header.
func TestIPv4OptionsACLPortsAfterTheOptions(t *testing.T) {
	cfg := func() ACLConfig {
		return ingress1([]ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			dport("permit-22", protoTCP, 22, true),
			anyRule("deny-rest", false),
		}}})
	}
	dp := aclRig(t, cfg())
	if out, _ := inject(t, dp, 0, withIPv4Options(mkL4(aLan, aWan, protoTCP, 1, 22), optRecordRoute...)); out == nil {
		t.Fatalf("destination port 22 behind a record-route option was denied (drops: %v)", dropNames(dp))
	}
	dp = aclRig(t, cfg())
	if out, _ := inject(t, dp, 0, withIPv4Options(mkL4(aLan, aWan, protoTCP, 1, 80), optLooksLike22...)); out != nil {
		t.Fatal("destination port 80 was permitted: the ACL read the port out of the options")
	}
	// Control: the same two without options.
	dp = aclRig(t, cfg())
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 22)); out == nil {
		t.Fatal("control: port 22 denied")
	}
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 80)); out != nil {
		t.Fatal("control: port 80 permitted")
	}
}

// NAT rewrites the address in the base header and the port and checksum where
// the transport header really is.
func TestIPv4OptionsThroughNAT(t *testing.T) {
	t.Run("static", func(t *testing.T) {
		dp := natRig(t, NATConfig{
			Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
			Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
		})
		in := withIPv4Options(mkTCP(lanHost, wanHost, 1234, 80), optRecordRoute...)
		opts := append([]byte(nil), in[EthHeaderLen+IPv4HeaderLen:EthHeaderLen+IPv4HeaderLen+8]...)
		out, _ := natInject(t, dp, 0, in)
		if out == nil {
			t.Fatalf("dropped: %v", dropNames(dp))
		}
		h, l4 := ip4Parts(t, out)
		if got := binary.BigEndian.Uint32(h[12:16]); got != natExt {
			t.Fatalf("source %08x, want %08x", got, natExt)
		}
		if !bytes.Equal(h[IPv4HeaderLen:], opts) {
			t.Fatalf("options changed: %x, want %x", h[IPv4HeaderLen:], opts)
		}
		if !ChecksumValid(h) {
			t.Fatal("IP checksum wrong after translation")
		}
		if sp, dpt := binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4]); sp != 1234 || dpt != 80 {
			t.Fatalf("ports %d -> %d, want 1234 -> 80", sp, dpt)
		}
		if !l4ChecksumOK(h, l4) {
			t.Fatal("TCP checksum wrong after translation")
		}
		if orig := in[EthHeaderLen+IPv4HeaderLen+8:]; !tcpUntouched(l4, orig, false) {
			t.Fatalf("TCP segment changed beyond its checksum:\n got %x\nwant %x", l4, orig)
		}

		// and the answer, also carrying options, comes back to the inside host
		ans := withIPv4Options(mkTCP(wanHost, natExt, 80, 1234), optTimestamp...)
		back, _ := natInject(t, dp, 1, ans)
		if back == nil {
			t.Fatalf("answer dropped: %v", dropNames(dp))
		}
		h, l4 = ip4Parts(t, back)
		if got := binary.BigEndian.Uint32(h[16:20]); got != lanHost {
			t.Fatalf("answer destination %08x, want %08x", got, lanHost)
		}
		if !ChecksumValid(h) || !l4ChecksumOK(h, l4) {
			t.Fatal("answer checksums wrong after translation")
		}
		if orig := ans[EthHeaderLen+len(h):]; !tcpUntouched(l4, orig, false) {
			t.Fatalf("answer's TCP segment changed beyond its checksum:\n got %x\nwant %x", l4, orig)
		}
	})

	t.Run("masquerade", func(t *testing.T) {
		dp, _ := cgRig(t, 1024)
		in := withIPv4Options(mkTCPFlags(lanHost, wanHost, 40000, 80, 0x02), optRecordRoute...)
		out, _ := natInject(t, dp, 0, in)
		if out == nil {
			t.Fatalf("dropped: %v", dropNames(dp))
		}
		h, l4 := ip4Parts(t, out)
		if len(h) != IPv4HeaderLen+8 {
			t.Fatalf("header is %d bytes after translation, want 28", len(h))
		}
		if got := binary.BigEndian.Uint32(h[12:16]); got == lanHost {
			t.Fatal("source not translated")
		}
		if got := binary.BigEndian.Uint16(l4[2:4]); got != 80 {
			t.Fatalf("destination port %d, want 80 (the port was rewritten at the wrong offset)", got)
		}
		if !ChecksumValid(h) || !l4ChecksumOK(h, l4) {
			t.Fatal("checksums wrong after translation")
		}
		if !bytes.Equal(h[IPv4HeaderLen:], in[EthHeaderLen+IPv4HeaderLen:EthHeaderLen+IPv4HeaderLen+8]) {
			t.Fatalf("options changed: %x", h[IPv4HeaderLen:])
		}
		if orig := in[EthHeaderLen+IPv4HeaderLen+8:]; !tcpUntouched(l4, orig, true) {
			t.Fatalf("TCP segment changed beyond its ports and checksum:\n got %x\nwant %x", l4, orig)
		}
		ext, eport := binary.BigEndian.Uint32(h[12:16]), binary.BigEndian.Uint16(l4[0:2])

		// the answer finds the session by the port behind the options
		back, _ := natInject(t, dp, 1, withIPv4Options(mkTCPFlags(wanHost, ext, 80, eport, 0x12), optRecordRoute...))
		if back == nil {
			t.Fatalf("answer dropped: %v", dropNames(dp))
		}
		h, l4 = ip4Parts(t, back)
		if got, p := binary.BigEndian.Uint32(h[16:20]), binary.BigEndian.Uint16(l4[2:4]); got != lanHost || p != 40000 {
			t.Fatalf("answer went to %08x:%d, want %08x:40000", got, p, lanHost)
		}
		if !ChecksumValid(h) || !l4ChecksumOK(h, l4) {
			t.Fatal("answer checksums wrong after translation")
		}
	})
}

// The load balancer matches the VIP's port behind the options.
func TestIPv4OptionsToAVIP(t *testing.T) {
	dp := lbRig(t, 80, lbB1, lbB2)
	out, _ := inject(t, dp, 0, withIPv4Options(mkTCP(lbClient, lbVIP4, 40000, 80), optRecordRoute...))
	if out == nil {
		t.Fatalf("dropped: %v", dropNames(dp))
	}
	if m := dstMAC(out); m != lbB1MAC && m != lbB2MAC {
		t.Fatalf("destination MAC %x is not a backend", m)
	}
	h, _ := ip4Parts(t, out)
	if !ChecksumValid(h) {
		t.Fatal("IP checksum wrong")
	}
	// A port the VIP does not serve is not steered, options or not: here the
	// option bytes read as port 80 at the 20-byte offset.
	dp = lbRig(t, 80, lbB1, lbB2)
	if out, _ := inject(t, dp, 0, withIPv4Options(mkTCP(lbClient, lbVIP4, 40000, 81), 1, 1, 0, 80)); out != nil {
		if m := dstMAC(out); m == lbB1MAC || m == lbB2MAC {
			t.Fatal("port 81 was steered to a backend: the VIP port was read out of the options")
		}
	}
}

// Two packets of one flow hash the same with and without options.
func TestIPv4OptionsFlowHash(t *testing.T) {
	plain := mkTCP(0x0a000002, 0xc6336407, 1234, 80)
	with := withIPv4Options(plain, optRecordRoute...)
	if a, b := flowHash4(plain, EthHeaderLen), flowHash4(with, EthHeaderLen); a != b {
		t.Fatalf("flow hash %08x without options, %08x with", a, b)
	}
	other := withIPv4Options(mkTCP(0x0a000002, 0xc6336407, 1235, 80), optRecordRoute...)
	if a, b := flowHash4(with, EthHeaderLen), flowHash4(other, EthHeaderLen); a == b {
		t.Fatal("two source ports hash the same behind options")
	}
}

// Addressed to the router. An echo is answered with the options left in place;
// a datagram for a port the router listens on reaches the listener with its
// own payload; anything else ends where it would without options.
func TestIPv4OptionsAddressedToTheRouter(t *testing.T) {
	const host, router = 0x0a000002, 0x0a000001
	dp := martianRig4(t)
	in := withIPv4Options(mkICMPEchoReq(host, router, 7, 1), optRecordRoute...)
	wantOpts := append([]byte(nil), in[EthHeaderLen+IPv4HeaderLen:EthHeaderLen+IPv4HeaderLen+8]...)
	out, meta := inject(t, dp, 0, in)
	if out == nil {
		t.Fatalf("echo with a record-route option not answered (drops: %v)", dropNames(dp))
	}
	h, icmp := ip4Parts(t, out)
	if meta.OutputIf != 0 || binary.BigEndian.Uint32(h[12:16]) != router || binary.BigEndian.Uint32(h[16:20]) != host {
		t.Fatalf("reply %08x -> %08x on interface %d", binary.BigEndian.Uint32(h[12:16]), binary.BigEndian.Uint32(h[16:20]), meta.OutputIf)
	}
	if icmp[0] != icmp4EchoReply || !icmpChecksumValid(icmp) {
		t.Fatalf("reply type %d, checksum ok=%v", icmp[0], icmpChecksumValid(icmp))
	}
	if !ChecksumValid(h) || !bytes.Equal(h[IPv4HeaderLen:], wantOpts) {
		t.Fatalf("reply header: checksum ok=%v, options %x want %x", ChecksumValid(h), h[IPv4HeaderLen:], wantOpts)
	}

	// A claimed UDP port: the listener gets the datagram's payload, not the
	// option bytes, and the real source port.
	udp := func(dport uint16, payload string) []byte {
		p := append(mkL4(host, router, protoUDP, 41641, dport), payload...)
		ip := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
		binary.BigEndian.PutUint16(ip[2:4], uint16(IPv4HeaderLen+8+len(payload)))
		ip[10], ip[11] = 0, 0
		binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
		binary.BigEndian.PutUint16(p[EthHeaderLen+IPv4HeaderLen+4:], uint16(8+len(payload)))
		return p
	}
	dp = martianRig4(t)
	sink := &capturingSink{}
	dp.ClaimUDPPort(42101, sink)
	if out, _ := inject(t, dp, 0, withIPv4Options(udp(42101, "handshake"), optRecordRoute...)); out != nil {
		t.Fatal("a datagram for a claimed port produced a packet")
	}
	if len(sink.got) != 1 || string(sink.got[0]) != "handshake" || sink.spor[0] != 41641 || sink.srcs[0] != host {
		t.Fatalf("listener got %q from port %v (drops: %v); want the payload behind the options", sink.got, sink.spor, dropNames(dp))
	}

	// Nothing listening: the ordinary local drop, with or without options.
	for _, p := range [][]byte{udp(9999, "x"), withIPv4Options(udp(9999, "x"), optRecordRoute...)} {
		dp = martianRig4(t)
		if out, _ := inject(t, dp, 0, p); out != nil || dp.Drops[ErrLocal] != 1 {
			t.Fatalf("unclaimed port: forwarded=%v, drops %v; want local-delivery", out != nil, dropNames(dp))
		}
	}
}

// A linux-cp interface hands the router's own traffic to the kernel, which
// reads options itself.
func TestIPv4OptionsPuntedOnLCP(t *testing.T) {
	const host, router = 0x0a000002, 0x0a000001
	dp := martianRig4(t)
	rec := &puntRecorder{}
	dp.SetPuntSink(rec)
	dp.SetInterfaceLCP(0, true)
	in := withIPv4Options(mkTCP(host, router, 40000, 179), optRouterAlert...)
	want := append([]byte(nil), in...)
	if out, _ := inject(t, dp, 0, in); out != nil {
		t.Fatal("an lcp interface answered instead of punting")
	}
	if len(rec.frames) != 1 || !bytes.Equal(rec.frames[0], want) {
		t.Fatalf("punted %d frames (drops: %v); want the packet as it arrived", len(rec.frames), dropNames(dp))
	}
}

// The two tunnel decapsulators strip a fixed-length outer header. A tunnel
// packet whose outer header carries options is left alone: it is addressed to
// the router and nothing takes it.
func TestIPv4OptionsOnATunnelOuterHeaderNotDecapsulated(t *testing.T) {
	t.Run("gre", func(t *testing.T) {
		dp, _ := greRig(t)
		plain := greArrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4)
		if out, _ := inject(t, dp, 1, append([]byte(nil), plain...)); out == nil {
			t.Fatalf("control: GRE arrival not decapsulated (%v)", dropNames(dp))
		}
		dp, _ = greRig(t)
		if out, _ := inject(t, dp, 1, withIPv4Options(plain, optRecordRoute...)); out != nil {
			t.Fatal("a GRE packet with outer options was decapsulated and forwarded")
		}
		if dp.Drops[ErrLocal] != 1 {
			t.Fatalf("want local-delivery, drops %v", dropNames(dp))
		}
	})

	// The VXLAN classifier reads the UDP port and the VNI at fixed offsets.
	// This packet is built so that both read "right" 20 bytes in: the option
	// bytes look like port 4789, and the real UDP header's length field lands
	// where the VNI is read (76 bytes of UDP = VNI 0x004c00, the tunnel's).
	t.Run("vxlan", func(t *testing.T) {
		const vni = 0x004c00
		rig := func() *Dataplane {
			dp := NewForwarder(Config{Routes: -1, Outputs: 4})
			dp.SetPortMAC(1, underlayPortMAC)
			dp.SetInterfaceAddr(1, vtepLocal)
			dp.AddNeighborStatic(1, vtepRemote, underlayNbrMAC)
			dp.AddRouteV4(vtepRemote, 32, vtepRemote, 1)
			dp.SetPortMAC(0, localPortMAC)
			dp.SetInterfaceL2Bridge(0, 1)
			dp.AddVXLANTunnel(1, vtepLocal, vtepRemote, vni)
			return dp
		}
		inner := innerFrame([6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, [6]byte{2, 0xbb, 0, 0, 0, 2}, 0x77)
		plain := vxlanArrival(vtepRemote, vtepLocal, vni, inner)
		dp := rig()
		if out, _ := inject(t, dp, 1, append([]byte(nil), plain...)); out == nil {
			t.Fatalf("control: VXLAN arrival not decapsulated (%v)", dropNames(dp))
		}
		dp = rig()
		with := withIPv4Options(plain, optLooksLikeVXLAN...)
		if l := binary.BigEndian.Uint16(with[EthHeaderLen+IPv4HeaderLen+8+4:]); uint32(l)<<8 != vni {
			t.Fatalf("test packet is wrong: UDP length %d does not read as VNI %#x", l, vni)
		}
		if out, _ := inject(t, dp, 1, with); out != nil {
			t.Fatal("a VXLAN packet with outer options was decapsulated and bridged")
		}
		if dp.Drops[ErrLocal] != 1 {
			t.Fatalf("want local-delivery, drops %v", dropNames(dp))
		}
	})
}
