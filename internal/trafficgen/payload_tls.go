package trafficgen

import (
	"encoding/binary"
	"fmt"
)

// TLS payload mode (GenConfig.PayloadTLS): the generator's TCP cadence gains a
// classifiable payload so a DPI engine downstream has something to identify at
// any flow-churn rate. Per tuple lifecycle (tcpCadence):
//
//	seq%8 == 0  SYN        — payload-less (truncateCtrl)
//	seq%8 == 1  ClientHello with a per-flow SNI
//	seq%8 == 2..6  TLS application-data records
//	seq%8 == 7  FIN|ACK    — payload-less
//
// Self-validation is preserved on every payload packet: the 18-byte bench
// header (magic|flow|seq|ts) is embedded where TLS keeps opaque bytes — inside
// the ClientHello's 32-byte random field (payload offset 11) and right after an
// application-data record header (payload offset 5) — and payload packets
// carry their own contiguous wire sequence, so the sink's loss/dup/reorder/
// latency accounting is exact. Control frames are deliberately bench-header-
// free: M0 measured that ANY payload on a SYN (even 18 bytes) makes nDPI
// exclude TLS for the whole flow, so realism there is a hard requirement; the
// sink counts them as received without validating them (isTCPCtrl).
//
// The SNI embeds the global flow id as a fixed-width decimal (flow-0000123.<suffix>),
// so every flow presents a distinct hostname — which is also what lets an nDPI
// custom protocols-file pin deterministic app names in e2e runs.

const (
	tlsRecHandshake = 0x16
	tlsRecAppData   = 0x17
	// bench-header homes inside a TLS payload (offsets from payload start)
	tlsCHRandomOff = 5 + 4 + 2 // record hdr + handshake hdr + client_version
	tlsAppDataOff  = 5         // record hdr
	sniDigits      = 7
)

// tlsPayload holds the prebuilt per-run templates and patch offsets.
type tlsPayload struct {
	ch      []byte // ClientHello record, payload-sized
	app     []byte // application-data record, payload-sized
	digOff  int    // offset of the SNI's decimal digits within ch
	payOff  int    // payload offset within the frame (l2+ip+tcp)
	chTsOff int    // frame offset of the ts field in a CH packet
	appTsOf int    // frame offset of the ts field in an appdata packet
}

// buildTLSPayload constructs the templates for a given frame layout. size is
// the payload length (frame minus l2/IP/TCP headers); the ClientHello is padded
// to exactly fill it with a TLS padding extension so the record stream stays
// well-formed. Minimum payload is the minimal ClientHello; the caller bumps the
// frame size accordingly (tlsMinPayload).
func buildTLSPayload(sniSuffix string, size, payOff int) (*tlsPayload, error) {
	host := fmt.Sprintf("flow-%0*d.%s", sniDigits, 0, sniSuffix)
	min := tlsMinCH(len(host))
	if size < min {
		return nil, fmt.Errorf("trafficgen: TLS payload needs %d payload bytes, frame leaves %d", min, size)
	}
	ch, digOff := buildClientHello(host, size)
	app := make([]byte, size)
	app[0], app[1], app[2] = tlsRecAppData, 3, 3
	binary.BigEndian.PutUint16(app[3:5], uint16(size-5))
	return &tlsPayload{
		ch: ch, app: app, digOff: digOff, payOff: payOff,
		chTsOff: payOff + tlsCHRandomOff + 10,
		appTsOf: payOff + tlsAppDataOff + 10,
	}, nil
}

// tlsMinCH is the minimal ClientHello payload length for a hostname length.
func tlsMinCH(hostLen int) int {
	// record(5) + hs(4) + ver(2) + random(32) + session(1) + ciphers(2+4) +
	// comp(2) + extLen(2) + sni-ext(4 + 2 + 1 + 2 + host) + padding-ext(4)
	return 5 + 4 + 2 + 32 + 1 + 6 + 2 + 2 + (9 + hostLen) + 4
}

// buildClientHello emits a TLS 1.2 ClientHello record padded (via the RFC 7685
// padding extension) to exactly size bytes, returning it and the offset of the
// SNI's digit run.
func buildClientHello(host string, size int) (rec []byte, digOff int) {
	h := []byte(host)
	sni := make([]byte, 0, 9+len(h))
	sni = append(sni, 0, 0) // extension type server_name
	sni = append(sni, byte((len(h)+5)>>8), byte(len(h)+5))
	sni = append(sni, byte((len(h)+3)>>8), byte(len(h)+3), 0, byte(len(h)>>8), byte(len(h)))
	sniHostOff := len(sni)
	sni = append(sni, h...)

	pad := size - tlsMinCH(len(h)) // extra bytes go into the padding extension body
	padExt := make([]byte, 4+pad)
	padExt[0], padExt[1] = 0, 21 // extension type padding
	binary.BigEndian.PutUint16(padExt[2:4], uint16(pad))

	ext := append(append([]byte{}, sni...), padExt...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...) // random; bench header lives here
	body = append(body, 0)                   // session id
	body = append(body, 0, 4, 0xc0, 0x2f, 0x00, 0x35)
	body = append(body, 1, 0)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	extOff := len(body)
	body = append(body, ext...)
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec = append([]byte{tlsRecHandshake, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	// digit run: "flow-" is 5 bytes into the hostname
	digOff = 5 /*record*/ + 4 /*hs*/ + extOff + sniHostOff + 5
	return rec, digOff
}

// stamp writes the TLS payload for one data frame: a ClientHello on the
// cadence's first data packet (cad == 1), application data otherwise, with the
// per-flow SNI digits patched and the bench header embedded in the TLS-opaque
// region. wireSeq is the flow's PAYLOAD-packet sequence — control packets do
// not consume wire sequence numbers, so the sink still sees a contiguous
// stream. Returns the frame offset of the ts field.
func (t *tlsPayload) stamp(buf []byte, gf uint16, cad, wireSeq uint32) int {
	if cad == 1 {
		copy(buf[t.payOff:], t.ch)
		d := buf[t.payOff+t.digOff:]
		v := int(gf)
		for i := sniDigits - 1; i >= 0; i-- {
			d[i] = byte('0' + v%10)
			v /= 10
		}
		writeBenchHeader(buf[t.payOff+tlsCHRandomOff:], gf, wireSeq)
		return t.chTsOff
	}
	copy(buf[t.payOff:], t.app)
	writeBenchHeader(buf[t.payOff+tlsAppDataOff:], gf, wireSeq)
	return t.appTsOf
}

// truncateCtrl turns a control frame (SYN / FIN) into a payload-less TCP
// packet, fixing the IP total length and checksum. Measured (M0): ANY payload
// on the SYN — even 18 bytes — makes nDPI exclude TLS for the whole flow, so
// realism here is not optional. The truncated frame carries no bench header;
// the sink counts it as control traffic without validating it.
func (t *tlsPayload) truncateCtrl(buf []byte) []byte {
	l2 := t.payOff - ipLen - tcpLen
	ip := buf[l2:]
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen+tcpLen))
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip[:ipLen]))
	return buf[:t.payOff]
}

func writeBenchHeader(b []byte, gf uint16, seq uint32) {
	binary.BigEndian.PutUint32(b[0:4], benchMag)
	binary.BigEndian.PutUint16(b[4:6], gf)
	binary.BigEndian.PutUint32(b[6:10], seq)
	binary.BigEndian.PutUint64(b[10:18], 0) // ts stamped post-pacing
}
