// Package pcp implements the Port Control Protocol (RFC 6887) server that
// lets a subscriber behind the carrier-grade NAT ask for an external port,
// and the wire encoding its test client shares. docs/DESIGN-PCP.md.
package pcp

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Protocol constants (RFC 6887 sections 7, 11, 12, 13).
const (
	Port    = 5351 // server port; 5350 is the client-side unsolicited port
	Version = 2

	OpAnnounce = 0
	OpMap      = 1
	OpPeer     = 2

	// R bit in the opcode octet marks a response.
	flagResponse = 0x80

	OptThirdParty    = 1
	OptPreferFailure = 2
	OptFilter        = 3
	// Options at or above this code are optional-to-process and may be
	// ignored; below it an unknown or disabled option is an error.
	optOptionalBase = 128

	HeaderLen  = 24
	MapLen     = 36 // MAP opcode-specific data
	PeerLen    = 56 // PEER opcode-specific data
	MaxMessage = 1100

	// Error lifetimes recommended by section 7.4.
	ShortErrorLifetime = 30
	LongErrorLifetime  = 30 * 60
)

// Result codes (section 7.4).
const (
	ResultSuccess               = 0
	ResultUnsuppVersion         = 1
	ResultNotAuthorized         = 2
	ResultMalformedRequest      = 3
	ResultUnsuppOpcode          = 4
	ResultUnsuppOption          = 5
	ResultMalformedOption       = 6
	ResultNetworkFailure        = 7
	ResultNoResources           = 8
	ResultUnsuppProtocol        = 9
	ResultUserExQuota           = 10
	ResultCannotProvideExternal = 11
	ResultAddressMismatch       = 12
	ResultExcessiveRemotePeers  = 13
)

var resultNames = [...]string{
	"SUCCESS", "UNSUPP_VERSION", "NOT_AUTHORIZED", "MALFORMED_REQUEST",
	"UNSUPP_OPCODE", "UNSUPP_OPTION", "MALFORMED_OPTION", "NETWORK_FAILURE",
	"NO_RESOURCES", "UNSUPP_PROTOCOL", "USER_EX_QUOTA", "CANNOT_PROVIDE_EXTERNAL",
	"ADDRESS_MISMATCH", "EXCESSIVE_REMOTE_PEERS",
}

// ResultName is the RFC name of a result code ("SUCCESS", ...), or the
// number for one this implementation does not know.
func ResultName(code uint8) string {
	if int(code) < len(resultNames) {
		return resultNames[code]
	}
	return "RESULT_" + itoa(int(code))
}

// OpcodeName is the RFC name of an opcode.
func OpcodeName(op uint8) string {
	switch op {
	case OpAnnounce:
		return "ANNOUNCE"
	case OpMap:
		return "MAP"
	case OpPeer:
		return "PEER"
	}
	return "OPCODE_" + itoa(int(op))
}

// LongLifetimeError reports whether a result code is one section 7.4 calls a
// long-lifetime error (the client should not retry for 30 minutes) as opposed
// to a short one (30 seconds).
func LongLifetimeError(code uint8) bool {
	switch code {
	case ResultNetworkFailure, ResultNoResources, ResultUserExQuota, ResultCannotProvideExternal:
		return false
	}
	return true
}

// Nonce is the 96-bit mapping nonce a client chooses so only it can refresh
// or delete its own mapping.
type Nonce [12]byte

// Option is one TLV from a request, kept raw: the server decides which it
// understands.
type Option struct {
	Code uint8
	Data []byte
}

// Mandatory reports whether the option is mandatory-to-process (code < 128).
func (o Option) Mandatory() bool { return o.Code < optOptionalBase }

// Request is a parsed PCP request. MAP fields are set for MAP and PEER; the
// Remote* fields only for PEER.
type Request struct {
	Version  uint8
	Opcode   uint8
	Lifetime uint32
	ClientIP netip.Addr // as carried in the header, unmapped to v4 when v4-mapped

	// MAP / PEER opcode data.
	Nonce         Nonce
	Protocol      uint8
	InternalPort  uint16
	SuggestedPort uint16
	SuggestedIP   netip.Addr
	// PEER only.
	RemotePort uint16
	RemoteIP   netip.Addr

	Options []Option
	// Raw is the request as received (at most MaxMessage bytes): an error
	// response is a copy of it with header fields rewritten (section 8.2).
	Raw []byte
}

// Decode errors. The server maps them to result codes or to a silent drop.
var (
	ErrTooShort        = errors.New("pcp: message shorter than a header")
	ErrIsResponse      = errors.New("pcp: R bit set")
	ErrUnsuppVersion   = errors.New("pcp: unsupported version")
	ErrMalformed       = errors.New("pcp: malformed request")
	ErrMalformedOption = errors.New("pcp: malformed option")
)

// DecodeRequest parses a request. It returns ErrTooShort or ErrIsResponse
// for messages the server must silently drop, ErrUnsuppVersion when only the
// version could be read, ErrMalformed for a bad length or opcode body and
// ErrMalformedOption for a bad option structure. For every error except the
// first two the returned Request still carries what could be parsed, so the
// caller can build the error response the RFC asks for.
func DecodeRequest(b []byte) (Request, error) {
	var r Request
	if len(b) < 2 {
		return r, ErrTooShort
	}
	r.Version = b[0]
	r.Opcode = b[1] &^ flagResponse
	if b[1]&flagResponse != 0 {
		return r, ErrIsResponse
	}
	if len(b) > MaxMessage {
		b = b[:MaxMessage]
	}
	r.Raw = b
	if r.Version != Version {
		return r, ErrUnsuppVersion
	}
	if len(b) < HeaderLen {
		return r, ErrTooShort
	}
	r.Lifetime = binary.BigEndian.Uint32(b[4:])
	r.ClientIP = addrFrom16(b[8:24])
	if len(b)%4 != 0 {
		return r, ErrMalformed
	}
	body := b[HeaderLen:]
	switch r.Opcode {
	case OpAnnounce:
	case OpMap, OpPeer:
		need := MapLen
		if r.Opcode == OpPeer {
			need = PeerLen
		}
		if len(body) < need {
			return r, ErrMalformed
		}
		copy(r.Nonce[:], body[0:12])
		r.Protocol = body[12]
		r.InternalPort = binary.BigEndian.Uint16(body[16:])
		r.SuggestedPort = binary.BigEndian.Uint16(body[18:])
		r.SuggestedIP = addrFrom16(body[20:36])
		if r.Opcode == OpPeer {
			r.RemotePort = binary.BigEndian.Uint16(body[36:])
			r.RemoteIP = addrFrom16(body[40:56])
		}
		body = body[need:]
	default:
		// Unknown opcode: the server answers UNSUPP_OPCODE without
		// interpreting the payload (section 8.2).
		return r, nil
	}
	for len(body) > 0 {
		if len(body) < 4 {
			return r, ErrMalformedOption
		}
		code := body[0]
		n := int(binary.BigEndian.Uint16(body[2:]))
		padded := (n + 3) &^ 3
		if 4+padded > len(body) {
			return r, ErrMalformedOption
		}
		r.Options = append(r.Options, Option{Code: code, Data: body[4 : 4+n]})
		body = body[4+padded:]
	}
	return r, nil
}

// Response is what the server sends back. Encode builds the wire form from
// the request it answers.
type Response struct {
	Result   uint8
	Lifetime uint32
	Epoch    uint32

	// Set on a successful MAP / PEER: the assigned external endpoint.
	ExternalPort uint16
	ExternalIP   netip.Addr
	// Options the server processed and echoes (success only; an error
	// response echoes the whole request).
	Options []Option
}

// Encode renders the response to req (section 8.2). An error response is the
// request copied back with the header rewritten; a success response is
// rebuilt from the parsed fields.
func (resp Response) Encode(req *Request) []byte {
	if resp.Result != ResultSuccess {
		out := make([]byte, (len(req.Raw)+3)&^3)
		copy(out, req.Raw)
		if len(out) < HeaderLen {
			// Short or unversioned requests still get a full header back so
			// the client can read the result code.
			out = append(out, make([]byte, HeaderLen-len(out))...)
		}
		out[0] = Version
		out[1] = req.Opcode | flagResponse
		out[2] = 0
		out[3] = resp.Result
		binary.BigEndian.PutUint32(out[4:], resp.Lifetime)
		binary.BigEndian.PutUint32(out[8:], resp.Epoch)
		if req.Version == Version && len(req.Raw) >= HeaderLen {
			// Parsed: the 96 reserved bits are zero. Unparsed: they keep
			// the tail of the client address (section 7.2).
			clear(out[12:24])
		}
		return out
	}
	n := HeaderLen
	switch req.Opcode {
	case OpMap:
		n += MapLen
	case OpPeer:
		n += PeerLen
	}
	for _, o := range resp.Options {
		n += 4 + (len(o.Data)+3)&^3
	}
	out := make([]byte, n)
	out[0] = Version
	out[1] = req.Opcode | flagResponse
	out[3] = ResultSuccess
	binary.BigEndian.PutUint32(out[4:], resp.Lifetime)
	binary.BigEndian.PutUint32(out[8:], resp.Epoch)
	body := out[HeaderLen:]
	switch req.Opcode {
	case OpMap, OpPeer:
		copy(body[0:12], req.Nonce[:])
		body[12] = req.Protocol
		binary.BigEndian.PutUint16(body[16:], req.InternalPort)
		binary.BigEndian.PutUint16(body[18:], resp.ExternalPort)
		put16(body[20:36], resp.ExternalIP)
		if req.Opcode == OpPeer {
			binary.BigEndian.PutUint16(body[36:], req.RemotePort)
			put16(body[40:56], req.RemoteIP)
			body = body[PeerLen:]
		} else {
			body = body[MapLen:]
		}
	}
	for _, o := range resp.Options {
		body[0] = o.Code
		binary.BigEndian.PutUint16(body[2:], uint16(len(o.Data)))
		copy(body[4:], o.Data)
		body = body[4+(len(o.Data)+3)&^3:]
	}
	return out
}

// EncodeRequest builds a request for the test client (and the server's own
// tests). Options are appended in order.
func EncodeRequest(req *Request) []byte {
	n := HeaderLen
	switch req.Opcode {
	case OpMap:
		n += MapLen
	case OpPeer:
		n += PeerLen
	}
	for _, o := range req.Options {
		n += 4 + (len(o.Data)+3)&^3
	}
	out := make([]byte, n)
	out[0] = req.Version
	out[1] = req.Opcode
	binary.BigEndian.PutUint32(out[4:], req.Lifetime)
	put16(out[8:24], req.ClientIP)
	body := out[HeaderLen:]
	switch req.Opcode {
	case OpMap, OpPeer:
		copy(body[0:12], req.Nonce[:])
		body[12] = req.Protocol
		binary.BigEndian.PutUint16(body[16:], req.InternalPort)
		binary.BigEndian.PutUint16(body[18:], req.SuggestedPort)
		put16(body[20:36], req.SuggestedIP)
		if req.Opcode == OpPeer {
			binary.BigEndian.PutUint16(body[36:], req.RemotePort)
			put16(body[40:56], req.RemoteIP)
			body = body[PeerLen:]
		} else {
			body = body[MapLen:]
		}
	}
	for _, o := range req.Options {
		body[0] = o.Code
		binary.BigEndian.PutUint16(body[2:], uint16(len(o.Data)))
		copy(body[4:], o.Data)
		body = body[4+(len(o.Data)+3)&^3:]
	}
	return out
}

// DecodeResponse parses a response for the test client. It is lenient on
// purpose: a client must accept what a server sends.
func DecodeResponse(b []byte) (Response, Request, error) {
	var resp Response
	var req Request
	if len(b) < HeaderLen {
		return resp, req, ErrTooShort
	}
	if b[1]&flagResponse == 0 {
		return resp, req, ErrMalformed
	}
	req.Version = b[0]
	req.Opcode = b[1] &^ flagResponse
	resp.Result = b[3]
	resp.Lifetime = binary.BigEndian.Uint32(b[4:])
	resp.Epoch = binary.BigEndian.Uint32(b[8:])
	body := b[HeaderLen:]
	switch req.Opcode {
	case OpMap, OpPeer:
		need := MapLen
		if req.Opcode == OpPeer {
			need = PeerLen
		}
		if len(body) < need {
			return resp, req, nil
		}
		copy(req.Nonce[:], body[0:12])
		req.Protocol = body[12]
		req.InternalPort = binary.BigEndian.Uint16(body[16:])
		resp.ExternalPort = binary.BigEndian.Uint16(body[18:])
		resp.ExternalIP = addrFrom16(body[20:36])
		if req.Opcode == OpPeer {
			req.RemotePort = binary.BigEndian.Uint16(body[36:])
			req.RemoteIP = addrFrom16(body[40:56])
		}
		body = body[need:]
	}
	for len(body) >= 4 {
		code := body[0]
		n := int(binary.BigEndian.Uint16(body[2:]))
		padded := (n + 3) &^ 3
		if 4+padded > len(body) {
			break
		}
		resp.Options = append(resp.Options, Option{Code: code, Data: body[4 : 4+n]})
		body = body[4+padded:]
	}
	return resp, req, nil
}

// addrFrom16 reads a 128-bit address field, unmapping ::ffff:a.b.c.d to the
// IPv4 address it carries.
func addrFrom16(b []byte) netip.Addr {
	var a [16]byte
	copy(a[:], b)
	return netip.AddrFrom16(a).Unmap()
}

// put16 writes an address as 128 bits, IPv4 as v4-mapped. A zero Addr writes
// all zeros.
func put16(b []byte, a netip.Addr) {
	if !a.IsValid() {
		clear(b[:16])
		return
	}
	v := a.As16() // an IPv4 Addr renders as v4-mapped here
	copy(b[:16], v[:])
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
