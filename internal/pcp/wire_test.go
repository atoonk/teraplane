package pcp

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
)

func mapReq() *Request {
	return &Request{
		Version: Version, Opcode: OpMap, Lifetime: 3600,
		ClientIP: netip.MustParseAddr("100.64.1.10"),
		Nonce:    Nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		Protocol: 17, InternalPort: 5000, SuggestedPort: 40000,
		SuggestedIP: netip.MustParseAddr("203.0.113.5"),
	}
}

func TestRequestRoundTrip(t *testing.T) {
	in := mapReq()
	in.Options = []Option{{Code: OptPreferFailure}, {Code: 200, Data: []byte{1, 2, 3}}}
	b := EncodeRequest(in)
	if len(b) != HeaderLen+MapLen+4+8 {
		t.Fatalf("encoded length %d", len(b))
	}
	if len(b)%4 != 0 {
		t.Fatal("request not a multiple of 4")
	}
	out, err := DecodeRequest(b)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Opcode != OpMap || out.Lifetime != 3600 || out.ClientIP != in.ClientIP ||
		out.Nonce != in.Nonce || out.Protocol != 17 || out.InternalPort != 5000 ||
		out.SuggestedPort != 40000 || out.SuggestedIP != in.SuggestedIP {
		t.Fatalf("round trip lost fields: %+v", out)
	}
	if len(out.Options) != 2 || out.Options[0].Code != OptPreferFailure || len(out.Options[0].Data) != 0 ||
		out.Options[1].Code != 200 || !bytes.Equal(out.Options[1].Data, []byte{1, 2, 3}) {
		t.Fatalf("options: %+v", out.Options)
	}
	if out.Options[0].Mandatory() == false || out.Options[1].Mandatory() {
		t.Fatal("mandatory flag wrong")
	}

	peer := mapReq()
	peer.Opcode = OpPeer
	peer.RemoteIP, peer.RemotePort = netip.MustParseAddr("198.51.100.7"), 443
	pb := EncodeRequest(peer)
	if len(pb) != HeaderLen+PeerLen {
		t.Fatalf("peer length %d", len(pb))
	}
	pr, err := DecodeRequest(pb)
	if err != nil || pr.RemoteIP != peer.RemoteIP || pr.RemotePort != 443 {
		t.Fatalf("peer round trip: %v %+v", err, pr)
	}

	ann := &Request{Version: Version, Opcode: OpAnnounce, ClientIP: in.ClientIP}
	ab := EncodeRequest(ann)
	if len(ab) != HeaderLen {
		t.Fatalf("announce length %d", len(ab))
	}
	if _, err := DecodeRequest(ab); err != nil {
		t.Fatalf("announce decode: %v", err)
	}
}

func TestClientIPIsV4Mapped(t *testing.T) {
	b := EncodeRequest(mapReq())
	want := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 100, 64, 1, 10}
	if !bytes.Equal(b[8:24], want) {
		t.Fatalf("client IP field %x, want v4-mapped %x", b[8:24], want)
	}
}

func TestDecodeErrors(t *testing.T) {
	good := EncodeRequest(mapReq())
	cases := []struct {
		name string
		b    []byte
		err  error
	}{
		{"empty", nil, ErrTooShort},
		{"one byte", []byte{2}, ErrTooShort},
		{"response bit", []byte{2, 0x81, 0, 0}, ErrIsResponse},
		{"version 1", append([]byte{1}, good[1:]...), ErrUnsuppVersion},
		{"header truncated", good[:20], ErrTooShort},
		{"not multiple of 4", good[:HeaderLen+MapLen-2], ErrMalformed},
		{"map body short", good[:HeaderLen+MapLen-4], ErrMalformed},
		{"option length past end", append(append([]byte{}, good...), 1, 0, 0, 16), ErrMalformedOption},
	}
	for _, c := range cases {
		_, err := DecodeRequest(c.b)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.err)
		}
	}
	// Unknown opcode with an arbitrary body decodes without error: the server
	// answers UNSUPP_OPCODE and echoes it uninterpreted.
	u := append([]byte{}, good...)
	u[1] = 9
	r, err := DecodeRequest(u)
	if err != nil || r.Opcode != 9 || len(r.Options) != 0 {
		t.Fatalf("unknown opcode: %v %+v", err, r)
	}
	// Oversized input is truncated to MaxMessage in Raw.
	big := append(append([]byte{}, good...), make([]byte, 2000)...)
	r, _ = DecodeRequest(big)
	if len(r.Raw) != MaxMessage {
		t.Fatalf("raw kept %d bytes, want %d", len(r.Raw), MaxMessage)
	}
}

func TestErrorResponseIsRequestCopy(t *testing.T) {
	req := mapReq()
	req.Options = []Option{{Code: OptFilter, Data: make([]byte, 20)}}
	b := EncodeRequest(req)
	r, err := DecodeRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	out := Response{Result: ResultUnsuppOption, Lifetime: LongErrorLifetime, Epoch: 77}.Encode(&r)
	if len(out) != len(b) {
		t.Fatalf("error response length %d, want request length %d", len(out), len(b))
	}
	if out[0] != Version || out[1] != OpMap|0x80 || out[3] != ResultUnsuppOption {
		t.Fatalf("header %x", out[:4])
	}
	for _, z := range out[12:24] {
		if z != 0 {
			t.Fatalf("reserved bits not cleared: %x", out[12:24])
		}
	}
	if !bytes.Equal(out[HeaderLen:], b[HeaderLen:]) {
		t.Fatal("error response body is not a copy of the request")
	}
	resp, rr, err := DecodeResponse(out)
	if err != nil || resp.Result != ResultUnsuppOption || resp.Epoch != 77 || rr.InternalPort != 5000 {
		t.Fatalf("client decode: %v %+v %+v", err, resp, rr)
	}

	// A version-1 request gets a version-2 header back, padded to 24 bytes,
	// with the reserved bits left as they were (the address was not parsed).
	v1 := []byte{1, OpMap, 0, 0, 0, 0, 0, 1, 9, 9, 9, 9}
	r1, err := DecodeRequest(v1)
	if !errors.Is(err, ErrUnsuppVersion) {
		t.Fatal(err)
	}
	o1 := Response{Result: ResultUnsuppVersion, Lifetime: LongErrorLifetime}.Encode(&r1)
	if len(o1) != HeaderLen || o1[0] != Version || o1[3] != ResultUnsuppVersion {
		t.Fatalf("v1 reply %x", o1)
	}
}

func TestSuccessResponseRoundTrip(t *testing.T) {
	req := mapReq()
	b := EncodeRequest(req)
	r, _ := DecodeRequest(b)
	ext := netip.MustParseAddr("203.0.113.9")
	out := Response{Lifetime: 600, Epoch: 5, ExternalPort: 40001, ExternalIP: ext,
		Options: []Option{{Code: OptPreferFailure}}}.Encode(&r)
	if len(out) != HeaderLen+MapLen+4 {
		t.Fatalf("length %d", len(out))
	}
	resp, rr, err := DecodeResponse(out)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Result != ResultSuccess || resp.Lifetime != 600 || resp.Epoch != 5 ||
		resp.ExternalPort != 40001 || resp.ExternalIP != ext || rr.Nonce != req.Nonce ||
		rr.InternalPort != 5000 || rr.Protocol != 17 || len(resp.Options) != 1 {
		t.Fatalf("decoded %+v %+v", resp, rr)
	}
}

func TestLongLifetimeErrors(t *testing.T) {
	short := map[uint8]bool{ResultNetworkFailure: true, ResultNoResources: true,
		ResultUserExQuota: true, ResultCannotProvideExternal: true}
	for c := uint8(1); c <= ResultExcessiveRemotePeers; c++ {
		if LongLifetimeError(c) == short[c] {
			t.Errorf("result %d (%s): long=%v", c, ResultName(c), LongLifetimeError(c))
		}
	}
}

// FuzzDecode: whatever arrives on UDP 5351, the decoder must not panic, and
// an error response built from the result must always encode.
func FuzzDecode(f *testing.F) {
	f.Add(EncodeRequest(mapReq()))
	p := mapReq()
	p.Opcode = OpPeer
	p.Options = []Option{{Code: OptThirdParty, Data: make([]byte, 16)}}
	f.Add(EncodeRequest(p))
	f.Add([]byte{2, 0})
	f.Add([]byte{2, 3, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := DecodeRequest(b)
		if err == nil || errors.Is(err, ErrUnsuppVersion) || errors.Is(err, ErrMalformed) || errors.Is(err, ErrMalformedOption) {
			out := Response{Result: ResultMalformedRequest, Lifetime: LongErrorLifetime}.Encode(&r)
			if len(out) < HeaderLen || len(out)%4 != 0 || len(out) > MaxMessage {
				t.Fatalf("error response length %d", len(out))
			}
			if err == nil {
				ok := Response{ExternalIP: netip.MustParseAddr("192.0.2.1"), ExternalPort: 1}.Encode(&r)
				if len(ok) < HeaderLen || len(ok)%4 != 0 {
					t.Fatalf("success response length %d", len(ok))
				}
				DecodeResponse(ok)
			}
		}
	})
}
