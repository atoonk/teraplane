package bmp

import (
	"encoding/hex"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// Route Monitoring payloads a BMP station sent the router, each of which
// ended the process: the BGP decoder indexed past the bytes it was given, and
// the receiver runs on the daemon's own goroutines. A payload the decoder
// cannot read is a parse error to count; it never takes the router down.
var malformedUpdates = []string{
	// MP_REACH_NLRI three bytes long: AFI, SAFI, and no next-hop length.
	"ffffffffffffffffffffffffffffffff001d0200000006800e03000101",
	// FlowSpec component whose operator says 8 value bytes and carries 1.
	"ffffffffffffffffffffffffffffffff0023020000000c800e09000185000003033006",
}

func TestParseRouteMonitoringMalformedUpdate(t *testing.T) {
	for _, h := range malformedUpdates {
		raw, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		changes, _ := ParseRouteMonitoring(raw) // must return
		if len(changes) != 0 {
			t.Errorf("%s: %d prefix changes from an UPDATE that carries no IP prefix", h, len(changes))
		}
	}
}

// FuzzStream drives the receiver's message path exactly as Server.read does
// (ParseHeader, then dispatch on the body) without a socket. The stream is
// whatever a BMP sender on the network chooses to send; nothing in it may
// panic or wedge the receiver.
//
// Run: go test ./internal/bmp -run '^$' -fuzz FuzzStream -fuzztime 5m
func FuzzStream(f *testing.F) {
	frame := func(typ uint8, body []byte) []byte {
		n := commonHeaderLen + len(body)
		return append([]byte{bmpVersion, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n), typ}, body...)
	}
	pp := func(addr string, post bool) []byte {
		b := make([]byte, perPeerHeaderLen)
		a := netip.MustParseAddr(addr)
		if post {
			b[1] |= peerFlagL
		}
		if a.Is6() {
			b[1] |= peerFlagV
			copy(b[10:26], a.AsSlice())
		} else {
			v := a.As4()
			copy(b[22:26], v[:])
		}
		return b
	}
	upd4, _ := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeNextHop("198.51.100.2"),
		bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{bgp.NewAs4PathParam(2, []uint32{64500, 64501})}),
	}, []*bgp.IPAddrPrefix{bgp.NewIPAddrPrefix(24, "203.0.113.0")}).Serialize()
	wd4, _ := bgp.NewBGPUpdateMessage([]*bgp.IPAddrPrefix{bgp.NewIPAddrPrefix(24, "203.0.113.0")}, nil, nil).Serialize()
	v6 := []bgp.AddrPrefixInterface{bgp.NewIPv6AddrPrefix(32, "2001:db8::")}
	upd6, _ := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeMpReachNLRI("2001:db8::1", v6)}, nil).Serialize()
	wd6, _ := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{bgp.NewPathAttributeMpUnreachNLRI(v6)}, nil).Serialize()
	eor, _ := bgp.NewBGPUpdateMessage(nil, nil, nil).Serialize()

	var stream []byte
	stream = append(stream, frame(TypeInitiation, []byte{0, 0, 0, 2, 'h', 'i'})...)
	stream = append(stream, frame(TypePeerUp, pp("198.51.100.2", true))...)
	stream = append(stream, frame(TypeRouteMonitoring, append(pp("198.51.100.2", true), upd4...))...)
	stream = append(stream, frame(TypeRouteMonitoring, append(pp("2001:db8::2", true), upd6...))...)
	stream = append(stream, frame(TypeRouteMonitoring, append(pp("198.51.100.2", true), eor...))...)
	stream = append(stream, frame(TypeRouteMonitoring, append(pp("198.51.100.2", true), wd4...))...)
	stream = append(stream, frame(TypeRouteMonitoring, append(pp("2001:db8::2", true), wd6...))...)
	stream = append(stream, frame(TypeRouteMonitoring, append(pp("198.51.100.3", false), upd4...))...)
	stream = append(stream, frame(TypePeerDown, append(pp("198.51.100.2", true), 1))...)
	stream = append(stream, frame(TypeStatistics, pp("198.51.100.2", true))...)
	stream = append(stream, frame(TypeTermination, nil)...)
	f.Add(stream)
	f.Add(frame(TypeRouteMonitoring, append(pp("198.51.100.2", true), upd4...)))
	f.Add(frame(TypeRouteMonitoring, append(pp("2001:db8::2", true), upd6...)))
	f.Add(frame(TypePeerUp, pp("198.51.100.2", true)[:10]))
	f.Add(frame(TypeRouteMonitoring, pp("198.51.100.2", true)))

	for _, h := range malformedUpdates {
		raw, _ := hex.DecodeString(h)
		f.Add(frame(TypeRouteMonitoring, append(pp("198.51.100.2", true), raw...)))
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f.Fuzz(func(t *testing.T, data []byte) {
		s := &Server{cfg: Config{}, log: log, idle: time.Minute,
			tracker: NewTracker(time.Millisecond, time.Hour), stop: make(chan struct{}),
			targets: map[netip.Addr]uint32{
				netip.MustParseAddr("198.51.100.2"): 1,
				netip.MustParseAddr("2001:db8::2"):  2,
			},
			peers: map[netip.Addr]PeerInfo{}}
		now := time.Now()
		s.tracker.Connected(now)
		for len(data) >= commonHeaderLen {
			h, err := ParseHeader(data[:commonHeaderLen])
			if err != nil || int(h.Length) > len(data) {
				break
			}
			body := data[commonHeaderLen:h.Length]
			data = data[h.Length:]
			s.dispatch(h, body)
		}
		// Let the view complete and compile, as the ticker would.
		s.mu.Lock()
		s.tracker.Tick(now.Add(time.Hour))
		_ = s.tracker.Table()
		s.tracker.Disconnected(now.Add(2 * time.Hour))
		s.tracker.Tick(now.Add(10 * time.Hour))
		s.mu.Unlock()
		_ = s.Peers()
		_ = s.Stats()
	})
}
