package bmp

// BMP wire format, RFC 7854 — only as much of it as forwarding eligibility
// needs, which is less than the whole protocol.
//
// What we take from a feed: which peer a message is about (the Per-Peer Header,
// the one thing kernel route import can never tell us), whether a session came
// up or went down, and the prefixes a Route Monitoring message adds or
// withdraws. Statistics, mirroring and the initiation/termination payloads are
// parsed far enough to be skipped correctly and no further.
//
// The embedded BGP UPDATE is decoded with gobgp's own packet parser, which is
// already a dependency of this repo — writing a second BGP parser to read the
// messages of the BGP speaker we already vendor would be indefensible.

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// Message types (RFC 7854 §4.1).
const (
	TypeRouteMonitoring uint8 = 0
	TypeStatistics      uint8 = 1
	TypePeerDown        uint8 = 2
	TypePeerUp          uint8 = 3
	TypeInitiation      uint8 = 4
	TypeTermination     uint8 = 5
	TypeRouteMirroring  uint8 = 6
)

const (
	// commonHeaderLen is version(1) + length(4) + type(1).
	commonHeaderLen = 6
	// perPeerHeaderLen is RFC 7854 §4.2, fixed at 42 bytes.
	perPeerHeaderLen = 42
	// maxMessageLen bounds what we will allocate for one message. A full-table
	// UPDATE is a few kilobytes; anything approaching this is a corrupt length
	// field or a hostile sender, and reading it would be the bug.
	maxMessageLen = 1 << 20

	bmpVersion = 3
)

// Peer flags (RFC 7854 §4.2).
const (
	peerFlagV uint8 = 0x80 // peer address is IPv6
	peerFlagL uint8 = 0x40 // post-policy Adj-RIB-In
)

// Header is one BMP message's common header.
type Header struct {
	Version uint8
	Length  uint32
	Type    uint8
}

// ParseHeader reads a common header from exactly commonHeaderLen bytes.
func ParseHeader(b []byte) (Header, error) {
	if len(b) < commonHeaderLen {
		return Header{}, fmt.Errorf("bmp: short common header (%d bytes)", len(b))
	}
	h := Header{Version: b[0], Length: binary.BigEndian.Uint32(b[1:5]), Type: b[5]}
	if h.Version != bmpVersion {
		return h, fmt.Errorf("bmp: unsupported version %d (only RFC 7854 version 3)", h.Version)
	}
	if h.Length < commonHeaderLen || h.Length > maxMessageLen {
		return h, fmt.Errorf("bmp: implausible message length %d", h.Length)
	}
	return h, nil
}

// PerPeer is the Per-Peer Header: who this message is about.
type PerPeer struct {
	Address netip.Addr
	AS      uint32
	// PostPolicy is the L flag. Eligibility wants post-policy, because that is
	// the set of routes the peer's own router ACCEPTED — the same meaning
	// "accepted" has for the embedded speaker, where it is the Loc-RIB.
	PostPolicy bool
}

// ParsePerPeer reads a Per-Peer Header from the front of b.
func ParsePerPeer(b []byte) (PerPeer, error) {
	if len(b) < perPeerHeaderLen {
		return PerPeer{}, fmt.Errorf("bmp: short per-peer header (%d bytes)", len(b))
	}
	flags := b[1]
	var p PerPeer
	p.PostPolicy = flags&peerFlagL != 0
	// The address field is always 16 bytes; a v4 peer is in the last 4.
	if flags&peerFlagV != 0 {
		var a [16]byte
		copy(a[:], b[10:26])
		p.Address = netip.AddrFrom16(a).Unmap()
	} else {
		var a [4]byte
		copy(a[:], b[22:26])
		p.Address = netip.AddrFrom4(a)
	}
	p.AS = binary.BigEndian.Uint32(b[26:30])
	return p, nil
}

// RouteChange is one prefix gained or lost by the peer a message came from.
type RouteChange struct {
	Prefix   netip.Prefix
	Withdraw bool
}

// ParseRouteMonitoring decodes the BGP UPDATE carried by a Route Monitoring
// message into the prefix changes it represents, for both families.
//
// An UPDATE with neither NLRI nor withdrawals is BGP's End-of-RIB marker. It
// carries no prefix change and none is returned; the caller sees it as a
// message that moved the settle timer, which is exactly what it is.
func ParseRouteMonitoring(body []byte) ([]RouteChange, error) {
	msg, err := bgp.ParseBGPMessage(body)
	if err != nil {
		return nil, fmt.Errorf("bmp: route monitoring payload is not a BGP message: %w", err)
	}
	upd, ok := msg.Body.(*bgp.BGPUpdate)
	if !ok {
		return nil, fmt.Errorf("bmp: route monitoring carried a %T, not an UPDATE", msg.Body)
	}
	var out []RouteChange
	for _, r := range upd.WithdrawnRoutes {
		if p, ok := prefixOf(r); ok {
			out = append(out, RouteChange{Prefix: p, Withdraw: true})
		}
	}
	for _, r := range upd.NLRI {
		if p, ok := prefixOf(r); ok {
			out = append(out, RouteChange{Prefix: p})
		}
	}
	// IPv6 (and anything else non-default-AFI) rides in the path attributes
	// rather than the fixed NLRI fields.
	for _, attr := range upd.PathAttributes {
		switch a := attr.(type) {
		case *bgp.PathAttributeMpReachNLRI:
			for _, r := range a.Value {
				if p, ok := prefixOf(r); ok {
					out = append(out, RouteChange{Prefix: p})
				}
			}
		case *bgp.PathAttributeMpUnreachNLRI:
			for _, r := range a.Value {
				if p, ok := prefixOf(r); ok {
					out = append(out, RouteChange{Prefix: p, Withdraw: true})
				}
			}
		}
	}
	return out, nil
}

// prefixOf converts one NLRI to a netip.Prefix, ignoring address families
// eligibility does not cover (VPN, EVPN, flowspec and the rest).
func prefixOf(r bgp.AddrPrefixInterface) (netip.Prefix, bool) {
	switch v := r.(type) {
	case *bgp.IPAddrPrefix:
		a, ok := netip.AddrFromSlice(v.Prefix.To4())
		if !ok {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(a.Unmap(), int(v.Length)), true
	case *bgp.IPv6AddrPrefix:
		a, ok := netip.AddrFromSlice(v.Prefix.To16())
		if !ok {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(a, int(v.Length)), true
	}
	return netip.Prefix{}, false
}
