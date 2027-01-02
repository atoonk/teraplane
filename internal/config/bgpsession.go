package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The BGP settings that are written the same way in the config file and on a
// `set` line. Each is one entry of a table that reads it, clears it and prints
// it, so none can be known to one of the three only.

// bgpMaxShutdownMessage is the longest shutdown message every peer can read:
// RFC 8203's 128 octets (RFC 9003 raised it to 255 for those that know it).
const bgpMaxShutdownMessage = 128

// bgpMaxPassword is the longest TCP-MD5 key other implementations take.
const bgpMaxPassword = 80

func validBGPPassword(s string) bool {
	return bareWord(s) && len(s) <= bgpMaxPassword && !strings.ContainsAny(s, `\'`) &&
		strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) < 0
}

// BGPConfederation is this router's place in a confederation (RFC 5065): the
// block's local-as is the member AS.
type BGPConfederation struct {
	Identifier uint32   `json:"identifier"`        // the AS the outside sees
	Members    []uint32 `json:"members,omitempty"` // the other member ASes; sorted
}

// bgpNeighborSetting is one statement of a neighbor block.
type bgpNeighborSetting struct {
	usage string
	set   func(n *BGPNeighbor, args []string) error
	clear func(n *BGPNeighbor)
	print func(n *BGPNeighbor) string // the arguments; "" = not set, " " = no arguments
	copy  func(dst, src *BGPNeighbor) // what set writes, from src
}

// bgpNeighborOrder is the order the settings print in.
var bgpNeighborOrder = []string{"description", "group", "family", "local-as", "allow-own-as", "as-override",
	"route-reflector-client", "passive", "hold-time", "connect-retry", "graceful-restart",
	"add-path", "ttl-security", "password", "listen-range", "shutdown"}

func bgpFlag(field func(*BGPNeighbor) *bool) bgpNeighborSetting {
	return bgpNeighborSetting{
		set: func(n *BGPNeighbor, args []string) error {
			if len(args) != 0 {
				return errBGPUsage
			}
			*field(n) = true
			return nil
		},
		clear: func(n *BGPNeighbor) { *field(n) = false },
		print: func(n *BGPNeighbor) string {
			if *field(n) {
				return " "
			}
			return ""
		},
		copy: func(dst, src *BGPNeighbor) { *field(dst) = *field(src) },
	}
}

func bgpNumber[T uint8 | uint16 | uint32](what string, min, max uint64, field func(*BGPNeighbor) *T) bgpNeighborSetting {
	return bgpNeighborSetting{
		usage: "<" + what + ">",
		set: func(n *BGPNeighbor, args []string) error {
			if len(args) != 1 {
				return errBGPUsage
			}
			v, err := strconv.ParseUint(args[0], 10, 32)
			if err != nil || v < min || v > max {
				return fmt.Errorf("bad %s %q (want %d-%d)", what, args[0], min, max)
			}
			*field(n) = T(v)
			return nil
		},
		clear: func(n *BGPNeighbor) { *field(n) = 0 },
		print: func(n *BGPNeighbor) string {
			if *field(n) == 0 {
				return ""
			}
			return fmt.Sprintf("%d", *field(n))
		},
		copy: func(dst, src *BGPNeighbor) { *field(dst) = *field(src) },
	}
}

// bgpWord is a setting whose value is one word.
func bgpWord(usage string, field func(*BGPNeighbor) *string, valid func(string) bool) bgpNeighborSetting {
	return bgpNeighborSetting{
		usage: usage,
		set: func(n *BGPNeighbor, args []string) error {
			if len(args) != 1 || !valid(args[0]) {
				return errBGPUsage
			}
			*field(n) = args[0]
			return nil
		},
		clear: func(n *BGPNeighbor) { *field(n) = "" },
		print: func(n *BGPNeighbor) string { return *field(n) },
		copy:  func(dst, src *BGPNeighbor) { *field(dst) = *field(src) },
	}
}

// errBGPUsage makes the caller answer with the setting's usage line.
var errBGPUsage = fmt.Errorf("usage")

var bgpNeighborSettings = map[string]bgpNeighborSetting{
	"description": {
		usage: `"<text>"`,
		set: func(n *BGPNeighbor, args []string) error {
			if len(args) != 1 || args[0] == "" {
				return errBGPUsage
			}
			n.Description = args[0]
			return nil
		},
		clear: func(n *BGPNeighbor) { n.Description = "" },
		print: func(n *BGPNeighbor) string {
			if n.Description == "" {
				return ""
			}
			return quoted(n.Description)
		},
		copy: func(dst, src *BGPNeighbor) { dst.Description = src.Description },
	},
	"shutdown": {
		usage: `["<message to the peer>"]`,
		set: func(n *BGPNeighbor, args []string) error {
			if len(args) > 1 {
				return errBGPUsage
			}
			n.Shutdown, n.ShutdownMessage = true, ""
			if len(args) == 1 {
				n.ShutdownMessage = args[0]
			}
			return nil
		},
		clear: func(n *BGPNeighbor) { n.Shutdown, n.ShutdownMessage = false, "" },
		print: func(n *BGPNeighbor) string {
			switch {
			case !n.Shutdown:
				return ""
			case n.ShutdownMessage == "":
				return " "
			}
			return quoted(n.ShutdownMessage)
		},
		copy: func(dst, src *BGPNeighbor) {
			dst.Shutdown, dst.ShutdownMessage = src.Shutdown, src.ShutdownMessage
		},
	},
	"group": bgpWord("name", func(n *BGPNeighbor) *string { return &n.Group }, func(string) bool { return true }),
	"family": bgpWord("ipv4|ipv6|both", func(n *BGPNeighbor) *string { return &n.Family }, func(s string) bool {
		return s == BGPFamilyIPv4 || s == BGPFamilyIPv6 || s == BGPFamilyBoth
	}),
	"passive":                bgpFlag(func(n *BGPNeighbor) *bool { return &n.Passive }),
	"as-override":            bgpFlag(func(n *BGPNeighbor) *bool { return &n.ASOverride }),
	"route-reflector-client": bgpFlag(func(n *BGPNeighbor) *bool { return &n.RouteReflectorClient }),
	"local-as":               bgpNumber("as", 1, 1<<32-1, func(n *BGPNeighbor) *uint32 { return &n.LocalAS }),
	"allow-own-as":           bgpNumber("count", 1, 10, func(n *BGPNeighbor) *uint8 { return &n.AllowOwnAS }),
	"hold-time":              bgpNumber("seconds", 3, 65535, func(n *BGPNeighbor) *uint16 { return &n.HoldTime }),
	"connect-retry":          bgpNumber("seconds", 1, 65535, func(n *BGPNeighbor) *uint16 { return &n.ConnectRetry }),
	"ttl-security":           bgpNumber("hops", 1, 254, func(n *BGPNeighbor) *uint8 { return &n.TTLSecurity }),
	"password":               bgpWord("text", func(n *BGPNeighbor) *string { return &n.MD5Key }, func(string) bool { return true }),
	"listen-range": {
		usage: "<prefix> ... [limit <neighbors>]",
		set: func(n *BGPNeighbor, args []string) error {
			var ranges []netip.Prefix
			limit := uint16(0)
			for i, a := range args {
				if a == "limit" && i > 0 && i == len(args)-2 {
					v, err := strconv.ParseUint(args[i+1], 10, 16)
					if err != nil || v == 0 {
						return fmt.Errorf("bad limit %q (want 1-65535)", args[i+1])
					}
					limit = uint16(v)
					break
				}
				p, err := netip.ParsePrefix(a)
				if err != nil {
					return errBGPUsage
				}
				ranges = append(ranges, p.Masked())
			}
			if len(ranges) == 0 {
				return errBGPUsage
			}
			slices.SortFunc(ranges, netip.Prefix.Compare)
			n.ListenRanges, n.ListenLimit = slices.Compact(ranges), limit
			return nil
		},
		clear: func(n *BGPNeighbor) { n.ListenRanges, n.ListenLimit = nil, 0 },
		print: func(n *BGPNeighbor) string {
			var s []string
			for _, p := range n.ListenRanges {
				s = append(s, p.String())
			}
			if n.ListenLimit > 0 {
				s = append(s, fmt.Sprintf("limit %d", n.ListenLimit))
			}
			return strings.Join(s, " ")
		},
		copy: func(dst, src *BGPNeighbor) {}, // the group's own, no neighbor's
	},
	"graceful-restart": {
		usage: "[long-lived]",
		set: func(n *BGPNeighbor, args []string) error {
			switch {
			case len(args) == 0:
				n.GracefulRestart, n.LongLivedGR = true, false
			case len(args) == 1 && args[0] == "long-lived":
				n.GracefulRestart, n.LongLivedGR = true, true
			default:
				return errBGPUsage
			}
			return nil
		},
		clear: func(n *BGPNeighbor) { n.GracefulRestart, n.LongLivedGR = false, false },
		print: func(n *BGPNeighbor) string {
			switch {
			case n.LongLivedGR:
				return "long-lived"
			case n.GracefulRestart:
				return " "
			}
			return ""
		},
		copy: func(dst, src *BGPNeighbor) {
			dst.GracefulRestart, dst.LongLivedGR = src.GracefulRestart, src.LongLivedGR
		},
	},
	"add-path": {
		usage: "[receive] [send <paths>]",
		set: func(n *BGPNeighbor, args []string) error {
			if len(args) == 0 {
				return errBGPUsage
			}
			recv, send := false, uint8(0)
			for len(args) > 0 {
				switch {
				case args[0] == "receive":
					recv, args = true, args[1:]
				case args[0] == "send" && len(args) > 1:
					v, err := strconv.ParseUint(args[1], 10, 8)
					if err != nil || v < 2 || v > 64 {
						return fmt.Errorf("bad add-path send %q (want 2-64)", args[1])
					}
					send, args = uint8(v), args[2:]
				default:
					return errBGPUsage
				}
			}
			n.AddPathReceive, n.AddPathSend = recv, send
			return nil
		},
		clear: func(n *BGPNeighbor) { n.AddPathReceive, n.AddPathSend = false, 0 },
		print: func(n *BGPNeighbor) string {
			var s []string
			if n.AddPathReceive {
				s = append(s, "receive")
			}
			if n.AddPathSend > 0 {
				s = append(s, fmt.Sprintf("send %d", n.AddPathSend))
			}
			return strings.Join(s, " ")
		},
		copy: func(dst, src *BGPNeighbor) {
			dst.AddPathReceive, dst.AddPathSend = src.AddPathReceive, src.AddPathSend
		},
	},
}

// setBGPNeighbor applies one statement of the table to n. known is false when
// the table has no such statement.
func setBGPNeighbor(n *BGPNeighbor, w []string) (known bool, err error) {
	s, ok := bgpNeighborSettings[w[0]]
	if !ok {
		return false, nil
	}
	if err := s.set(n, w[1:]); err == errBGPUsage {
		return true, fmt.Errorf("expected: %s", strings.TrimSpace(w[0]+" "+s.usage))
	} else if err != nil {
		return true, err
	}
	return true, nil
}

// clearBGPNeighbor takes one statement of the table back to its default.
func clearBGPNeighbor(n *BGPNeighbor, kw string) (known bool) {
	s, ok := bgpNeighborSettings[kw]
	if ok {
		s.clear(n)
	}
	return ok
}

// bgpNeighborLines is the statements of the table n has, as they are written.
func bgpNeighborLines(n *BGPNeighbor) []string {
	var out []string
	for _, kw := range bgpNeighborOrder {
		if a := bgpNeighborSettings[kw].print(n); a != "" {
			out = append(out, strings.TrimSpace(kw+" "+a)+";")
		}
	}
	return out
}

// setBGPGlobal applies `rpki-cache`, `bmp-station`, `cluster-id <ipv4>` or `confederation <identifier>
// [members <as> ...]` to the speaker's settings, or clears it (w has the
// keyword alone then).
func setBGPGlobal(c *BGPConfig, w []string, clear bool) (known bool, err error) {
	switch w[0] {
	case "rpki-cache":
		return true, setBGPCache(c, w, clear)
	case "bmp-station":
		return true, setBGPStation(c, w, clear)
	case "cluster-id":
		if clear {
			c.ClusterID = netip.Addr{}
			return true, nil
		}
		if len(w) != 2 {
			return true, fmt.Errorf("expected: cluster-id <ipv4>")
		}
		id, err := netip.ParseAddr(w[1])
		if err != nil || !id.Is4() || id.IsUnspecified() {
			return true, fmt.Errorf("bad cluster-id %q (want an IPv4 address)", w[1])
		}
		c.ClusterID = id
		return true, nil
	case "confederation":
		if clear {
			c.Confederation = nil
			return true, nil
		}
		if len(w) < 2 || len(w) == 3 || len(w) > 3 && w[2] != "members" {
			return true, fmt.Errorf("expected: confederation <identifier> [members <as> ...]")
		}
		cf := &BGPConfederation{}
		for i, s := range append([]string{w[1]}, w[min(3, len(w)):]...) {
			as, err := strconv.ParseUint(s, 10, 32)
			if err != nil || as == 0 {
				return true, fmt.Errorf("confederation: bad AS %q", s)
			}
			if i == 0 {
				cf.Identifier = uint32(as)
			} else {
				cf.Members = append(cf.Members, uint32(as))
			}
		}
		sort.Slice(cf.Members, func(i, j int) bool { return cf.Members[i] < cf.Members[j] })
		c.Confederation = cf
		return true, nil
	}
	return false, nil
}

// bgpGlobalLines is what setBGPGlobal reads, as it is written.
func bgpGlobalLines(c *BGPConfig) []string {
	var out []string
	if c.ClusterID.IsValid() {
		out = append(out, fmt.Sprintf("cluster-id %s;", c.ClusterID))
	}
	if cf := c.Confederation; cf != nil {
		s := fmt.Sprintf("confederation %d", cf.Identifier)
		if len(cf.Members) > 0 {
			s += " members"
			for _, m := range cf.Members {
				s += fmt.Sprintf(" %d", m)
			}
		}
		out = append(out, s+";")
	}
	return append(out, bgpServerLines(c)...)
}

// EffectiveLocalAS is the AS a session to n is opened with, which decides
// whether it is internal: the neighbor's own local-as, or the block's. In a
// confederation a peer outside of it sees the identifier.
func (c *BGPConfig) EffectiveLocalAS(n *BGPNeighbor) uint32 {
	if n.LocalAS != 0 {
		return n.LocalAS
	}
	if cf := c.Confederation; cf != nil && n.PeerAS != c.LocalAS && !c.confederationPeer(n) {
		return cf.Identifier
	}
	return c.LocalAS
}

// IsIBGP reports whether the session to n is internal.
func (c *BGPConfig) IsIBGP(n *BGPNeighbor) bool { return n.PeerAS == c.EffectiveLocalAS(n) }

// confederationPeer reports whether n is in another member AS of ours.
func (c *BGPConfig) confederationPeer(n *BGPNeighbor) bool {
	if c.Confederation != nil {
		for _, m := range c.Confederation.Members {
			if m == n.PeerAS {
				return true
			}
		}
	}
	return false
}

// validateBGPSession checks the settings of this file.
func validateBGPSession(bg *BGPConfig, addf func(string, ...any)) {
	if cf := bg.Confederation; cf != nil {
		if cf.Identifier == 0 {
			addf("bgp: confederation needs an identifier")
		}
		if cf.Identifier == bg.LocalAS {
			addf("bgp: confederation identifier %d is also the local-as; local-as is the member AS", cf.Identifier)
		}
		for i, m := range cf.Members {
			if m == bg.LocalAS || m == cf.Identifier || i > 0 && m == cf.Members[i-1] {
				addf("bgp: confederation member %d is listed twice, or is the local-as or the identifier", m)
			}
		}
	}
	for ip, n := range bg.Neighbors {
		ibgp := bg.IsIBGP(n)
		if n.RouteReflectorClient && !ibgp {
			addf("bgp neighbor %s: route-reflector-client is for iBGP peers", ip)
		}
		if ibgp && n.ASOverride {
			addf("bgp neighbor %s: as-override is for eBGP peers", ip)
		}
		if ibgp && n.RemovePrivateAS != "" && n.LocalAS != 0 {
			// Without a local-as this is what earlier releases accepted.
			addf("bgp neighbor %s: remove-private-as is for eBGP peers", ip)
		}
		if n.HoldTime != 0 && n.HoldTime < 3 {
			addf("bgp neighbor %s: hold-time %d is too short (3 or more)", ip, n.HoldTime)
		}
		if n.LongLivedGR && !n.GracefulRestart {
			addf("bgp neighbor %s: long-lived stale routes need graceful-restart", ip)
		}
		if len(n.ListenRanges) > 0 {
			addf("bgp neighbor %s: listen-range is a setting of a group", ip)
		}
		if n.MD5Key != "" && !validBGPPassword(n.MD5Key) {
			addf("bgp neighbor %s: the password is 1-%d printable ASCII characters, without spaces, quotes or any of ; { } [ ] #", ip, bgpMaxPassword)
		}
		if !n.Shutdown && n.ShutdownMessage != "" {
			addf("bgp neighbor %s: a shutdown message without shutdown", ip)
		}
		if len(n.ShutdownMessage) > bgpMaxShutdownMessage || !utf8.ValidString(n.ShutdownMessage) {
			addf("bgp neighbor %s: the shutdown message is UTF-8 text of at most %d bytes", ip, bgpMaxShutdownMessage)
		}
	}
}

// bgpSessionPart is the part of a neighbor the speaker cannot change in place.
// What it leaves out is applied live: a new setting resets the session unless
// it is named here.
func bgpSessionPart(n *BGPNeighbor) BGPNeighbor {
	c := *n
	c.Name, c.Description, c.Table, c.Group = "", "", "", ""
	c.OtherNextHop = netip.Addr{} // the filters set it
	c.Import, c.Export, c.BFD = nil, nil, nil
	c.Shutdown, c.ShutdownMessage = false, ""
	c.TTLSecurity, c.MD5Key = 0, "" // the host stack's, and applied to the open session
	return c
}

// BGPNeighborResets reports whether a change to one neighbor cannot be made
// in place, so its session is dropped and re-established: the peer AS, the
// source address, the prefix limit, the capabilities, the timers. Any change
// to the limit counts, switching warn-only on or off included, because that
// decides whether the speaker is given the limit at all.
func BGPNeighborResets(o, n *BGPNeighbor) bool {
	return !reflect.DeepEqual(bgpSessionPart(o), bgpSessionPart(n))
}
