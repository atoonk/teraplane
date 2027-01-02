package config

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// The part of a BGP filter rule that is written the same way in the config
// file and on a `set` line: the conditions behind (or instead of) the prefix,
// and the set actions. Both parsers read a token list with the functions
// below, so a keyword cannot exist in one of them only.

// bgpWellKnownCommunities are the names a community may be written by
// (RFC 1997, 7999, 8326, 9494), with the value the speaker is given.
var bgpWellKnownCommunities = map[string]string{
	"graceful-shutdown":   "65535:0",
	"llgr-stale":          "65535:6",
	"no-llgr":             "65535:7",
	"blackhole":           "65535:666",
	"no-export":           "65535:65281",
	"no-advertise":        "65535:65282",
	"no-export-subconfed": "65535:65283",
	"no-peer":             "65535:65284",
}

// BGPCommunityValue is a community as the speaker takes it, "<asn>:<value>":
// a well-known name becomes its number, anything else is returned as it is.
func BGPCommunityValue(c string) string {
	if v, ok := bgpWellKnownCommunities[c]; ok {
		return v
	}
	return c
}

// validBGPCommunity reports whether c is a well-known name or "<n>:<n>" with
// two 16-bit numbers.
func validBGPCommunity(c string) bool {
	if _, ok := bgpWellKnownCommunities[c]; ok {
		return true
	}
	return colonNumbers(c, 2, 16)
}

// validBGPLargeCommunity reports whether c is "<n>:<n>:<n>" with three 32-bit
// numbers (RFC 8092).
func validBGPLargeCommunity(c string) bool { return colonNumbers(c, 3, 32) }

// validBGPValidity reports whether s is a route origin validation state.
func validBGPValidity(s string) bool {
	return s == "valid" || s == "invalid" || s == "not-found"
}

// colonNumbers reports whether s is n plain decimal numbers of the given size,
// joined by colons. One spelling per value: a leading zero is refused, because
// the speaker matches communities as text.
func colonNumbers(s string, n, bits int) bool {
	parts := strings.Split(s, ":")
	if len(parts) != n {
		return false
	}
	for _, p := range parts {
		v, err := strconv.ParseUint(p, 10, bits)
		if err != nil || strconv.FormatUint(v, 10) != p {
			return false
		}
	}
	return true
}

// BGPCommunityEdit is one community set action: what is done with the list.
type BGPCommunityEdit struct {
	Op   string // "add" | "set" | "delete"
	List []string
}

// ParseBGPCommunityEdit reads the form a rule stores: "<op> <c> [<c> ...]".
func ParseBGPCommunityEdit(s string) (BGPCommunityEdit, bool) {
	w := strings.Fields(s)
	if len(w) < 2 {
		return BGPCommunityEdit{}, false
	}
	return BGPCommunityEdit{Op: w[0], List: w[1:]}, true
}

// Next-hop set actions that are not an address.
const (
	BGPNextHopSelf      = "self"
	BGPNextHopUnchanged = "unchanged"
	BGPNextHopPeer      = "peer-address"
)

// HasSet reports whether the rule changes the route it matches.
func (r BGPFilterRule) HasSet() bool { return r != r.MatchOnly() }

// MatchOnly is the rule without its set actions.
func (r BGPFilterRule) MatchOnly() BGPFilterRule {
	r.LocalPref, r.HasLocalPref = 0, false
	r.PrependAS, r.PrependN = 0, 0
	r.MED, r.HasMED = 0, false
	r.SetCommunity, r.SetLargeCommunity, r.NextHop = "", "", ""
	return r
}

// PrefixOnly reports whether the prefix is the rule's only condition.
func (r BGPFilterRule) PrefixOnly() bool {
	return r.Prefix.IsValid() && r.AsPath == "" && r.Community == "" && r.LargeCommunity == "" && r.RPKI == ""
}

// parseLen reads the optional length keyword behind a prefix and returns the
// rest.
func (r *BGPFilterRule) parseLen(w []string) ([]string, error) {
	if len(w) == 0 {
		return w, nil
	}
	switch w[0] {
	case "exact":
		return w[1:], nil // "" = exact (default)
	case "orlonger":
		r.Match = "orlonger"
		return w[1:], nil
	case "upto":
		if len(w) < 2 {
			return nil, fmt.Errorf("expected: upto <length>")
		}
		n, err := strconv.ParseUint(w[1], 10, 8)
		if err != nil {
			return nil, fmt.Errorf("bad upto length %q", w[1])
		}
		r.Match, r.UpTo = "upto", uint8(n)
		return w[2:], nil
	case "length":
		if len(w) < 2 {
			return nil, fmt.Errorf("expected: length <min>-<max>")
		}
		lo, hi, ok := strings.Cut(w[1], "-")
		mn, err1 := strconv.ParseUint(lo, 10, 8)
		mx, err2 := strconv.ParseUint(hi, 10, 8)
		if !ok || err1 != nil || err2 != nil {
			return nil, fmt.Errorf("expected: length <min>-<max>")
		}
		r.Match, r.Min, r.Max = "range", uint8(mn), uint8(mx)
		return w[2:], nil
	}
	return w, nil
}

// parseMatch reads the conditions other than the prefix: `as-path "<re>"`,
// `community <c>`, `large-community <c>`, `rpki <state>`, each at most once. All of a rule's
// conditions must hold. It stops at the first word it does not know and
// returns the rest.
func (r *BGPFilterRule) parseMatch(w []string) ([]string, error) {
	for len(w) > 0 {
		var dst *string
		var ok func(string) bool
		switch w[0] {
		case "as-path":
			dst, ok = &r.AsPath, func(s string) bool { return s != "" }
		case "community":
			dst, ok = &r.Community, validBGPCommunity
		case "large-community":
			dst, ok = &r.LargeCommunity, validBGPLargeCommunity
		case "rpki":
			dst, ok = &r.RPKI, validBGPValidity
		default:
			return w, nil
		}
		if len(w) < 2 {
			return nil, fmt.Errorf("expected a value after %s", w[0])
		}
		if *dst != "" {
			return nil, fmt.Errorf("%s given twice in one rule", w[0])
		}
		if !ok(w[1]) {
			return nil, fmt.Errorf("bad %s %q", w[0], w[1])
		}
		*dst, w = w[1], w[2:]
	}
	return w, nil
}

// parseSet reads one set action from the head of w and returns the rest.
func (r *BGPFilterRule) parseSet(w []string) ([]string, error) {
	number := func() (uint32, error) {
		if len(w) < 2 {
			return 0, fmt.Errorf("expected: %s <value>", w[0])
		}
		n, err := strconv.ParseUint(w[1], 10, 32)
		if err != nil {
			return 0, fmt.Errorf("bad %s %q", w[0], w[1])
		}
		return uint32(n), nil
	}
	switch w[0] {
	case "local-pref":
		n, err := number()
		if err != nil {
			return nil, err
		}
		r.LocalPref, r.HasLocalPref = n, true
		return w[2:], nil
	case "med":
		n, err := number()
		if err != nil {
			return nil, err
		}
		r.MED, r.HasMED = n, true
		return w[2:], nil
	case "as-prepend":
		rest := w[1:]
		var asn uint64
		count := 0
		for len(rest) > 0 {
			n, err := strconv.ParseUint(rest[0], 10, 32)
			if err != nil {
				break // stop at the first word that is not an ASN
			}
			if count == 0 {
				asn = n
			} else if n != asn {
				return nil, fmt.Errorf("as-prepend: all ASNs must be the same (prepend one AS N times)")
			}
			count, rest = count+1, rest[1:]
		}
		if count == 0 {
			return nil, fmt.Errorf("expected: as-prepend <asn> [<asn> ...] (one AS repeated)")
		}
		if count > 255 {
			// PrependN is a uint8 (as is gobgp's repeat count); a longer list
			// would silently wrap -- 300 ASNs becoming 44 prepends is a
			// traffic-engineering knob doing something other than what the
			// operator wrote.
			return nil, fmt.Errorf("as-prepend: at most 255 prepends (got %d)", count)
		}
		r.PrependAS, r.PrependN = uint32(asn), uint8(count)
		return rest, nil
	case "add-community", "set-community", "delete-community":
		return parseCommunities(w, &r.SetCommunity, validBGPCommunity)
	case "add-large-community", "set-large-community", "delete-large-community":
		return parseCommunities(w, &r.SetLargeCommunity, validBGPLargeCommunity)
	case "next-hop":
		if len(w) < 2 {
			return nil, fmt.Errorf("expected: next-hop <ip>|self|unchanged|peer-address")
		}
		switch w[1] {
		case BGPNextHopSelf, BGPNextHopUnchanged, BGPNextHopPeer:
			r.NextHop = w[1]
		default:
			a, err := netip.ParseAddr(w[1])
			if err != nil || a.Zone() != "" || a.IsUnspecified() {
				return nil, fmt.Errorf("bad next-hop %q (want an address, self, unchanged or peer-address)", w[1])
			}
			r.NextHop = a.String()
		}
		return w[2:], nil
	}
	return nil, fmt.Errorf("unknown set action %q (use local-pref, med, as-prepend, next-hop, "+
		"or add-, set- or delete-community and -large-community)", w[0])
}

// parseCommunities reads `<op>-[large-]community <c> [<c> ...]` into dst.
func parseCommunities(w []string, dst *string, valid func(string) bool) ([]string, error) {
	if *dst != "" {
		// One statement of the speaker holds one action per attribute.
		return nil, fmt.Errorf("%s: a rule takes one community and one large-community action", w[0])
	}
	op, _, _ := strings.Cut(w[0], "-")
	rest := w[1:]
	list := []string{op}
	for len(rest) > 0 && valid(rest[0]) {
		list, rest = append(list, rest[0]), rest[1:]
	}
	if len(list) == 1 {
		if len(rest) > 0 {
			return nil, fmt.Errorf("%s: bad community %q", w[0], rest[0])
		}
		return nil, fmt.Errorf("expected: %s <community> [<community> ...]", w[0])
	}
	*dst = strings.Join(list, " ")
	return rest, nil
}

// matchStr is the rule's conditions as they are written in the config.
func (r BGPFilterRule) matchStr() string {
	var m []string
	if r.Prefix.IsValid() {
		m = append(m, r.Prefix.String()+bgpLenMatchStr(r))
	}
	if r.AsPath != "" {
		m = append(m, "as-path "+quoted(r.AsPath))
	}
	if r.Community != "" {
		m = append(m, "community "+r.Community)
	}
	if r.LargeCommunity != "" {
		m = append(m, "large-community "+r.LargeCommunity)
	}
	if r.RPKI != "" {
		m = append(m, "rpki "+r.RPKI)
	}
	return strings.Join(m, " ")
}

// setStrs is the rule's set actions as they are written in the config.
func (r BGPFilterRule) setStrs() []string {
	var sets []string
	if r.HasLocalPref {
		sets = append(sets, fmt.Sprintf("local-pref %d", r.LocalPref))
	}
	if r.HasMED {
		sets = append(sets, fmt.Sprintf("med %d", r.MED))
	}
	if r.PrependN > 0 {
		sets = append(sets, "as-prepend"+strings.Repeat(fmt.Sprintf(" %d", r.PrependAS), int(r.PrependN)))
	}
	if e, ok := ParseBGPCommunityEdit(r.SetCommunity); ok {
		sets = append(sets, e.Op+"-community "+strings.Join(e.List, " "))
	}
	if e, ok := ParseBGPCommunityEdit(r.SetLargeCommunity); ok {
		sets = append(sets, e.Op+"-large-community "+strings.Join(e.List, " "))
	}
	if r.NextHop != "" {
		sets = append(sets, "next-hop "+r.NextHop)
	}
	return sets
}
