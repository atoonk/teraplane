package config

// The config-language parser. Grammar (docs/DESIGN-MGMT.md §3):
//
//	stmt   = words ";"                    leaf (last words are values)
//	       | words "{" stmt* "}"          container; extra words are keys
//	words  = (ident | quoted | "[" ident* "]")+
//	"#" to end of line is a comment.
//
// Parsing is two stages: text -> generic statement tree (position-carrying,
// shape-only) -> typed Config (binding, where all schema knowledge lives).
// Errors always carry file:line.

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"math"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

type stmt struct {
	words    []string // e.g. ["vlan","2131"] or ["address","10.0.0.1/24"]
	children []*stmt  // nil for leaves, non-nil (possibly empty) for blocks
	block    bool
	inactive bool   // "inactive:" prefix — kept in config, invisible to the dataplane
	comment  string // '#' lines immediately preceding the statement
	line     int
}

type parser struct {
	src     string
	pos     int
	line    int
	name    string // for error messages
	comment []string
}

// Parse parses config text into the typed model.
func Parse(name, text string) (*Config, error) {
	cfg, _, err := parseWith(name, text, false)
	return cfg, err
}

// ParseBoot is Parse for the configuration file the daemon starts from, which
// may have been written by hand for a release that took more than Parse does
// now. A statement given twice where one is allowed (a NAT rule's `to`, say)
// is refused by Parse. ParseBoot takes it as those releases did, the last one
// used, and so a file that booted before still boots. The same masquerade
// `from` twice is taken once. Each such case is returned as a note for the
// log. Anything else Parse refuses, ParseBoot refuses too.
//
// One thing is not as before: a masquerade with several different `from`
// translates all of them, where those releases translated only the last.
// That is the change itself, said in the documentation and the change's
// notes; it is not noted here, where it would be said again at every boot of
// a file written for it. A rule with more `from` than it takes boots with all
// of them (ValidateBoot tolerates it) and a commit is refused until fixed.
//
// The notes are not kept in the Config: printed, it no longer has the
// repeats, so the next change that is saved writes the file without them.
func ParseBoot(name, text string) (*Config, []string, error) {
	return parseWith(name, text, true)
}

func parseWith(name, text string, lenient bool) (*Config, []string, error) {
	p := &parser{src: text, line: 1, name: name}
	root, err := p.parseBlock(true)
	if err != nil {
		return nil, nil, err
	}
	b := &binder{name: name, lenient: lenient, natSaid: map[string]int{}}
	cfg, err := bind(b, root)
	return cfg, b.notes, err
}

func (p *parser) errf(line int, format string, args ...any) error {
	return fmt.Errorf("%s:%d: %s", p.name, line, fmt.Sprintf(format, args...))
}

// skipSpace advances over whitespace, collecting comment lines so the
// following statement can preserve them (see parseStmt).
func (p *parser) skipSpace() {
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch {
		case c == '\n':
			p.line++
			p.pos++
		case c == ' ' || c == '\t' || c == '\r':
			p.pos++
		case c == '#':
			start := p.pos + 1
			for p.pos < len(p.src) && p.src[p.pos] != '\n' {
				p.pos++
			}
			p.comment = append(p.comment, strings.TrimSpace(p.src[start:p.pos]))
		default:
			return
		}
	}
}

// takeComment consumes the accumulated comment lines.
func (p *parser) takeComment() string {
	if len(p.comment) == 0 {
		return ""
	}
	c := strings.Join(p.comment, "\n")
	p.comment = p.comment[:0]
	return c
}

// token returns the next token: a word, or one of ";{}[]". quoted says the
// word was written in double quotes, which makes it a word whatever it holds:
// "{" is a value, not the start of a block, and "" is an empty value, not the
// end of the file. A quoted string runs to the next double quote on the same
// line and has no escapes, so a word never holds a double quote or a newline.
func (p *parser) token() (tok string, quoted bool, err error) {
	p.skipSpace()
	if p.pos >= len(p.src) {
		return "", false, nil // EOF
	}
	c := p.src[p.pos]
	if strings.ContainsRune(";{}[]", rune(c)) {
		p.pos++
		return string(c), false, nil
	}
	if c == '"' {
		start := p.pos + 1
		i := start
		for i < len(p.src) && p.src[i] != '"' {
			if p.src[i] == '\n' {
				return "", false, p.errf(p.line, "unterminated string")
			}
			i++
		}
		if i >= len(p.src) {
			return "", false, p.errf(p.line, "unterminated string")
		}
		p.pos = i + 1
		return p.src[start:i], true, nil
	}
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '#' ||
			strings.ContainsRune(";{}[]\"", rune(c)) {
			break
		}
		p.pos++
	}
	return p.src[start:p.pos], false, nil
}

// The printer writes a value in quotes only after these keywords, and every
// other name and value bare. A quoted word that could not be read back bare is
// therefore accepted only where the printer will quote it again: anywhere else
// the running config would hold a name its own config file cannot express, and
// the daemon would not boot from the file a commit wrote.
var quotedAfter = map[string]bool{
	"as-path": true, "devargs": true, "device": true, "endpoint": true,
	"listen": true, "log-level": true,
}

const quotedList = "eal-args" // the one value list the printer quotes

// bareWord reports whether w reads back as the same single word when it is
// written without quotes.
func bareWord(w string) bool {
	return w != "" && !strings.ContainsAny(w, " \t\r\n;{}[]#\"")
}

// quotedWord checks a word that was written in quotes; prev is the word
// before it in the statement ("" when there is none).
func (p *parser) quotedWord(line int, w, prev string, list bool, first string) error {
	if w == "inactive:" && prev == "" && !list {
		// bare, this is the marker of a deactivated statement, so as a name
		// it would be written back as that marker
		return p.errf(line, `"inactive:" cannot be a name: it is the marker of a deactivated statement`)
	}
	if bareWord(w) || (list && first == quotedList) || (!list && quotedAfter[prev]) {
		return nil
	}
	if w == "" {
		return p.errf(line, `"" is not a value here: an empty name cannot be written to the config file`)
	}
	return p.errf(line, "%q: a name or value here is a single word, without spaces or any of ; { } [ ] # (quotes do not change that)", w)
}

// parseBlock parses statements until '}' (or EOF at top level).
func (p *parser) parseBlock(top bool) ([]*stmt, error) {
	var out []*stmt
	for {
		p.skipSpace()
		if p.pos >= len(p.src) {
			if !top {
				return nil, p.errf(p.line, "unexpected end of file: missing '}'")
			}
			return out, nil
		}
		if p.src[p.pos] == '}' {
			if top {
				return nil, p.errf(p.line, "unexpected '}'")
			}
			p.pos++
			return out, nil
		}
		s, err := p.parseStmt()
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
}

func (p *parser) parseStmt() (*stmt, error) {
	s := &stmt{line: p.line, comment: p.takeComment()}
	for {
		startLine := p.line
		tok, quoted, err := p.token()
		if err != nil {
			return nil, err
		}
		if quoted {
			prev := ""
			if len(s.words) > 0 {
				prev = s.words[len(s.words)-1]
			}
			if err := p.quotedWord(startLine, tok, prev, false, ""); err != nil {
				return nil, err
			}
			s.words = append(s.words, tok)
			continue
		}
		switch tok {
		case "":
			return nil, p.errf(startLine, "unexpected end of file in statement")
		case ";":
			if len(s.words) == 0 {
				return nil, p.errf(startLine, "empty statement")
			}
			return s, nil
		case "{":
			if len(s.words) == 0 {
				return nil, p.errf(startLine, "block without a name")
			}
			s.block = true
			s.children, err = p.parseBlock(false)
			return s, err
		case "[":
			if len(s.words) == 0 {
				return nil, p.errf(startLine, "value list without a name")
			}
			for {
				v, quoted, err := p.token()
				if err != nil {
					return nil, err
				}
				if quoted {
					if err := p.quotedWord(p.line, v, "", true, s.words[0]); err != nil {
						return nil, err
					}
					s.words = append(s.words, v)
					continue
				}
				if v == "]" {
					break
				}
				if v == "" || strings.ContainsAny(v, ";{}") {
					return nil, p.errf(p.line, "bad value list")
				}
				s.words = append(s.words, v)
			}
		case "}", "]":
			return nil, p.errf(p.line, "unexpected %q", tok)
		default:
			if tok == "inactive:" && len(s.words) == 0 {
				s.inactive = true
				continue
			}
			s.words = append(s.words, tok)
		}
	}
}

// --- binding: statement tree -> typed model -------------------------------

func bind(b *binder, root []*stmt) (*Config, error) {
	cfg := New()
	if err := b.checkInactive(root); err != nil {
		return nil, err
	}
	for _, s := range root {
		switch s.words[0] {
		case "interfaces":
			if err := b.block(s, 1, func() error { return b.interfaces(cfg, s) }); err != nil {
				return nil, err
			}
		case "routing":
			if err := b.block(s, 1, func() error { return b.routing(cfg, s) }); err != nil {
				return nil, err
			}
		case "bridge-domains":
			if err := b.block(s, 1, func() error { return b.bridges(cfg, s) }); err != nil {
				return nil, err
			}
		case "system":
			if err := b.block(s, 1, func() error { return b.system(cfg, s) }); err != nil {
				return nil, err
			}
		case "nat":
			if err := b.block(s, 1, func() error { return b.nat(cfg, s) }); err != nil {
				return nil, err
			}
		case "acl":
			if err := b.block(s, 1, func() error { return b.acl(cfg, s) }); err != nil {
				return nil, err
			}
		case "policers":
			if err := b.block(s, 1, func() error { return b.policers(cfg, s) }); err != nil {
				return nil, err
			}
		case "loadbalancer":
			if err := b.block(s, 1, func() error { return b.loadbalancer(cfg, s) }); err != nil {
				return nil, err
			}
		case "mpls":
			if err := b.block(s, 1, func() error { return b.mpls(cfg, s) }); err != nil {
				return nil, err
			}
		case "forwarding":
			if err := b.block(s, 1, func() error { return b.forwarding(cfg, s) }); err != nil {
				return nil, err
			}
		default:
			return nil, b.errf(s, "unknown top-level section %q", s.words[0])
		}
	}
	return cfg, nil
}

type binder struct {
	name string
	// lenient is ParseBoot: a statement given twice is a note, not an error.
	lenient bool
	notes   []string
	// natSaid is the nat statements given once across every nat block
	// (max-sessions and each timeout), by the line each was first given on.
	natSaid map[string]int
}

// note records something ParseBoot took that Parse refuses, for the log.
func (b *binder) note(s *stmt, format string, args ...any) {
	b.notes = append(b.notes, fmt.Sprintf("%s:%d: %s", b.name, s.line, fmt.Sprintf(format, args...)))
}

// once records that key was given in s, keyed to its line; a second time is
// a statement given twice where one is allowed. Parse refuses it. ParseBoot
// notes it and goes on: the caller then does what the parser always did with
// a second value, so the last one is used.
func (b *binder) once(said map[string]int, key string, s *stmt, format string, args ...any) error {
	first, seen := said[key]
	if !seen {
		said[key] = s.line
		return nil
	}
	msg := fmt.Sprintf(format, args...) + fmt.Sprintf(" (first on line %d)", first)
	if !b.lenient {
		return b.errf(s, "%s", msg)
	}
	b.note(s, "%s; the last one is used", msg)
	return nil
}

func (b *binder) errf(s *stmt, format string, args ...any) error {
	return fmt.Errorf("%s:%d: %s", b.name, s.line, fmt.Sprintf(format, args...))
}

// checkInactive rejects `inactive:` anywhere it isn't supported —
// interface blocks, vlan blocks, and route blocks (docs/DESIGN-MGMT.md §3).
func (b *binder) checkInactive(root []*stmt) error {
	var walk func(s *stmt, allowed bool) error
	walk = func(s *stmt, allowed bool) error {
		if s.inactive && !allowed {
			return b.errf(s, "inactive: is not supported on %q (interface, vlan, service-vlan, route, label, and member blocks only)", s.words[0])
		}
		for _, c := range s.children {
			ok := false
			switch {
			case len(s.words) == 1 && s.words[0] == "interfaces":
				ok = true // interface blocks
			case c.words[0] == "vlan" || c.words[0] == "service-vlan" || c.words[0] == "route" || c.words[0] == "label":
				ok = true
			case c.words[0] == "member" && s.words[0] == "group":
				// A forwarding group's member. Scoped to that parent on
				// purpose: `bond { member eth0; }` uses the same keyword and
				// its binder ignores the flag, so allowing it there would make
				// `inactive: member eth0` parse cleanly and keep the member in
				// the bundle.
				ok = true
			}
			if err := walk(c, ok); err != nil {
				return err
			}
		}
		return nil
	}
	for _, s := range root {
		if err := walk(s, false); err != nil {
			return err
		}
	}
	return nil
}

// block enforces that s is a block with exactly n words, then runs fn.
func (b *binder) block(s *stmt, n int, fn func() error) error {
	if !s.block || len(s.words) != n {
		return b.errf(s, "%q must be a block with %d name word(s)", strings.Join(s.words, " "), n)
	}
	return fn()
}

func (b *binder) leafValue(s *stmt) (string, error) {
	if s.block || len(s.words) != 2 {
		return "", b.errf(s, "%q takes exactly one value", s.words[0])
	}
	return s.words[1], nil
}

// leafInt is leafValue for a numeric leaf ("udp 300;").
func (b *binder) leafInt(s *stmt) (int, error) {
	v, err := b.leafValue(s)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, b.errf(s, "%s takes a number, got %q", s.words[0], v)
	}
	return n, nil
}

// linuxCP reads a linux-cp statement in either of its forms: `linux-cp on;`
// (auto-name the device), `linux-cp off;` (explicit disable, returning nil), or
// `linux-cp { host-if <name>; }`. Shared by the interface and the VLAN
// subinterface, which accept exactly the same spelling -- a VLAN's device is
// stacked on its parent's TAP, but it is configured the same way.
func (b *binder) linuxCP(s *stmt) (*LinuxCPConfig, error) {
	if s.block {
		lc := &LinuxCPConfig{}
		for _, cc := range s.children {
			switch cc.words[0] {
			case "host-if":
				v, err := b.leafValue(cc)
				if err != nil {
					return nil, err
				}
				lc.HostIf = v
			default:
				return nil, b.errf(cc, "unknown linux-cp field %q", cc.words[0])
			}
		}
		return lc, nil
	}
	v, err := b.leafValue(s)
	if err != nil {
		return nil, err
	}
	switch v {
	case "on", "true", "yes":
		return &LinuxCPConfig{}, nil
	case "off", "false", "no":
		return nil, nil
	default:
		return nil, b.errf(s, "linux-cp: expected on|off or { host-if <name>; }, got %q", v)
	}
}

func (b *binder) interfaces(cfg *Config, sec *stmt) error {
	for _, s := range sec.children {
		if !s.block || len(s.words) != 1 {
			return b.errf(s, "expected interface block: <name> { ... }")
		}
		name := s.words[0]
		if _, dup := cfg.Interfaces[name]; dup {
			return b.errf(s, "duplicate interface %q", name)
		}
		ifc := &Interface{VLANs: map[wire.VLAN]*Subinterface{},
			Inactive: s.inactive, Comment: s.comment}
		for _, c := range s.children {
			switch c.words[0] {
			case "driver":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				ifc.Driver = v
			case "queues":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				n, err := strconv.Atoi(v)
				if err != nil || n < 1 {
					return b.errf(c, "bad queues %q", v)
				}
				ifc.Queues = n
			case "zerocopy":
				ifc.ZeroCopy = true
			case "generic":
				ifc.Generic = true
			case "cores":
				if c.block {
					return b.errf(c, "cores takes a value list")
				}
				for _, w := range c.words[1:] {
					n, err := strconv.Atoi(w)
					if err != nil || n < 0 {
						return b.errf(c, "bad core %q", w)
					}
					ifc.Cores = append(ifc.Cores, n)
				}
			case "mac":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				ifc.Mac = v
			case "mtu":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				n, err := strconv.Atoi(v)
				if err != nil || n < 0 {
					return b.errf(c, "bad mtu %q", v)
				}
				ifc.MTU = n
			case "tcp-mss":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				if ifc.TCPMSS != 0 {
					return b.errf(c, "tcp-mss: given twice on interface %s", name)
				}
				if ifc.TCPMSS, err = parseTCPMSS(v); err != nil {
					return b.errf(c, "%v", err)
				}
			case "memif":
				if !c.block {
					return b.errf(c, "expected: memif { socket ...; id ...; }")
				}
				var err error
				m := &MemifConfig{}
				for _, cc := range c.children {
					switch cc.words[0] {
					case "socket":
						if m.Socket, err = b.leafValue(cc); err != nil {
							return err
						}
					case "id":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						n, err := strconv.Atoi(v)
						if err != nil || n < 0 {
							return b.errf(cc, "bad memif id %q", v)
						}
						m.ID = uint32(n)
					case "role":
						if m.Role, err = b.leafValue(cc); err != nil {
							return err
						}
					case "mode":
						if m.Mode, err = b.leafValue(cc); err != nil {
							return err
						}
					case "ring-size":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						n, err := strconv.Atoi(v)
						if err != nil || n < 1 {
							return b.errf(cc, "bad ring-size %q", v)
						}
						m.RingSize = n
					case "buffer-size":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						n, err := strconv.Atoi(v)
						if err != nil || n < 64 {
							return b.errf(cc, "bad buffer-size %q", v)
						}
						m.BufferSize = n
					case "secret":
						if m.Secret, err = b.leafValue(cc); err != nil {
							return err
						}
					default:
						return b.errf(cc, "unknown memif statement %q", cc.words[0])
					}
				}
				ifc.Memif = m
			case "vhost-user":
				if !c.block {
					return b.errf(c, "expected: vhost-user { socket ...; }")
				}
				v := &VhostConfig{}
				for _, cc := range c.children {
					switch cc.words[0] {
					case "socket":
						var err error
						if v.Socket, err = b.leafValue(cc); err != nil {
							return err
						}
					default:
						return b.errf(cc, "unknown vhost-user statement %q", cc.words[0])
					}
				}
				ifc.Vhost = v
			case "dpdk":
				if !c.block {
					return b.errf(c, "expected: dpdk { device ...; devargs ...; }")
				}
				d := &DPDKConfig{}
				for _, cc := range c.children {
					var err error
					switch cc.words[0] {
					case "device":
						if d.Device, err = b.leafValue(cc); err != nil {
							return err
						}
					case "devargs":
						if d.DevArgs, err = b.leafValue(cc); err != nil {
							return err
						}
					default:
						return b.errf(cc, "unknown dpdk statement %q (device | devargs)", cc.words[0])
					}
				}
				ifc.DPDK = d
			case "tailscale": // a tailnet node terminated in the dataplane (docs/DESIGN-TAILSCALE.md)
				if !c.block {
					return b.errf(c, "expected: tailscale { hostname ...; auth-key-file ...; }")
				}
				ts := &TailscaleConfig{}
				for _, cc := range c.children {
					var err error
					switch cc.words[0] {
					case "hostname":
						if ts.Hostname, err = b.leafValue(cc); err != nil {
							return err
						}
					case "auth-key-file":
						if ts.AuthKeyFile, err = b.leafValue(cc); err != nil {
							return err
						}
					case "state-dir":
						if ts.StateDir, err = b.leafValue(cc); err != nil {
							return err
						}
					case "login-server":
						if ts.LoginServer, err = b.leafValue(cc); err != nil {
							return err
						}
					case "port":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						n, err := strconv.Atoi(v)
						if err != nil || n < 1 || n > 65535 {
							return b.errf(cc, "bad tailscale port %q", v)
						}
						ts.Port = uint16(n)
					case "transport":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						if v != "kernel" && v != "dataplane" {
							return b.errf(cc, "tailscale transport %q must be kernel or dataplane", v)
						}
						ts.Transport = v
					case "transport-address":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						a, err := netip.ParseAddr(v)
						if err != nil || !a.Is4() {
							return b.errf(cc, "bad tailscale transport-address %q (IPv4)", v)
						}
						ts.TransportAddress = a
					case "transport-address6":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						a, err := netip.ParseAddr(v)
						if err != nil || !a.Is6() || a.Is4In6() {
							return b.errf(cc, "bad tailscale transport-address6 %q (IPv6)", v)
						}
						ts.TransportAddress6 = a
					case "no-transport-checksum":
						ts.NoTransportChecksum = true
					case "ephemeral":
						ts.Ephemeral = true
					case "advertise-exit-node":
						ts.AdvertiseExitNode = true
					case "accept-routes":
						ts.AcceptRoutes = true
					case "advertise-routes":
						if cc.block || len(cc.words) < 2 {
							return b.errf(cc, "expected: advertise-routes [ <prefix> ... ]")
						}
						for _, w := range cc.words[1:] {
							pfx, err := netip.ParsePrefix(w)
							if err != nil {
								return b.errf(cc, "bad advertise-routes prefix %q", w)
							}
							ts.AdvertiseRoutes = append(ts.AdvertiseRoutes, pfx.Masked())
						}
					default:
						return b.errf(cc, "unknown tailscale statement %q", cc.words[0])
					}
				}
				ifc.Tailscale = ts
			case "wireguard": // a static WireGuard interface terminated in the dataplane
				if !c.block {
					return b.errf(c, "expected: wireguard { private-key ...; listen-port ...; peer <name> { ... } }")
				}
				wg := &WireguardConfig{Peers: map[string]*WireguardPeer{}}
				for _, cc := range c.children {
					var err error
					switch cc.words[0] {
					case "private-key":
						if wg.PrivateKey, err = b.leafValue(cc); err != nil {
							return err
						}
					case "private-key-file":
						if wg.PrivateKeyFile, err = b.leafValue(cc); err != nil {
							return err
						}
					case "listen-port":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						n, err := strconv.Atoi(v)
						if err != nil || n < 1 || n > 65535 {
							return b.errf(cc, "bad wireguard listen-port %q", v)
						}
						wg.ListenPort = uint16(n)
					case "listen-address":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						a, err := netip.ParseAddr(v)
						if err != nil || !a.Is4() {
							return b.errf(cc, "bad wireguard listen-address %q (IPv4)", v)
						}
						wg.ListenAddress = a
					case "listen-address6":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						a, err := netip.ParseAddr(v)
						if err != nil || !a.Is6() || a.Is4In6() {
							return b.errf(cc, "bad wireguard listen-address6 %q (IPv6)", v)
						}
						wg.ListenAddress6 = a
					case "peer":
						if !cc.block || len(cc.words) != 2 {
							return b.errf(cc, "expected: peer <name> { public-key ...; allowed-ips [ ... ]; }")
						}
						pname := cc.words[1]
						if _, dup := wg.Peers[pname]; dup {
							return b.errf(cc, "duplicate wireguard peer %q", pname)
						}
						p := &WireguardPeer{}
						for _, pc := range cc.children {
							switch pc.words[0] {
							case "public-key":
								if p.PublicKey, err = b.leafValue(pc); err != nil {
									return err
								}
							case "endpoint":
								v, err := b.leafValue(pc)
								if err != nil {
									return err
								}
								ap, err := netip.ParseAddrPort(v)
								if err != nil {
									// A literal ip:port only in v1: resolving a
									// hostname is a policy question (when, how
									// often, which resolver) that static config
									// should not answer silently.
									return b.errf(pc, "bad peer endpoint %q (a literal ip:port or [v6]:port)", v)
								}
								p.Endpoint = ap
							case "allowed-ips":
								if pc.block || len(pc.words) < 2 {
									return b.errf(pc, "expected: allowed-ips [ <prefix> ... ]")
								}
								for _, w := range pc.words[1:] {
									pfx, err := netip.ParsePrefix(w)
									if err != nil {
										return b.errf(pc, "bad allowed-ips prefix %q", w)
									}
									p.AllowedIPs = append(p.AllowedIPs, pfx.Masked())
								}
							case "persistent-keepalive":
								v, err := b.leafValue(pc)
								if err != nil {
									return err
								}
								n, err := strconv.Atoi(v)
								if err != nil || n < 1 || n > 65535 {
									return b.errf(pc, "bad persistent-keepalive %q (seconds, 1-65535)", v)
								}
								p.PersistentKeepalive = n
							case "preshared-key-file":
								if p.PresharedKeyFile, err = b.leafValue(pc); err != nil {
									return err
								}
							default:
								return b.errf(pc, "unknown wireguard peer statement %q", pc.words[0])
							}
						}
						wg.Peers[pname] = p
					default:
						return b.errf(cc, "unknown wireguard statement %q", cc.words[0])
					}
				}
				ifc.Wireguard = wg
			case "tunnel": // GRE tunnel: source + destination (docs/DESIGN-GRE.md)
				if !c.block {
					return b.errf(c, "expected: tunnel { source <ip>; destination <ip>; }")
				}
				tn := &TunnelConfig{}
				for _, cc := range c.children {
					switch cc.words[0] {
					case "source", "destination":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						ip, err := netip.ParseAddr(v)
						if err != nil {
							return b.errf(cc, "bad tunnel %s %q", cc.words[0], v)
						}
						if cc.words[0] == "source" {
							tn.Source = ip
						} else {
							tn.Destination = ip
						}
					case "key":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						k, err := strconv.ParseUint(v, 10, 32)
						if err != nil {
							return b.errf(cc, "bad tunnel key %q", v)
						}
						k32 := uint32(k)
						tn.Key = &k32
					case "sequence":
						tn.Sequence = true
					default:
						return b.errf(cc, "unknown tunnel field %q", cc.words[0])
					}
				}
				ifc.Tunnel = tn
			case "loopback":
				if !c.block {
					return b.errf(c, "expected: loopback { peer <name>; }")
				}
				lb := &LoopbackConfig{}
				for _, cc := range c.children {
					if cc.words[0] != "peer" {
						return b.errf(cc, "unknown loopback field %q", cc.words[0])
					}
					v, err := b.leafValue(cc)
					if err != nil {
						return err
					}
					lb.Peer = v
				}
				ifc.Loopback = lb
			case "bond":
				if !c.block {
					return b.errf(c, "expected: bond { member <name>; ... }")
				}
				bd := &BondConfig{}
				said := map[string]bool{}
				for _, cc := range c.children {
					// Two `lacp` lines are a mistake, not a choice: the last
					// one used to win without a word.
					if k := cc.words[0]; strings.HasPrefix(k, "lacp") {
						if said[k] {
							return b.errf(cc, "%s: given twice in one bond", k)
						}
						said[k] = true
					}
					switch cc.words[0] {
					case "member":
						if len(cc.words) < 2 {
							return b.errf(cc, "member: expected an interface name")
						}
						bd.Members = append(bd.Members, cc.words[1:]...)
					case "min-links":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						n, err := strconv.Atoi(v)
						if err != nil || n < 0 {
							return b.errf(cc, "min-links: expected a number of links (0 for no minimum), got %q", v)
						}
						bd.MinLinks = n
					case "lacp":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						if v != LACPActive && v != LACPPassive {
							return b.errf(cc, "lacp: expected active or passive, got %q", v)
						}
						bd.LACP = v
					case "lacp-rate":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						if v != LACPFast && v != LACPSlow {
							return b.errf(cc, "lacp-rate: expected fast or slow, got %q", v)
						}
						bd.LACPRate = v
					case "lacp-system-priority":
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						n, err := strconv.Atoi(v)
						if err != nil || n < 1 || n > 65535 {
							return b.errf(cc, "lacp-system-priority: expected 1-65535, got %q", v)
						}
						bd.LACPSystemPriority = n
					default:
						return b.errf(cc, "unknown bond field %q", cc.words[0])
					}
				}
				ifc.Bond = bd
			case "address":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				pfx, err := netip.ParsePrefix(v)
				if err != nil {
					return b.errf(c, "bad address %q", v)
				}
				ifc.Addrs = append(ifc.Addrs, pfx)
			case "linux-cp":
				lc, err := b.linuxCP(c)
				if err != nil {
					return err
				}
				ifc.LinuxCP = lc
			case "table":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				ifc.Table = v
			case "bridge-domain":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				ifc.Bridge = v
			case "nat":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				if v != "inside" && v != "outside" {
					return b.errf(c, "nat must be inside or outside, got %q", v)
				}
				ifc.NAT = v
			case "ingress-acl":
				ifc.IngressACL = append(ifc.IngressACL, c.words[1:]...)
			case "egress-acl":
				ifc.EgressACL = append(ifc.EgressACL, c.words[1:]...)
			case "forwarding-policy":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				ifc.ForwardingPolicy = v
			case "vrrp":
				if err := b.vrrp(c, &ifc.VRRP); err != nil {
					return err
				}
			case "dhcp":
				if err := b.dhcp(c, &ifc.DHCP); err != nil {
					return err
				}
			case "link-follow":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				if v != "disable" {
					return b.errf(c, "link-follow: expected disable, got %q", v)
				}
				if ifc.LinkFollowDisable {
					return b.errf(c, "link-follow: given twice on interface %s", name)
				}
				ifc.LinkFollowDisable = true
			case "vlan", "unit":
				if err := b.unit(c, ifc, 0); err != nil {
					return err
				}
			case "service-vlan":
				if err := b.serviceVLAN(c, ifc, name); err != nil {
					return err
				}
			default:
				return b.errf(c, "unknown interface statement %q", c.words[0])
			}
		}
		cfg.Interfaces[name] = ifc
	}
	return nil
}

// unit binds one `vlan N { ... }` block (an 802.1Q subinterface of a port) or
// one `unit N { ... }` block (the irb spelling: a BVI unit). Inside a
// `service-vlan S` the block is the unit for frames tagged S then N: svc is S,
// 0 outside one.
func (b *binder) unit(c *stmt, ifc *Interface, svc uint16) error {
	kw := c.words[0]
	if !c.block || len(c.words) != 2 {
		return b.errf(c, "expected: %s <id> { ... }", kw)
	}
	vid, err := strconv.Atoi(c.words[1])
	if err != nil || vid < 0 || vid > 0xffff {
		return b.errf(c, "bad %s id %q", kw, c.words[1])
	}
	if kw == "vlan" && (vid < 1 || vid > 4094) {
		return b.errf(c, "bad VLAN id %q", c.words[1])
	}
	key := wire.VLAN(vid)
	if svc != 0 {
		key = wire.Stacked(svc, uint16(vid))
	}
	if _, dup := ifc.VLANs[key]; dup {
		return b.errf(c, "duplicate %s %s", kw, key)
	}
	sub := &Subinterface{Inactive: c.inactive, Comment: c.comment}
	for _, cc := range c.children {
		switch cc.words[0] {
		case "address":
			v, err := b.leafValue(cc)
			if err != nil {
				return err
			}
			pfx, err := netip.ParsePrefix(v)
			if err != nil {
				return b.errf(cc, "bad address %q", v)
			}
			sub.Addrs = append(sub.Addrs, pfx)
		case "mtu":
			v, err := b.leafValue(cc)
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return b.errf(cc, "bad mtu %q", v)
			}
			sub.MTU = n
		case "tcp-mss":
			v, err := b.leafValue(cc)
			if err != nil {
				return err
			}
			if sub.TCPMSS != 0 {
				return b.errf(cc, "tcp-mss: given twice on this unit")
			}
			if sub.TCPMSS, err = parseTCPMSS(v); err != nil {
				return b.errf(cc, "%v", err)
			}
		case "linux-cp":
			lc, err := b.linuxCP(cc)
			if err != nil {
				return err
			}
			sub.LinuxCP = lc
		case "table":
			v, err := b.leafValue(cc)
			if err != nil {
				return err
			}
			sub.Table = v
		case "bridge-domain":
			v, err := b.leafValue(cc)
			if err != nil {
				return err
			}
			sub.Bridge = v
		case "nat":
			v, err := b.leafValue(cc)
			if err != nil {
				return err
			}
			if v != "inside" && v != "outside" {
				return b.errf(cc, "nat must be inside or outside, got %q", v)
			}
			sub.NAT = v
		case "ingress-acl":
			sub.IngressACL = append(sub.IngressACL, cc.words[1:]...)
		case "egress-acl":
			sub.EgressACL = append(sub.EgressACL, cc.words[1:]...)
		case "forwarding-policy":
			v, err := b.leafValue(cc)
			if err != nil {
				return err
			}
			sub.ForwardingPolicy = v
		case "vrrp":
			if err := b.vrrp(cc, &sub.VRRP); err != nil {
				return err
			}
		case "dhcp":
			if err := b.dhcp(cc, &sub.DHCP); err != nil {
				return err
			}
		default:
			return b.errf(cc, "unknown vlan statement %q", cc.words[0])
		}
	}
	ifc.VLANs[key] = sub
	return nil
}

// serviceVLAN binds one `service-vlan S { [protocol 802.1ad|802.1q;] vlan C {
// ... } }` block: the outer tag of the units behind two tags. The container has
// no attributes of its own beyond the protocol.
func (b *binder) serviceVLAN(c *stmt, ifc *Interface, dev string) error {
	if dev == IRBDevice {
		return b.errf(c, "service-vlan is not allowed on irb")
	}
	if !c.block || len(c.words) != 2 {
		return b.errf(c, "expected: service-vlan <id> { ... }")
	}
	sid, err := strconv.Atoi(c.words[1])
	if err != nil || sid < 1 || sid > 4094 {
		return b.errf(c, "bad service-vlan id %q", c.words[1])
	}
	svc := uint16(sid)
	if ifc.ServiceVLANs[svc] != nil {
		return b.errf(c, "duplicate service-vlan %d", svc)
	}
	sv := &ServiceVLAN{Inactive: c.inactive, Comment: c.comment}
	if ifc.ServiceVLANs == nil {
		ifc.ServiceVLANs = map[uint16]*ServiceVLAN{}
	}
	ifc.ServiceVLANs[svc] = sv
	seen := false
	for _, cc := range c.children {
		switch cc.words[0] {
		case "protocol":
			v, err := b.leafValue(cc)
			if err != nil {
				return err
			}
			if seen {
				return b.errf(cc, "protocol: given twice on service-vlan %d", svc)
			}
			seen = true
			switch v {
			case "802.1ad":
			case ProtocolDot1Q:
				sv.Protocol = v
			default:
				return b.errf(cc, "protocol: expected 802.1ad or 802.1q, got %q", v)
			}
		case "vlan":
			if err := b.unit(cc, ifc, svc); err != nil {
				return err
			}
		default:
			return b.errf(cc, "unknown service-vlan statement %q", cc.words[0])
		}
	}
	return nil
}

func (b *binder) routing(cfg *Config, sec *stmt) error {
	for _, s := range sec.children {
		switch s.words[0] {
		case "table":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: table <name> { ... }")
			}
			name := s.words[1]
			t := cfg.Routing.Tables[name]
			if t == nil {
				t = &RouteTable{Routes: map[netip.Prefix]Route{}}
				cfg.Routing.Tables[name] = t
			}
			for _, c := range s.children {
				if c.words[0] != "route" || !c.block || len(c.words) != 2 {
					return b.errf(c, "expected: route <prefix> { next-hop <ip>; }")
				}
				pfx, err := netip.ParsePrefix(c.words[1])
				if err != nil {
					return b.errf(c, "bad prefix %q", c.words[1])
				}
				pfx = pfx.Masked()
				if _, dup := t.Routes[pfx]; dup {
					return b.errf(c, "duplicate route %s", pfx)
				}
				rt := Route{Inactive: c.inactive, Comment: c.comment}
				var hops []netip.Addr
				var weights []uint16
				var stacks [][]uint32
				var dists []uint16
				weighted, labelled, distanced := false, false, false
				for _, cc := range c.children {
					switch cc.words[0] {
					case "next-hop":
						// `next-hop <ip> [weight <n>] [distance <n>] [labels [ <l> ... ]]`
						// (weighted ECMP; distance = a next-hop used only while
						// no better one is; labels = MPLS imposition on this path).
						if cc.block || len(cc.words) < 2 {
							return b.errf(cc, "expected: next-hop <ip> [weight <n>] [distance <n>] [labels [ <label> ... ]]")
						}
						nh, err := netip.ParseAddr(cc.words[1])
						if err != nil {
							return b.errf(cc, "bad next-hop %q", cc.words[1])
						}
						w, dist := uint16(1), uint16(1)
						seenDist := false
						var stack []uint32
						for wi := 2; wi < len(cc.words); {
							switch cc.words[wi] {
							case "distance":
								if seenDist {
									return b.errf(cc, "next-hop %s: distance given twice", cc.words[1])
								}
								seenDist = true
								if wi+1 >= len(cc.words) {
									return b.errf(cc, "expected: next-hop <ip> distance <n>")
								}
								n, err := strconv.Atoi(cc.words[wi+1])
								if err != nil || n < 1 || n > 255 {
									return b.errf(cc, "bad distance %q (want 1..255)", cc.words[wi+1])
								}
								dist = uint16(n)
								distanced = distanced || n != 1
								wi += 2
							case "weight":
								if wi+1 >= len(cc.words) {
									return b.errf(cc, "expected: next-hop <ip> weight <n>")
								}
								n, err := strconv.Atoi(cc.words[wi+1])
								if err != nil || n < 1 || n > 65535 {
									return b.errf(cc, "bad weight %q (want 1..65535)", cc.words[wi+1])
								}
								w = uint16(n)
								weighted = true
								wi += 2
							case "labels":
								// the remaining words are the label stack, outermost first
								for _, lv := range cc.words[wi+1:] {
									n, err := strconv.Atoi(lv)
									if err != nil || n < 0 || n > 0xfffff {
										return b.errf(cc, "bad label %q (want 0..1048575)", lv)
									}
									stack = append(stack, uint32(n))
								}
								if len(stack) == 0 {
									return b.errf(cc, "labels requires at least one label")
								}
								labelled = true
								wi = len(cc.words)
							default:
								return b.errf(cc, "unknown next-hop attribute %q", cc.words[wi])
							}
						}
						hops = append(hops, nh) // repeated next-hop = ECMP
						weights = append(weights, w)
						stacks = append(stacks, stack)
						dists = append(dists, dist)
					case "tunnel": // egress a GRE tunnel interface by name
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						rt.Tunnel = v
					case "next-table": // continue the lookup in another VRF (route leak)
						v, err := b.leafValue(cc)
						if err != nil {
							return err
						}
						rt.NextTable = v
					case "discard": // discard (blackhole) route: drop matching packets
						if cc.block || len(cc.words) != 1 {
							return b.errf(cc, "expected: discard;")
						}
						rt.Discard = true
					case "bfd":
						if err := b.bfd(cc, &rt.BFD); err != nil {
							return err
						}
					default:
						return b.errf(cc, "unknown route statement %q", cc.words[0])
					}
				}
				actions := 0
				if rt.Tunnel != "" {
					actions++
				}
				if rt.NextTable != "" {
					actions++
				}
				if rt.Discard {
					actions++
				}
				if len(hops) != 0 {
					actions++
				}
				if actions > 1 {
					return b.errf(c, "route %s: next-hop, tunnel, next-table, and discard are mutually exclusive", pfx)
				}
				if actions == 0 {
					return b.errf(c, "route %s: next-hop, tunnel, next-table, or discard is required", pfx)
				}
				rt.NextHop = firstOr(hops)
				if len(hops) > 1 {
					rt.NextHops = hops
					if weighted {
						rt.Weights = weights
					}
				} else if weighted {
					return b.errf(c, "route %s: weight requires more than one next-hop", pfx)
				}
				if labelled {
					rt.Labels = stacks
				}
				if distanced {
					rt.Distances = dists
				}
				t.Routes[pfx] = rt
			}
		case "neighbor":
			if s.block || len(s.words) != 3 {
				return b.errf(s, "expected: neighbor <ip> <mac>;")
			}
			ip, err := netip.ParseAddr(s.words[1])
			if err != nil {
				return b.errf(s, "bad neighbor IP %q", s.words[1])
			}
			var mac MAC
			if err := mac.UnmarshalText([]byte(s.words[2])); err != nil {
				return b.errf(s, "bad neighbor MAC %q", s.words[2])
			}
			if _, dup := cfg.Routing.Neighbors[ip]; dup {
				return b.errf(s, "duplicate neighbor %s", ip)
			}
			cfg.Routing.Neighbors[ip] = mac
		case "bgp":
			if err := b.bgp(cfg, s); err != nil {
				return err
			}
		case "bmp":
			bm, err := b.bmp(s)
			if err != nil {
				return err
			}
			cfg.Routing.BMP = bm
		default:
			return b.errf(s, "unknown routing statement %q (table | neighbor | bgp | bmp)", s.words[0])
		}
	}
	return nil
}

// mpls parses the `mpls { ... }` block:
//
//	mpls {
//	    interface eno1;                    # accept labelled frames on ingress
//	    label 16001 {                      # static LFIB entry
//	        swap 16002;                    # or: swap [ 17000 16002 ];  swap 3 = PHP
//	        next-hop 192.0.2.2;            # repeated = ECMP; `weight <n>` like routes
//	    }
//	    label 16010 {
//	        pop;                           # terminate the LSP, route the payload
//	        ipv4;                          # payload family (default ipv4)
//	        table blue;                    # optional VRF for the post-pop lookup
//	    }
//	}
func (b *binder) mpls(cfg *Config, sec *stmt) error {
	if cfg.MPLS != nil {
		return b.errf(sec, "duplicate mpls block")
	}
	m := &MPLSConfig{Labels: map[uint32]*LabelRoute{}}
	cfg.MPLS = m
	seenIf := map[string]bool{}
	for _, s := range sec.children {
		switch s.words[0] {
		case "interface":
			v, err := b.leafValue(s)
			if err != nil {
				return err
			}
			if seenIf[v] {
				return b.errf(s, "duplicate mpls interface %q", v)
			}
			seenIf[v] = true
			m.Interfaces = append(m.Interfaces, v)
		case "label":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: label <value> { ... }")
			}
			lv, err := strconv.Atoi(s.words[1])
			if err != nil || lv < 0 || lv > 0xfffff {
				return b.errf(s, "bad label %q (want 0..1048575)", s.words[1])
			}
			if _, dup := m.Labels[uint32(lv)]; dup {
				return b.errf(s, "duplicate label %d", lv)
			}
			lr := &LabelRoute{Inactive: s.inactive, Comment: s.comment}
			weighted := false
			for _, c := range s.children {
				switch c.words[0] {
				case "swap":
					if c.block || len(c.words) < 2 {
						return b.errf(c, "expected: swap <label> ... (out-labels, outermost first; 3 = PHP)")
					}
					for _, ov := range c.words[1:] {
						n, err := strconv.Atoi(ov)
						if err != nil || n < 0 || n > 0xfffff {
							return b.errf(c, "bad out-label %q (want 0..1048575)", ov)
						}
						lr.Swap = append(lr.Swap, uint32(n))
					}
				case "pop":
					if c.block || len(c.words) != 1 {
						return b.errf(c, "expected: pop;")
					}
					lr.Pop = true
				case "ipv4", "ipv6":
					if c.block || len(c.words) != 1 {
						return b.errf(c, "expected: %s;", c.words[0])
					}
					if lr.Payload != "" && lr.Payload != c.words[0] {
						return b.errf(c, "label %d: conflicting payload families", lv)
					}
					lr.Payload = c.words[0]
				case "table":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					lr.Table = v
				case "next-hop":
					if c.block || (len(c.words) != 2 && len(c.words) != 4) {
						return b.errf(c, "expected: next-hop <ip> [weight <n>]")
					}
					nh, err := netip.ParseAddr(c.words[1])
					if err != nil {
						return b.errf(c, "bad next-hop %q", c.words[1])
					}
					w := uint16(1)
					if len(c.words) == 4 {
						if c.words[2] != "weight" {
							return b.errf(c, "expected: next-hop <ip> weight <n>")
						}
						n, err := strconv.Atoi(c.words[3])
						if err != nil || n < 1 || n > 65535 {
							return b.errf(c, "bad weight %q (want 1..65535)", c.words[3])
						}
						w = uint16(n)
						weighted = true
					}
					lr.NextHops = append(lr.NextHops, nh)
					lr.Weights = append(lr.Weights, w)
				default:
					return b.errf(c, "unknown label statement %q", c.words[0])
				}
			}
			if !weighted {
				lr.Weights = nil
			}
			m.Labels[uint32(lv)] = lr
		default:
			return b.errf(s, "unknown mpls statement %q", s.words[0])
		}
	}
	sort.Strings(m.Interfaces)
	return nil
}

// bgp parses `bgp { local-as N; router-id <ip>; listen <ip>; neighbor <ip> {
// peer-as N; } ... }`.
func (b *binder) bgp(cfg *Config, sec *stmt) error {
	if !sec.block {
		return b.errf(sec, "expected: bgp { ... }")
	}
	if cfg.Routing.BGP != nil {
		return b.errf(sec, "duplicate bgp block")
	}
	bc := &BGPConfig{Neighbors: map[netip.Addr]*BGPNeighbor{}}
	for _, s := range sec.children {
		switch s.words[0] {
		case "local-as":
			v, err := b.leafValue(s)
			if err != nil {
				return err
			}
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil || n == 0 {
				return b.errf(s, "bad local-as %q", v)
			}
			bc.LocalAS = uint32(n)
		case "multipath":
			// `multipath;` — install every equal-best path, not just one.
			if s.block || len(s.words) != 1 {
				return b.errf(s, "multipath takes no value")
			}
			bc.Multipath = true
		case "router-id":
			v, err := b.leafValue(s)
			if err != nil {
				return err
			}
			id, err := netip.ParseAddr(v)
			if err != nil || !id.Is4() {
				return b.errf(s, "bad router-id %q (want an IPv4 address)", v)
			}
			bc.RouterID = id
		case "neighbor":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: neighbor <ip> { peer-as N; }")
			}
			ip, err := netip.ParseAddr(s.words[1])
			if err != nil {
				return b.errf(s, "bad neighbor IP %q", s.words[1])
			}
			if _, dup := bc.Neighbors[ip]; dup {
				return b.errf(s, "duplicate bgp neighbor %s", ip)
			}
			nb := &BGPNeighbor{}
			for _, c := range s.children {
				switch c.words[0] {
				case "name":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					if _, err := netip.ParseAddr(v); err == nil {
						// A reference is read as an address first, so a name
						// shaped like one could never be resolved.
						return b.errf(c, "neighbor name %q is an IP address; names must not "+
							"look like addresses", v)
					}
					nb.Name = v
				case "peer-as":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					n, err := strconv.ParseUint(v, 10, 32)
					if err != nil || n == 0 {
						return b.errf(c, "bad peer-as %q", v)
					}
					nb.PeerAS = uint32(n)
				case "table":
					// The VRF this peer's learned routes land in (and whose FIB
					// resolves the session's egress). "" = main.
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					nb.Table = v
				case "local-address":
					// The source address for this session (optional; auto-derived from
					// the connected interface for a directly-connected peer).
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					la, err := netip.ParseAddr(v)
					if err != nil {
						return b.errf(c, "bad local-address %q", v)
					}
					nb.LocalAddress = la
				case "remove-private-as":
					// Strip private ASNs from the AS-path on export to this peer.
					// `remove-private-as;` / `remove-private-as all;` removes them;
					// `remove-private-as replace;` substitutes our own AS.
					mode := "all"
					if len(c.words) > 1 {
						mode = c.words[1]
					}
					if mode != "all" && mode != "replace" {
						return b.errf(c, "remove-private-as: want `all` or `replace`, got %q", mode)
					}
					nb.RemovePrivateAS = mode
				case "max-prefix":
					// max-prefix <N> [threshold <pct>] [warn-only]
					if len(c.words) < 2 {
						return b.errf(c, "expected: max-prefix <count> [threshold <pct>] [warn-only]")
					}
					n, err := strconv.ParseUint(c.words[1], 10, 32)
					if err != nil || n == 0 {
						return b.errf(c, "bad max-prefix %q (want a count of 1 or more)", c.words[1])
					}
					nb.MaxPrefix = uint32(n)
					for rest := c.words[2:]; len(rest) > 0; {
						switch rest[0] {
						case "threshold":
							if len(rest) < 2 {
								return b.errf(c, "expected: threshold <percent>")
							}
							pct, err := strconv.ParseUint(rest[1], 10, 8)
							if err != nil {
								return b.errf(c, "bad threshold %q", rest[1])
							}
							nb.MaxPrefixThreshold, rest = uint8(pct), rest[2:]
						case "warn-only":
							nb.MaxPrefixWarnOnly, rest = true, rest[1:]
						default:
							return b.errf(c, "unknown max-prefix option %q (want threshold or warn-only)", rest[0])
						}
					}
				case "import", "export":
					// A list of named filters: `import f;` or `import [ f1 f2 ];`.
					if c.block || len(c.words) < 2 {
						return b.errf(c, "expected: %s <filter> [<filter> ...];", c.words[0])
					}
					names := append([]string(nil), c.words[1:]...)
					if c.words[0] == "import" {
						nb.Import = names
					} else {
						nb.Export = names
					}
				case "bfd":
					if err := b.bfd(c, &nb.BFD); err != nil {
						return err
					}
				default:
					return b.errf(c, "unknown bgp neighbor statement %q", c.words[0])
				}
			}
			bc.Neighbors[ip] = nb
		case "filter":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: filter <name> { permit|deny <prefix>; ... }")
			}
			name := s.words[1]
			if _, dup := bc.Filters[name]; dup {
				return b.errf(s, "duplicate bgp filter %q", name)
			}
			rules, err := b.bgpFilter(s)
			if err != nil {
				return err
			}
			if bc.Filters == nil {
				bc.Filters = map[string]*BGPFilter{}
			}
			bc.Filters[name] = &BGPFilter{Rules: rules}
		case "redistribute":
			v, err := b.leafValue(s)
			if err != nil {
				return err
			}
			bc.Redistribute = append(bc.Redistribute, v)
		default:
			return b.errf(s, "unknown bgp statement %q", s.words[0])
		}
	}
	sort.Strings(bc.Redistribute)
	cfg.Routing.BGP = bc
	return nil
}

// bgpFilter parses a filter's rules: an ordered list of
//
//	permit|deny <prefix> [exact|orlonger|upto <N>|length <min>-<max>] [then { <set> }];
//	permit|deny as-path "<regex>" [then { <set> }];
//
// where <set> (permit only) is `local-pref <N>;` and/or `as-prepend <asn> [<asn>...];`.
func (b *binder) bgpFilter(sec *stmt) ([]BGPFilterRule, error) {
	if !sec.block {
		return nil, b.errf(sec, "expected: %s { permit|deny <prefix|as-path \"<re>\"> [...] [then { ... }]; ... }", sec.words[0])
	}
	var rules []BGPFilterRule
	for _, s := range sec.children {
		if (s.words[0] != "permit" && s.words[0] != "deny") || len(s.words) < 2 {
			return nil, b.errf(s, "expected: permit|deny <prefix|as-path \"<re>\"> [...];")
		}
		// A trailing `then { ... }` set block makes the rule a block whose last match
		// word is `then`. Split the match words from that marker.
		match := s.words[1:]
		if s.block {
			if match[len(match)-1] != "then" {
				return nil, b.errf(s, "expected `then` before the { ... } set-action block")
			}
			match = match[:len(match)-1]
		} else if match[len(match)-1] == "then" {
			return nil, b.errf(s, "`then` requires a { ... } set-action block")
		}
		if len(match) == 0 {
			return nil, b.errf(s, "expected a prefix or `as-path \"<re>\"` to match")
		}
		r := BGPFilterRule{Action: s.words[0]}
		if match[0] == "as-path" {
			if len(match) != 2 {
				return nil, b.errf(s, `expected: %s as-path "<regex>"`, s.words[0])
			}
			r.AsPath = match[1]
		} else {
			pfx, err := netip.ParsePrefix(match[0])
			if err != nil {
				return nil, b.errf(s, "bad prefix %q", match[0])
			}
			r.Prefix = pfx.Masked()
			if err := b.bgpLenMatch(s, &r, match[1:]); err != nil {
				return nil, err
			}
		}
		if s.block {
			if r.Action != "permit" {
				return nil, b.errf(s, "set actions (then { }) are only valid on permit rules")
			}
			if err := b.bgpSetActions(s, &r); err != nil {
				return nil, err
			}
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// bgpSetActions parses the `then { ... }` set-action block of a permit rule.
func (b *binder) bgpSetActions(s *stmt, r *BGPFilterRule) error {
	for _, a := range s.children {
		if a.block {
			return b.errf(a, "set action takes no block")
		}
		switch a.words[0] {
		case "local-pref":
			if len(a.words) != 2 {
				return b.errf(a, "expected: local-pref <value>")
			}
			n, err := strconv.ParseUint(a.words[1], 10, 32)
			if err != nil {
				return b.errf(a, "bad local-pref %q", a.words[1])
			}
			r.LocalPref, r.HasLocalPref = uint32(n), true
		case "as-prepend":
			if len(a.words) < 2 {
				return b.errf(a, "expected: as-prepend <asn> [<asn> ...] (one AS repeated)")
			}
			var asn uint64
			for i, w := range a.words[1:] {
				n, err := strconv.ParseUint(w, 10, 32)
				if err != nil {
					return b.errf(a, "bad asn %q", w)
				}
				if i == 0 {
					asn = n
				} else if n != asn {
					return b.errf(a, "as-prepend: all ASNs must be the same (prepend one AS N times)")
				}
			}
			if len(a.words)-1 > 255 {
				// PrependN is a uint8 (as is gobgp's repeat count); a longer
				// list would silently wrap — 300 ASNs becoming 44 prepends is
				// a traffic-engineering knob doing something other than what
				// the operator wrote.
				return b.errf(a, "as-prepend: at most 255 prepends (got %d)", len(a.words)-1)
			}
			r.PrependAS, r.PrependN = uint32(asn), uint8(len(a.words)-1)
		default:
			return b.errf(a, "unknown set action %q (use local-pref, as-prepend)", a.words[0])
		}
	}
	return nil
}

// bgpLenMatch parses the optional length-match keyword after a rule's prefix; w is
// the match words after the prefix (with any trailing `then` already stripped).
func (b *binder) bgpLenMatch(s *stmt, r *BGPFilterRule, w []string) error {
	if len(w) == 0 || w[0] == "exact" {
		return nil // "" = exact (default)
	}
	switch w[0] {
	case "orlonger":
		if len(w) != 1 {
			return b.errf(s, "orlonger takes no argument")
		}
		r.Match = "orlonger"
	case "upto":
		if len(w) != 2 {
			return b.errf(s, "expected: upto <length>")
		}
		n, err := strconv.ParseUint(w[1], 10, 8)
		if err != nil {
			return b.errf(s, "bad upto length %q", w[1])
		}
		r.Match, r.UpTo = "upto", uint8(n)
	case "length":
		if len(w) != 2 {
			return b.errf(s, "expected: length <min>-<max>")
		}
		lo, hi, ok := strings.Cut(w[1], "-")
		if !ok {
			return b.errf(s, "expected: length <min>-<max>")
		}
		mn, err1 := strconv.ParseUint(lo, 10, 8)
		mx, err2 := strconv.ParseUint(hi, 10, 8)
		if err1 != nil || err2 != nil {
			return b.errf(s, "bad length range %q", w[1])
		}
		r.Match, r.Min, r.Max = "range", uint8(mn), uint8(mx)
	default:
		return b.errf(s, "unknown length match %q (want exact|orlonger|upto|length)", w[0])
	}
	return nil
}

func (b *binder) system(cfg *Config, sec *stmt) error {
	for _, s := range sec.children {
		switch s.words[0] {
		case "hostname":
			v, err := b.leafValue(s)
			if err != nil {
				return err
			}
			cfg.System.Hostname = v
		case "worker-idle":
			v, err := b.leafValue(s)
			if err != nil {
				return err
			}
			if !validWorkerIdle(v) {
				return b.errf(s, "worker-idle takes %s, got %q", strings.Join(workerIdleValues, " or "), v)
			}
			cfg.System.WorkerIdle = v
		case "metrics":
			if !s.block {
				return b.errf(s, "expected: metrics { listen <addr>; port <n>; }")
			}
			mc := &MetricsConfig{}
			for _, c := range s.children {
				switch c.words[0] {
				case "listen":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					mc.Listen = v
				case "port":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					n, err := strconv.Atoi(v)
					if err != nil || n < 1 || n > 65535 {
						return b.errf(c, "metrics port must be 1-65535, got %q", v)
					}
					mc.Port = n
				default:
					return b.errf(c, "unknown metrics statement %q (listen | port)", c.words[0])
				}
			}
			cfg.System.Metrics = mc
		case "web":
			w, err := b.web(s)
			if err != nil {
				return err
			}
			cfg.System.Web = w
		case "flows":
			if !s.block {
				return b.errf(s, "expected: flows { enable; max-flows <n>; }")
			}
			fc := &FlowsConfig{}
			for _, c := range s.children {
				name := c.words[0]
				if name == "enable" {
					if len(c.words) != 1 {
						return b.errf(c, "enable takes no value")
					}
					fc.Enable = true
					continue
				}
				if name == "export" {
					ec, err := b.flowExport(c)
					if err != nil {
						return err
					}
					fc.Export = ec
					continue
				}
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				n, err := parseScaled(v)
				if err != nil {
					return b.errf(c, "%s: %v", name, err)
				}
				switch name {
				case "max-flows":
					fc.MaxFlows = int(n)
				case "tcp-established":
					fc.TCPEstablished = int(n)
				case "tcp-transitory":
					fc.TCPTransitory = int(n)
				case "tcp-closed":
					fc.TCPClosed = int(n)
				case "udp":
					fc.UDP = int(n)
				case "icmp":
					fc.ICMP = int(n)
				default:
					return b.errf(c, "unknown flows statement %q (enable | max-flows | "+
						"tcp-established | tcp-transitory | tcp-closed | udp | icmp)", name)
				}
			}
			cfg.System.Flows = fc
		case "dpi":
			if !s.block {
				return b.errf(s, "expected: dpi { enable; max-classifying <n>; }")
			}
			dc := &DPIConfig{}
			for _, c := range s.children {
				name := c.words[0]
				if name == "enable" {
					if len(c.words) != 1 {
						return b.errf(c, "enable takes no value")
					}
					dc.Enable = true
					continue
				}
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				if name == "protocols-file" {
					dc.ProtocolsFile = v
					continue
				}
				n, err := parseScaled(v)
				if err != nil {
					return b.errf(c, "%s: %v", name, err)
				}
				switch name {
				case "max-classifying":
					dc.MaxClassifying = int(n)
				case "packet-budget":
					dc.PacketBudget = int(n)
				case "classify-timeout":
					dc.ClassifyTimeout = int(n)
				default:
					return b.errf(c, "unknown dpi statement %q (enable | max-classifying | "+
						"packet-budget | classify-timeout | protocols-file)", name)
				}
			}
			cfg.System.DPI = dc
		case "session-limits":
			if !s.block {
				return b.errf(s, "expected: session-limits { lb-dnat <n>; endpoint-policy <n>; }")
			}
			var sl SessionLimitsConfig
			for _, c := range s.children {
				name := c.words[0]
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				n, err := parseScaled(v)
				if err != nil {
					return b.errf(c, "%s: %v", name, err)
				}
				if n < 1 || n > SessionLimitMax {
					return b.errf(c, "%s must be 1..%d, got %s", name, SessionLimitMax, v)
				}
				switch name {
				case "lb-dnat":
					sl.LBDNAT = int(n)
				case "endpoint-policy":
					sl.EndpointPolicy = int(n)
				default:
					return b.errf(c, "unknown session-limits statement %q (lb-dnat | endpoint-policy)", name)
				}
			}
			cfg.System.SessionLimits = sl
		case "geoip":
			if !s.block {
				return b.errf(s, "expected: geoip { country-database <path>; }")
			}
			gc := &GeoIPConfig{}
			for _, c := range s.children {
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				switch c.words[0] {
				case "country-database":
					gc.CountryDatabase = v
				case "asn-database":
					gc.ASNDatabase = v
				default:
					return b.errf(c, "unknown geoip statement %q (country-database | asn-database)", c.words[0])
				}
			}
			cfg.System.GeoIP = gc
		case "dpdk":
			if !s.block {
				return b.errf(s, "expected: dpdk { hugepages on|off; memory <MB>; log-level ...; eal-args [ ... ]; }")
			}
			dc := &DPDKSystemConfig{}
			for _, c := range s.children {
				switch c.words[0] {
				case "hugepages":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					if v != "on" && v != "off" {
						return b.errf(c, "hugepages takes on or off, got %q", v)
					}
					dc.Hugepages = v
				case "memory":
					n, err := b.leafInt(c)
					if err != nil {
						return err
					}
					if n < 1 {
						return b.errf(c, "memory is in MB and must be positive, got %d", n)
					}
					dc.MemoryMB = n
				case "log-level":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					dc.LogLevel = v
				case "eal-args":
					if c.block || len(c.words) < 2 {
						return b.errf(c, "expected: eal-args [ <arg> ... ]")
					}
					dc.EALArgs = append([]string(nil), c.words[1:]...)
				default:
					return b.errf(c, "unknown dpdk statement %q (hugepages | memory | log-level | eal-args)", c.words[0])
				}
			}
			cfg.System.DPDK = dc
		default:
			return b.errf(s, "unknown system statement %q", s.words[0])
		}
	}
	return nil
}

func (b *binder) nat(cfg *Config, sec *stmt) error {
	for _, s := range sec.children {
		switch s.words[0] {
		case "static-nat":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: static-nat <name> { internal <ip>; external <ip>; }")
			}
			name := s.words[1]
			if cfg.NAT.Static == nil {
				cfg.NAT.Static = map[string]*StaticNAT{}
			}
			if _, dup := cfg.NAT.Static[name]; dup {
				return b.errf(s, "duplicate static-nat %q", name)
			}
			r := &StaticNAT{}
			said := map[string]int{}
			for _, c := range s.children {
				if k := c.words[0]; k == "internal" || k == "external" { // others are refused below as unknown
					if err := b.once(said, k, c, "%s: given twice in static-nat %s", k, name); err != nil {
						return err
					}
				}
				ip, err := b.natAddr(c)
				if err != nil {
					return err
				}
				switch c.words[0] {
				case "internal":
					r.Internal = ip
				case "external":
					r.External = ip
				default:
					return b.errf(c, "unknown static-nat statement %q", c.words[0])
				}
			}
			if !r.Internal.IsValid() || !r.External.IsValid() {
				return b.errf(s, "static-nat %s: internal and external are required", name)
			}
			cfg.NAT.Static[name] = r
		case "port-forward":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: port-forward <name> { protocol tcp; external <ip> port <n>; internal <ip> port <n>; }")
			}
			name := s.words[1]
			if cfg.NAT.PortForward == nil {
				cfg.NAT.PortForward = map[string]*PortForward{}
			}
			if _, dup := cfg.NAT.PortForward[name]; dup {
				return b.errf(s, "duplicate port-forward %q", name)
			}
			r := &PortForward{}
			said := map[string]int{}
			for _, c := range s.children {
				if k := c.words[0]; k == "protocol" || k == "external" || k == "internal" { // others are refused below as unknown
					if err := b.once(said, k, c, "%s: given twice in port-forward %s", k, name); err != nil {
						return err
					}
				}
				switch c.words[0] {
				case "protocol":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					if v != "tcp" && v != "udp" {
						return b.errf(c, "protocol must be tcp or udp, got %q", v)
					}
					r.Protocol = v
				case "external", "internal":
					ip, port, err := b.natAddrPort(c)
					if err != nil {
						return err
					}
					if c.words[0] == "external" {
						r.External, r.ExtPort = ip, port
					} else {
						r.Internal, r.IntPort = ip, port
					}
				default:
					return b.errf(c, "unknown port-forward statement %q", c.words[0])
				}
			}
			if r.Protocol == "" || !r.External.IsValid() || !r.Internal.IsValid() ||
				r.ExtPort == 0 || r.IntPort == 0 {
				return b.errf(s, "port-forward %s: protocol, external ip+port, and internal ip+port are required", name)
			}
			cfg.NAT.PortForward[name] = r
		case "masquerade":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: masquerade <name> { from <prefix>; [from <prefix>; ...] to <ip>; }")
			}
			name := s.words[1]
			if cfg.NAT.Masquerade == nil {
				cfg.NAT.Masquerade = map[string]*Masquerade{}
			}
			if _, dup := cfg.NAT.Masquerade[name]; dup {
				return b.errf(s, "duplicate masquerade %q", name)
			}
			r := &Masquerade{}
			said := map[string]int{}
			fromAt := map[netip.Prefix]*stmt{} // masked prefix -> where it was first given
			for _, c := range s.children {
				// A second value used to replace the first without a word;
				// from is a list, as in cgnat.
				if k := c.words[0]; k != "from" {
					if err := b.once(said, k, c, "%s: given twice in masquerade %s", k, name); err != nil {
						return err
					}
				}
				switch c.words[0] {
				case "from":
					if c.block || len(c.words) != 2 {
						return b.errf(c, "from takes one IPv4 prefix")
					}
					pfx, err := netip.ParsePrefix(c.words[1])
					if err != nil || !pfx.Addr().Is4() {
						return b.errf(c, "bad IPv4 prefix %q", c.words[1])
					}
					if first, dup := fromAt[pfx.Masked()]; dup {
						// The same prefix twice (perhaps written with host
						// bits: 10.0.0.1/24 is 10.0.0.0/24). Before from was
						// a list the second replaced the first; it is one
						// prefix, so it is translated once either way.
						msg := fmt.Sprintf("from %s: given twice in masquerade %s (first on line %d", c.words[1], name, first.line)
						if first.words[1] != c.words[1] {
							msg += ", as " + first.words[1]
						}
						msg += ")"
						if !b.lenient {
							return b.errf(c, "%s", msg)
						}
						b.note(c, "%s; it is used once", msg)
						continue
					}
					fromAt[pfx.Masked()] = c
					r.From = append(r.From, pfx.Masked())
				case "to":
					ip, err := b.natAddr(c)
					if err != nil {
						return err
					}
					r.To = ip
				case "in-table":
					if c.block || len(c.words) != 2 {
						return b.errf(c, "in-table takes one table name")
					}
					r.InTable = c.words[1]
				default:
					return b.errf(c, "unknown masquerade statement %q", c.words[0])
				}
			}
			if len(r.From) == 0 || !r.To.IsValid() {
				return b.errf(s, "masquerade %s: from prefix and to address are required", name)
			}

			cfg.NAT.Masquerade[name] = r
		case "pool":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: pool <name> { prefix <cidr>; ... }")
			}
			name := s.words[1]
			if cfg.NAT.Pools == nil {
				cfg.NAT.Pools = map[string]*NATPool{}
			}
			if _, dup := cfg.NAT.Pools[name]; dup {
				return b.errf(s, "duplicate pool %q", name)
			}
			p := &NATPool{}
			said := map[string]int{}
			for _, c := range s.children {
				switch c.words[0] {
				case "prefix", "exclude":
					if c.block || len(c.words) != 2 {
						return b.errf(c, "%s takes one IPv4 prefix", c.words[0])
					}
					pfx, err := netip.ParsePrefix(c.words[1])
					if err != nil || !pfx.Addr().Is4() {
						return b.errf(c, "bad IPv4 prefix %q", c.words[1])
					}
					if c.words[0] == "prefix" {
						p.Prefixes = append(p.Prefixes, pfx.Masked())
					} else {
						p.Excludes = append(p.Excludes, pfx.Masked())
					}
				case "address":
					ip, err := b.natAddr(c)
					if err != nil {
						return err
					}
					p.Addresses = append(p.Addresses, ip)
				case "range":
					// range 203.0.113.10-203.0.113.40
					if c.block || len(c.words) != 2 {
						return b.errf(c, "range takes one <first>-<last>")
					}
					first, last, ok := strings.Cut(c.words[1], "-")
					fa, err1 := netip.ParseAddr(strings.TrimSpace(first))
					la, err2 := netip.ParseAddr(strings.TrimSpace(last))
					if !ok || err1 != nil || err2 != nil || !fa.Is4() || !la.Is4() {
						return b.errf(c, "bad IPv4 range %q (want first-last)", c.words[1])
					}
					if la.Less(fa) {
						return b.errf(c, "range %q ends before it starts", c.words[1])
					}
					p.Ranges = append(p.Ranges, NATAddrRange{First: fa, Last: la})
				case "port-range":
					if c.block || len(c.words) != 2 {
						return b.errf(c, "port-range takes one <lo>-<hi>")
					}
					if err := b.once(said, "port-range", c, "port-range: given twice in pool %s", name); err != nil {
						return err
					}
					lo, hi, ok := strings.Cut(c.words[1], "-")
					l, err1 := strconv.Atoi(strings.TrimSpace(lo))
					h, err2 := strconv.Atoi(strings.TrimSpace(hi))
					if !ok || err1 != nil || err2 != nil || l < 1 || h > 65535 || l > h {
						return b.errf(c, "bad port-range %q (want lo-hi within 1-65535)", c.words[1])
					}
					p.PortLow, p.PortHigh = uint16(l), uint16(h)
				default:
					return b.errf(c, "unknown pool statement %q (prefix | range | address | exclude | port-range)", c.words[0])
				}
			}
			if len(p.Prefixes) == 0 && len(p.Ranges) == 0 && len(p.Addresses) == 0 {
				return b.errf(s, "pool %s: needs at least one prefix, range, or address", name)
			}
			cfg.NAT.Pools[name] = p
		case "cgnat":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: cgnat <name> { from <prefix>; pool <name>; }")
			}
			name := s.words[1]
			if cfg.NAT.CGNAT == nil {
				cfg.NAT.CGNAT = map[string]*CGNATRule{}
			}
			if _, dup := cfg.NAT.CGNAT[name]; dup {
				return b.errf(s, "duplicate cgnat %q", name)
			}
			r := &CGNATRule{}
			said := map[string]int{}
			for _, c := range s.children {
				if k := c.words[0]; k != "from" {
					if err := b.once(said, k, c, "%s: given twice in cgnat %s", k, name); err != nil {
						return err
					}
				}
				switch c.words[0] {
				case "from":
					if c.block || len(c.words) != 2 {
						return b.errf(c, "from takes one IPv4 prefix")
					}
					pfx, err := netip.ParsePrefix(c.words[1])
					if err != nil || !pfx.Addr().Is4() {
						return b.errf(c, "bad IPv4 prefix %q", c.words[1])
					}
					r.From = append(r.From, pfx.Masked())
				case "pool", "in-table":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					if c.words[0] == "pool" {
						r.Pool = v
					} else {
						r.InTable = v
					}
				case "max-sessions-per-subscriber", "max-ports-per-subscriber", "ports-per-subscriber",
					"port-block-size", "block-idle-timeout":
					n, err := b.leafInt(c)
					if err != nil {
						return err
					}
					if n <= 0 {
						return b.errf(c, "%s must be positive", c.words[0])
					}
					switch c.words[0] {
					case "max-sessions-per-subscriber":
						r.MaxSessions = n
					case "max-ports-per-subscriber":
						r.MaxPorts = n
					case "port-block-size":
						r.PortBlockSize = n
					case "block-idle-timeout":
						r.BlockIdleTimeout = n
					default:
						r.PortsPerSubscriber = n
					}
				case "mode":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					if v != "dynamic" && v != "deterministic" {
						return b.errf(c, "mode must be dynamic or deterministic, got %q", v)
					}
					r.Mode = v
				case "filtering":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					if v != "endpoint-independent" && v != "address-dependent" {
						return b.errf(c, "filtering must be endpoint-independent or address-dependent, got %q", v)
					}
					r.Filtering = v
				default:
					return b.errf(c, "unknown cgnat statement %q", c.words[0])
				}
			}
			if len(r.From) == 0 || r.Pool == "" {
				return b.errf(s, "cgnat %s: from prefix and pool are required", name)
			}
			cfg.NAT.CGNAT[name] = r
		case "logging":
			if !s.block || len(s.words) != 1 {
				return b.errf(s, "expected: logging { collector <address>; }")
			}
			if cfg.NAT.Logging == nil {
				cfg.NAT.Logging = &NATLogging{}
			}
			l := cfg.NAT.Logging
			for _, c := range s.children {
				switch c.words[0] {
				case "collector":
					col, err := b.natCollector(c)
					if err != nil {
						return err
					}
					l.Collectors = append(l.Collectors, col)
				case "observation-domain", "queue-depth":
					n, err := b.leafInt(c)
					if err != nil {
						return err
					}
					if n <= 0 {
						return b.errf(c, "%s must be positive", c.words[0])
					}
					if c.words[0] == "observation-domain" {
						l.ObservationDomain = n
					} else {
						l.QueueDepth = n
					}
				case "interim-interval":
					// 0 is spelled as a real value here because it means
					// "switch off the loss insurance", which should be a
					// deliberate keystroke rather than an omission.
					n, err := b.leafInt(c)
					if err != nil {
						return err
					}
					if n == 0 {
						l.InterimInterval = -1 // explicit off
					} else if n < MinInterimInterval {
						return b.errf(c, "interim-interval %d is below the %d-second minimum "+
							"(use 0 to disable re-logging entirely)", n, MinInterimInterval)
					} else {
						l.InterimInterval = n
					}
				default:
					return b.errf(c, "unknown logging statement %q", c.words[0])
				}
			}
			if len(l.Collectors) == 0 {
				return b.errf(s, "logging: at least one collector is required")
			}
		case "pcp":
			if !s.block || len(s.words) != 1 {
				return b.errf(s, "expected: pcp { lifetime { minimum <sec>; maximum <sec>; } "+
					"max-mappings-per-subscriber <n>; third-party; filter <name>; rate-limit <n>; }")
			}
			if cfg.NAT.PCP == nil {
				cfg.NAT.PCP = &NATPCP{}
			}
			p := cfg.NAT.PCP
			for _, c := range s.children {
				switch c.words[0] {
				case "lifetime":
					if !c.block || len(c.words) != 1 {
						return b.errf(c, "expected: lifetime { minimum <sec>; maximum <sec>; }")
					}
					for _, l := range c.children {
						n, err := b.leafInt(l)
						if err != nil {
							return err
						}
						if n <= 0 {
							return b.errf(l, "lifetime %s must be positive", l.words[0])
						}
						switch l.words[0] {
						case "minimum":
							p.MinLifetime = n
						case "maximum":
							p.MaxLifetime = n
						default:
							return b.errf(l, "unknown lifetime statement %q", l.words[0])
						}
					}
				case "max-mappings-per-subscriber", "rate-limit":
					n, err := b.leafInt(c)
					if err != nil {
						return err
					}
					if n <= 0 {
						return b.errf(c, "%s must be positive", c.words[0])
					}
					if c.words[0] == "rate-limit" {
						p.RateLimit = n
					} else {
						p.MaxMappings = n
					}
				case "third-party":
					if c.block || len(c.words) != 1 {
						return b.errf(c, "third-party takes no value")
					}
					p.ThirdParty = true
				case "filter":
					v, err := b.leafValue(c)
					if err != nil {
						return err
					}
					p.Filter = v
				default:
					return b.errf(c, "unknown pcp statement %q", c.words[0])
				}
			}
		case "max-sessions":
			n, err := b.leafInt(s)
			if err != nil {
				return err
			}
			if err := b.once(b.natSaid, "max-sessions", s, "max-sessions: given twice in nat"); err != nil {
				return err
			}
			if n < 1024 {
				return b.errf(s, "max-sessions %d is too small to be useful", n)
			}
			cfg.NAT.MaxSessions = n
		case "timeouts":
			if !s.block || len(s.words) != 1 {
				return b.errf(s, "expected: timeouts { tcp-established <sec>; tcp-transitory <sec>; "+
					"tcp-closed <sec>; udp <sec>; icmp <sec>; }")
			}
			if cfg.NAT.Timeouts == nil {
				cfg.NAT.Timeouts = &NATTimeouts{}
			}
			t := cfg.NAT.Timeouts
			for _, c := range s.children {
				v, err := b.leafInt(c)
				if err != nil {
					return err
				}
				if v <= 0 {
					return b.errf(c, "%s must be a positive number of seconds", c.words[0])
				}
				switch c.words[0] {
				case "tcp-established", "tcp-transitory", "tcp-closed", "udp", "icmp":
					// Several timeouts blocks are one: a timer given in two
					// of them is the repeat, two timers are not.
					if err := b.once(b.natSaid, "timeouts "+c.words[0], c, "timeouts %s: given twice in nat", c.words[0]); err != nil {
						return err
					}
				}
				switch c.words[0] {
				case "tcp-established":
					t.TCPEstablished = v
				case "tcp-transitory":
					t.TCPTransitory = v
				case "tcp-closed":
					t.TCPClosed = v
				case "udp":
					t.UDP = v
				case "icmp":
					t.ICMP = v
				default:
					return b.errf(c, "unknown timeouts statement %q "+
						"(tcp-established | tcp-transitory | tcp-closed | udp | icmp)", c.words[0])
				}
			}
		default:
			return b.errf(s, "unknown nat statement %q (static-nat | port-forward | masquerade | pool | cgnat | timeouts | max-sessions)", s.words[0])
		}
	}
	return nil
}

// acl parses the top-level `acl { filter NAME { ... } }` section.
// loadbalancer parses the top-level `loadbalancer { vip NAME { ... } }` section.
func (b *binder) loadbalancer(cfg *Config, sec *stmt) error {
	for _, s := range sec.children {
		if s.words[0] != "vip" {
			return b.errf(s, "unknown loadbalancer statement %q (vip)", s.words[0])
		}
		if !s.block || len(s.words) != 2 {
			return b.errf(s, "expected: vip <name> { address <ip>; protocol tcp; port <n>; mode dsr-l2; }")
		}
		name := s.words[1]
		if cfg.LoadBalancer.VIPs == nil {
			cfg.LoadBalancer.VIPs = map[string]*VIP{}
		}
		if _, dup := cfg.LoadBalancer.VIPs[name]; dup {
			return b.errf(s, "duplicate vip %q", name)
		}
		v := &VIP{Mode: "dsr-l2"}
		for _, c := range s.children {
			switch c.words[0] {
			case "address":
				if c.block || len(c.words) != 2 {
					return b.errf(c, "address takes one IP")
				}
				ip, err := netip.ParseAddr(c.words[1])
				if err != nil || !(ip.Is4() || ip.Is6()) {
					return b.errf(c, "bad IP address %q", c.words[1])
				}
				v.Address = ip
			case "protocol":
				val, err := b.leafValue(c)
				if err != nil {
					return err
				}
				if val != "tcp" && val != "udp" {
					return b.errf(c, "protocol must be tcp or udp, got %q", val)
				}
				v.Protocol = val
			case "port":
				val, err := b.leafValue(c)
				if err != nil {
					return err
				}
				p, err := strconv.Atoi(val)
				if err != nil || p < 1 || p > 65535 {
					return b.errf(c, "bad port %q (1..65535)", val)
				}
				v.Port = uint16(p)
			case "mode":
				val, err := b.leafValue(c)
				if err != nil {
					return err
				}
				v.Mode = val
			case "encap":
				if !c.block {
					return b.errf(c, "expected: encap { source <ip>; }")
				}
				for _, ec := range c.children {
					if ec.words[0] != "source" {
						return b.errf(ec, "unknown encap statement %q (source)", ec.words[0])
					}
					ip, err := b.natAddr(ec)
					if err != nil {
						return err
					}
					v.EncapSource = ip
				}
			case "backend":
				if c.block || (len(c.words) != 2 && len(c.words) != 4) {
					return b.errf(c, "expected: backend <ip> [weight <n>]")
				}
				ip, err := netip.ParseAddr(c.words[1])
				if err != nil || !(ip.Is4() || ip.Is6()) {
					return b.errf(c, "bad backend address %q", c.words[1])
				}
				w := uint16(1)
				if len(c.words) == 4 {
					if c.words[2] != "weight" {
						return b.errf(c, "expected: backend <ip> weight <n>")
					}
					n, err := strconv.Atoi(c.words[3])
					if err != nil || n < 0 || n > 65535 {
						return b.errf(c, "bad weight %q (0..65535)", c.words[3])
					}
					w = uint16(n)
				}
				v.Backends = append(v.Backends, LBBackend{Address: ip, Weight: w})
			default:
				return b.errf(c, "unknown vip statement %q", c.words[0])
			}
		}
		if !v.Address.IsValid() || v.Protocol == "" || v.Port == 0 {
			return b.errf(s, "vip %s: address, protocol, and port are required", name)
		}
		cfg.LoadBalancer.VIPs[name] = v
	}
	return nil
}

// policers parses the top-level `policers { <name> { rate <r>; burst <b>; } }`.
func (b *binder) policers(cfg *Config, sec *stmt) error {
	for _, s := range sec.children {
		if !s.block || len(s.words) != 1 {
			return b.errf(s, "expected: <name> { rate-limit <r> [pps]; [rate-limit ...;] [burst <b>;] }")
		}
		name := s.words[0]
		if cfg.Policers == nil {
			cfg.Policers = map[string]*Policer{}
		}
		if _, dup := cfg.Policers[name]; dup {
			return b.errf(s, "duplicate policer %q", name)
		}
		p := &Policer{}
		for _, c := range s.children {
			switch c.words[0] {
			case "rate-limit": // rate-limit <r> [pps] — one cap; repeat for bps AND pps
				if c.block || (len(c.words) != 2 && len(c.words) != 3) {
					return b.errf(c, "rate-limit <r> [pps]")
				}
				n, err := parseRate(c.words[1])
				if err != nil {
					return b.errf(c, "%v", err)
				}
				lim := PolicerLimit{Rate: n}
				if len(c.words) == 3 {
					if c.words[2] != "pps" {
						return b.errf(c, "rate-limit <r> [pps], got %q", c.words[2])
					}
					lim.PPS = true
				}
				p.Limits = append(p.Limits, lim)
			case "burst":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				n, err := parseSize(v) // bytes (k/m/g suffix)
				if err != nil {
					return b.errf(c, "%v", err)
				}
				p.Burst = n
			default:
				return b.errf(c, "unknown policer statement %q (rate-limit|burst)", c.words[0])
			}
		}
		if len(p.Limits) == 0 {
			return b.errf(s, "policer %s: at least one rate-limit is required", name)
		}
		cfg.Policers[name] = p
	}
	return nil
}

// parseScaled parses "<n>[k|m|g]" with the given multiplier base (1000).
func parseScaled(s string) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty value")
	}
	mult := uint64(1)
	switch s[len(s)-1] {
	case 'k', 'K':
		mult, s = 1_000, s[:len(s)-1]
	case 'm', 'M':
		mult, s = 1_000_000, s[:len(s)-1]
	case 'g', 'G':
		mult, s = 1_000_000_000, s[:len(s)-1]
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("bad number %q", s)
	}
	// A product that does not fit wraps round to a small number, which a
	// range check on the result then accepts: refused here, for every
	// setting that takes a scaled number.
	if n > math.MaxUint64/mult {
		return 0, fmt.Errorf("%s with its suffix is too large a number", s)
	}
	return n * mult, nil
}

// parseRate parses a bit-rate ("200m" = 200 Mbit/s). parseSize parses a byte
// count ("64k" = 64000 bytes). Same grammar, different unit for readability.
//
// A rate of zero is refused. On a term, the compiler tells an inline rate from
// a policer reference by the rate being non-zero, so `action rate-limit 0`
// became a reference to a policer with no name: it limited nothing while
// reading as "let nothing through". It also printed as `action rate-limit ;`,
// which the parser cannot read, so a router booted from such a file refused
// every later commit. On a policer a zero cap is the same guess (drop all, or
// no cap?); `action deny` says the first and leaving the cap out the second.
func parseRate(s string) (uint64, error) {
	n, err := parseScaled(s)
	if err == nil && n == 0 {
		return 0, fmt.Errorf("a rate limit of 0 is not a limit (to drop the traffic use `action deny`)")
	}
	return n, err
}
func parseSize(s string) (uint64, error) { return parseScaled(s) }

func (b *binder) acl(cfg *Config, sec *stmt) error {
	for _, s := range sec.children {
		if s.words[0] != "filter" || !s.block || len(s.words) != 2 {
			return b.errf(s, "expected: filter <name> { default-action ...; term <name> { ... } }")
		}
		name := s.words[1]
		if cfg.ACL == nil {
			cfg.ACL = map[string]*ACLFilter{}
		}
		if _, dup := cfg.ACL[name]; dup {
			return b.errf(s, "duplicate filter %q", name)
		}
		f := &ACLFilter{}
		seen := map[string]bool{}
		for _, c := range s.children {
			switch c.words[0] {
			case "family":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				fam, ok := NormalizeACLFamily(v)
				if !ok {
					return b.errf(c, "family must be inet, inet6, bridge, or any, got %q", v)
				}
				f.Family = fam
			case "default-action":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				if v != "permit" && v != "deny" {
					return b.errf(c, "default-action must be permit or deny, got %q", v)
				}
				f.DefaultAction = v
			case "term":
				if !c.block || len(c.words) != 2 {
					return b.errf(c, "expected: term <name> { ... }")
				}
				if seen[c.words[1]] {
					return b.errf(c, "duplicate term %q in filter %s", c.words[1], name)
				}
				seen[c.words[1]] = true
				t, err := b.aclTerm(c)
				if err != nil {
					return err
				}
				f.Terms = append(f.Terms, t)
			default:
				return b.errf(c, "unknown filter statement %q (family | default-action | term)", c.words[0])
			}
		}
		cfg.ACL[name] = f
	}
	return nil
}

// aclMatchStmt binds one match statement onto m, shared by ACL terms and
// forwarding-policy terms so the two can never drift apart in what they accept
// or how they parse it. It reports whether it recognised the statement; the
// caller handles its own action vocabulary (and rejects what is left).
func (b *binder) aclMatchStmt(m *ACLMatch, cc *stmt) (bool, error) {
	switch cc.words[0] {
	case "family":
		v, err := b.leafValue(cc)
		if err != nil {
			return false, err
		}
		fam, ok := NormalizeACLFamily(v)
		if !ok {
			return false, b.errf(cc, "family must be inet, inet6, bridge, or any, got %q", v)
		}
		m.Family = fam
	case "source", "destination":
		v, err := b.leafValue(cc)
		if err != nil {
			return false, err
		}
		pfx, err := netip.ParsePrefix(v)
		if err != nil {
			return false, b.errf(cc, "bad IP prefix %q", v)
		}
		pm := pfx.Masked()
		if cc.words[0] == "source" {
			m.Source = &pm
		} else {
			m.Destination = &pm
		}
	case "protocol":
		v, err := b.leafValue(cc)
		if err != nil {
			return false, err
		}
		m.Protocol = v
	case "source-port", "destination-port":
		if cc.block || len(cc.words) < 2 {
			return false, b.errf(cc, "%s takes a port, a range (N-M), or a list [ ... ]", cc.words[0])
		}
		var list []PortRange
		for _, v := range cc.words[1:] {
			pr, err := parsePortRange(v)
			if err != nil {
				return false, b.errf(cc, "%v", err)
			}
			list = append(list, *pr)
		}
		// One value keeps the original singular field (and wire format);
		// several go to the lism. Repeating the statement is rejected so a
		// term cannot half-shadow itself.
		if cc.words[0] == "source-port" {
			if m.SrcPort != nil || m.SrcPorts != nil {
				return false, b.errf(cc, "duplicate source-port")
			}
			if len(list) == 1 {
				m.SrcPort = &list[0]
			} else {
				m.SrcPorts = list
			}
		} else {
			if m.DstPort != nil || m.DstPorts != nil {
				return false, b.errf(cc, "duplicate destination-port")
			}
			if len(list) == 1 {
				m.DstPort = &list[0]
			} else {
				m.DstPorts = list
			}
		}
	case "tcp-flags":
		v, err := b.leafValue(cc)
		if err != nil {
			return false, err
		}
		if _, _, err := ParseTCPFlags(v); err != nil {
			return false, b.errf(cc, "%v", err)
		}
		m.TCPFlags = v
	case "packet-length":
		v, err := b.leafValue(cc)
		if err != nil {
			return false, err
		}
		pr, err := parsePortRange(v)
		if err != nil {
			return false, b.errf(cc, "%v", err)
		}
		m.PacketLength = pr
	case "fragment":
		v, err := b.leafValue(cc)
		if err != nil {
			return false, err
		}
		if v != "yes" && v != "no" {
			return false, b.errf(cc, "fragment must be yes or no, got %q", v)
		}
		m.Fragment = v
	case "icmp-type", "icmp-code":
		v, err := b.leafValue(cc)
		if err != nil {
			return false, err
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 255 {
			return false, b.errf(cc, "%s must be 0-255, got %q", cc.words[0], v)
		}
		if cc.words[0] == "icmp-type" {
			m.ICMPType = &n
		} else {
			m.ICMPCode = &n
		}
	case "application":
		if cc.block || len(cc.words) < 2 {
			return false, b.errf(cc, "application <name> (or a list [ a b c ])")
		}
		m.Application = append(m.Application, cc.words[1:]...)
	case "source-country", "destination-country":
		if cc.block || len(cc.words) < 2 {
			return false, b.errf(cc, "%s <cc> (ISO 3166-1 alpha-2, e.g. ru, or a list [ ru kp ])", cc.words[0])
		}
		for _, v := range cc.words[1:] {
			// Shape only here (two letters); the ISO-list membership check
			// lives in validation so `teractl set` paths get it too.
			if len(v) != 2 {
				return false, b.errf(cc, "%s: %q is not a two-letter ISO 3166-1 country code", cc.words[0], v)
			}
			if cc.words[0] == "source-country" {
				m.SrcCountry = append(m.SrcCountry, v)
			} else {
				m.DstCountry = append(m.DstCountry, v)
			}
		}
	case "source-asn", "destination-asn":
		if cc.block || len(cc.words) < 2 {
			return false, b.errf(cc, "%s <number> (or a list [ 64500 64501 ])", cc.words[0])
		}
		for _, v := range cc.words[1:] {
			v = strings.TrimPrefix(strings.TrimPrefix(v, "AS"), "as")
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil || n == 0 {
				return false, b.errf(cc, "%s: %q is not an AS number", cc.words[0], cc.words[1])
			}
			if cc.words[0] == "source-asn" {
				m.SrcASN = append(m.SrcASN, uint32(n))
			} else {
				m.DstASN = append(m.DstASN, uint32(n))
			}
		}
	case "state":
		if cc.block || len(cc.words) < 2 {
			return false, b.errf(cc, "state new|established|invalid (or a list)")
		}
		for _, v := range cc.words[1:] {
			switch v {
			case "new", "established", "invalid":
				m.State = append(m.State, v)
			default:
				return false, b.errf(cc, "unknown state %q (new | established | invalid)", v)
			}
		}
	default:
		return false, nil
	}
	return true, nil
}

// aclTerm parses one `term NAME { source ...; protocol ...; action ...; }`.
func (b *binder) aclTerm(c *stmt) (*ACLTerm, error) {
	t := &ACLTerm{Name: c.words[1]}
	for _, cc := range c.children {
		ok, err := b.aclMatchStmt(&t.ACLMatch, cc)
		if err != nil {
			return nil, err
		}
		if ok {
			continue
		}
		switch cc.words[0] {
		case "count":
			t.Count = append(t.Count, cc.words[1:]...)
		case "action":
			// action permit|deny|reject | rate-limit <rate|name> [pps]
			if cc.block || len(cc.words) < 2 {
				return nil, b.errf(cc, "action permit|deny|reject|rate-limit ...")
			}
			switch cc.words[1] {
			case "permit", "deny", "reject":
				if len(cc.words) != 2 {
					return nil, b.errf(cc, "action %s takes no argument", cc.words[1])
				}
				t.Action = cc.words[1]
			case "rate-limit":
				// rate-limit <100m | name> [pps]. A digit-leading arg is an inline
				// rate; otherwise it names a policer defined in policers{}.
				if len(cc.words) < 3 || len(cc.words) > 4 {
					return nil, b.errf(cc, "action rate-limit <rate|name> [pps]")
				}
				t.Action = "rate-limit"
				arg := cc.words[2]
				if arg[0] >= '0' && arg[0] <= '9' { // inline rate
					n, err := parseRate(arg)
					if err != nil {
						return nil, b.errf(cc, "%v", err)
					}
					t.Rate = n
					if len(cc.words) == 4 {
						if cc.words[3] != "pps" {
							return nil, b.errf(cc, "action rate-limit <rate> [pps], got %q", cc.words[3])
						}
						t.RatePPS = true
					}
				} else { // named policer reference
					if len(cc.words) != 3 {
						return nil, b.errf(cc, "action rate-limit <name> takes no unit (set it on the policer)")
					}
					t.Policer = arg
				}
			default:
				return nil, b.errf(cc, "action must be permit, deny, reject, or rate-limit, got %q", cc.words[1])
			}
		default:
			return nil, b.errf(cc, "unknown term statement %q", cc.words[0])
		}
	}
	if t.Action == "" {
		return nil, b.errf(c, "term %s: action (permit|deny|reject|rate-limit) is required", t.Name)
	}
	return t, nil
}

// forwarding binds `forwarding { group NAME { ... } policy NAME { ... } }`
// (docs/DESIGN-IBF.md).
func (b *binder) forwarding(cfg *Config, sec *stmt) error {
	for _, s := range sec.children {
		switch s.words[0] {
		case "group":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: group <name> { member <name> { next-hop ...; } }")
			}
			if cfg.Forwarding.Groups == nil {
				cfg.Forwarding.Groups = map[string]*ForwardingGroup{}
			}
			if _, dup := cfg.Forwarding.Groups[s.words[1]]; dup {
				return b.errf(s, "duplicate forwarding group %q", s.words[1])
			}
			g, err := b.forwardingGroup(s)
			if err != nil {
				return err
			}
			cfg.Forwarding.Groups[s.words[1]] = g
		case "policy":
			if !s.block || len(s.words) != 2 {
				return b.errf(s, "expected: policy <name> { term <name> { ... forward <group>; } }")
			}
			if cfg.Forwarding.Policies == nil {
				cfg.Forwarding.Policies = map[string]*ForwardingPolicy{}
			}
			if _, dup := cfg.Forwarding.Policies[s.words[1]]; dup {
				return b.errf(s, "duplicate forwarding policy %q", s.words[1])
			}
			pl, err := b.forwardingPolicy(s)
			if err != nil {
				return err
			}
			cfg.Forwarding.Policies[s.words[1]] = pl
		default:
			return b.errf(s, "unknown forwarding statement %q (group | policy)", s.words[0])
		}
	}
	return nil
}

func (b *binder) forwardingGroup(s *stmt) (*ForwardingGroup, error) {
	g := &ForwardingGroup{Comment: s.comment}
	seen := map[string]bool{}
	for _, c := range s.children {
		switch c.words[0] {
		case "table":
			v, err := b.leafValue(c)
			if err != nil {
				return nil, err
			}
			g.Table = v
		case "degraded-weight":
			n, err := b.leafInt(c)
			if err != nil {
				return nil, err
			}
			if n < 1 || n > 100 {
				return nil, b.errf(c, "degraded-weight is a percentage 1-100, got %d", n)
			}
			g.DegradedWeight = n
		case "fallback":
			v, err := b.leafValue(c)
			if err != nil {
				return nil, err
			}
			if v != "fib" && v != "drop" {
				return nil, b.errf(c, "fallback must be fib or drop, got %q", v)
			}
			g.Fallback = v
		case "bgp-eligibility":
			if c.block || len(c.words) != 1 {
				return nil, b.errf(c, "bgp-eligibility takes no value")
			}
			g.BGPEligibility = true
		case "member":
			if !c.block || len(c.words) != 2 {
				return nil, b.errf(c, "expected: member <name> { next-hop <addr> | interface <name>; }")
			}
			name := c.words[1]
			if seen[name] {
				return nil, b.errf(c, "duplicate member %q in group %s", name, s.words[1])
			}
			seen[name] = true
			m, err := b.forwardingMember(c)
			if err != nil {
				return nil, err
			}
			if g.Members == nil {
				g.Members = map[string]*ForwardingMember{}
			}
			g.Members[name] = m
		default:
			return nil, b.errf(c, "unknown group statement %q (table | degraded-weight | fallback | bgp-eligibility | member)", c.words[0])
		}
	}
	return g, nil
}

func (b *binder) forwardingMember(c *stmt) (*ForwardingMember, error) {
	m := &ForwardingMember{Inactive: c.inactive, Comment: c.comment}
	for _, cc := range c.children {
		switch cc.words[0] {
		case "next-hop":
			v, err := b.leafValue(cc)
			if err != nil {
				return nil, err
			}
			a, err := netip.ParseAddr(v)
			if err != nil {
				return nil, b.errf(cc, "bad next-hop address %q", v)
			}
			m.NextHop = a.Unmap()
		case "interface":
			v, err := b.leafValue(cc)
			if err != nil {
				return nil, err
			}
			m.Interface = v
		case "weight":
			n, err := b.leafInt(cc)
			if err != nil {
				return nil, err
			}
			if n < 1 || n > 65535 {
				return nil, b.errf(cc, "weight must be 1-65535, got %d", n)
			}
			m.Weight = uint16(n)
		case "drain":
			if cc.block || len(cc.words) != 1 {
				return nil, b.errf(cc, "drain takes no value")
			}
			m.Drain = true
		case "bgp-neighbor":
			v, err := b.leafValue(cc)
			if err != nil {
				return nil, err
			}
			// An address first, then a name. Validation resolves the name and
			// refuses one that names no configured peer.
			if a, err := netip.ParseAddr(v); err == nil {
				m.BGPNeighbor = a.Unmap()
			} else {
				m.BGPNeighborName = v
			}
		default:
			return nil, b.errf(cc, "unknown member statement %q (next-hop | interface | weight | drain | bgp-neighbor)", cc.words[0])
		}
	}
	return m, nil
}

func (b *binder) forwardingPolicy(s *stmt) (*ForwardingPolicy, error) {
	pl := &ForwardingPolicy{Comment: s.comment}
	seen := map[string]bool{}
	for _, c := range s.children {
		if c.words[0] != "term" {
			return nil, b.errf(c, "unknown policy statement %q (term)", c.words[0])
		}
		if !c.block || len(c.words) != 2 {
			return nil, b.errf(c, "expected: term <name> { ... forward <group|fib>; }")
		}
		if seen[c.words[1]] {
			return nil, b.errf(c, "duplicate term %q in forwarding policy %s", c.words[1], s.words[1])
		}
		seen[c.words[1]] = true
		t := &ForwardingTerm{Name: c.words[1]}
		for _, cc := range c.children {
			ok, err := b.aclMatchStmt(&t.ACLMatch, cc)
			if err != nil {
				return nil, err
			}
			if ok {
				continue
			}
			switch cc.words[0] {
			case "forward":
				v, err := b.leafValue(cc)
				if err != nil {
					return nil, err
				}
				t.Forward = v
			default:
				return nil, b.errf(cc, "unknown forwarding term statement %q", cc.words[0])
			}
		}
		if t.Forward == "" {
			return nil, b.errf(c, "term %s: forward (<group> | fib) is required", t.Name)
		}
		// Which match fields are legal here is a semantic question (a
		// forwarding decision is made once per flow), so it lives in
		// validation where `teractl set` paths get it too.
		pl.Terms = append(pl.Terms, t)
	}
	return pl, nil
}

// parsePortRange parses "N" or "N-M".
func parsePortRange(s string) (*PortRange, error) {
	if i := strings.IndexByte(s, '-'); i >= 0 {
		lo, e1 := strconv.Atoi(s[:i])
		hi, e2 := strconv.Atoi(s[i+1:])
		if e1 != nil || e2 != nil || lo < 0 || hi > 65535 || lo > hi {
			return nil, fmt.Errorf("bad port range %q", s)
		}
		return &PortRange{Lo: uint16(lo), Hi: uint16(hi)}, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return nil, fmt.Errorf("bad port %q", s)
	}
	return &PortRange{Lo: uint16(n), Hi: uint16(n)}, nil
}

// natAddr parses `<field> <ipv4>;`.
// natCollector parses one `collector <address>` — either a bare statement
// taking every default, or a block overriding some of them.
func (b *binder) natCollector(s *stmt) (NATCollector, error) {
	if len(s.words) != 2 {
		return NATCollector{}, b.errf(s, "collector takes one IPv4 address")
	}
	ip, err := netip.ParseAddr(s.words[1])
	if err != nil || !ip.Is4() {
		return NATCollector{}, b.errf(s, "bad collector address %q", s.words[1])
	}
	col := NATCollector{Address: ip.String()}
	for _, c := range s.children {
		switch c.words[0] {
		case "format":
			v, err := b.leafValue(c)
			if err != nil {
				return col, err
			}
			if v != "ipfix" && v != "syslog" {
				return col, b.errf(c, "format must be ipfix or syslog, got %q", v)
			}
			col.Format = v
		case "port", "template-interval":
			n, err := b.leafInt(c)
			if err != nil {
				return col, err
			}
			if c.words[0] == "port" {
				if n < 1 || n > 65535 {
					return col, b.errf(c, "port %d is out of range", n)
				}
				col.Port = n
			} else {
				if n < 1 {
					return col, b.errf(c, "template-interval must be positive")
				}
				col.TemplateInterval = n
			}
		case "source":
			src, err := b.natAddr(c)
			if err != nil {
				return col, err
			}
			col.Source = src.String()
		case "events":
			// Repeatable and comma- or space-separated, so all of
			// `events port-blocks;`, `events port-blocks, quota;` and two
			// separate `events` lines mean the same thing.
			if c.block || len(c.words) < 2 {
				return col, b.errf(c, "events takes one or more of: %s", strings.Join(LogEventClasses, ", "))
			}
			for _, w := range c.words[1:] {
				for _, e := range strings.Split(w, ",") {
					e = strings.TrimSpace(e)
					if e == "" {
						continue
					}
					if !validLogEvent(e) {
						return col, b.errf(c, "unknown event class %q; valid: %s",
							e, strings.Join(LogEventClasses, ", "))
					}
					if !implementedLogEvent(e) {
						// Accepting it would export nothing and say nothing —
						// the exact "looks like it works" failure this feature
						// is built to avoid.
						return col, b.errf(c, "event class %q is not implemented yet: no "+
							"encoder emits it, so configuring it would produce a silently "+
							"empty stream. Use %s.", e, strings.Join(ImplementedLogEvents, ", "))
					}
					col.Events = append(col.Events, e)
				}
			}
		default:
			return col, b.errf(c, "unknown collector statement %q", c.words[0])
		}
	}
	return col, nil
}

func validLogEvent(s string) bool {
	for _, e := range LogEventClasses {
		if e == s {
			return true
		}
	}
	return false
}

func (b *binder) natAddr(s *stmt) (netip.Addr, error) {
	if s.block || len(s.words) != 2 {
		return netip.Addr{}, b.errf(s, "%q takes one IPv4 address", s.words[0])
	}
	ip, err := netip.ParseAddr(s.words[1])
	if err != nil || !ip.Is4() {
		return netip.Addr{}, b.errf(s, "bad IPv4 address %q", s.words[1])
	}
	return ip, nil
}

// natAddrPort parses `<field> <ipv4> port <n>;`.
func (b *binder) natAddrPort(s *stmt) (netip.Addr, uint16, error) {
	if s.block || len(s.words) != 4 || s.words[2] != "port" {
		return netip.Addr{}, 0, b.errf(s, "expected: %s <ipv4> port <n>", s.words[0])
	}
	ip, err := netip.ParseAddr(s.words[1])
	if err != nil || !ip.Is4() {
		return netip.Addr{}, 0, b.errf(s, "bad IPv4 address %q", s.words[1])
	}
	n, err := strconv.Atoi(s.words[3])
	if err != nil || n < 1 || n > 65535 {
		return netip.Addr{}, 0, b.errf(s, "bad port %q", s.words[3])
	}
	return ip, uint16(n), nil
}

func (b *binder) bridges(cfg *Config, sec *stmt) error {
	for _, s := range sec.children {
		if !s.block || len(s.words) != 1 {
			return b.errf(s, "expected bridge-domain block: <name> { }")
		}
		if _, dup := cfg.Bridges[s.words[0]]; dup {
			return b.errf(s, "duplicate bridge-domain %q", s.words[0])
		}
		bd := &BridgeDomain{}
		for _, c := range s.children {
			if len(c.words) == 0 {
				continue
			}
			switch c.words[0] {
			case "l3-interface": // the domain's BVI gateway: an irb.<n> unit
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				bd.L3Interface = v
			case "mac":
				v, err := b.leafValue(c)
				if err != nil {
					return err
				}
				var m MAC
				if err := m.UnmarshalText([]byte(v)); err != nil {
					return b.errf(c, "bad mac %q", v)
				}
				bd.MAC = &m
			case "vxlan": // VXLAN extension: vni + local VTEP + remote VTEPs
				if !c.block {
					return b.errf(c, "expected: vxlan { vni <n>; local <ip>; remote <ip>; ... }")
				}
				vx := &VXLANConfig{}
				for _, cc := range c.children {
					// `evpn` is a flag: bare, or with on/off. Handled before
					// leafValue, which insists on exactly one value.
					if cc.words[0] == "evpn" && !cc.block {
						switch {
						case len(cc.words) == 1, cc.words[1] == "on", cc.words[1] == "true", cc.words[1] == "yes":
							vx.EVPN = true
						case cc.words[1] == "off", cc.words[1] == "false", cc.words[1] == "no":
							vx.EVPN = false
						default:
							return b.errf(cc, "evpn: expected on|off, got %q", cc.words[1])
						}
						continue
					}
					v, err := b.leafValue(cc)
					if err != nil {
						return err
					}
					switch cc.words[0] {
					case "vni":
						n, err := strconv.ParseUint(v, 10, 32)
						if err != nil {
							return b.errf(cc, "bad vni %q", v)
						}
						vx.VNI = uint32(n)
					case "local":
						ip, err := netip.ParseAddr(v)
						if err != nil {
							return b.errf(cc, "bad local %q", v)
						}
						vx.Local = ip
					case "remote":
						ip, err := netip.ParseAddr(v)
						if err != nil {
							return b.errf(cc, "bad remote %q", v)
						}
						vx.Remotes = append(vx.Remotes, ip) // repeated = one tunnel each
					default:
						return b.errf(cc, "unknown vxlan field %q", cc.words[0])
					}
				}
				bd.VXLAN = vx
			default:
				return b.errf(c, "unknown bridge-domain field %q", c.words[0])
			}
		}
		cfg.Bridges[s.words[0]] = bd
	}
	return nil
}

// firstOr returns hops[0] or the zero Addr (tunnel routes have no next hop).
func firstOr(hops []netip.Addr) netip.Addr {
	if len(hops) > 0 {
		return hops[0]
	}
	return netip.Addr{}
}

// bmp parses the `bmp { ... }` block: an inbound BGP Monitoring Protocol feed.
//
//	bmp {
//	    listen "[::]:11019";
//	    allow 198.51.100.0/24;  # who may feed us; required unless listen is loopback
//	    table main;             # optional
//	    settle 2000;            # optional, milliseconds
//	    expiry 300;             # optional, seconds
//	}
func (b *binder) bmp(s *stmt) (*BMPConfig, error) {
	if !s.block {
		return nil, b.errf(s, "expected: bmp { listen <addr:port>; }")
	}
	bm := &BMPConfig{Comment: s.comment}
	for _, c := range s.children {
		switch c.words[0] {
		case "listen":
			v, err := b.leafValue(c)
			if err != nil {
				return nil, err
			}
			if _, _, err := net.SplitHostPort(v); err != nil {
				return nil, b.errf(c, "listen must be host:port, got %q", v)
			}
			bm.Listen = v
		case "table":
			v, err := b.leafValue(c)
			if err != nil {
				return nil, err
			}
			bm.Table = v
		case "settle":
			n, err := b.leafInt(c)
			if err != nil {
				return nil, err
			}
			if n < 100 || n > 60000 {
				return nil, b.errf(c, "settle is milliseconds, 100-60000, got %d", n)
			}
			bm.SettleMS = n
		case "expiry":
			n, err := b.leafInt(c)
			if err != nil {
				return nil, err
			}
			if n < 1 || n > 86400 {
				return nil, b.errf(c, "expiry is seconds, 1-86400, got %d", n)
			}
			bm.ExpirySeconds = n
		case "allow":
			v, err := b.leafValue(c)
			if err != nil {
				return nil, err
			}
			pfx, err := parseAllowPrefix(v)
			if err != nil {
				return nil, b.errf(c, "allow: %v", err)
			}
			bm.Allow = append(bm.Allow, pfx.String())
		default:
			return nil, b.errf(c, "unknown bmp statement %q (listen | table | settle | expiry | allow)", c.words[0])
		}
	}
	if bm.Listen == "" {
		return nil, b.errf(s, "bmp needs a listen address")
	}
	return bm, nil
}

// flowExport parses `export { ... }` under `system flows`. Two collector
// spellings are accepted: the block form `collector <addr> { port; format;
// source; }` and the original leaf form `collector <addr>;` with an
// export-level `port`, which older configs and the docs use.
func (b *binder) flowExport(s *stmt) (*FlowExportConfig, error) {
	if !s.block {
		return nil, b.errf(s, "expected: export { collector <addr>; }")
	}
	ec := &FlowExportConfig{}
	for _, c := range s.children {
		switch c.words[0] {
		case "collector":
			col, err := b.flowCollector(c)
			if err != nil {
				return nil, err
			}
			ec.Collectors = append(ec.Collectors, col)
		case "interfaces":
			if c.block || len(c.words) < 2 {
				return nil, b.errf(c, "expected: interfaces [ <name> ... ];")
			}
			ec.Interfaces = append(ec.Interfaces, c.words[1:]...)
		case "port", "active-timeout", "observation-domain", "template-interval":
			n, err := b.leafInt(c)
			if err != nil {
				return nil, err
			}
			switch c.words[0] {
			case "port":
				if n < 1 || n > 65535 {
					return nil, b.errf(c, "export port must be 1-65535")
				}
				ec.Port = n
			case "active-timeout":
				if n < MinActiveTimeout || n > MaxActiveTimeout {
					return nil, b.errf(c, "active-timeout is seconds, %d-%d", MinActiveTimeout, MaxActiveTimeout)
				}
				ec.ActiveTimeout = n
			case "observation-domain":
				if n < 0 {
					return nil, b.errf(c, "observation-domain must be >= 0")
				}
				ec.ObservationDomain = n
			case "template-interval":
				if n < 1 {
					return nil, b.errf(c, "template-interval must be positive")
				}
				ec.TemplateInterval = n
			}
		case "queue-depth":
			v, err := b.leafValue(c)
			if err != nil {
				return nil, err
			}
			n, err := parseScaled(v)
			if err != nil {
				return nil, b.errf(c, "queue-depth: %v", err)
			}
			ec.QueueDepth = int(n)
		default:
			return nil, b.errf(c, "unknown export statement %q (collector | active-timeout | "+
				"interfaces | port | queue-depth | observation-domain | template-interval)", c.words[0])
		}
	}
	if len(ec.Collectors) == 0 {
		return nil, b.errf(s, "export needs at least one collector")
	}
	return ec, nil
}

func (b *binder) flowCollector(s *stmt) (FlowCollector, error) {
	if len(s.words) != 2 {
		return FlowCollector{}, b.errf(s, "collector takes one IP address")
	}
	ip, err := netip.ParseAddr(s.words[1])
	if err != nil {
		return FlowCollector{}, b.errf(s, "bad collector address %q", s.words[1])
	}
	col := FlowCollector{Address: ip.String()}
	for _, c := range s.children {
		switch c.words[0] {
		case "format":
			v, err := b.leafValue(c)
			if err != nil {
				return col, err
			}
			if v != FlowFormatIPFIX && v != FlowFormatNetFlow9 {
				return col, b.errf(c, "format must be %s or %s, got %q", FlowFormatIPFIX, FlowFormatNetFlow9, v)
			}
			col.Format = v
		case "port":
			n, err := b.leafInt(c)
			if err != nil {
				return col, err
			}
			if n < 1 || n > 65535 {
				return col, b.errf(c, "port %d is out of range", n)
			}
			col.Port = n
		case "source":
			v, err := b.leafValue(c)
			if err != nil {
				return col, err
			}
			src, err := netip.ParseAddr(v)
			if err != nil {
				return col, b.errf(c, "bad source address %q", v)
			}
			if src.Is4() != ip.Is4() {
				return col, b.errf(c, "source %s is not the collector's address family", src)
			}
			col.Source = src.String()
		default:
			return col, b.errf(c, "unknown collector statement %q (port | format | source)", c.words[0])
		}
	}
	return col, nil
}

// web parses `system { web { listen <addr>; port <n>; allow <prefix> ...; } }`.
// `allow` is repeatable and also takes the `[ a b ]` list form.
func (b *binder) web(s *stmt) (*WebConfig, error) {
	if !s.block {
		return nil, b.errf(s, "expected: web { listen <addr>; port <n>; allow <prefix>; }")
	}
	w := &WebConfig{Comment: s.comment}
	for _, c := range s.children {
		switch c.words[0] {
		case "listen":
			v, err := b.leafValue(c)
			if err != nil {
				return nil, err
			}
			if _, err := netip.ParseAddr(v); err != nil {
				return nil, b.errf(c, "listen takes an IP address, got %q", v)
			}
			w.Listen = v
		case "port":
			n, err := b.leafInt(c)
			if err != nil {
				return nil, err
			}
			if n < 1 || n > 65535 {
				return nil, b.errf(c, "port must be 1-65535")
			}
			w.Port = n
		case "allow":
			if c.block || len(c.words) < 2 {
				return nil, b.errf(c, "expected: allow <prefix>; or allow [ <prefix> ... ];")
			}
			for _, word := range c.words[1:] {
				if _, err := parseAllowPrefix(word); err != nil {
					return nil, b.errf(c, "allow: %v", err)
				}
				w.Allow = append(w.Allow, word)
			}
		default:
			return nil, b.errf(c, "unknown web statement %q (listen | port | allow)", c.words[0])
		}
	}
	return w, nil
}

// parseTCPMSS reads the argument of `tcp-mss`: "mtu", or an MSS in
// 536 (the IPv4 default MSS) to the largest MTU less the IPv4 and TCP headers.
func parseTCPMSS(v string) (int, error) {
	if v == "mtu" {
		return TCPMSSFromMTU, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 536 || n > MaxMTU-40 {
		return 0, fmt.Errorf("bad tcp-mss %q (536-%d, or mtu)", v, MaxMTU-40)
	}
	return n, nil
}
