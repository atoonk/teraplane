package config

// The set-path syntax: the flat, pasteable dual of the braces grammar
// (docs/DESIGN-MGMT.md §3). Because keyed blocks make every object
// path-addressable, `set interfaces eno2 vlan 55 address 10.55.0.1/24`
// is derivable mechanically. Verbs:
//
//	set <path> [value...]        create/overwrite (intermediate containers
//	                             auto-create, Junos-style)
//	delete <path>                remove an object or clear a leaf
//	activate <path>              clear inactive: (interface|vlan|route)
//	deactivate <path>            set inactive:
//
// ApplySet edits the typed model directly; it is used by the server's
// PATCH /v1/config/candidate handler, so CLI one-liners flow through the
// same candidate/commit path as everything else.

import (
	"cmp"
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// ApplySet applies one set/delete/activate/deactivate line to cfg.
func ApplySet(cfg *Config, line string) error {
	f := strings.Fields(strings.TrimSpace(line))
	if len(f) == 0 || strings.HasPrefix(f[0], "#") {
		return nil // blank/comment lines are fine in a pasted batch
	}
	verb, path := f[0], f[1:]
	switch verb {
	case "set":
		// The same rule the lexer applies to the config file (see quotedAfter):
		// a word the printer would write bare must read back as that word.
		list := false
		for i, w := range path {
			list = list || w == quotedList
			if strings.Contains(w, `"`) || (!bareWord(w) && !list && (i == 0 || !quotedAfter[path[i-1]])) {
				return fmt.Errorf("%q: a name or value here cannot contain a quote or any of ; { } [ ] #", w)
			}
		}
		return applyPath(cfg, path, opSet)
	case "delete":
		return applyPath(cfg, path, opDelete)
	case "activate":
		return applyPath(cfg, path, opActivate)
	case "deactivate":
		return applyPath(cfg, path, opDeactivate)
	default:
		return fmt.Errorf("unknown verb %q (set | delete | activate | deactivate)", verb)
	}
}

// ApplySetLines applies a batch, stopping at the first error.
func ApplySetLines(cfg *Config, text string) error {
	for i, line := range strings.Split(text, "\n") {
		if err := ApplySet(cfg, line); err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	return nil
}

type op int

const (
	opSet op = iota
	opDelete
	opActivate
	opDeactivate
)

func applyPath(cfg *Config, p []string, o op) error {
	if len(p) == 0 {
		return fmt.Errorf("empty path")
	}
	switch p[0] {
	case "system":
		if len(p) >= 2 && p[1] == "dpdk" {
			return pathSystemDPDK(cfg, p[2:], o)
		}
		if len(p) >= 2 && p[1] == "web" {
			return pathWeb(cfg, p[2:], o)
		}
		if len(p) >= 3 && p[1] == "flows" && p[2] == "export" {
			return pathFlowExport(cfg, p[3:], o)
		}
		if len(p) >= 2 && p[1] == "session-limits" {
			return pathSessionLimits(cfg, p[2:], o)
		}
		if len(p) >= 2 && p[1] == "worker-idle" {
			switch {
			case o == opDelete && len(p) == 2:
				cfg.System.WorkerIdle = ""
			case o == opSet && len(p) == 3 && validWorkerIdle(p[2]):
				cfg.System.WorkerIdle = p[2]
			default:
				return fmt.Errorf("usage: set system worker-idle <%s> | delete system worker-idle "+
					"(for workers with a dpdk or mlx5 receive queue)", strings.Join(workerIdleValues, "|"))
			}
			return nil
		}
		if len(p) < 2 || p[1] != "hostname" {
			return fmt.Errorf("usage: ... system hostname <name> | system dpdk <hugepages|memory|log-level|eal-args> ... | "+
				"system web <listen|port|allow> ... | system flows export <collector|active-timeout|interfaces> ... | "+
				"system session-limits <lb-dnat|endpoint-policy> <n> | system worker-idle <%s>", strings.Join(workerIdleValues, "|"))
		}
		if o == opDelete {
			cfg.System.Hostname = ""
			return nil
		}
		if o != opSet || len(p) != 3 {
			return fmt.Errorf("usage: set system hostname <name>")
		}
		cfg.System.Hostname = p[2]
		return nil
	case "interfaces":
		return pathInterfaces(cfg, p[1:], o)
	case "routing":
		return pathRouting(cfg, p[1:], o)
	case "bridge-domains":
		return pathBridges(cfg, p[1:], o)
	case "nat":
		return pathNAT(cfg, p[1:], o)
	case "acl":
		return pathACL(cfg, p[1:], o)
	case "loadbalancer":
		return pathLoadBalancer(cfg, p[1:], o)
	case "mpls":
		return pathMPLS(cfg, p[1:], o)
	case "forwarding":
		return pathForwarding(cfg, p[1:], o)
	default:
		return fmt.Errorf("unknown section %q", p[0])
	}
}

// pathSessionLimits handles set/delete of `system session-limits`:
//
//	set system session-limits lb-dnat <n>
//	set system session-limits endpoint-policy <n>
//	delete system session-limits [lb-dnat|endpoint-policy]
//
// A deleted limit is the default again.
func pathSessionLimits(cfg *Config, p []string, o op) error {
	if o != opSet && o != opDelete {
		return fmt.Errorf("system session-limits: activate/deactivate applies to interface, vlan, and route paths")
	}
	sl := &cfg.System.SessionLimits
	var which *int
	if len(p) > 0 {
		switch p[0] {
		case "lb-dnat":
			which = &sl.LBDNAT
		case "endpoint-policy":
			which = &sl.EndpointPolicy
		default:
			return fmt.Errorf("unknown system session-limits statement %q (lb-dnat | endpoint-policy)", p[0])
		}
	}
	if o == opDelete {
		switch {
		case len(p) == 0:
			*sl = SessionLimitsConfig{}
		case len(p) == 1:
			*which = 0
		default:
			return fmt.Errorf("usage: delete system session-limits [lb-dnat|endpoint-policy]")
		}
		return nil
	}
	if len(p) != 2 {
		return fmt.Errorf("usage: set system session-limits <lb-dnat|endpoint-policy> <n>")
	}
	n, err := parseScaled(p[1])
	if err != nil {
		return fmt.Errorf("system session-limits %s: %v", p[0], err)
	}
	if n < 1 || n > SessionLimitMax {
		return fmt.Errorf("system session-limits %s must be 1..%d, got %s", p[0], SessionLimitMax, p[1])
	}
	*which = int(n)
	return nil
}

// pathSystemDPDK handles set/delete of `system dpdk`:
//
//	set system dpdk hugepages <on|off>
//	set system dpdk memory <MB>
//	set system dpdk log-level <spec>
//	set system dpdk eal-args <arg> [<arg> ...]     (replaces the list)
//	delete system dpdk [hugepages|memory|log-level|eal-args]
func pathSystemDPDK(cfg *Config, p []string, o op) error {
	if o != opSet && o != opDelete {
		return fmt.Errorf("system dpdk: activate/deactivate applies to interface, vlan, and route paths")
	}
	if o == opDelete {
		if len(p) == 0 {
			cfg.System.DPDK = nil
			return nil
		}
		if d := cfg.System.DPDK; d != nil {
			switch p[0] {
			case "hugepages":
				d.Hugepages = ""
			case "memory":
				d.MemoryMB = 0
			case "log-level":
				d.LogLevel = ""
			case "eal-args":
				d.EALArgs = nil
			default:
				return fmt.Errorf("unknown system dpdk attr %q", p[0])
			}
		}
		return nil
	}
	if len(p) < 2 {
		return fmt.Errorf("usage: set system dpdk <hugepages on|off | memory <MB> | log-level <spec> | eal-args <arg> ...>")
	}
	if cfg.System.DPDK == nil {
		cfg.System.DPDK = &DPDKSystemConfig{}
	}
	d := cfg.System.DPDK
	switch p[0] {
	case "hugepages":
		if len(p) != 2 || (p[1] != "on" && p[1] != "off") {
			return fmt.Errorf("usage: set system dpdk hugepages <on|off>")
		}
		d.Hugepages = p[1]
	case "memory":
		n, err := strconv.Atoi(p[1])
		if len(p) != 2 || err != nil || n < 1 {
			return fmt.Errorf("usage: set system dpdk memory <MB>")
		}
		d.MemoryMB = n
	case "log-level":
		if len(p) != 2 {
			return fmt.Errorf("usage: set system dpdk log-level <spec>")
		}
		d.LogLevel = p[1]
	case "eal-args":
		d.EALArgs = append([]string(nil), p[1:]...)
	default:
		return fmt.Errorf("unknown system dpdk attr %q", p[0])
	}
	return nil
}

// pathMPLS handles set/delete of the mpls block:
//
//	set mpls interface <name>
//	set mpls label <n> swap <label> [<label> ...]     (3 = PHP)
//	set mpls label <n> pop [table <name>] [ipv6]
//	set mpls label <n> next-hop <ip> [weight <n>]     (appends; ECMP)
//	delete mpls                                        (remove the whole block)
//	delete mpls interface <name> | label <n>
//	activate/deactivate mpls label <n>
func pathMPLS(cfg *Config, p []string, o op) error {
	if len(p) == 0 {
		if o == opDelete {
			cfg.MPLS = nil
			return nil
		}
		return fmt.Errorf("usage: ... mpls interface <name> | label <n> ...")
	}
	if cfg.MPLS == nil {
		if o != opSet {
			return fmt.Errorf("no mpls configuration")
		}
		cfg.MPLS = &MPLSConfig{Labels: map[uint32]*LabelRoute{}}
	}
	m := cfg.MPLS
	switch p[0] {
	case "interface":
		if len(p) != 2 {
			return fmt.Errorf("usage: ... mpls interface <name>")
		}
		name := p[1]
		for i, n := range m.Interfaces {
			if n == name {
				if o == opDelete {
					m.Interfaces = append(m.Interfaces[:i], m.Interfaces[i+1:]...)
				}
				return nil
			}
		}
		if o != opSet {
			return fmt.Errorf("mpls interface %q is not configured", name)
		}
		m.Interfaces = append(m.Interfaces, name)
		sort.Strings(m.Interfaces)
		return nil
	case "label":
		if len(p) < 2 {
			return fmt.Errorf("usage: ... mpls label <n> ...")
		}
		lv, err := strconv.Atoi(p[1])
		if err != nil || lv < 0 || lv > 0xfffff {
			return fmt.Errorf("bad label %q (want 0..1048575)", p[1])
		}
		lr, exists := m.Labels[uint32(lv)]
		rest := p[2:]
		if len(rest) == 0 {
			switch o {
			case opDelete:
				if !exists {
					return fmt.Errorf("no mpls label %d", lv)
				}
				delete(m.Labels, uint32(lv))
				return nil
			case opActivate, opDeactivate:
				if !exists {
					return fmt.Errorf("no mpls label %d", lv)
				}
				lr.Inactive = o == opDeactivate
				return nil
			}
			return fmt.Errorf("usage: set mpls label <n> swap <label>... | pop [table <name>] [ipv6] | next-hop <ip>")
		}
		if o != opSet {
			return fmt.Errorf("only set supports mpls label statements")
		}
		if !exists {
			lr = &LabelRoute{}
			if m.Labels == nil {
				m.Labels = map[uint32]*LabelRoute{}
			}
			m.Labels[uint32(lv)] = lr
		}
		switch rest[0] {
		case "swap":
			if len(rest) < 2 {
				return fmt.Errorf("usage: set mpls label %d swap <label> [<label> ...]", lv)
			}
			var out []uint32
			for _, s := range rest[1:] {
				n, err := strconv.Atoi(s)
				if err != nil || n < 0 || n > 0xfffff {
					return fmt.Errorf("bad out-label %q", s)
				}
				out = append(out, uint32(n))
			}
			lr.Swap, lr.Pop, lr.Table = out, false, ""
			return nil
		case "pop":
			lr.Pop, lr.Swap, lr.NextHops, lr.Weights = true, nil, nil, nil
			for i := 1; i < len(rest); {
				switch rest[i] {
				case "table":
					if i+1 >= len(rest) {
						return fmt.Errorf("usage: set mpls label %d pop table <name>", lv)
					}
					lr.Table = rest[i+1]
					i += 2
				case "ipv4", "ipv6":
					lr.Payload = rest[i]
					i++
				default:
					return fmt.Errorf("unknown pop attribute %q", rest[i])
				}
			}
			return nil
		case "next-hop":
			if len(rest) != 2 && (len(rest) != 4 || rest[2] != "weight") {
				return fmt.Errorf("usage: set mpls label %d next-hop <ip> [weight <n>]", lv)
			}
			nh, err := netip.ParseAddr(rest[1])
			if err != nil {
				return fmt.Errorf("bad next-hop %q", rest[1])
			}
			w := uint16(1)
			if len(rest) == 4 {
				n, err := strconv.Atoi(rest[3])
				if err != nil || n < 1 || n > 65535 {
					return fmt.Errorf("bad weight %q", rest[3])
				}
				w = uint16(n)
			}
			for _, h := range lr.NextHops {
				if h == nh {
					return fmt.Errorf("duplicate next-hop %s", nh)
				}
			}
			lr.NextHops = append(lr.NextHops, nh)
			if w != 1 || len(lr.Weights) != 0 {
				for len(lr.Weights) < len(lr.NextHops)-1 {
					lr.Weights = append(lr.Weights, 1)
				}
				lr.Weights = append(lr.Weights, w)
			}
			return nil
		case "ipv4", "ipv6":
			lr.Payload = rest[0]
			return nil
		default:
			return fmt.Errorf("unknown mpls label statement %q", rest[0])
		}
	}
	return fmt.Errorf("unknown mpls statement %q", p[0])
}

func pathInterfaces(cfg *Config, p []string, o op) error {
	if len(p) == 0 {
		return fmt.Errorf("interfaces: missing device name")
	}
	dev := p[0]
	ifc := cfg.Interfaces[dev]
	if ifc == nil {
		if o != opSet {
			return fmt.Errorf("no interface %q", dev)
		}
		ifc = &Interface{VLANs: map[wire.VLAN]*Subinterface{}}
		cfg.Interfaces[dev] = ifc
	}
	rest := p[1:]
	if len(rest) == 0 { // path names the whole interface
		switch o {
		case opDelete:
			delete(cfg.Interfaces, dev)
		case opActivate:
			ifc.Inactive = false
		case opDeactivate:
			ifc.Inactive = true
		}
		return nil // bare `set interfaces X` just ensures existence
	}
	if rest[0] == "vlan" || rest[0] == "unit" {
		return pathVLAN(ifc, dev, rest[0], rest[1:], o)
	}
	if rest[0] == "service-vlan" {
		return pathServiceVLAN(ifc, dev, rest[1:], o)
	}
	// main-interface leaves (port attrs only exist here)
	switch rest[0] {
	case "driver", "queues", "zerocopy", "generic", "cores", "mac", "memif", "vhost-user", "dpdk", "tunnel", "wireguard":
		if o != opSet && o != opDelete {
			return fmt.Errorf("%s: activate/deactivate applies to interface, vlan, and route paths", rest[0])
		}
		return setPortAttr(ifc, rest, o)
	case "link-follow":
		return setLinkFollow(ifc, rest, o)
	}
	return setLogicalLeaf(logicalLeaf{Addrs: &ifc.Addrs, Table: &ifc.Table, Bridge: &ifc.Bridge,
		NAT: &ifc.NAT, MTU: &ifc.MTU, TCPMSS: &ifc.TCPMSS, IngressACL: &ifc.IngressACL, EgressACL: &ifc.EgressACL,
		FwdPolicy: &ifc.ForwardingPolicy, LinuxCP: &ifc.LinuxCP, VRRP: &ifc.VRRP, DHCP: &ifc.DHCP}, rest, o)
}

// setLinkFollow is `set|delete interfaces <dev> link-follow [disable]`.
// Only the port has it: its VLAN units follow the port's link.
func setLinkFollow(ifc *Interface, rest []string, o op) error {
	switch o {
	case opSet:
		if len(rest) != 2 || rest[1] != "disable" {
			return fmt.Errorf("usage: set interfaces <name> link-follow disable")
		}
		ifc.LinkFollowDisable = true
	case opDelete:
		if len(rest) > 2 || (len(rest) == 2 && rest[1] != "disable") {
			return fmt.Errorf("usage: delete interfaces <name> link-follow")
		}
		ifc.LinkFollowDisable = false
	default:
		return fmt.Errorf("link-follow: activate/deactivate applies to interface, vlan, and route paths")
	}
	return nil
}

func setPortAttr(ifc *Interface, rest []string, o op) error {
	if o == opDelete {
		switch rest[0] {
		case "queues":
			ifc.Queues = 0
		case "zerocopy":
			ifc.ZeroCopy = false
		case "generic":
			ifc.Generic = false
		case "cores":
			ifc.Cores = nil
		case "mac":
			ifc.Mac = ""
		case "memif":
			if len(rest) == 1 {
				ifc.Memif = nil
			} else if ifc.Memif != nil {
				switch rest[1] {
				case "socket":
					ifc.Memif.Socket = ""
				case "id":
					ifc.Memif.ID = 0
				case "role":
					ifc.Memif.Role = ""
				case "mode":
					ifc.Memif.Mode = ""
				case "ring-size":
					ifc.Memif.RingSize = 0
				case "buffer-size":
					ifc.Memif.BufferSize = 0
				case "secret":
					ifc.Memif.Secret = ""
				}
			}
		case "vhost-user":
			if len(rest) == 1 {
				ifc.Vhost = nil
			} else if ifc.Vhost != nil && rest[1] == "socket" {
				ifc.Vhost.Socket = ""
			}
		case "dpdk":
			if len(rest) == 1 {
				ifc.DPDK = nil
			} else if ifc.DPDK != nil {
				switch rest[1] {
				case "device":
					ifc.DPDK.Device = ""
				case "devargs":
					ifc.DPDK.DevArgs = ""
				}
			}
		case "tunnel":
			ifc.Tunnel = nil
		case "wireguard":
			if len(rest) == 1 {
				ifc.Wireguard = nil
			} else if ifc.Wireguard != nil {
				switch rest[1] {
				case "private-key":
					ifc.Wireguard.PrivateKey = ""
				case "private-key-file":
					ifc.Wireguard.PrivateKeyFile = ""
				case "listen-address":
					ifc.Wireguard.ListenAddress = netip.Addr{}
				case "listen-address6":
					ifc.Wireguard.ListenAddress6 = netip.Addr{}
				case "peer":
					if len(rest) < 3 {
						return fmt.Errorf("usage: delete ... wireguard peer <name> [attr]")
					}
					p := ifc.Wireguard.Peers[rest[2]]
					if p == nil {
						return fmt.Errorf("no wireguard peer %q", rest[2])
					}
					if len(rest) == 3 {
						delete(ifc.Wireguard.Peers, rest[2])
						return nil
					}
					switch rest[3] {
					case "endpoint":
						p.Endpoint = netip.AddrPort{}
					case "allowed-ips":
						p.AllowedIPs = nil
					case "persistent-keepalive":
						p.PersistentKeepalive = 0
					case "preshared-key-file":
						p.PresharedKeyFile = ""
					default:
						return fmt.Errorf("unknown wireguard peer attr %q", rest[3])
					}
				default:
					return fmt.Errorf("unknown wireguard attr %q", rest[1])
				}
			}
		case "driver":
			return fmt.Errorf("driver cannot be deleted (set it instead)")
		}
		return nil
	}
	switch rest[0] {
	case "mac":
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... mac <addr>")
		}
		ifc.Mac = rest[1]
	case "memif":
		if len(rest) < 3 {
			return fmt.Errorf("usage: ... memif <socket|id|role|mode|ring-size|buffer-size|secret> <value>")
		}
		if ifc.Memif == nil {
			ifc.Memif = &MemifConfig{}
		}
		m, val := ifc.Memif, rest[2]
		switch rest[1] {
		case "socket":
			m.Socket = val
		case "id":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return fmt.Errorf("bad memif id %q", val)
			}
			m.ID = uint32(n)
		case "role":
			m.Role = val
		case "mode":
			m.Mode = val
		case "ring-size":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 {
				return fmt.Errorf("bad ring-size %q", val)
			}
			m.RingSize = n
		case "buffer-size":
			n, err := strconv.Atoi(val)
			if err != nil || n < 64 {
				return fmt.Errorf("bad buffer-size %q", val)
			}
			m.BufferSize = n
		case "secret":
			m.Secret = val
		default:
			return fmt.Errorf("unknown memif attr %q", rest[1])
		}
	case "vhost-user":
		if len(rest) < 3 || rest[1] != "socket" {
			return fmt.Errorf("usage: ... vhost-user socket <path>")
		}
		if ifc.Vhost == nil {
			ifc.Vhost = &VhostConfig{}
		}
		ifc.Vhost.Socket = rest[2]
	case "dpdk":
		if len(rest) != 3 || (rest[1] != "device" && rest[1] != "devargs") {
			return fmt.Errorf("usage: ... dpdk <device|devargs> <value>")
		}
		if ifc.DPDK == nil {
			ifc.DPDK = &DPDKConfig{}
		}
		if rest[1] == "device" {
			ifc.DPDK.Device = rest[2]
		} else {
			ifc.DPDK.DevArgs = rest[2]
		}
	case "tunnel":
		if len(rest) < 2 {
			return fmt.Errorf("usage: ... tunnel <source|destination|key|sequence> [value]")
		}
		if ifc.Tunnel == nil {
			ifc.Tunnel = &TunnelConfig{}
		}
		switch rest[1] {
		case "source", "destination":
			if len(rest) != 3 {
				return fmt.Errorf("usage: ... tunnel %s <ip>", rest[1])
			}
			ip, err := netip.ParseAddr(rest[2])
			if err != nil {
				return fmt.Errorf("bad tunnel %s %q", rest[1], rest[2])
			}
			if rest[1] == "source" {
				ifc.Tunnel.Source = ip
			} else {
				ifc.Tunnel.Destination = ip
			}
		case "key":
			if len(rest) != 3 {
				return fmt.Errorf("usage: ... tunnel key <n>")
			}
			k, err := strconv.ParseUint(rest[2], 10, 32)
			if err != nil {
				return fmt.Errorf("bad tunnel key %q", rest[2])
			}
			k32 := uint32(k)
			ifc.Tunnel.Key = &k32
		case "sequence":
			ifc.Tunnel.Sequence = true
		default:
			return fmt.Errorf("unknown tunnel attr %q", rest[1])
		}
	case "wireguard":
		if len(rest) < 2 {
			return fmt.Errorf("usage: ... wireguard <private-key|private-key-file|listen-port|listen-address|listen-address6|peer> ...")
		}
		if ifc.Wireguard == nil {
			ifc.Wireguard = &WireguardConfig{Peers: map[string]*WireguardPeer{}}
		}
		wg := ifc.Wireguard
		switch rest[1] {
		case "private-key":
			if len(rest) != 3 {
				return fmt.Errorf("usage: ... wireguard private-key <base64>")
			}
			wg.PrivateKey = rest[2]
		case "private-key-file":
			if len(rest) != 3 {
				return fmt.Errorf("usage: ... wireguard private-key-file <path>")
			}
			wg.PrivateKeyFile = rest[2]
		case "listen-port":
			if len(rest) != 3 {
				return fmt.Errorf("usage: ... wireguard listen-port <port>")
			}
			n, err := strconv.Atoi(rest[2])
			if err != nil || n < 1 || n > 65535 {
				return fmt.Errorf("bad listen-port %q", rest[2])
			}
			wg.ListenPort = uint16(n)
		case "listen-address", "listen-address6":
			if len(rest) != 3 {
				return fmt.Errorf("usage: ... wireguard %s <ip>", rest[1])
			}
			a, err := netip.ParseAddr(rest[2])
			if err != nil {
				return fmt.Errorf("bad %s %q", rest[1], rest[2])
			}
			if rest[1] == "listen-address" {
				if !a.Is4() {
					return fmt.Errorf("listen-address must be IPv4 (use listen-address6)")
				}
				wg.ListenAddress = a
			} else {
				if !a.Is6() || a.Is4In6() {
					return fmt.Errorf("listen-address6 must be IPv6")
				}
				wg.ListenAddress6 = a
			}
		case "peer":
			if len(rest) < 4 {
				return fmt.Errorf("usage: ... wireguard peer <name> <public-key|endpoint|allowed-ips|persistent-keepalive|preshared-key-file> <value...>")
			}
			if wg.Peers == nil {
				wg.Peers = map[string]*WireguardPeer{}
			}
			p := wg.Peers[rest[2]]
			if p == nil {
				p = &WireguardPeer{}
				wg.Peers[rest[2]] = p
			}
			switch rest[3] {
			case "public-key":
				if len(rest) != 5 {
					return fmt.Errorf("usage: ... peer %s public-key <base64>", rest[2])
				}
				p.PublicKey = rest[4]
			case "endpoint":
				if len(rest) != 5 {
					return fmt.Errorf("usage: ... peer %s endpoint <ip:port>", rest[2])
				}
				ap, err := netip.ParseAddrPort(rest[4])
				if err != nil {
					return fmt.Errorf("bad endpoint %q (a literal ip:port or [v6]:port)", rest[4])
				}
				p.Endpoint = ap
			case "allowed-ips":
				if len(rest) < 5 {
					return fmt.Errorf("usage: ... peer %s allowed-ips <prefix> ...", rest[2])
				}
				p.AllowedIPs = nil
				for _, w := range rest[4:] {
					pfx, err := netip.ParsePrefix(w)
					if err != nil {
						return fmt.Errorf("bad allowed-ips prefix %q", w)
					}
					p.AllowedIPs = append(p.AllowedIPs, pfx.Masked())
				}
			case "persistent-keepalive":
				if len(rest) != 5 {
					return fmt.Errorf("usage: ... peer %s persistent-keepalive <seconds>", rest[2])
				}
				n, err := strconv.Atoi(rest[4])
				if err != nil || n < 1 || n > 65535 {
					return fmt.Errorf("bad persistent-keepalive %q", rest[4])
				}
				p.PersistentKeepalive = n
			case "preshared-key-file":
				if len(rest) != 5 {
					return fmt.Errorf("usage: ... peer %s preshared-key-file <path>", rest[2])
				}
				p.PresharedKeyFile = rest[4]
			default:
				return fmt.Errorf("unknown wireguard peer attr %q", rest[3])
			}
		default:
			return fmt.Errorf("unknown wireguard attr %q", rest[1])
		}
	case "driver":
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... driver <afpacket|afxdp|mlx5|dpdk|memif|vhostuser>")
		}
		ifc.Driver = rest[1]
	case "queues":
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... queues <n>")
		}
		n, err := strconv.Atoi(rest[1])
		if err != nil || n < 1 {
			return fmt.Errorf("bad queues %q", rest[1])
		}
		ifc.Queues = n
	case "zerocopy":
		ifc.ZeroCopy = true
	case "generic":
		ifc.Generic = true
	case "cores":
		ifc.Cores = nil
		for _, w := range rest[1:] {
			n, err := strconv.Atoi(w)
			if err != nil || n < 0 {
				return fmt.Errorf("bad core %q", w)
			}
			ifc.Cores = append(ifc.Cores, n)
		}
	}
	return nil
}

func pathVLAN(ifc *Interface, dev, kw string, p []string, o op) error {
	if len(p) == 0 {
		return fmt.Errorf("%s: missing id", kw)
	}
	vid, err := strconv.Atoi(p[0])
	lo, hi := 1, 4094
	if kw == "unit" { // irb interface units
		lo, hi = 0, 0xffff
	}
	if err != nil || vid < lo || vid > hi {
		return fmt.Errorf("bad %s id %q", kw, p[0])
	}
	return pathUnit(ifc, dev, wire.VLAN(vid), p[1:], o)
}

// pathServiceVLAN sets, deletes or (de)activates a service-vlan, its protocol,
// or one of its units: `service-vlan 100 vlan 20 address ...`. Setting anything
// under it creates it. Deleting it deletes its units; deleting the last unit
// leaves it.
func pathServiceVLAN(ifc *Interface, dev string, p []string, o op) (err error) {
	if len(p) == 0 {
		return fmt.Errorf("service-vlan: missing id")
	}
	if dev == IRBDevice {
		return fmt.Errorf("service-vlan is not allowed on irb")
	}
	sid, aerr := strconv.Atoi(p[0])
	if aerr != nil || sid < 1 || sid > 4094 {
		return fmt.Errorf("bad service-vlan id %q", p[0])
	}
	svc, rest := uint16(sid), p[1:]
	var key wire.VLAN // the unit named, when there is one
	if len(rest) > 0 && rest[0] == "vlan" {
		if len(rest) < 2 {
			return fmt.Errorf("vlan: missing id")
		}
		cid, aerr := strconv.Atoi(rest[1])
		if aerr != nil || cid < 1 || cid > 4094 {
			return fmt.Errorf("bad vlan id %q", rest[1])
		}
		key = wire.Stacked(svc, uint16(cid))
	}
	if len(rest) > 0 && rest[0] == "protocol" && o == opSet {
		if len(rest) != 2 || rest[1] != "802.1ad" && rest[1] != ProtocolDot1Q {
			return fmt.Errorf("protocol: expected 802.1ad or 802.1q")
		}
	}
	sv := ifc.ServiceVLANs[svc]
	if sv == nil {
		if o != opSet {
			return fmt.Errorf("no service-vlan %d on %s", svc, dev)
		}
		sv = &ServiceVLAN{}
		if ifc.ServiceVLANs == nil {
			ifc.ServiceVLANs = map[uint16]*ServiceVLAN{}
		}
		ifc.ServiceVLANs[svc] = sv
		defer func() { // a refused statement leaves no empty container behind
			if err != nil {
				delete(ifc.ServiceVLANs, svc)
			}
		}()
	}
	switch {
	case len(rest) == 0:
		switch o {
		case opDelete:
			delete(ifc.ServiceVLANs, svc)
			for k := range ifc.VLANs {
				if k.IsStacked() && k.Outer() == svc {
					delete(ifc.VLANs, k)
				}
			}
		case opActivate:
			sv.Inactive = false
		case opDeactivate:
			sv.Inactive = true
		}
		return nil
	case rest[0] == "vlan":
		had := ifc.VLANs[key] != nil
		err := pathUnit(ifc, dev, key, rest[2:], o)
		if err != nil && !had { // pathVLAN leaves the same orphan on a plain vlan; not touched here
			delete(ifc.VLANs, key)
		}
		return err
	case rest[0] == "protocol":
		switch {
		case o == opDelete && len(rest) == 1:
			sv.Protocol = ""
		case o == opDelete && len(rest) == 2:
			// the value in place, as the other leaves take it: the default is 802.1ad
			if cur := cmp.Or(sv.Protocol, "802.1ad"); rest[1] != cur {
				return fmt.Errorf("protocol is %s, not %s", cur, rest[1])
			}
			sv.Protocol = ""
		case o == opSet && rest[1] == ProtocolDot1Q:
			sv.Protocol = ProtocolDot1Q
		case o == opSet:
			sv.Protocol = ""
		default:
			return fmt.Errorf("protocol: expected set or delete")
		}
		return nil
	}
	return fmt.Errorf("unknown service-vlan statement %q", rest[0])
}

// pathUnit sets, deletes or (de)activates one unit of ifc, or one of its
// leaves.
func pathUnit(ifc *Interface, dev string, key wire.VLAN, rest []string, o op) error {
	sub := ifc.VLANs[key]
	if sub == nil {
		if o != opSet {
			return fmt.Errorf("no vlan %s on %s", key, dev)
		}
		sub = &Subinterface{}
		ifc.VLANs[key] = sub
	}
	if len(rest) == 0 {
		switch o {
		case opDelete:
			delete(ifc.VLANs, key)
		case opActivate:
			sub.Inactive = false
		case opDeactivate:
			sub.Inactive = true
		}
		return nil
	}
	return setLogicalLeaf(logicalLeaf{Addrs: &sub.Addrs, Table: &sub.Table, Bridge: &sub.Bridge,
		NAT: &sub.NAT, MTU: &sub.MTU, TCPMSS: &sub.TCPMSS, IngressACL: &sub.IngressACL, EgressACL: &sub.EgressACL,
		FwdPolicy: &sub.ForwardingPolicy, LinuxCP: &sub.LinuxCP, VRRP: &sub.VRRP, DHCP: &sub.DHCP}, rest, o)
}

// setLogicalLeaf handles address/table/bridge-domain on either logical
// interface shape.
// logicalLeaf is the set of fields a logical interface (a main interface or a
// VLAN/IRB unit) shares, so one leaf setter serves both.
type logicalLeaf struct {
	Addrs                 *[]netip.Prefix
	Table, Bridge, NAT    *string
	FwdPolicy             *string
	MTU, TCPMSS           *int
	IngressACL, EgressACL *[]string
	LinuxCP               **LinuxCPConfig
	VRRP                  *map[uint8]*VRRPGroup
	DHCP                  **DHCPConfig
}

func setLogicalLeaf(l logicalLeaf, rest []string, o op) error {
	addrs, table, bridge, nat := l.Addrs, l.Table, l.Bridge, l.NAT
	mtu, ingressACL, egressACL := l.MTU, l.IngressACL, l.EgressACL
	switch rest[0] {
	case "vrrp":
		return pathVRRP(l.VRRP, rest, o)
	case "dhcp":
		return pathDHCP(l.DHCP, rest, o)
	case "linux-cp":
		// The three spellings of the braces grammar: `linux-cp on`,
		// `linux-cp off` and `linux-cp host-if <name>` (the block form,
		// flattened). A config file took the statement on an interface and on
		// a VLAN; a set line was refused with `unknown statement "linux-cp"`.
		if o == opDelete {
			*l.LinuxCP = nil
			return nil
		}
		switch {
		case len(rest) == 2 && (rest[1] == "on" || rest[1] == "true" || rest[1] == "yes"):
			if *l.LinuxCP == nil { // keep a host-if already set
				*l.LinuxCP = &LinuxCPConfig{}
			}
		case len(rest) == 2 && (rest[1] == "off" || rest[1] == "false" || rest[1] == "no"):
			*l.LinuxCP = nil
		case len(rest) == 3 && rest[1] == "host-if":
			*l.LinuxCP = &LinuxCPConfig{HostIf: rest[2]}
		default:
			return fmt.Errorf("usage: ... linux-cp on|off, or ... linux-cp host-if <name>")
		}
		return nil
	case "forwarding-policy":
		if o == opDelete {
			*l.FwdPolicy = ""
			return nil
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... forwarding-policy <name>")
		}
		*l.FwdPolicy = rest[1]
		return nil
	case "mtu":
		if o == opDelete {
			*mtu = 0
			return nil
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... mtu <n>")
		}
		n, err := strconv.Atoi(rest[1])
		if err != nil || n < 0 {
			return fmt.Errorf("bad mtu %q", rest[1])
		}
		*mtu = n
		return nil
	case "tcp-mss":
		// set with one value, delete with none; nothing else.
		if o == opDelete {
			if len(rest) != 1 {
				return fmt.Errorf("delete ... tcp-mss takes no value")
			}
			*l.TCPMSS = 0
			return nil
		}
		if o != opSet {
			return fmt.Errorf("tcp-mss takes set and delete only")
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... tcp-mss <n>|mtu")
		}
		n, err := parseTCPMSS(rest[1])
		if err != nil {
			return err
		}
		*l.TCPMSS = n
		return nil
	case "nat":
		if o == opDelete {
			*nat = ""
			return nil
		}
		if len(rest) != 2 || (rest[1] != "inside" && rest[1] != "outside") {
			return fmt.Errorf("usage: ... nat inside|outside")
		}
		*nat = rest[1]
		return nil
	case "ingress-acl", "egress-acl":
		list := ingressACL
		if rest[0] == "egress-acl" {
			list = egressACL
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... %s <filter>", rest[0])
		}
		fn := rest[1]
		for i, x := range *list {
			if x == fn {
				if o == opDelete {
					*list = append((*list)[:i], (*list)[i+1:]...)
				}
				return nil // set of an already-attached filter: no-op (order kept)
			}
		}
		if o == opSet {
			*list = append(*list, fn)
			return nil
		}
		return fmt.Errorf("no %s %s attached", rest[0], fn)
	case "address":
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... address <prefix>")
		}
		pfx, err := netip.ParsePrefix(rest[1])
		if err != nil {
			return fmt.Errorf("bad address %q", rest[1])
		}
		for i, a := range *addrs {
			if a == pfx {
				if o == opDelete {
					*addrs = append((*addrs)[:i], (*addrs)[i+1:]...)
				}
				return nil // set of existing address: no-op
			}
		}
		if o == opSet {
			*addrs = append(*addrs, pfx)
			return nil
		}
		return fmt.Errorf("no address %s", pfx)
	case "table":
		if o == opDelete {
			*table = ""
			return nil
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... table <name>")
		}
		*table = rest[1]
	case "bridge-domain":
		if o == opDelete {
			*bridge = ""
			return nil
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... bridge-domain <name>")
		}
		*bridge = rest[1]
	default:
		return fmt.Errorf("unknown statement %q", rest[0])
	}
	return nil
}

func pathRouting(cfg *Config, p []string, o op) error {
	if len(p) == 0 {
		return fmt.Errorf("routing: missing table|neighbor")
	}
	switch p[0] {
	case "table":
		if len(p) < 2 {
			return fmt.Errorf("usage: routing table <name> ...")
		}
		name := p[1]
		t := cfg.Routing.Tables[name]
		if t == nil {
			if o != opSet {
				return fmt.Errorf("no table %q", name)
			}
			t = &RouteTable{Routes: map[netip.Prefix]Route{}}
			cfg.Routing.Tables[name] = t
		}
		rest := p[2:]
		if len(rest) == 0 {
			if o == opDelete {
				if name == "main" {
					return fmt.Errorf("the main table cannot be deleted")
				}
				delete(cfg.Routing.Tables, name)
			}
			return nil
		}
		if rest[0] != "route" || len(rest) < 2 {
			return fmt.Errorf("usage: routing table %s route <prefix> [next-hop <ip>]", name)
		}
		pfx, err := netip.ParsePrefix(rest[1])
		if err != nil {
			return fmt.Errorf("bad prefix %q", rest[1])
		}
		pfx = pfx.Masked()
		rt, exists := t.Routes[pfx]
		if len(rest) >= 3 && rest[2] == "bfd" {
			// bfd is a statement of an existing route (even for delete, which
			// would otherwise remove the route), not one of the four forms.
			if !exists {
				return fmt.Errorf("no route %s in table %s", pfx, name)
			}
			if err := pathBFD(&rt.BFD, rest[2:], o); err != nil {
				return err
			}
			t.Routes[pfx] = rt
			return nil
		}
		switch o {
		case opDelete:
			if !exists {
				return fmt.Errorf("no route %s in table %s", pfx, name)
			}
			delete(t.Routes, pfx)
			return nil
		case opActivate, opDeactivate:
			if !exists {
				return fmt.Errorf("no route %s in table %s", pfx, name)
			}
			rt.Inactive = o == opDeactivate
			t.Routes[pfx] = rt
			return nil
		}
		// The four forms are mutually exclusive (parse.go says so for the
		// braces grammar), so setting one clears the others.
		clear := func() {
			rt.NextHop = netip.Addr{}
			rt.NextHops, rt.Weights, rt.Distances, rt.Labels = nil, nil, nil, nil
			rt.Tunnel, rt.NextTable = "", ""
			rt.Discard = false
		}
		usage := fmt.Errorf("usage: set routing table %s route <prefix> {next-hop <ip> [distance <n>]|tunnel <name>|next-table <table>|discard}", name)
		switch {
		case len(rest) == 4 && rest[2] == "tunnel":
			clear()
			rt.Tunnel = rest[3]
		case len(rest) == 4 && rest[2] == "next-table": // continue the lookup in another table (route leak)
			clear()
			rt.NextTable = rest[3]
		case len(rest) == 3 && rest[2] == "discard": // discard (blackhole) route
			clear()
			rt.Discard = true
		case (len(rest) == 4 || len(rest) == 6 && rest[4] == "distance") && rest[2] == "next-hop":
			nh, err := netip.ParseAddr(rest[3])
			if err != nil {
				return fmt.Errorf("bad next-hop %q", rest[3])
			}
			dist := 1
			if len(rest) == 6 {
				if dist, err = strconv.Atoi(rest[5]); err != nil || dist < 1 || dist > 255 {
					return fmt.Errorf("bad distance %q (want 1..255)", rest[5])
				}
			}
			clear()
			rt.NextHop = nh
			if dist != 1 {
				rt.Distances = []uint16{uint16(dist)}
			}
		default:
			return usage
		}
		t.Routes[pfx] = rt
		return nil
	case "neighbor":
		if len(p) < 2 {
			return fmt.Errorf("usage: routing neighbor <ip> [mac]")
		}
		ip, err := netip.ParseAddr(p[1])
		if err != nil {
			return fmt.Errorf("bad neighbor IP %q", p[1])
		}
		if o == opDelete {
			if _, ok := cfg.Routing.Neighbors[ip]; !ok {
				return fmt.Errorf("no neighbor %s", ip)
			}
			delete(cfg.Routing.Neighbors, ip)
			return nil
		}
		if o != opSet || len(p) != 3 {
			return fmt.Errorf("usage: set routing neighbor <ip> <mac>")
		}
		var mac MAC
		if err := mac.UnmarshalText([]byte(p[2])); err != nil {
			return err
		}
		cfg.Routing.Neighbors[ip] = mac
		return nil
	case "bgp":
		return pathBGP(cfg, p[1:], o)
	case "bmp":
		return pathBMP(cfg, p[1:], o)
	}
	return fmt.Errorf("unknown routing statement %q", p[0])
}

// pathBMP handles set/delete of the routing { bmp { ... } } block:
//
//	set routing bmp listen <host:port> | table <name> | settle <ms> | expiry <s>
//	set routing bmp allow <prefix>     (repeatable; who may feed us)
//	delete routing bmp                 (remove the whole receiver)
//	delete routing bmp table           (back to main)
//	delete routing bmp allow [<prefix>] (one entry, or all of them)
func pathBMP(cfg *Config, p []string, o op) error {
	if len(p) == 0 {
		if o == opDelete {
			cfg.Routing.BMP = nil
			return nil
		}
		return fmt.Errorf("usage: set routing bmp {listen <host:port>|table <name>|settle <ms>|expiry <seconds>}")
	}
	if cfg.Routing.BMP == nil {
		if o == opDelete {
			return fmt.Errorf("no bmp receiver configured")
		}
		cfg.Routing.BMP = &BMPConfig{}
	}
	b := cfg.Routing.BMP
	if o == opDelete {
		switch p[0] {
		case "table":
			b.Table = ""
		case "settle":
			b.SettleMS = 0
		case "expiry":
			b.ExpirySeconds = 0
		case "allow":
			if len(p) == 1 {
				b.Allow = nil
				return nil
			}
			pfx, err := parseAllowPrefix(p[1])
			if err != nil {
				return fmt.Errorf("allow: %v", err)
			}
			out := b.Allow[:0]
			for _, a := range b.Allow {
				if a != pfx.String() {
					out = append(out, a)
				}
			}
			b.Allow = out
		case "listen":
			// The listener is the receiver; there is no receiver without it.
			return fmt.Errorf("delete routing bmp (the whole block) rather than just its listen address")
		default:
			return fmt.Errorf("unknown bmp statement %q", p[0])
		}
		return nil
	}
	if len(p) != 2 {
		return fmt.Errorf("usage: set routing bmp %s <value>", p[0])
	}
	switch p[0] {
	case "listen":
		b.Listen = p[1]
	case "allow":
		pfx, err := parseAllowPrefix(p[1])
		if err != nil {
			return fmt.Errorf("allow: %v", err)
		}
		for _, a := range b.Allow {
			if a == pfx.String() {
				return nil // already there; setting twice is not an error
			}
		}
		b.Allow = append(b.Allow, pfx.String())
	case "table":
		b.Table = p[1]
	case "settle":
		n, err := strconv.Atoi(p[1])
		if err != nil || n < 0 {
			return fmt.Errorf("settle takes milliseconds")
		}
		b.SettleMS = n
	case "expiry":
		n, err := strconv.Atoi(p[1])
		if err != nil || n < 0 {
			return fmt.Errorf("expiry takes seconds")
		}
		b.ExpirySeconds = n
	default:
		return fmt.Errorf("unknown bmp statement %q", p[0])
	}
	return nil
}

// pathBGP handles set/delete of the routing { bgp { ... } } block:
//
//	set routing bgp local-as <n> | router-id <ipv4> | listen <ip>
//	set routing bgp neighbor <ip> peer-as <n> | table <name> | name <name>
//	delete routing bgp                      (remove the whole block)
//	delete routing bgp neighbor <ip>        (remove one neighbor)
//	delete routing bgp neighbor <ip> table  (clear its table -> main)
func pathBGP(cfg *Config, p []string, o op) error {
	ensure := func() *BGPConfig {
		if cfg.Routing.BGP == nil {
			cfg.Routing.BGP = &BGPConfig{Neighbors: map[netip.Addr]*BGPNeighbor{}}
		}
		if cfg.Routing.BGP.Neighbors == nil {
			cfg.Routing.BGP.Neighbors = map[netip.Addr]*BGPNeighbor{}
		}
		return cfg.Routing.BGP
	}
	if len(p) == 0 {
		if o == opDelete {
			cfg.Routing.BGP = nil
			return nil
		}
		return fmt.Errorf("usage: set routing bgp {local-as <n>|router-id <ipv4>|listen <ip>|neighbor <ip> ...}")
	}
	switch p[0] {
	case "local-as":
		if o == opDelete {
			return fmt.Errorf("cannot delete local-as; `delete routing bgp` removes the whole block")
		}
		if len(p) != 2 {
			return fmt.Errorf("usage: set routing bgp local-as <n>")
		}
		n, err := strconv.ParseUint(p[1], 10, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("bad local-as %q", p[1])
		}
		ensure().LocalAS = uint32(n)
		return nil
	case "multipath":
		// Installing every equal-best path rather than one; `delete` turns it
		// back off, which is the default.
		if len(p) != 1 {
			return fmt.Errorf("usage: set routing bgp multipath")
		}
		ensure().Multipath = o == opSet
		return nil
	case "router-id":
		if o == opDelete {
			return fmt.Errorf("cannot delete router-id; `delete routing bgp` removes the whole block")
		}
		if len(p) != 2 {
			return fmt.Errorf("usage: set routing bgp router-id <ipv4>")
		}
		id, err := netip.ParseAddr(p[1])
		if err != nil || !id.Is4() {
			return fmt.Errorf("bad router-id %q (want an IPv4 address)", p[1])
		}
		ensure().RouterID = id
		return nil
	case "neighbor":
		if len(p) < 2 {
			return fmt.Errorf("usage: set routing bgp neighbor <ip> {peer-as <n>|table <name>}")
		}
		ip, err := netip.ParseAddr(p[1])
		if err != nil {
			return fmt.Errorf("bad neighbor IP %q", p[1])
		}
		if o == opDelete && len(p) == 2 { // delete the whole neighbor
			if cfg.Routing.BGP == nil || cfg.Routing.BGP.Neighbors[ip] == nil {
				return fmt.Errorf("no bgp neighbor %s", ip)
			}
			delete(cfg.Routing.BGP.Neighbors, ip)
			return nil
		}
		b := ensure()
		n := b.Neighbors[ip]
		if n == nil {
			if o == opDelete {
				return fmt.Errorf("no bgp neighbor %s", ip)
			}
			n = &BGPNeighbor{}
			b.Neighbors[ip] = n
		}
		if len(p) < 3 { // `set routing bgp neighbor <ip>` with no attribute just creates it
			if o == opSet {
				return nil
			}
			return fmt.Errorf("usage: set routing bgp neighbor %s {peer-as <n>|table <name>}", ip)
		}
		switch p[2] {
		case "name":
			if o == opDelete {
				n.Name = ""
				return nil
			}
			if len(p) != 4 {
				return fmt.Errorf("usage: set routing bgp neighbor %s name <name>", ip)
			}
			if _, err := netip.ParseAddr(p[3]); err == nil {
				return fmt.Errorf("neighbor name %q is an IP address; names must not look "+
					"like addresses", p[3])
			}
			n.Name = p[3]
			return nil
		case "peer-as":
			if o == opDelete {
				return fmt.Errorf("cannot delete peer-as; `delete routing bgp neighbor %s` removes the neighbor", ip)
			}
			if len(p) != 4 {
				return fmt.Errorf("usage: set routing bgp neighbor %s peer-as <n>", ip)
			}
			as, err := strconv.ParseUint(p[3], 10, 32)
			if err != nil || as == 0 {
				return fmt.Errorf("bad peer-as %q", p[3])
			}
			n.PeerAS = uint32(as)
			return nil
		case "table":
			if o == opDelete {
				n.Table = "" // back to main
				return nil
			}
			if len(p) != 4 {
				return fmt.Errorf("usage: set routing bgp neighbor %s table <name>", ip)
			}
			n.Table = p[3]
			return nil
		case "local-address":
			if o == opDelete {
				n.LocalAddress = netip.Addr{} // back to auto-source
				return nil
			}
			if len(p) != 4 {
				return fmt.Errorf("usage: set routing bgp neighbor %s local-address <ip>", ip)
			}
			la, err := netip.ParseAddr(p[3])
			if err != nil {
				return fmt.Errorf("bad local-address %q", p[3])
			}
			n.LocalAddress = la
			return nil
		case "max-prefix":
			// set routing bgp neighbor <ip> max-prefix <count> [threshold <pct>] [warn-only]
			if o == opDelete {
				n.MaxPrefix, n.MaxPrefixThreshold, n.MaxPrefixWarnOnly = 0, 0, false
				return nil
			}
			if len(p) < 4 {
				return fmt.Errorf("usage: set routing bgp neighbor %s max-prefix <count> "+
					"[threshold <pct>] [warn-only]", ip)
			}
			cnt, err := strconv.ParseUint(p[3], 10, 32)
			if err != nil || cnt == 0 {
				return fmt.Errorf("bad max-prefix %q (want a count of 1 or more)", p[3])
			}
			n.MaxPrefix, n.MaxPrefixThreshold, n.MaxPrefixWarnOnly = uint32(cnt), 0, false
			for rest := p[4:]; len(rest) > 0; {
				switch rest[0] {
				case "threshold":
					if len(rest) < 2 {
						return fmt.Errorf("usage: ... max-prefix <count> threshold <pct>")
					}
					pct, err := strconv.ParseUint(rest[1], 10, 8)
					if err != nil {
						return fmt.Errorf("bad threshold %q", rest[1])
					}
					n.MaxPrefixThreshold, rest = uint8(pct), rest[2:]
				case "warn-only":
					n.MaxPrefixWarnOnly, rest = true, rest[1:]
				default:
					return fmt.Errorf("unknown max-prefix option %q (want threshold or warn-only)", rest[0])
				}
			}
			return nil
		case "remove-private-as":
			if o == opDelete {
				n.RemovePrivateAS = ""
				return nil
			}
			mode := "all"
			if len(p) == 4 {
				mode = p[3]
			} else if len(p) != 3 {
				return fmt.Errorf("usage: set routing bgp neighbor %s remove-private-as [all|replace]", ip)
			}
			if mode != "all" && mode != "replace" {
				return fmt.Errorf("remove-private-as: want `all` or `replace`, got %q", mode)
			}
			n.RemovePrivateAS = mode
			return nil
		case "bfd":
			return pathBFD(&n.BFD, p[2:], o)
		case "import", "export":
			if o == opDelete {
				if p[2] == "import" {
					n.Import = nil
				} else {
					n.Export = nil
				}
				return nil
			}
			if len(p) < 4 {
				return fmt.Errorf("usage: set routing bgp neighbor %s %s <filter> [<filter> ...]", ip, p[2])
			}
			names := append([]string(nil), p[3:]...)
			if p[2] == "import" {
				n.Import = names
			} else {
				n.Export = names
			}
			return nil
		default:
			return fmt.Errorf("unknown bgp neighbor statement %q", p[2])
		}
	case "redistribute":
		if len(p) != 2 {
			return fmt.Errorf("usage: set routing bgp redistribute static|connected")
		}
		b := ensure()
		out := b.Redistribute[:0:0]
		for _, k := range b.Redistribute { // drop any existing copy
			if k != p[1] {
				out = append(out, k)
			}
		}
		if o != opDelete {
			out = append(out, p[1])
		}
		sort.Strings(out)
		b.Redistribute = out
		return nil
	case "filter":
		if len(p) < 2 {
			return fmt.Errorf("usage: set routing bgp filter <name> permit|deny <prefix>")
		}
		name := p[1]
		if o == opDelete && len(p) == 2 { // delete the whole filter
			if cfg.Routing.BGP == nil || cfg.Routing.BGP.Filters[name] == nil {
				return fmt.Errorf("no bgp filter %q", name)
			}
			delete(cfg.Routing.BGP.Filters, name)
			return nil
		}
		if o != opSet && o != opDelete {
			return fmt.Errorf("bgp filter %s: activate/deactivate applies to interface, vlan, and route paths", name)
		}
		rule, err := bgpFlatRule(p[2:])
		if err != nil {
			return fmt.Errorf("%s routing bgp filter %s: %w", map[op]string{opSet: "set", opDelete: "delete"}[o], name, err)
		}
		if o == opDelete {
			// Remove the rule. This used to fall through to the append below,
			// so `delete ... filter to-isp permit 45.11.0.0/22` ADDED another
			// permit and reported "candidate updated": an operator closing a
			// leak widened the filter instead, and was told it had worked.
			var f *BGPFilter
			if cfg.Routing.BGP != nil {
				f = cfg.Routing.BGP.Filters[name]
			}
			if f == nil {
				return fmt.Errorf("no bgp filter %q", name)
			}
			// Without set actions the delete names the match, and removes
			// every rule with it whatever it sets; with them, only the exact rule.
			withActions := rule.HasLocalPref || rule.PrependN > 0
			kept := f.Rules[:0:0]
			for _, r := range f.Rules {
				same := r == rule
				if !withActions {
					m := r
					m.LocalPref, m.HasLocalPref, m.PrependAS, m.PrependN = 0, false, 0, 0
					same = m == rule
				}
				if !same {
					kept = append(kept, r)
				}
			}
			if len(kept) == len(f.Rules) {
				return fmt.Errorf("bgp filter %s has no rule %q", name, strings.Join(p[2:], " "))
			}
			f.Rules = kept
			return nil
		}
		b := ensure()
		if b.Filters == nil {
			b.Filters = map[string]*BGPFilter{}
		}
		f := b.Filters[name]
		if f == nil {
			f = &BGPFilter{}
			b.Filters[name] = f
		}
		for _, r := range f.Rules {
			if r == rule {
				return nil // set of a rule already there: no-op (order kept), not a shadowed duplicate
			}
		}
		f.Rules = append(f.Rules, rule) // append (ordered)
		return nil
	default:
		return fmt.Errorf("unknown bgp statement %q", p[0])
	}
}

// bgpFlatRule parses a BGP filter rule from a flat CLI/set-path token list (the
// same rule the braces config expresses, but inline instead of with a `then { }`
// block):
//
//	permit|deny <prefix> [exact|orlonger|upto <N>|length <min>-<max>] [local-pref <N>] [as-prepend <asn> ...]
//	permit|deny as-path <regex>                                       [local-pref <N>] [as-prepend <asn> ...]
func bgpFlatRule(w []string) (BGPFilterRule, error) {
	if len(w) < 2 || (w[0] != "permit" && w[0] != "deny") {
		return BGPFilterRule{}, fmt.Errorf("usage: permit|deny <prefix|as-path <re>> [length] [local-pref <N>] [as-prepend <asn> ...]")
	}
	r := BGPFilterRule{Action: w[0]}
	rest := w[1:]
	if rest[0] == "as-path" {
		if len(rest) < 2 {
			return r, fmt.Errorf(`expected: as-path <regex>`)
		}
		r.AsPath, rest = rest[1], rest[2:]
	} else {
		pfx, err := netip.ParsePrefix(rest[0])
		if err != nil {
			return r, fmt.Errorf("bad prefix %q", rest[0])
		}
		r.Prefix, rest = pfx.Masked(), rest[1:]
		if len(rest) > 0 { // optional length keyword
			switch rest[0] {
			case "exact":
				rest = rest[1:]
			case "orlonger":
				r.Match, rest = "orlonger", rest[1:]
			case "upto":
				if len(rest) < 2 {
					return r, fmt.Errorf("expected: upto <length>")
				}
				n, err := strconv.ParseUint(rest[1], 10, 8)
				if err != nil {
					return r, fmt.Errorf("bad upto length %q", rest[1])
				}
				r.Match, r.UpTo, rest = "upto", uint8(n), rest[2:]
			case "length":
				if len(rest) < 2 {
					return r, fmt.Errorf("expected: length <min>-<max>")
				}
				lo, hi, ok := strings.Cut(rest[1], "-")
				mn, e1 := strconv.ParseUint(lo, 10, 8)
				mx, e2 := strconv.ParseUint(hi, 10, 8)
				if !ok || e1 != nil || e2 != nil {
					return r, fmt.Errorf("expected: length <min>-<max>")
				}
				r.Match, r.Min, r.Max, rest = "range", uint8(mn), uint8(mx), rest[2:]
			}
		}
	}
	for len(rest) > 0 { // optional set actions
		switch rest[0] {
		case "local-pref":
			if len(rest) < 2 {
				return r, fmt.Errorf("expected: local-pref <value>")
			}
			n, err := strconv.ParseUint(rest[1], 10, 32)
			if err != nil {
				return r, fmt.Errorf("bad local-pref %q", rest[1])
			}
			r.LocalPref, r.HasLocalPref, rest = uint32(n), true, rest[2:]
		case "as-prepend":
			rest = rest[1:]
			var asn uint64
			count := 0
			for len(rest) > 0 {
				n, err := strconv.ParseUint(rest[0], 10, 32)
				if err != nil {
					break // stop at the first non-ASN token
				}
				if count == 0 {
					asn = n
				} else if n != asn {
					return r, fmt.Errorf("as-prepend: all ASNs must be the same (prepend one AS N times)")
				}
				count, rest = count+1, rest[1:]
			}
			if count == 0 {
				return r, fmt.Errorf("expected: as-prepend <asn> [<asn> ...]")
			}
			if count > 255 {
				// PrependN is a uint8; see the braces parser for why wrapping
				// silently is unacceptable.
				return r, fmt.Errorf("as-prepend: at most 255 prepends (got %d)", count)
			}
			r.PrependAS, r.PrependN = uint32(asn), uint8(count)
		default:
			return r, fmt.Errorf("unexpected token %q (want a length keyword, local-pref, or as-prepend)", rest[0])
		}
	}
	if (r.HasLocalPref || r.PrependN > 0) && r.Action != "permit" {
		return r, fmt.Errorf("set actions (local-pref / as-prepend) are only valid on permit rules")
	}
	return r, nil
}

// pathNAT handles set/delete of nat static-nat / port-forward / masquerade rules.
//
//	set nat static-nat <name> internal <ip> | external <ip>
//	set nat port-forward <name> protocol tcp|udp | external <ip> port <n> | internal <ip> port <n>
//	set nat masquerade <name> from <prefix> (adds one) | to <ip> | in-table <name>
//	delete nat static-nat <name> | port-forward <name> | masquerade <name> [from <prefix>]
//
// pathNATTimeouts handles `set nat timeouts <name> <seconds>` and
// `delete nat timeouts [<name>]`. Deleting a name restores its default rather
// than pinning it to zero — a zero timeout would reap every session.
func pathNATTimeouts(cfg *Config, p []string, o op) error {
	if o == opDelete && len(p) == 0 {
		cfg.NAT.Timeouts = nil
		return nil
	}
	if len(p) == 0 {
		return fmt.Errorf("usage: set nat timeouts tcp-established|tcp-transitory|tcp-closed|udp|icmp <seconds>")
	}
	if cfg.NAT.Timeouts == nil {
		cfg.NAT.Timeouts = &NATTimeouts{}
	}
	t := cfg.NAT.Timeouts
	field := map[string]*int{
		"tcp-established": &t.TCPEstablished,
		"tcp-transitory":  &t.TCPTransitory,
		"tcp-closed":      &t.TCPClosed,
		"udp":             &t.UDP,
		"icmp":            &t.ICMP,
	}[p[0]]
	if field == nil {
		return fmt.Errorf("nat timeouts: unknown field %q "+
			"(tcp-established | tcp-transitory | tcp-closed | udp | icmp)", p[0])
	}
	if o == opDelete {
		*field = 0
		if *t == (NATTimeouts{}) {
			cfg.NAT.Timeouts = nil
		}
		return nil
	}
	if len(p) != 2 {
		return fmt.Errorf("usage: set nat timeouts %s <seconds>", p[0])
	}
	n, err := strconv.Atoi(p[1])
	if err != nil || n <= 0 {
		return fmt.Errorf("nat timeouts %s: %q is not a positive number of seconds", p[0], p[1])
	}
	*field = n
	return nil
}

func pathNAT(cfg *Config, p []string, o op) error {
	// NAT has no inactive: form (checkInactive refuses it in the text), and
	// the code below knows set and delete only: an activate or deactivate
	// used to fall through to the set and change the rule (deactivating a
	// masquerade's from ADDED the prefix).
	if o != opSet && o != opDelete {
		return fmt.Errorf("nat: activate/deactivate applies to interface, vlan, and route paths")
	}
	if len(p) < 2 {
		return fmt.Errorf("usage: ... nat static-nat|port-forward|masquerade <name> ... | nat timeouts <name> <sec>")
	}
	if p[0] == "timeouts" {
		return pathNATTimeouts(cfg, p[1:], o)
	}
	kind, name, rest := p[0], p[1], p[2:]
	switch kind {
	case "static-nat":
		if cfg.NAT.Static == nil {
			cfg.NAT.Static = map[string]*StaticNAT{}
		}
		if o == opDelete && len(rest) == 0 {
			delete(cfg.NAT.Static, name)
			return nil
		}
		if o == opDelete {
			// internal and external make the rule; neither goes on its own
			// (this used to fall through and SET the value).
			return fmt.Errorf("a static-nat rule is deleted whole: delete nat static-nat %s", name)
		}
		r := cfg.NAT.Static[name]
		if r == nil {
			if o != opSet {
				return fmt.Errorf("no static-nat %q", name)
			}
			r = &StaticNAT{}
			cfg.NAT.Static[name] = r
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: set nat static-nat %s internal|external <ip>", name)
		}
		ip, err := netip.ParseAddr(rest[1])
		if err != nil || !ip.Is4() {
			return fmt.Errorf("bad IPv4 address %q", rest[1])
		}
		switch rest[0] {
		case "internal":
			r.Internal = ip
		case "external":
			r.External = ip
		default:
			return fmt.Errorf("static-nat: unknown field %q", rest[0])
		}
	case "port-forward":
		if cfg.NAT.PortForward == nil {
			cfg.NAT.PortForward = map[string]*PortForward{}
		}
		if o == opDelete && len(rest) == 0 {
			delete(cfg.NAT.PortForward, name)
			return nil
		}
		if o == opDelete {
			return fmt.Errorf("a port-forward rule is deleted whole: delete nat port-forward %s", name)
		}
		r := cfg.NAT.PortForward[name]
		if r == nil {
			if o != opSet {
				return fmt.Errorf("no port-forward %q", name)
			}
			r = &PortForward{}
			cfg.NAT.PortForward[name] = r
		}
		switch {
		case len(rest) == 2 && rest[0] == "protocol":
			if rest[1] != "tcp" && rest[1] != "udp" {
				return fmt.Errorf("protocol must be tcp or udp")
			}
			r.Protocol = rest[1]
		case len(rest) == 4 && (rest[0] == "external" || rest[0] == "internal") && rest[2] == "port":
			ip, err := netip.ParseAddr(rest[1])
			if err != nil || !ip.Is4() {
				return fmt.Errorf("bad IPv4 address %q", rest[1])
			}
			n, err := strconv.Atoi(rest[3])
			if err != nil || n < 1 || n > 65535 {
				return fmt.Errorf("bad port %q", rest[3])
			}
			if rest[0] == "external" {
				r.External, r.ExtPort = ip, uint16(n)
			} else {
				r.Internal, r.IntPort = ip, uint16(n)
			}
		default:
			return fmt.Errorf("usage: set nat port-forward %s protocol tcp|udp | external <ip> port <n> | internal <ip> port <n>", name)
		}
	case "masquerade":
		if cfg.NAT.Masquerade == nil {
			cfg.NAT.Masquerade = map[string]*Masquerade{}
		}
		if o == opDelete && len(rest) == 0 {
			delete(cfg.NAT.Masquerade, name)
			return nil
		}
		r := cfg.NAT.Masquerade[name]
		if o == opDelete && !(len(rest) == 2 && rest[0] == "from") {
			// to and in-table are not taken away on their own: the rule
			// needs a to, and a rule's in-table goes with the rule.
			return fmt.Errorf("delete nat masquerade %s takes nothing, or from <prefix>", name)
		}
		if o == opDelete && r != nil {
			pfx, err := netip.ParsePrefix(rest[1])
			if err != nil || !pfx.Addr().Is4() {
				return fmt.Errorf("bad IPv4 prefix %q", rest[1])
			}
			pfx = pfx.Masked()
			i := slices.Index(r.From, pfx)
			if i < 0 {
				return fmt.Errorf("no from %s in masquerade %s", pfx, name)
			}
			r.From = slices.Delete(r.From, i, i+1)
			return nil
		}
		if r == nil {
			if o != opSet {
				return fmt.Errorf("no masquerade %q", name)
			}
			r = &Masquerade{}
			cfg.NAT.Masquerade[name] = r
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: set nat masquerade %s from <prefix> | to <ip> | in-table <name> (delete ... from <prefix> removes one)", name)
		}
		switch rest[0] {
		case "from":
			pfx, err := netip.ParsePrefix(rest[1])
			if err != nil || !pfx.Addr().Is4() {
				return fmt.Errorf("bad IPv4 prefix %q", rest[1])
			}
			if pfx = pfx.Masked(); !slices.Contains(r.From, pfx) {
				r.From = append(r.From, pfx)
			}
		case "to":
			ip, err := netip.ParseAddr(rest[1])
			if err != nil || !ip.Is4() {
				return fmt.Errorf("bad IPv4 address %q", rest[1])
			}
			r.To = ip
		case "in-table":
			r.InTable = rest[1]
		default:
			return fmt.Errorf("masquerade: unknown field %q (from | to | in-table)", rest[0])
		}
	default:
		return fmt.Errorf("nat: unknown rule kind %q (static-nat | port-forward | masquerade)", kind)
	}
	return nil
}

// pathLoadBalancer handles set/delete of load-balancer VIPs and their static
// backend seeds. Backends set here are committed config (bootstrap or static-
// only); the health-agent API overlays additional live backends on top.
//
//	set loadbalancer vip <name> address <ip>
//	set loadbalancer vip <name> protocol tcp|udp
//	set loadbalancer vip <name> port <n>
//	set loadbalancer vip <name> mode dsr-l2|dsr-encap|dnat
//	set loadbalancer vip <name> encap source <ip>
//	set loadbalancer vip <name> backend <ip> [weight <n>]     (upsert by address)
//	delete loadbalancer vip <name> [backend <ip> | encap source]
func pathLoadBalancer(cfg *Config, p []string, o op) error {
	if len(p) < 2 || p[0] != "vip" {
		return fmt.Errorf("usage: ... loadbalancer vip <name> ...")
	}
	name, rest := p[1], p[2:]
	if cfg.LoadBalancer.VIPs == nil {
		cfg.LoadBalancer.VIPs = map[string]*VIP{}
	}
	if o == opDelete && len(rest) == 0 {
		delete(cfg.LoadBalancer.VIPs, name)
		return nil
	}
	v := cfg.LoadBalancer.VIPs[name]
	if v == nil {
		if o != opSet {
			return fmt.Errorf("no vip %q", name)
		}
		v = &VIP{}
		cfg.LoadBalancer.VIPs[name] = v
	}
	if len(rest) == 0 {
		return fmt.Errorf("usage: set loadbalancer vip %s address|protocol|port|mode|encap|backend ...", name)
	}
	switch rest[0] {
	case "address":
		if len(rest) != 2 {
			return fmt.Errorf("usage: set loadbalancer vip %s address <ip>", name)
		}
		ip, err := netip.ParseAddr(rest[1])
		if err != nil || !(ip.Is4() || ip.Is6()) {
			return fmt.Errorf("bad IP address %q", rest[1])
		}
		v.Address = ip
	case "protocol":
		if len(rest) != 2 || (rest[1] != "tcp" && rest[1] != "udp") {
			return fmt.Errorf("usage: set loadbalancer vip %s protocol tcp|udp", name)
		}
		v.Protocol = rest[1]
	case "port":
		if len(rest) != 2 {
			return fmt.Errorf("usage: set loadbalancer vip %s port <n>", name)
		}
		n, err := strconv.Atoi(rest[1])
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("bad port %q", rest[1])
		}
		v.Port = uint16(n)
	case "mode":
		if len(rest) != 2 {
			return fmt.Errorf("usage: set loadbalancer vip %s mode dsr-l2|dsr-encap|dnat", name)
		}
		v.Mode = rest[1] // validate.go checks the value + mode/family constraints
	case "encap":
		if len(rest) < 2 || rest[1] != "source" {
			return fmt.Errorf("usage: set loadbalancer vip %s encap source <ip>", name)
		}
		if o == opDelete {
			v.EncapSource = netip.Addr{}
			return nil
		}
		if len(rest) != 3 {
			return fmt.Errorf("usage: set loadbalancer vip %s encap source <ip>", name)
		}
		ip, err := netip.ParseAddr(rest[2])
		if err != nil || !ip.Is4() {
			return fmt.Errorf("bad IPv4 address %q", rest[2])
		}
		v.EncapSource = ip
	case "backend":
		if len(rest) < 2 {
			return fmt.Errorf("usage: set loadbalancer vip %s backend <ip> [weight <n>]", name)
		}
		ip, err := netip.ParseAddr(rest[1])
		if err != nil || !(ip.Is4() || ip.Is6()) {
			return fmt.Errorf("bad backend address %q", rest[1])
		}
		if o == opDelete {
			out := make([]LBBackend, 0, len(v.Backends))
			for _, b := range v.Backends {
				if b.Address != ip {
					out = append(out, b)
				}
			}
			v.Backends = out
			return nil
		}
		weight := uint16(1)
		switch {
		case len(rest) == 2:
		case len(rest) == 4 && rest[2] == "weight":
			n, err := strconv.Atoi(rest[3])
			if err != nil || n < 0 || n > 65535 {
				return fmt.Errorf("bad weight %q", rest[3])
			}
			weight = uint16(n)
		default:
			return fmt.Errorf("usage: set loadbalancer vip %s backend <ip> [weight <n>]", name)
		}
		for i := range v.Backends { // upsert by address (idempotent overwrite)
			if v.Backends[i].Address == ip {
				v.Backends[i].Weight = weight
				return nil
			}
		}
		v.Backends = append(v.Backends, LBBackend{Address: ip, Weight: weight})
	default:
		return fmt.Errorf("loadbalancer vip %s: unknown field %q (address|protocol|port|mode|encap|backend)", name, rest[0])
	}
	return nil
}

// pathACL handles set/delete of acl filters and their terms.
//
//	set acl filter <f> default-action permit|deny
//	set acl filter <f> term <t> source|destination <prefix>
//	set acl filter <f> term <t> protocol tcp|udp|icmp|<n>
//	set acl filter <f> term <t> source-port|destination-port <n>|<n-m>
//	set acl filter <f> term <t> action permit|deny
//	delete acl filter <f> [term <t> [<field>]]
func pathACL(cfg *Config, p []string, o op) error {
	if len(p) < 2 || p[0] != "filter" {
		return fmt.Errorf("usage: ... acl filter <name> [default-action X | term <t> <field> <value>]")
	}
	name := p[1]
	if cfg.ACL == nil {
		cfg.ACL = map[string]*ACLFilter{}
	}
	rest := p[2:]
	if o == opDelete && len(rest) == 0 {
		delete(cfg.ACL, name)
		return nil
	}
	f := cfg.ACL[name]
	if f == nil {
		if o != opSet {
			return fmt.Errorf("no acl filter %q", name)
		}
		f = &ACLFilter{}
		cfg.ACL[name] = f
	}
	if len(rest) == 0 {
		return nil // bare `set acl filter X` ensures existence
	}
	switch rest[0] {
	case "family":
		if o == opDelete {
			f.Family = ""
			return nil
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: set acl filter %s family inet|inet6|bridge|any", name)
		}
		fam, ok := NormalizeACLFamily(rest[1])
		if !ok {
			return fmt.Errorf("family must be inet, inet6, bridge, or any")
		}
		f.Family = fam
		return nil
	case "default-action":
		if o == opDelete {
			f.DefaultAction = ""
			return nil
		}
		if len(rest) != 2 || (rest[1] != "permit" && rest[1] != "deny") {
			return fmt.Errorf("usage: set acl filter %s default-action permit|deny", name)
		}
		f.DefaultAction = rest[1]
		return nil
	case "term":
		if len(rest) < 2 {
			return fmt.Errorf("usage: ... acl filter %s term <name> <field> <value>", name)
		}
		tn := rest[1]
		var t *ACLTerm
		idx := -1
		for i, x := range f.Terms {
			if x.Name == tn {
				t, idx = x, i
				break
			}
		}
		if o == opDelete && len(rest) == 2 {
			if idx >= 0 {
				f.Terms = append(f.Terms[:idx], f.Terms[idx+1:]...)
			}
			return nil
		}
		if t == nil {
			if o != opSet {
				return fmt.Errorf("no term %q in filter %s", tn, name)
			}
			t = &ACLTerm{Name: tn}
			f.Terms = append(f.Terms, t)
		}
		if len(rest) == 2 {
			return nil // ensure term exists
		}
		return setACLTermLeaf(t, rest[2:], o)
	}
	return fmt.Errorf("acl filter %s: unknown field %q (family | default-action | term)", name, rest[0])
}

// setMatchLeaf applies one `set ... <field> <value>` (or delete) to the match
// half of a rule. ACL terms and forwarding-policy terms share it, so the two
// accept exactly the same fields with the same spellings and semantics
// (repeat-to-grow-a-list, idempotent). It reports whether the field was a match
// field; the caller handles its own action vocabulary.
func setMatchLeaf(m *ACLMatch, rest []string, o op) (bool, error) {
	field := rest[0]
	if o == opDelete {
		switch field {
		case "source":
			m.Source = nil
		case "destination":
			m.Destination = nil
		case "protocol":
			m.Protocol = ""
		case "source-port":
			m.SrcPort, m.SrcPorts = nil, nil
		case "destination-port":
			m.DstPort, m.DstPorts = nil, nil
		case "state":
			m.State = nil
		case "application":
			m.Application = nil
		case "source-country":
			m.SrcCountry = nil
		case "destination-country":
			m.DstCountry = nil
		case "source-asn":
			m.SrcASN = nil
		case "destination-asn":
			m.DstASN = nil
		case "tcp-flags":
			m.TCPFlags = ""
		case "packet-length":
			m.PacketLength = nil
		case "fragment":
			m.Fragment = ""
		case "icmp-type":
			m.ICMPType = nil
		case "icmp-code":
			m.ICMPCode = nil
		case "family":
			m.Family = ""
		default:
			return false, nil
		}
		return true, nil
	}
	if len(rest) != 2 {
		return true, fmt.Errorf("usage: ... %s <value>", field)
	}
	v := rest[1]
	switch field {
	case "family":
		fam, ok := NormalizeACLFamily(v)
		if !ok {
			return true, fmt.Errorf("family must be inet, inet6, bridge, or any")
		}
		m.Family = fam
	case "state":
		switch v {
		case "new", "established", "invalid":
		default:
			return true, fmt.Errorf("state must be new, established, or invalid")
		}
		for _, have := range m.State {
			if have == v {
				return true, nil // idempotent, like an ACL attachment
			}
		}
		m.State = append(m.State, v)
	case "application":
		// Name resolution happens when the config is programmed (the running
		// classifier's catalog); the set-path only shapes the model, exactly
		// like an interface name that may not exist yet.
		for _, have := range m.Application {
			if have == v {
				return true, nil
			}
		}
		m.Application = append(m.Application, v)
	case "source-country", "destination-country":
		if len(v) != 2 {
			return true, fmt.Errorf("%s: %q is not a two-letter ISO 3166-1 country code", field, v)
		}
		list := &m.SrcCountry
		if field == "destination-country" {
			list = &m.DstCountry
		}
		for _, have := range *list {
			if have == v {
				return true, nil
			}
		}
		*list = append(*list, v)
	case "source-asn", "destination-asn":
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(v, "AS"), "as"), 10, 32)
		if err != nil || n == 0 {
			return true, fmt.Errorf("%s: %q is not an AS number", field, v)
		}
		list := &m.SrcASN
		if field == "destination-asn" {
			list = &m.DstASN
		}
		for _, have := range *list {
			if have == uint32(n) {
				return true, nil
			}
		}
		*list = append(*list, uint32(n))
	case "source", "destination":
		pfx, err := netip.ParsePrefix(v)
		if err != nil {
			return true, fmt.Errorf("bad IP prefix %q", v)
		}
		pm := pfx.Masked()
		if field == "source" {
			m.Source = &pm
		} else {
			m.Destination = &pm
		}
	case "protocol":
		m.Protocol = v
	case "tcp-flags":
		if _, _, err := ParseTCPFlags(v); err != nil {
			return true, err
		}
		m.TCPFlags = v
	case "packet-length":
		pr, err := parsePortRange(v)
		if err != nil {
			return true, err
		}
		m.PacketLength = pr
	case "fragment":
		if v != "yes" && v != "no" {
			return true, fmt.Errorf("fragment must be yes or no")
		}
		m.Fragment = v
	case "icmp-type", "icmp-code":
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 255 {
			return true, fmt.Errorf("%s must be 0-255", field)
		}
		if field == "icmp-type" {
			m.ICMPType = &n
		} else {
			m.ICMPCode = &n
		}
	case "source-port", "destination-port":
		pr, err := parsePortRange(v)
		if err != nil {
			return true, err
		}
		// Repeating the set-path grows a port LIST (the state/application
		// convention): the first value binds the singular field, the second
		// migrates it into the list form and appends. Idempotent on repeats.
		appendPort := func(single **PortRange, list *[]PortRange) {
			if *single == nil && *list == nil {
				*single = pr
				return
			}
			if *single != nil {
				*list = append(*list, **single)
				*single = nil
			}
			for _, have := range *list {
				if have == *pr {
					return
				}
			}
			*list = append(*list, *pr)
		}
		if field == "source-port" {
			appendPort(&m.SrcPort, &m.SrcPorts)
		} else {
			appendPort(&m.DstPort, &m.DstPorts)
		}
	default:
		return false, nil
	}
	return true, nil
}

func setACLTermLeaf(t *ACLTerm, rest []string, o op) error {
	ok, err := setMatchLeaf(&t.ACLMatch, rest, o)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	field := rest[0]
	if o == opDelete {
		if field == "count" {
			t.Count = nil
			return nil
		}
		return fmt.Errorf("cannot delete term field %q", field)
	}
	if len(rest) != 2 {
		return fmt.Errorf("usage: ... term ... %s <value>", field)
	}
	switch field {
	case "count":
		t.Count = append(t.Count, rest[1])
	case "action":
		if rest[1] != "permit" && rest[1] != "deny" && rest[1] != "reject" {
			return fmt.Errorf("action must be permit, deny, or reject")
		}
		t.Action = rest[1]
	default:
		return fmt.Errorf("unknown term field %q", field)
	}
	return nil
}

// pathForwarding handles set/delete of the forwarding block (docs/DESIGN-IBF.md):
//
//	set forwarding group <g> table <name> | degraded-weight <n> | fallback fib|drop | bgp-eligibility
//	set forwarding group <g> member <m> next-hop <addr> | interface <if> | weight <n> | drain | bgp-neighbor <addr>
//	set forwarding policy <p> term <t> <match-field> <value>
//	set forwarding policy <p> term <t> forward <group>|fib
//	delete forwarding group <g> [member <m> [field]]
//	delete forwarding policy <p> [term <t> [field]]
//	activate/deactivate forwarding group <g> member <m>
func pathForwarding(cfg *Config, p []string, o op) error {
	if len(p) < 2 {
		return fmt.Errorf("usage: ... forwarding group <name> ... | forwarding policy <name> ...")
	}
	switch p[0] {
	case "group":
		return pathForwardingGroup(cfg, p[1], p[2:], o)
	case "policy":
		return pathForwardingPolicy(cfg, p[1], p[2:], o)
	}
	return fmt.Errorf("unknown forwarding section %q (group | policy)", p[0])
}

func pathForwardingGroup(cfg *Config, name string, rest []string, o op) error {
	if o == opDelete && len(rest) == 0 {
		delete(cfg.Forwarding.Groups, name)
		return nil
	}
	g := cfg.Forwarding.Groups[name]
	if g == nil {
		if o != opSet {
			return fmt.Errorf("no forwarding group %q", name)
		}
		if cfg.Forwarding.Groups == nil {
			cfg.Forwarding.Groups = map[string]*ForwardingGroup{}
		}
		g = &ForwardingGroup{}
		cfg.Forwarding.Groups[name] = g
	}
	if len(rest) == 0 {
		return nil // bare `set forwarding group X` ensures existence
	}
	switch rest[0] {
	case "table":
		if o == opDelete {
			g.Table = ""
			return nil
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: set forwarding group %s table <name>", name)
		}
		g.Table = rest[1]
		return nil
	case "degraded-weight":
		if o == opDelete {
			g.DegradedWeight = 0
			return nil
		}
		if len(rest) != 2 {
			return fmt.Errorf("usage: set forwarding group %s degraded-weight <1-100>", name)
		}
		n, err := strconv.Atoi(rest[1])
		if err != nil || n < 1 || n > 100 {
			return fmt.Errorf("degraded-weight is a percentage 1-100")
		}
		g.DegradedWeight = n
		return nil
	case "fallback":
		if o == opDelete {
			g.Fallback = ""
			return nil
		}
		if len(rest) != 2 || (rest[1] != "fib" && rest[1] != "drop") {
			return fmt.Errorf("usage: set forwarding group %s fallback fib|drop", name)
		}
		g.Fallback = rest[1]
		return nil
	case "bgp-eligibility":
		if o == opDelete {
			g.BGPEligibility = false
			return nil
		}
		if len(rest) != 1 {
			return fmt.Errorf("usage: set forwarding group %s bgp-eligibility", name)
		}
		g.BGPEligibility = true
		return nil
	case "member":
		if len(rest) < 2 {
			return fmt.Errorf("usage: ... forwarding group %s member <name> <field> <value>", name)
		}
		mn := rest[1]
		m := g.Members[mn]
		if o == opDelete && len(rest) == 2 {
			delete(g.Members, mn)
			return nil
		}
		if m == nil {
			if o != opSet && o != opActivate && o != opDeactivate {
				return fmt.Errorf("no member %q in forwarding group %s", mn, name)
			}
			if o != opSet {
				return fmt.Errorf("no member %q in forwarding group %s", mn, name)
			}
			if g.Members == nil {
				g.Members = map[string]*ForwardingMember{}
			}
			m = &ForwardingMember{}
			g.Members[mn] = m
		}
		if len(rest) == 2 {
			switch o {
			case opActivate:
				m.Inactive = false
			case opDeactivate:
				m.Inactive = true
			}
			return nil
		}
		return setForwardingMemberLeaf(m, rest[2:], o)
	}
	return fmt.Errorf("forwarding group %s: unknown field %q (table | degraded-weight | fallback | "+
		"bgp-eligibility | member)", name, rest[0])
}

func setForwardingMemberLeaf(m *ForwardingMember, rest []string, o op) error {
	field := rest[0]
	if o == opDelete {
		switch field {
		case "next-hop":
			m.NextHop = netip.Addr{}
		case "interface":
			m.Interface = ""
		case "weight":
			m.Weight = 0
		case "drain":
			m.Drain = false
		case "bgp-neighbor":
			m.BGPNeighbor, m.BGPNeighborName = netip.Addr{}, ""
		default:
			return fmt.Errorf("cannot delete member field %q", field)
		}
		return nil
	}
	switch field {
	case "drain":
		if len(rest) != 1 {
			return fmt.Errorf("usage: ... member <name> drain")
		}
		m.Drain = true
		return nil
	case "next-hop":
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... member <name> next-hop <addr>")
		}
		a, err := netip.ParseAddr(rest[1])
		if err != nil {
			return fmt.Errorf("bad next-hop address %q", rest[1])
		}
		m.NextHop = a.Unmap()
		return nil
	case "interface":
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... member <name> interface <tunnel>")
		}
		m.Interface = rest[1]
		return nil
	case "weight":
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... member <name> weight <1-65535>")
		}
		n, err := strconv.Atoi(rest[1])
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("weight must be 1-65535")
		}
		m.Weight = uint16(n)
		return nil
	case "bgp-neighbor":
		if len(rest) != 2 {
			return fmt.Errorf("usage: ... member <name> bgp-neighbor <addr|name>")
		}
		// An address first, then a name — the same rule as the text grammar.
		if a, err := netip.ParseAddr(rest[1]); err == nil {
			m.BGPNeighbor, m.BGPNeighborName = a.Unmap(), ""
		} else {
			m.BGPNeighbor, m.BGPNeighborName = netip.Addr{}, rest[1]
		}
		return nil
	}
	return fmt.Errorf("unknown member field %q (next-hop | interface | weight | drain | bgp-neighbor)", field)
}

func pathForwardingPolicy(cfg *Config, name string, rest []string, o op) error {
	if o == opDelete && len(rest) == 0 {
		delete(cfg.Forwarding.Policies, name)
		return nil
	}
	pl := cfg.Forwarding.Policies[name]
	if pl == nil {
		if o != opSet {
			return fmt.Errorf("no forwarding policy %q", name)
		}
		if cfg.Forwarding.Policies == nil {
			cfg.Forwarding.Policies = map[string]*ForwardingPolicy{}
		}
		pl = &ForwardingPolicy{}
		cfg.Forwarding.Policies[name] = pl
	}
	if len(rest) == 0 {
		return nil
	}
	if rest[0] != "term" || len(rest) < 2 {
		return fmt.Errorf("usage: ... forwarding policy %s term <name> <field> <value>", name)
	}
	tn := rest[1]
	var t *ForwardingTerm
	idx := -1
	for i, x := range pl.Terms {
		if x.Name == tn {
			t, idx = x, i
			break
		}
	}
	if o == opDelete && len(rest) == 2 {
		if idx >= 0 {
			pl.Terms = append(pl.Terms[:idx], pl.Terms[idx+1:]...)
		}
		return nil
	}
	if t == nil {
		if o != opSet {
			return fmt.Errorf("no term %q in forwarding policy %s", tn, name)
		}
		t = &ForwardingTerm{Name: tn}
		pl.Terms = append(pl.Terms, t)
	}
	if len(rest) == 2 {
		return nil // ensure term exists (order is the order they were created)
	}
	leaf := rest[2:]
	if leaf[0] == "forward" {
		if o == opDelete {
			t.Forward = ""
			return nil
		}
		if len(leaf) != 2 {
			return fmt.Errorf("usage: ... term %s forward <group>|fib", tn)
		}
		t.Forward = leaf[1]
		return nil
	}
	ok, err := setMatchLeaf(&t.ACLMatch, leaf, o)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("unknown forwarding term field %q", leaf[0])
	}
	// Whether the field is MEANINGFUL here is validation's call (a forwarding
	// decision is made once per flow), so the set-path shapes the model and
	// the commit refuses it with the explanation.
	return nil
}

func pathBridges(cfg *Config, p []string, o op) error {
	if len(p) == 0 {
		return fmt.Errorf("usage: ... bridge-domains <name> [address <prefix> | table <name> | mac <addr>]")
	}
	name := p[0]
	// bare "bridge-domains <name>": create/delete the domain
	if len(p) == 1 {
		switch o {
		case opSet:
			if cfg.Bridges[name] == nil {
				cfg.Bridges[name] = &BridgeDomain{}
			}
		case opDelete:
			delete(cfg.Bridges, name)
		default:
			return fmt.Errorf("activate/deactivate not supported on bridge-domains")
		}
		return nil
	}
	// a leaf field: the domain's BVI/IRB gateway (docs/DESIGN-IRB.md)
	bd := cfg.Bridges[name]
	if bd == nil {
		if o == opDelete {
			return nil
		}
		bd = &BridgeDomain{}
		cfg.Bridges[name] = bd
	}
	switch p[1] {
	case "l3-interface":
		if o == opDelete {
			bd.L3Interface = ""
		} else {
			if len(p) != 3 {
				return fmt.Errorf("usage: ... bridge-domains %s l3-interface irb.<n>", name)
			}
			bd.L3Interface = p[2]
		}
	case "mac":
		if o == opDelete {
			bd.MAC = nil
		} else {
			if len(p) != 3 {
				return fmt.Errorf("usage: ... bridge-domains %s mac <addr>", name)
			}
			var m MAC
			if err := m.UnmarshalText([]byte(p[2])); err != nil {
				return fmt.Errorf("bad mac %q", p[2])
			}
			bd.MAC = &m
		}
	case "vxlan":
		return pathBridgeVXLAN(bd, name, p[2:], o)
	default:
		return fmt.Errorf("unknown bridge-domain field %q", p[1])
	}
	return nil
}

// pathBridgeVXLAN handles the flat `bridge-domains <n> vxlan {vni|local|remote}`
// set-lines (the dual of the braces vxlan block).
func pathBridgeVXLAN(bd *BridgeDomain, name string, p []string, o op) error {
	if len(p) == 0 { // whole block
		if o == opDelete {
			bd.VXLAN = nil
			return nil
		}
		return fmt.Errorf("usage: ... bridge-domains %s vxlan {vni <n>|local <ip>|remote <ip>}", name)
	}
	if bd.VXLAN == nil {
		if o == opDelete {
			return nil
		}
		bd.VXLAN = &VXLANConfig{}
	}
	vx := bd.VXLAN
	switch p[0] {
	case "vni":
		if o == opDelete {
			vx.VNI = 0
			return nil
		}
		if len(p) != 2 {
			return fmt.Errorf("usage: ... vxlan vni <n>")
		}
		n, err := strconv.ParseUint(p[1], 10, 32)
		if err != nil {
			return fmt.Errorf("bad vni %q", p[1])
		}
		vx.VNI = uint32(n)
	case "local":
		if o == opDelete {
			vx.Local = netip.Addr{}
			return nil
		}
		if len(p) != 2 {
			return fmt.Errorf("usage: ... vxlan local <ip>")
		}
		ip, err := netip.ParseAddr(p[1])
		if err != nil {
			return fmt.Errorf("bad local %q", p[1])
		}
		vx.Local = ip
	case "remote":
		if len(p) != 2 {
			return fmt.Errorf("usage: ... vxlan remote <ip>")
		}
		ip, err := netip.ParseAddr(p[1])
		if err != nil {
			return fmt.Errorf("bad remote %q", p[1])
		}
		if o == opDelete {
			for i, r := range vx.Remotes {
				if r == ip {
					vx.Remotes = append(vx.Remotes[:i], vx.Remotes[i+1:]...)
					break
				}
			}
			return nil
		}
		for _, r := range vx.Remotes {
			if r == ip {
				return nil // idempotent
			}
		}
		vx.Remotes = append(vx.Remotes, ip)
	case "evpn":
		// `set ... vxlan evpn` / `... evpn on|off`, and `delete ... vxlan evpn`.
		// Without this the feature's headline knob was reachable only by
		// editing a file and `config load` -- the path editor refused it.
		if o == opDelete {
			vx.EVPN = false
			return nil
		}
		if len(p) == 1 {
			vx.EVPN = true
			return nil
		}
		switch p[1] {
		case "on", "true", "yes":
			vx.EVPN = true
		case "off", "false", "no":
			vx.EVPN = false
		default:
			return fmt.Errorf("vxlan evpn: expected on|off, got %q", p[1])
		}
	default:
		return fmt.Errorf("unknown vxlan field %q", p[0])
	}
	return nil
}

// pathWeb handles set/delete of `system web`:
//
//	set system web listen <addr>
//	set system web port <n>
//	set system web allow <prefix>
//	delete system web [listen|port|allow [<prefix>]]
func pathWeb(cfg *Config, p []string, o op) error {
	if o != opSet && o != opDelete {
		return fmt.Errorf("system web: activate/deactivate applies to interface, vlan, and route paths")
	}
	if len(p) == 0 {
		if o == opDelete {
			cfg.System.Web = nil
			return nil
		}
		return fmt.Errorf("usage: set system web {listen <addr>|port <n>|allow <prefix>}")
	}
	if cfg.System.Web == nil {
		if o == opDelete {
			return fmt.Errorf("no web listener configured")
		}
		cfg.System.Web = &WebConfig{}
	}
	w := cfg.System.Web
	if o == opDelete {
		switch p[0] {
		case "listen":
			w.Listen = ""
		case "port":
			w.Port = 0
		case "allow":
			if len(p) == 1 {
				w.Allow = nil
				return nil
			}
			pfx, err := parseAllowPrefix(p[1])
			if err != nil {
				return fmt.Errorf("allow: %v", err)
			}
			w.Allow = allowWithout(w.Allow, pfx)
		default:
			return fmt.Errorf("unknown web statement %q", p[0])
		}
		return nil
	}
	if len(p) != 2 {
		return fmt.Errorf("usage: set system web %s <value>", p[0])
	}
	switch p[0] {
	case "listen":
		if _, err := netip.ParseAddr(p[1]); err != nil {
			return fmt.Errorf("listen takes an IP address, got %q", p[1])
		}
		w.Listen = p[1]
	case "port":
		n, err := strconv.Atoi(p[1])
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("port must be 1-65535")
		}
		w.Port = n
	case "allow":
		pfx, err := parseAllowPrefix(p[1])
		if err != nil {
			return fmt.Errorf("allow: %v", err)
		}
		if allowHas(w.Allow, pfx) {
			return nil // already there; setting twice is not an error
		}
		w.Allow = append(w.Allow, pfx.String())
	default:
		return fmt.Errorf("unknown web statement %q", p[0])
	}
	return nil
}

// allowHas and allowWithout compare an allow-list entry by the prefix it
// denotes: the file keeps an entry as written (192.0.2.7, 10.0.0.1/24), so a
// string compare would miss it and a delete would keep it on the list.
func allowHas(list []string, pfx netip.Prefix) bool {
	for _, a := range list {
		if p, err := parseAllowPrefix(a); err == nil && p == pfx {
			return true
		}
	}
	return false
}

func allowWithout(list []string, pfx netip.Prefix) []string {
	out := list[:0]
	for _, a := range list {
		if p, err := parseAllowPrefix(a); err == nil && p == pfx {
			continue
		}
		out = append(out, a)
	}
	return out
}

// pathFlowExport handles set/delete of `system flows export`:
//
//	set system flows export collector <addr> [port <n>|format <f>|source <addr>]
//	set system flows export active-timeout <seconds>
//	set system flows export interfaces <name> [<name> ...]   (replaces the list)
//	delete system flows export [collector <addr> [port <n>]|active-timeout|interfaces]
//
// Setting a collector creates the export block (and so turns tracking on).
func pathFlowExport(cfg *Config, p []string, o op) error {
	if o != opSet && o != opDelete {
		return fmt.Errorf("system flows export: activate/deactivate applies to interface, vlan, and route paths")
	}
	if len(p) == 0 {
		if o == opDelete {
			if cfg.System.Flows != nil {
				cfg.System.Flows.Export = nil
			}
			return nil
		}
		return fmt.Errorf("usage: set system flows export {collector <addr> [port <n>|format <f>|source <addr>]|active-timeout <s>|interfaces <name> ...}")
	}
	if cfg.System.Flows == nil || cfg.System.Flows.Export == nil {
		if o == opDelete {
			return fmt.Errorf("no flow export configured")
		}
		if cfg.System.Flows == nil {
			cfg.System.Flows = &FlowsConfig{}
		}
		cfg.System.Flows.Export = &FlowExportConfig{}
	}
	e := cfg.System.Flows.Export
	if o == opDelete {
		switch p[0] {
		case "collector":
			if len(p) != 2 && !(len(p) == 4 && p[2] == "port") {
				return fmt.Errorf("usage: delete system flows export collector <addr> [port <n>]")
			}
			addr, err := netip.ParseAddr(p[1])
			if err != nil {
				return fmt.Errorf("bad collector address %q", p[1])
			}
			port := 0
			if len(p) == 4 {
				if port, err = strconv.Atoi(p[3]); err != nil || port < 1 || port > 65535 {
					return fmt.Errorf("port must be 1-65535")
				}
			}
			out := e.Collectors[:0]
			for _, c := range e.Collectors {
				if c.Address != addr.String() || (port != 0 && e.EffectivePort(c) != port) {
					out = append(out, c)
				}
			}
			if len(out) == len(e.Collectors) {
				return fmt.Errorf("no collector %s in the export block", p[1])
			}
			e.Collectors = out
		case "active-timeout":
			e.ActiveTimeout = 0
		case "interfaces":
			e.Interfaces = nil
		default:
			return fmt.Errorf("unknown export statement %q", p[0])
		}
		return nil
	}
	switch p[0] {
	case "collector":
		if len(p) < 2 || len(p)%2 != 0 {
			return fmt.Errorf("usage: set system flows export collector <addr> [port <n>|format <f>|source <addr>]")
		}
		addr, err := netip.ParseAddr(p[1])
		if err != nil {
			return fmt.Errorf("bad collector address %q", p[1])
		}
		// A collector is an address AND a port (validation keys on the
		// pair; two collectors on one host are ordinary on loopback and
		// behind a load balancer). With a port on the line the pair is
		// addressed; without one the address must name a single collector.
		port := 0
		for i := 2; i+1 < len(p); i += 2 {
			if p[i] == "port" {
				if port, err = strconv.Atoi(p[i+1]); err != nil || port < 1 || port > 65535 {
					return fmt.Errorf("port must be 1-65535")
				}
			}
		}
		idx, matches := -1, 0
		for i, c := range e.Collectors {
			if c.Address == addr.String() && (port == 0 || e.EffectivePort(c) == port) {
				idx = i
				matches++
			}
		}
		if matches > 1 {
			return fmt.Errorf("%d collectors at %s: say which with port <n>", matches, addr)
		}
		if idx < 0 {
			e.Collectors = append(e.Collectors, FlowCollector{Address: addr.String()})
			idx = len(e.Collectors) - 1
		}
		col := &e.Collectors[idx]
		for i := 2; i+1 < len(p); i += 2 {
			switch p[i] {
			case "port":
				col.Port = port
			case "format":
				if p[i+1] != FlowFormatIPFIX && p[i+1] != FlowFormatNetFlow9 {
					return fmt.Errorf("format must be %s or %s", FlowFormatIPFIX, FlowFormatNetFlow9)
				}
				col.Format = p[i+1]
			case "source":
				src, err := netip.ParseAddr(p[i+1])
				if err != nil || src.Is4() != addr.Is4() {
					return fmt.Errorf("source must be an address in the collector's family")
				}
				col.Source = src.String()
			default:
				return fmt.Errorf("unknown collector option %q (port | format | source)", p[i])
			}
		}
	case "active-timeout":
		if len(p) != 2 {
			return fmt.Errorf("usage: set system flows export active-timeout <seconds>")
		}
		n, err := strconv.Atoi(p[1])
		if err != nil || n < MinActiveTimeout || n > MaxActiveTimeout {
			return fmt.Errorf("active-timeout is seconds, %d-%d", MinActiveTimeout, MaxActiveTimeout)
		}
		e.ActiveTimeout = n
	case "interfaces":
		if len(p) < 2 {
			return fmt.Errorf("usage: set system flows export interfaces <name> [<name> ...]")
		}
		e.Interfaces = append([]string(nil), p[1:]...)
	default:
		return fmt.Errorf("unknown export statement %q (collector | active-timeout | interfaces)", p[0])
	}
	return nil
}
