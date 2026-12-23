package config

import (
	"fmt"
	"strconv"
	"strings"
)

// DHCP client in the configuration: `dhcp;` on an interface or a VLAN of one
// asks a DHCPv4 server for its address, instead of `address` writing one.
//
//	dhcp {
//	    no-default-route;
//	    reuse-lease-if-silent;
//	    client-id 01:52:54:00:12:34:56;
//	    hostname cpe-paris;
//	    vendor-class teraplane;
//	}

// DHCPConfig is the client's settings; the bare `dhcp;` is the zero value.
type DHCPConfig struct {
	// NoDefaultRoute keeps the leased router from becoming 0.0.0.0/0.
	NoDefaultRoute bool `json:"noDefaultRoute,omitempty"`
	// ReuseLeaseIfSilent: when the daemon starts with the lease it held
	// before, and no server answers the request for it, that lease is used for
	// what is left of its term (RFC 2131 3.2) instead of a DISCOVER. Off, the
	// address waits for a server.
	ReuseLeaseIfSilent bool `json:"reuseLeaseIfSilent,omitempty"`
	// ClientID is option 61 as written; ParseClientID gives the bytes.
	ClientID string `json:"clientId,omitempty"`
	// Hostname is option 12; empty means the system hostname, if set.
	Hostname string `json:"hostname,omitempty"`
	// VendorClass is option 60.
	VendorClass string `json:"vendorClass,omitempty"`
}

// ParseClientID turns a configured client-id into the option's bytes: two or
// more hex bytes in colon form are sent raw, anything else is type 0 (a
// string) followed by the text. Empty is no client-id.
func ParseClientID(s string) []byte {
	if s == "" {
		return nil
	}
	if parts := strings.Split(s, ":"); len(parts) >= 2 {
		raw := make([]byte, 0, len(parts))
		for _, p := range parts {
			v, err := strconv.ParseUint(p, 16, 8)
			if len(p) != 2 || err != nil {
				raw = nil
				break
			}
			raw = append(raw, byte(v))
		}
		if raw != nil {
			return raw
		}
	}
	return append([]byte{0}, s...)
}

func cloneDHCP(d *DHCPConfig) *DHCPConfig {
	if d == nil {
		return nil
	}
	n := *d
	return &n
}

// setDHCPLeaf applies one statement of a dhcp block: the words of a line in
// the file, or the tail of a set path.
func setDHCPLeaf(d *DHCPConfig, w []string) error {
	switch w[0] {
	case "no-default-route", "reuse-lease-if-silent":
		if len(w) != 1 {
			return fmt.Errorf("dhcp: %s takes no value", w[0])
		}
		if w[0] == "no-default-route" {
			d.NoDefaultRoute = true
		} else {
			d.ReuseLeaseIfSilent = true
		}
		return nil
	}
	if len(w) != 2 {
		return fmt.Errorf("dhcp: %q takes exactly one value", w[0])
	}
	switch w[0] {
	case "client-id":
		d.ClientID = w[1]
	case "hostname":
		d.Hostname = w[1]
	case "vendor-class":
		d.VendorClass = w[1]
	default:
		return fmt.Errorf("unknown dhcp statement %q", w[0])
	}
	return nil
}

// dhcp reads `dhcp;` or `dhcp { ... }`. Shared by the interface and the VLAN
// grammar.
func (b *binder) dhcp(s *stmt, dst **DHCPConfig) error {
	if len(s.words) != 1 {
		return b.errf(s, "expected: dhcp; or dhcp { ... }")
	}
	if *dst != nil {
		return b.errf(s, "duplicate dhcp")
	}
	d := &DHCPConfig{}
	for _, c := range s.children {
		if c.block {
			return b.errf(c, "unknown dhcp block %q", c.words[0])
		}
		if err := setDHCPLeaf(d, c.words); err != nil {
			return b.errf(c, "%v", err)
		}
	}
	*dst = d
	return nil
}

// pathDHCP is the set-line form: `... dhcp`, `... dhcp client-id <id>`; delete
// takes the whole statement or one leaf back to its default.
func pathDHCP(dst **DHCPConfig, rest []string, o op) error {
	if o != opSet && o != opDelete {
		return fmt.Errorf("dhcp: activate/deactivate applies to interface, vlan, and route paths")
	}
	leaf := rest[1:]
	if o == opDelete {
		if len(leaf) == 0 {
			*dst = nil
			return nil
		}
		if *dst == nil {
			return fmt.Errorf("no dhcp")
		}
		switch leaf[0] {
		case "no-default-route":
			(*dst).NoDefaultRoute = false
		case "reuse-lease-if-silent":
			(*dst).ReuseLeaseIfSilent = false
		case "client-id":
			(*dst).ClientID = ""
		case "hostname":
			(*dst).Hostname = ""
		case "vendor-class":
			(*dst).VendorClass = ""
		default:
			return fmt.Errorf("unknown dhcp statement %q", leaf[0])
		}
		return nil
	}
	nd := DHCPConfig{}
	if *dst != nil {
		nd = **dst
	}
	if len(leaf) > 0 {
		if err := setDHCPLeaf(&nd, leaf); err != nil {
			return err
		}
	}
	*dst = &nd
	return nil
}

func printDHCP(b *strings.Builder, indent string, d *DHCPConfig) {
	if d == nil {
		return
	}
	if *d == (DHCPConfig{}) {
		fmt.Fprintf(b, "%sdhcp;\n", indent)
		return
	}
	fmt.Fprintf(b, "%sdhcp {\n", indent)
	if d.NoDefaultRoute {
		fmt.Fprintf(b, "%s    no-default-route;\n", indent)
	}
	if d.ReuseLeaseIfSilent {
		fmt.Fprintf(b, "%s    reuse-lease-if-silent;\n", indent)
	}
	if d.ClientID != "" {
		fmt.Fprintf(b, "%s    client-id %s;\n", indent, d.ClientID)
	}
	if d.Hostname != "" {
		fmt.Fprintf(b, "%s    hostname %s;\n", indent, d.Hostname)
	}
	if d.VendorClass != "" {
		fmt.Fprintf(b, "%s    vendor-class %s;\n", indent, d.VendorClass)
	}
	fmt.Fprintf(b, "%s}\n", indent)
}

// dhcpSummary is a canonical string of every interface's dhcp client, so the
// differ emits one reconcile when any of them changes. The hostname is the one
// the client sends: its own, else the system's, so a `system { hostname }`
// commit restarts the clients that use it then, not at the next dhcp commit.
// The FIB table is not part of it: the engine resyncs the lease's routes at
// the end of every commit.
func dhcpSummary(c *Config) string {
	var b strings.Builder
	one := func(where string, d *DHCPConfig) {
		if d != nil {
			r := *d
			if r.Hostname == "" {
				r.Hostname = c.System.Hostname
			}
			fmt.Fprintf(&b, "%s %+v;", where, r)
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		one(name, ifc.DHCP)
		for _, vid := range sortedVIDs(ifc.VLANs) {
			one(fmt.Sprintf("%s.%d", name, vid), ifc.VLANs[vid].DHCP)
		}
	}
	return b.String()
}

// dhcpShown is what a plan shows of the clients, one per interface.
func dhcpShown(c *Config) string {
	var parts []string
	one := func(where string, d *DHCPConfig) {
		if d != nil {
			var b strings.Builder
			printDHCP(&b, "", d)
			parts = append(parts, where+" "+strings.Join(strings.Fields(b.String()), " "))
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		one(name, ifc.DHCP)
		for _, vid := range sortedVIDs(ifc.VLANs) {
			one(fmt.Sprintf("%s.%d", name, vid), ifc.VLANs[vid].DHCP)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// validateDHCP holds the rules for dhcp clients: the interface must be a
// routed Ethernet one that takes its IPv4 address from the lease alone.
func validateDHCP(c *Config, addf func(string, ...any)) {
	memberOf := map[string]string{}
	for _, name := range sortedKeys(c.Interfaces) {
		if bd := c.Interfaces[name].Bond; bd != nil {
			for _, m := range bd.Members {
				memberOf[m] = name
			}
		}
	}
	check := func(where, name string, vid uint16, ifc *Interface, d *DHCPConfig, sub *Subinterface) {
		if d == nil {
			return
		}
		bridge, lcp := ifc.Bridge, ifc.LinuxCP != nil
		addrs := ifc.Addrs
		if sub != nil {
			bridge, lcp, addrs = sub.Bridge, sub.LinuxCP != nil, sub.Addrs
		}
		switch {
		case name == IRBDevice && sub == nil:
			addf("%s: dhcp belongs on an irb unit, which has the addresses", where)
			return
		case name == IRBDevice:
			// The gateway of a bridge domain leases like a routed port, but
			// it is of no use until a domain names it, and a VXLAN domain's
			// gateway is not supported (as for vrrp).
			switch bdName, bd := IRBBridge(c, vid); {
			case bd == nil:
				addf("%s: dhcp needs a bridge domain whose l3-interface is %s.%d", where, name, vid)
				return
			case bd.VXLAN != nil:
				addf("%s: dhcp is not supported on the gateway of a VXLAN bridge domain (%s)", where, bdName)
				return
			}
		case ifc.Loopback != nil || ifc.Tunnel != nil || ifc.Tailscale != nil || ifc.Wireguard != nil:
			addf("%s: dhcp needs an Ethernet interface: a port, a bond, or a VLAN on one", where)
			return
		case memberOf[name] != "":
			addf("%s: dhcp belongs on bond %s, which this interface is a member of", where, memberOf[name])
			return
		}
		for _, a := range addrs {
			if a.Addr().Is4() {
				addf("%s: dhcp and the IPv4 address %s are exclusive", where, a)
			}
		}
		if bridge != "" {
			addf("%s: dhcp is not supported on a bridged interface", where)
		}
		// A port, a VLAN or a bond keeps the lease on its twin (engine/lcp_dhcp.go).
		// An irb unit has no twin of its own to hold it.
		if lcp && name == IRBDevice {
			addf("%s: dhcp is not supported with linux-cp on an irb unit", where)
		}
		if len(d.ClientID) > 254 {
			addf("%s: dhcp client-id is too long", where)
		}
		if len(d.Hostname) > 255 || len(d.VendorClass) > 255 {
			addf("%s: dhcp hostname and vendor-class are 255 bytes at most", where)
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		check(name, name, 0, ifc, ifc.DHCP, nil)
		for _, vid := range sortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			check(fmt.Sprintf("%s vlan %d", name, vid), name, vid, ifc, sub.DHCP, sub)
		}
	}
}
