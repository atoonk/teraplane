package engine

import (
	"github.com/atoonk/teraplane/internal/wire"
	"reflect"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// fakeHost describes a host to kernelCopyWarnings: its sysctls, which netdevs
// have an IPv4 address, and the kernel VLAN devices per parent.
func fakeHost(sysctl map[string]string, v4 map[string]bool, vlans map[string]map[int]string) kernelCopyHost {
	return kernelCopyHost{
		sysctl:   func(k string) string { return sysctl[k] },
		hasIPv4:  func(d string) bool { return v4[d] },
		vlanDevs: func(p string) map[int]string { return vlans[p] },
	}
}

// portSysctls is a port as the kernel shows it: IPv6 on or off, the port's own
// rp_filter, and its IPv4 forwarding flag.
func portSysctls(m map[string]string, dev, disableV6, rp, fwd string) {
	m["net/ipv6/conf/"+dev+"/disable_ipv6"] = disableV6
	m["net/ipv4/conf/"+dev+"/rp_filter"] = rp
	m["net/ipv4/conf/"+dev+"/forwarding"] = fwd
}

func TestLCPAFPacketDevs(t *testing.T) {
	lcp := &config.LinuxCPConfig{}
	cfg := &config.Config{Interfaces: map[string]*config.Interface{
		"eth0": {Driver: "afpacket", LinuxCP: lcp, VLANs: map[wire.VLAN]*config.Subinterface{
			30: {LinuxCP: lcp}, 10: {LinuxCP: lcp}, 20: {}, 40: {LinuxCP: lcp, Inactive: true}}},
		"eth1":  {Driver: "afxdp", LinuxCP: lcp}, // the kernel never sees its packets
		"eth2":  {Driver: "afpacket"},            // no twin: the kernel has nothing to answer with
		"eth3":  {Driver: "afpacketmmap", LinuxCP: lcp},
		"bond0": {LinuxCP: lcp, Bond: &config.BondConfig{Members: []string{"eth5", "eth4", "eth6"}}},
		"eth4":  {Driver: "afpacket"},
		"eth5":  {Driver: "afpacket"},
		"eth6":  {Driver: "afxdp"},
		"lo0":   {LinuxCP: lcp}, // no driver: not a port
	}}
	got := lcpAFPacketDevs(cfg)
	want := []kernelCopyDev{
		{iface: "eth0", dev: "eth0", vlans: []int{10, 30}},
		{iface: "eth3", dev: "eth3"},
		{iface: "bond0", dev: "eth4"},
		{iface: "bond0", dev: "eth5"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("lcpAFPacketDevs:\n got %+v\nwant %+v", got, want)
	}
	if lcpAFPacketDevs(nil) != nil {
		t.Fatal("a nil configuration has no ports")
	}
}

func TestKernelCopyWarnings(t *testing.T) {
	lcp := &config.LinuxCPConfig{}
	one := func(ifc *config.Interface) *config.Config {
		return &config.Config{Interfaces: map[string]*config.Interface{"eth0": ifc}}
	}
	plain := one(&config.Interface{Driver: "afpacket", LinuxCP: lcp})
	tagged := one(&config.Interface{Driver: "afpacket", LinuxCP: lcp,
		VLANs: map[wire.VLAN]*config.Subinterface{100: {LinuxCP: lcp}, 200: {LinuxCP: lcp}}})

	for _, tc := range []struct {
		name string
		cfg  *config.Config
		host func(m map[string]string) (v4 map[string]bool, vlans map[string]map[int]string)
		cut  bool
		want []string // substrings of the one warning; nil means no warning
		not  []string
	}{
		{
			// What the labs set on a router port, and what an operator who
			// followed the docs has: nothing for the kernel to do.
			name: "ipv6 off, strict rp_filter",
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "1", "1", "0")
				return nil, nil
			},
		},
		{
			// Ubuntu as shipped: IPv6 on every interface, loose rp_filter, a
			// port without addresses. IPv6 is answered twice; IPv4 is not.
			name: "ipv6 on, loose rp_filter, no address",
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "0", "2", "1")
				return nil, nil
			},
			want: []string{"interface eth0:", "also receives IPv6 on eth0 (", "TERAPLANE_AFPACKET_KERNEL_DROP=1", "driver afxdp"},
			not:  []string{"IPv4", "forwards transit"},
		},
		{
			name: "ipv6 on and the host forwards",
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "0", "2", "1")
				m["net/ipv6/conf/all/forwarding"] = "1"
				return nil, nil
			},
			want: []string{"also receives IPv6 on eth0 (", "forwards transit packets a second time"},
			not:  []string{"IPv4"},
		},
		{
			// The kernel's own default, and Debian's: no reverse-path filter.
			name: "rp_filter off",
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "0", "0", "1")
				return nil, nil
			},
			want: []string{"also receives IPv4 and IPv6 on eth0 (", "forwards transit packets a second time"},
		},
		{
			name: "rp_filter off on the port but strict in all",
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "1", "0", "1")
				m["net/ipv4/conf/all/rp_filter"] = "1"
				return nil, nil
			},
		},
		{
			// The address the port had before Teraplane, left in place: its
			// connected route is a way back to the sender through the port.
			name: "loose rp_filter, the port has an address",
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "1", "2", "0")
				return map[string]bool{"eth0": true}, nil
			},
			want: []string{"also receives IPv4 on eth0 ("},
			not:  []string{"IPv6", "forwards transit"},
		},
		{
			name: "strict rp_filter, the port has an address",
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "1", "1", "1")
				return map[string]bool{"eth0": true}, nil
			},
			want: []string{"also receives IPv4 on eth0 (", "forwards transit"},
			not:  []string{"IPv6"},
		},
		{
			// Tagged frames reach the kernel only where it has a VLAN device
			// of its own: 100 here, not 200.
			name: "a kernel vlan device on a quiet trunk",
			cfg:  tagged,
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "1", "1", "0")
				portSysctls(m, "vlan.100", "0", "1", "0")
				portSysctls(m, "vlan.300", "0", "0", "1")
				return nil, map[string]map[int]string{"eth0": {100: "vlan.100", 300: "vlan.300"}}
			},
			want: []string{"interface eth0:", "also receives IPv6 on vlan.100 ("},
			not:  []string{"vlan.300", "eth0,"},
		},
		{
			name: "the trunk and its kernel vlan device",
			cfg:  tagged,
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "0", "1", "0")
				portSysctls(m, "vlan.100", "1", "2", "1")
				return map[string]bool{"vlan.100": true}, map[string]map[int]string{"eth0": {100: "vlan.100"}}
			},
			want: []string{"also receives IPv4 and IPv6 on eth0, vlan.100 (", "forwards transit"},
		},
		{
			name: "the cut is asked for",
			cut:  true,
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) {
				portSysctls(m, "eth0", "0", "0", "1")
				return nil, nil
			},
		},
		{
			// A netdev that is not there (yet): nothing to read, nothing to say.
			name: "no such netdev",
			host: func(m map[string]string) (map[string]bool, map[string]map[int]string) { return nil, nil },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			if cfg == nil {
				cfg = plain
			}
			sysctl := map[string]string{}
			v4, vlans := tc.host(sysctl)
			got := kernelCopyWarnings(cfg, fakeHost(sysctl, v4, vlans), tc.cut)
			if tc.want == nil {
				if len(got) != 0 {
					t.Fatalf("want no warning, got %q", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want one warning, got %d: %q", len(got), got)
			}
			for _, s := range tc.want {
				if !strings.Contains(got[0], s) {
					t.Errorf("warning lacks %q:\n%s", s, got[0])
				}
			}
			for _, s := range tc.not {
				if strings.Contains(got[0], s) {
					t.Errorf("warning has %q and should not:\n%s", s, got[0])
				}
			}
		})
	}
}
