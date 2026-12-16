package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
)

func TestPrintVRRP(t *testing.T) {
	var buf bytes.Buffer
	printVRRP(&buf, api.VRRPState{})
	if buf.String() != "no vrrp configured\n" {
		t.Fatalf("nothing configured printed %q", buf.String())
	}

	// A healthy pair of virtual routers prints two tables and nothing else.
	quiet := api.VRRPState{Routers: []api.VRRPInfo{
		{
			Interface: "eth0", VRID: 10, Family: "ipv4", Version: 3, State: "active", StateSeconds: 125.4,
			Addresses: []string{"192.0.2.1", "192.0.2.5"}, VirtualMAC: "00:00:5e:00:01:0a", Source: "192.0.2.2",
			Priority: 150, Preempt: true, Accept: true, LinkUp: true, AdvertiseInterval: 1, ActiveDownInterval: 3.414,
			Active:   &api.VRRPActive{Address: "192.0.2.2", Local: true, Priority: 150, AdvertiseInterval: 1},
			Checksum: "message", Counters: api.VRRPCounters{AdvertsRx: 3, AdvertsTx: 120, BecameActive: 1, PriorityZeroRx: 1},
		},
		{
			Interface: "eth0.100", VRID: 20, Family: "ipv6", Version: 3, State: "backup", StateSeconds: 4,
			Addresses: []string{"fe80::200:5eff:fe00:214", "2001:db8::1"}, VirtualMAC: "00:00:5e:00:02:14", Source: "fe80::2",
			Priority: 100, LinkUp: true, AdvertiseInterval: 0.25, ActiveDownInterval: 0.9,
			Active: &api.VRRPActive{Address: "fe80::3", Priority: 200, AdvertiseInterval: 0.25},
		},
	}}
	buf.Reset()
	printVRRP(&buf, quiet)
	out := buf.String()
	for _, want := range []string{
		"INTERFACE  VRID  FAMILY  STATE   FOR   PRIORITY  ACTIVE-ROUTER           ADDRESSES\n",
		"eth0       10    ipv4    active  2m5s  150       this router             192.0.2.1 192.0.2.5\n",
		"eth0.100   20    ipv6    backup  4s    100       fe80::3 (priority 200)  fe80::200:5eff:fe00:214 2001:db8::1\n",
		"INTERFACE  VRID  FAMILY  VERSION  INTERVAL  DOWN-AFTER  PREEMPT  ACCEPT  VIRTUAL-MAC        RX-ADV  TX-ADV  BECAME-ACTIVE  RX-PRIO0  TX-PRIO0\n",
		"eth0       10    ipv4    3        1s        3.41s       on       on      00:00:5e:00:01:0a  3       120     1              1         0\n",
		"eth0.100   20    ipv6    3        0.25s     0.90s       off      off     00:00:5e:00:02:14  0       0       0              0         0\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "\n"); n != 7 {
		t.Errorf("a healthy pair printed %d lines, want 7 (two tables and the blank line between):\n%s", n, out)
	}
	if strings.Contains(out, "TRACKS") || strings.Contains(out, "(of ") {
		t.Errorf("nothing is tracked, yet:\n%s", out)
	}

	// Tracked interfaces: a third table, the state of a router one of them
	// holds out of its group, and a lowered priority beside what it is
	// lowered from.
	tracked := api.VRRPState{Routers: []api.VRRPInfo{
		{
			Interface: "eth0", VRID: 10, Family: "ipv4", Version: 3, State: "active", LinkUp: true, AdvertiseInterval: 1,
			Addresses: []string{"192.0.2.1"}, Priority: 90, ConfiguredPriority: 200,
			Active: &api.VRRPActive{Address: "192.0.2.2", Local: true, Priority: 90, AdvertiseInterval: 1},
			Tracks: []api.VRRPTrackInfo{{Interface: "eth3", Decrement: 110}, {Interface: "eth4", Decrement: 1, LinkUp: true}},
		},
		{
			Interface: "eth0", VRID: 10, Family: "ipv6", Version: 3, State: "init", LinkUp: true, AdvertiseInterval: 1,
			Addresses: []string{"2001:db8::1"}, Priority: 200, ConfiguredPriority: 200, HeldBy: "bond0",
			Tracks: []api.VRRPTrackInfo{{Interface: "bond0"}, {Interface: "eth4", LinkUp: true}},
		},
		// its own link is down as well: that is the one named
		{
			Interface: "eth1.7", VRID: 3, Family: "ipv4", Version: 3, State: "init", AdvertiseInterval: 1,
			Addresses: []string{"203.0.113.1"}, Priority: 100, ConfiguredPriority: 100, HeldBy: "bond0",
			Tracks: []api.VRRPTrackInfo{{Interface: "bond0"}},
		},
		// tracks nothing: no row in the third table
		{Interface: "eth2", VRID: 4, Family: "ipv4", Version: 3, State: "backup", LinkUp: true, AdvertiseInterval: 1,
			Addresses: []string{"198.51.100.1"}, Priority: 100, ConfiguredPriority: 100},
		// a server that does not report the configured priority (an older one)
		{Interface: "eth5", VRID: 5, Family: "ipv4", Version: 3, State: "backup", LinkUp: true, AdvertiseInterval: 1,
			Addresses: []string{"198.51.100.129"}, Priority: 100},
	}}
	buf.Reset()
	printVRRP(&buf, tracked)
	out = buf.String()
	for _, want := range []string{
		"INTERFACE  VRID  FAMILY  STATE              FOR  PRIORITY     ACTIVE-ROUTER  ADDRESSES\n",
		"eth0       10    ipv4    active             0s   90 (of 200)  this router    192.0.2.1\n",
		"eth0       10    ipv6    init (bond0 down)  0s   200          -              2001:db8::1\n",
		"eth1.7     3     ipv4    init (link down)   0s   100          -              203.0.113.1\n",
		"eth2       4     ipv4    backup             0s   100          -              198.51.100.1\n",
		"eth5       5     ipv4    backup             0s   100          -              198.51.100.129\n",
		"\n\nINTERFACE  VRID  FAMILY  TRACKS  LINK  WHILE-DOWN\n",
		"eth0       10    ipv4    eth3    down  priority -110\n",
		"eth0       10    ipv4    eth4    up    priority -1\n",
		"eth0       10    ipv6    bond0   down  leaves the virtual router\n",
		"eth0       10    ipv6    eth4    up    leaves the virtual router\n",
		"eth1.7     3     ipv4    bond0   down  leaves the virtual router\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "\n"); n != 6+1+6+1+6 {
		t.Errorf("printed %d lines, want 20 (three tables, two blank lines):\n%s", n, out)
	}

	// What is worth a look is said in words under the tables.
	loud := api.VRRPState{
		Routers: []api.VRRPInfo{
			{
				Interface: "eth0", VRID: 10, Family: "ipv4", Version: 3, State: "backup", LinkUp: true, AdvertiseInterval: 1,
				Addresses: []string{"192.0.2.1"}, Priority: 100, Checksum: "pseudo-header",
				Active:   &api.VRRPActive{Address: "192.0.2.3", Priority: 200, AdvertiseInterval: 2},
				Counters: api.VRRPCounters{VersionMismatch: 1, IntervalMismatch: 2, AddressMismatch: 3, OwnSource: 5},
			},
			{Interface: "eth1", VRID: 1, Family: "ipv4", Version: 3, State: "init", Owner: true, Priority: 255, Addresses: []string{"203.0.113.1"}, AdvertiseInterval: 1},
			{Interface: "eth2", VRID: 2, Family: "ipv4", Version: 3, State: "active", Owner: true, LinkUp: true, Priority: 255, Addresses: []string{"203.0.113.9"},
				AdvertiseInterval: 1, Active: &api.VRRPActive{Address: "203.0.113.9", Local: true, Priority: 255, AdvertiseInterval: 1}, Counters: api.VRRPCounters{OwnerDiscards: 4}},
			{Interface: "eth3", VRID: 3, Family: "ipv4", Version: 2, State: "backup", LinkUp: true, Priority: 100, Addresses: []string{"198.51.100.1"}, AdvertiseInterval: 1},
		},
		Discards:  []api.VRRPDiscard{{Interface: "eth1", Reason: "bad checksum", Packets: 6}},
		RxDropped: 7,
	}
	buf.Reset()
	printVRRP(&buf, loud)
	out = buf.String()
	for _, want := range []string{
		"eth1       1     ipv4    init (link down)  0s   255       -                         203.0.113.1\n",
		"eth2       2     ipv4    active (owner)    0s   255       this router               203.0.113.9\n",
		"eth3       3     ipv4    backup            0s   100       -                         198.51.100.1\n",
		"\n\neth0 vrrp 10 ipv4: sends the checksum with an IPv4 pseudo-header, as its peer does\n",
		"eth0 vrrp 10 ipv4: the Active Router advertises every 2s, this router is configured for 1s\n",
		"eth0 vrrp 10 ipv4: 1 advertisements of the other VRRP version, dropped\n",
		"eth0 vrrp 10 ipv4: 2 advertisements with another interval\n",
		"eth0 vrrp 10 ipv4: 3 advertisements with another address list\n",
		"eth0 vrrp 10 ipv4: 5 advertisements from this router's own address, dropped: another router has the same address (on an irb, give each router's bridge domain its own `mac`), or the LAN loops\n",
		"eth2 vrrp 2 ipv4: 4 advertisements dropped: this router owns the addresses\n",
		"eth1: 6 VRRP packets discarded: bad checksum\n",
		"7 advertisements dropped before they were read: more arrived than VRRP reads at a time\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "eth") != 4+4+7+1 {
		t.Errorf("%d lines name an interface, want 16:\n%s", strings.Count(out, "eth"), out)
	}
}

// A virtual router that does not run is said so, and a configured checksum
// form is not put down to a peer.
func TestPrintVRRPNotRunningAndChecksum(t *testing.T) {
	var buf bytes.Buffer
	only := api.VRRPState{NotRunning: []api.VRRPNotRunning{
		{Interface: "eth9", VRID: 10, Family: "ipv6", Reason: "the interface has no address to send advertisements from"}}}
	printVRRP(&buf, only)
	if got, want := buf.String(), "eth9 vrrp 10 ipv6: NOT RUNNING: the interface has no address to send advertisements from\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	buf.Reset()
	only.Routers = []api.VRRPInfo{{Interface: "eth0", VRID: 10, Family: "ipv4", Version: 3, State: "backup", LinkUp: true,
		AdvertiseInterval: 1, Addresses: []string{"192.0.2.1"}, Priority: 100, Checksum: "pseudo-header", ChecksumConfigured: true}}
	printVRRP(&buf, only)
	out := buf.String()
	for _, want := range []string{
		"\n\neth0 vrrp 10 ipv4: checksum pseudo-header, as configured\n",
		"\n\neth9 vrrp 10 ipv6: NOT RUNNING: the interface has no address to send advertisements from\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "as its peer does") {
		t.Errorf("a configured form put down to a peer:\n%s", out)
	}
}

func TestEventSummaryVRRP(t *testing.T) {
	for _, c := range []struct {
		ev   api.VRRPEvent
		want string
	}{
		{api.VRRPEvent{Interface: "eth0.100", VRID: 7, Family: "ipv4", What: "state", From: "backup", To: "active", Detail: "took over from 192.0.2.3"},
			"  eth0.100 vrrp 7 ipv4: backup -> active (took over from 192.0.2.3)"},
		{api.VRRPEvent{Interface: "eth0", VRID: 7, Family: "ipv6", What: "priority", From: "100", To: "70"},
			"  eth0 vrrp 7 ipv6: priority 100 -> 70"},
	} {
		data, _ := json.Marshal(c.ev)
		if got := eventSummary(api.Event{Type: api.EventVRRP, Data: data}); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

// A virtual router that follows another shows what it follows where the
// others show their Active Router, dashes for what it has none of, and the
// subnet its address brings.
func TestPrintVRRPFollower(t *testing.T) {
	var buf bytes.Buffer
	printVRRP(&buf, api.VRRPState{Routers: []api.VRRPInfo{
		{
			Interface: "eth0", VRID: 10, Family: "ipv4", Version: 3, State: "active", StateSeconds: 60,
			Addresses: []string{"192.0.2.1"}, VirtualMAC: "00:00:5e:00:01:0a", Source: "192.0.2.2",
			Priority: 200, Preempt: true, LinkUp: true, AdvertiseInterval: 1, ActiveDownInterval: 3.2,
			Active:   &api.VRRPActive{Address: "192.0.2.2", Local: true, Priority: 200, AdvertiseInterval: 1},
			Counters: api.VRRPCounters{AdvertsTx: 60, BecameActive: 1},
		},
		{
			Interface: "eth1", VRID: 20, Family: "ipv4", State: "active", StateSeconds: 60,
			Addresses: []string{"198.51.100.1"}, VirtualMAC: "00:00:5e:00:01:14", Accept: true, LinkUp: true,
			Follows: "eth0 vrrp 10", Subnets: []string{"198.51.100.0/24"}, Counters: api.VRRPCounters{BecameActive: 1},
		},
		{
			Interface: "eth2", VRID: 30, Family: "ipv4", State: "init", Addresses: []string{"203.0.113.1"},
			VirtualMAC: "00:00:5e:00:01:1e", Follows: "eth0 vrrp 10", Subnets: []string{"203.0.113.0/24"},
		},
	}})
	out := buf.String()
	for _, want := range []string{
		"eth1       20    ipv4    active            1m0s  -         follows eth0 vrrp 10  198.51.100.1\n",
		"eth2       30    ipv4    init (link down)  0s    -         follows eth0 vrrp 10  203.0.113.1\n",
		"eth1       20    ipv4    -        -         -           -        on      00:00:5e:00:01:14  -       -       1              -         -\n",
		"eth1 vrrp 20 ipv4: 198.51.100.0/24 connected to eth1 while this router is active\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
