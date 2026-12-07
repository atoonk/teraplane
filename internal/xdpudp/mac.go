package xdpudp

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
)

// macResolver maps a next-hop IPv4 address to its Ethernet address using the
// KERNEL's neighbour table. The generator steals only its own UDP ports, so the
// kernel still runs ARP on the box; we lean on it rather than speaking ARP
// ourselves.
//
// In practice a generator fleet talks to exactly one next hop (the router), so
// the cache holds one entry after the first resolve. Lookups are lock-free after
// warm-up; a miss kicks a single background resolver per address.
type macResolver struct {
	mu       sync.Mutex
	resolved map[netip.Addr]*entry // published, read without the lock via the pointer
	logf     func(string, ...any)
	stop     chan struct{}
}

type entry struct {
	mac   [6]byte
	valid bool // set once, then read-only
}

func newMACResolver(stop chan struct{}, logf func(string, ...any)) *macResolver {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &macResolver{resolved: map[netip.Addr]*entry{}, logf: logf, stop: stop}
}

// lookup returns the cached MAC for ip. On a miss it starts a background
// resolver (once per address) and returns ok=false; the caller counts the miss
// and retries on the next packet.
func (r *macResolver) lookup(ip netip.Addr) ([6]byte, bool) {
	r.mu.Lock()
	e, ok := r.resolved[ip]
	if !ok {
		e = &entry{}
		r.resolved[ip] = e
		go r.resolveLoop(ip, e)
	}
	r.mu.Unlock()
	if e.valid {
		return e.mac, true
	}
	return [6]byte{}, false
}

// resolveLoop nudges the kernel to resolve ip and polls the neighbour table
// until it succeeds or the plane closes. It writes e.mac before setting e.valid
// so a concurrent lookup that sees valid also sees the MAC (single writer).
func (r *macResolver) resolveLoop(ip netip.Addr, e *entry) {
	nudge(ip)
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		if mac, ok := neighLookup(ip); ok {
			e.mac = mac
			e.valid = true
			r.logf("xdpudp: resolved %s -> %02x:%02x:%02x:%02x:%02x:%02x", ip,
				mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
			return
		}
		select {
		case <-r.stop:
			return
		case <-t.C:
			nudge(ip)
		}
	}
}

// nudge provokes the kernel into an ARP resolution for ip by sending one UDP
// datagram to a discard port. It goes out through the kernel on the VLAN
// interface because that port is not among the ones AF_XDP stole.
func nudge(ip netip.Addr) {
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 9)))
	if err != nil {
		return
	}
	_, _ = c.Write([]byte{0})
	_ = c.Close()
}

// neighLookup finds ip's MAC in the kernel neighbour table, across ALL
// interfaces at once.
//
// It queries with link index 0 ("every interface") deliberately: iterating
// LinkList() and calling NeighList per index returned NOTHING on this rig even
// with a REACHABLE entry present, while the unscoped query returns it. The entry
// also lives on the VLAN netdev (vlan.NNNN), not the physical NIC, so any
// single-interface scan would miss it anyway.
func neighLookup(ip netip.Addr) ([6]byte, bool) {
	target := net.IP(ip.AsSlice())
	neigh, err := netlink.NeighList(0, netlink.FAMILY_V4)
	if err != nil {
		return [6]byte{}, false
	}
	for _, n := range neigh {
		if !n.IP.Equal(target) || len(n.HardwareAddr) != 6 {
			continue
		}
		// Accept any state that carries a usable address. INCOMPLETE/FAILED have
		// no HardwareAddr and are filtered by the len check above.
		var mac [6]byte
		copy(mac[:], n.HardwareAddr)
		if mac != ([6]byte{}) {
			return mac, true
		}
	}
	return [6]byte{}, false
}
