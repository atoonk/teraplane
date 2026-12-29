package engine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/wire"
)

// announceRig is an engine with n VLAN twins, dummies in this namespace when
// real. Twin i has interface index m.pairs[i].vif and the address 10.0.i.1/24.
func announceRig(t *testing.T, n int, real bool) (*Engine, *lcpManager) {
	t.Helper()
	m := newLCPManager(nil, nil)
	trunk := &config.Interface{VLANs: map[wire.VLAN]*config.Subinterface{}}
	for i := uint16(1); i <= uint16(n); i++ {
		p := &lcpPair{vif: int(i), lif: config.LogicalIf{Device: "trunk", VLAN: wire.VLAN(i)}}
		a := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 24)
		trunk.VLANs[wire.VLAN(i)] = &config.Subinterface{Addrs: []netip.Prefix{a}}
		if real {
			name := fmt.Sprintf("tw%d", i)
			if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
				t.Fatal(err)
			}
			l, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetUp(l); err != nil {
				t.Fatal(err)
			}
			p.vif = l.Attrs().Index
			if err := addLinkAddr(l, a); err != nil {
				t.Fatal(err)
			}
		}
		m.pairs[i] = p
	}
	e := &Engine{lcp: m}
	e.active.Store(&Active{Effective: &config.Config{Interfaces: map[string]*config.Interface{"trunk": trunk}}})
	return e, m
}

// The kernel's messages for a second announcement: one for each address that is
// configured (or leased) and on its twin, and nothing else about the twins. No
// route changes, no address goes through duplicate address detection, and each
// address stays as it was: its peer, its flags, its lifetimes.
func TestLCPAnnounceAgainOnTheWire(t *testing.T) {
	inOwnNetns(t, func() {
		e, m := announceRig(t, 4, true)
		cfg := e.active.Load().Effective.Interfaces["trunk"].VLANs
		link := func(i uint16) netlink.Link {
			return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: m.pairs[i].vif}}
		}
		var want []string
		say := func(vif int, a net.IP) string { return fmt.Sprintf("%d %s", vif, a) }
		put := func(i uint16, configured bool, a string, more netlink.Addr) {
			p := netip.MustParsePrefix(a)
			more.IPNet = prefixIPNet(p)
			if p.Addr().Is6() {
				more.Flags |= unix.IFA_F_NODAD
			}
			if err := netlink.AddrReplace(link(i), &more); err != nil {
				t.Errorf("%s: %v", a, err)
			}
			if configured {
				cfg[wire.VLAN(i)].Addrs = append(cfg[wire.VLAN(i)].Addrs, p)
				want = append(want, say(m.pairs[i].vif, more.IP))
			}
		}
		for i := uint16(1); i <= 3; i++ { // each twin's first address
			want = append(want, say(m.pairs[i].vif, cfg[wire.VLAN(i)].Addrs[0].Addr().AsSlice()))
		}
		timed := netlink.Addr{ValidLft: 600, PreferedLft: 300}
		put(1, true, "10.0.1.2/24", netlink.Addr{}) // a secondary
		put(1, true, "2001:db8:1::1/64", netlink.Addr{})
		put(1, true, "198.51.100.9/32", netlink.Addr{Peer: prefixIPNet(netip.MustParsePrefix("198.51.100.10/32"))})
		put(1, true, "172.16.1.1/24", netlink.Addr{Flags: unix.IFA_F_NOPREFIXROUTE})
		put(1, true, "2001:db8:9::1/64", netlink.Addr{Flags: unix.IFA_F_NOPREFIXROUTE})
		put(2, false, "192.0.2.2/24", netlink.Addr{}) // an operator's own
		put(2, true, "2001:db8:2::1/64", timed)
		put(2, true, "198.51.100.2/24", timed)
		put(3, false, "203.0.113.3/24", netlink.Addr{}) // leased
		want = append(want, say(m.pairs[3].vif, net.IPv4(203, 0, 113, 3)))
		e.lcpLeased = map[config.LogicalIf]lcpLease{m.pairs[3].lif: {vif: m.pairs[3].vif, addr: netip.MustParsePrefix("203.0.113.3/24")}}
		if err := netlink.AddrDel(link(4), &netlink.Addr{IPNet: prefixIPNet(cfg[4].Addrs[0])}); err != nil { // taken away
			t.Error(err)
		}
		time.Sleep(200 * time.Millisecond) // the links' own fe80:: addresses settle
		before := kernelAddrs(t)

		sock, err := nl.Subscribe(unix.NETLINK_ROUTE, unix.RTNLGRP_LINK, unix.RTNLGRP_NEIGH, unix.RTNLGRP_IPV4_IFADDR,
			unix.RTNLGRP_IPV6_IFADDR, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE)
		if err != nil {
			t.Error(err)
			return
		}
		defer sock.Close()
		e.lcpAnnounce(m)
		time.Sleep(200 * time.Millisecond)
		if err := sock.SetReceiveTimeout(&unix.Timeval{Usec: 100000}); err != nil {
			t.Error(err)
		}
		var got []string
		for {
			msgs, _, err := sock.Receive()
			if err != nil {
				break // no more
			}
			for _, msg := range msgs {
				vif, a := aboutWhat(t, msg)
				if a.IsMulticast() && (msg.Header.Type == unix.RTM_NEWNEIGH || msg.Header.Type == unix.RTM_DELNEIGH) {
					continue // the kernel keeps and clears these when it likes
				}
				if msg.Header.Type != unix.RTM_NEWADDR {
					t.Errorf("message of type %d about %s on device %d", msg.Header.Type, a, vif)
					continue
				}
				got = append(got, say(vif, a))
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("announced (device, address)\n%q, want\n%q", got, want)
		}
		if after := kernelAddrs(t); !slices.Equal(after, before) {
			t.Errorf("the addresses are now\n%q, they were\n%q", after, before)
		}
	})
}

// aboutWhat is the device and the address a message is about.
func aboutWhat(t *testing.T, msg syscall.NetlinkMessage) (vif int, a net.IP) {
	attrs := func(skip int) map[uint16][]byte {
		as, err := nl.ParseRouteAttr(msg.Data[skip:])
		if err != nil {
			t.Error(err)
		}
		by := map[uint16][]byte{}
		for _, a := range as {
			by[a.Attr.Type] = a.Value
		}
		return by
	}
	index := func(b []byte) int { return int(binary.NativeEndian.Uint32(b)) }
	switch msg.Header.Type {
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		by := attrs(unix.SizeofRtMsg)
		if o := by[unix.RTA_OIF]; len(o) == 4 {
			vif = index(o)
		}
		return vif, by[unix.RTA_DST]
	case unix.RTM_NEWADDR, unix.RTM_DELADDR:
		by := attrs(unix.SizeofIfAddrmsg)
		if a = by[unix.IFA_LOCAL]; a == nil { // IPv6 without a peer
			a = by[unix.IFA_ADDRESS]
		}
	case unix.RTM_NEWNEIGH, unix.RTM_DELNEIGH:
		a = attrs(unix.SizeofNdMsg)[unix.NDA_DST]
	}
	return index(msg.Data[4:]), a // where the others have it
}

// kernelAddrs is every address of the namespace with all that a replace can
// change, and its lifetimes to 100 s.
func kernelAddrs(t *testing.T) (all []string) {
	t.Helper()
	as, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		t.Error(err)
	}
	round := func(s int) int { return (s + 99) / 100 }
	for _, a := range as {
		all = append(all, fmt.Sprintf("%d %s peer %v flags %#x valid %d preferred %d",
			a.LinkIndex, a.IPNet, a.Peer, a.Flags, round(a.ValidLft), round(a.PreferedLft)))
	}
	slices.Sort(all)
	return all
}

// announceStub replaces the kernel: has is what is on the devices, by index.
func announceStub(t *testing.T, has func() []netlink.Addr, said func(netlink.Addr)) {
	t.Helper()
	list, say := lcpAddrList, lcpAnnounceAddr
	lcpAddrList = func(netlink.Link, int) ([]netlink.Addr, error) { return has(), nil }
	lcpAnnounceAddr = func(a netlink.Addr) error { said(a); return nil }
	t.Cleanup(func() { lcpAddrList, lcpAnnounceAddr = list, say })
}

func onTwin(p *lcpPair, a netip.Prefix) netlink.Addr {
	return netlink.Addr{IPNet: prefixIPNet(a), LinkIndex: p.vif, ValidLft: math.MaxUint32, PreferedLft: math.MaxUint32}
}

// The announcements come 1, 5 and 15 s after the start, read the configuration
// of that moment, and end with the manager.
func TestLCPAnnounceAgainTimes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, m := announceRig(t, 1, false)
		sub := e.active.Load().Effective.Interfaces["trunk"].VLANs[1]
		first, second := sub.Addrs[0], netip.MustParsePrefix("192.0.2.1/24")
		var got []string
		start := time.Now()
		announceStub(t, func() []netlink.Addr { return []netlink.Addr{onTwin(m.pairs[1], first), onTwin(m.pairs[1], second)} },
			func(a netlink.Addr) { got = append(got, fmt.Sprint(time.Since(start), " ", a.IPNet)) })
		go e.lcpAnnounceAgain(m)
		time.Sleep(3 * time.Second)
		e.mu.Lock() // a commit: another address in place of the first
		sub.Addrs = []netip.Prefix{second}
		e.mu.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		if want := []string{"1s 10.0.1.1/24", "5s 192.0.2.1/24", "15s 192.0.2.1/24"}; !slices.Equal(got, want) {
			t.Errorf("announced %q, want %q", got, want)
		}

		got, start = nil, time.Now()
		go e.lcpAnnounceAgain(m)
		time.Sleep(2 * time.Second)
		close(m.done) // synctest fails the test if the goroutine stays
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(got) != 1 {
			t.Errorf("after linux-cp stopped it announced %q", got)
		}
	})
}

// Many twins are done in portions, with the engine lock free in between, and a
// manager that was replaced meanwhile announces nothing more.
func TestLCPAnnounceAgainInPortions(t *testing.T) {
	e, m := announceRig(t, 3*lcpAnnounceBatch, false)
	var all []netlink.Addr
	for i, p := range m.pairs {
		all = append(all, onTwin(p, e.active.Load().Effective.Interfaces["trunk"].VLANs[wire.VLAN(i)].Addrs[0]))
	}
	reads, said := 0, 0
	var once sync.Once
	replaced := make(chan struct{})
	announceStub(t, func() []netlink.Addr { reads++; return all }, func(netlink.Addr) {
		said++
		once.Do(func() {
			go func() { // a commit that waits for the lock gets it before the end
				e.mu.Lock()
				e.lcp = nil
				e.mu.Unlock()
				close(replaced)
			}()
			time.Sleep(20 * time.Millisecond)
		})
	})
	e.lcpAnnounce(m)
	select {
	case <-replaced:
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting commit never had the lock")
	}
	if said != lcpAnnounceBatch || reads != 1 {
		t.Errorf("%d of %d addresses announced in %d portions before the waiting commit had the lock, want %d in 1", said, len(all), reads, lcpAnnounceBatch)
	}
	e.lcp, said = m, 0
	e.lcpAnnounce(m)
	if said != len(all) {
		t.Errorf("%d of %d addresses announced", said, len(all))
	}
}

// A list that the kernel calls interrupted is good when it has all addresses of
// the twins, and read again when it does not: another program's changes do not
// cost a twin its announcement. What is not listed in the end is said once.
func TestLCPAnnounceAgainInterrupted(t *testing.T) {
	intr := netlink.ErrDumpInterrupted
	type list = []netlink.Addr
	for _, c := range []struct {
		name          string
		read          func(n int, all list) (list, error) // n counts from 1
		reads, missed int
	}{
		{"always, with all addresses", func(_ int, all list) (list, error) { return all, intr }, 3, 0},
		{"twice, with one address", func(n int, all list) (list, error) {
			if n%3 != 0 {
				return all[:1], intr
			}
			return all, nil
		}, 9, 0},
		{"always, without one address", func(_ int, all list) (list, error) { return all[1:], intr }, 2 + lcpAnnounceTries, 1},
		{"not interrupted, without one address", func(_ int, all list) (list, error) { return all[1:], nil }, 3, 0}, // it is gone
		{"another error, once", func(n int, all list) (list, error) {
			if n == 2 {
				return nil, errors.New("no buffer space")
			}
			return all, nil
		}, 3, lcpAnnounceBatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, m := announceRig(t, 3*lcpAnnounceBatch, false)
				var log bytes.Buffer
				m.log = slog.New(slog.NewTextHandler(&log, nil)) // no debug lines
				var all list
				for i, p := range m.pairs {
					all = append(all, onTwin(p, e.active.Load().Effective.Interfaces["trunk"].VLANs[wire.VLAN(i)].Addrs[0]))
				}
				reads, said := 0, map[int]int{}
				announceStub(t, nil, func(a netlink.Addr) { said[a.LinkIndex]++ })
				lcpAddrList = func(netlink.Link, int) (list, error) { reads++; return c.read(reads, all) }
				e.lcpAnnounce(m)
				want := len(all) - c.missed
				if strings.HasPrefix(c.name, "not") {
					want--
				}
				if reads != c.reads || len(said) != want {
					t.Errorf("%d reads and %d of %d addresses announced, want %d and %d", reads, len(said), len(all), c.reads, want)
				}
				for vif, n := range said {
					if n != 1 {
						t.Errorf("the address on device %d was announced %d times", vif, n)
					}
				}
				lines := 0
				if c.missed > 0 {
					lines = 1
				}
				if l := log.String(); strings.Count(l, "\n") != lines || lines == 1 && !strings.Contains(l, fmt.Sprintf(" addresses=%d ", c.missed)) {
					t.Errorf("the log says %q, want %d line(s) for %d addresses", l, lines, c.missed)
				}
			})
		})
	}
}

// An address that has expired is left to expire, and one that cannot be
// announced does not keep the others from it.
func TestLCPAnnounceAgainSkips(t *testing.T) {
	e, m := announceRig(t, 3, false)
	m.log = slog.New(slog.DiscardHandler)
	var all []netlink.Addr
	for i := uint16(1); i <= 3; i++ {
		all = append(all, onTwin(m.pairs[i], e.active.Load().Effective.Interfaces["trunk"].VLANs[wire.VLAN(i)].Addrs[0]))
	}
	all[1].ValidLft, all[1].PreferedLft = 0, 0
	var got []int
	announceStub(t, func() []netlink.Addr { return all }, nil)
	lcpAnnounceAddr = func(a netlink.Addr) error {
		if got = append(got, a.LinkIndex); len(got) == 1 {
			return unix.ENODEV
		}
		return nil
	}
	e.lcpAnnounce(m)
	if want := []int{m.pairs[1].vif, m.pairs[3].vif}; !slices.Equal(got, want) {
		t.Errorf("announced on the devices %v, want %v", got, want)
	}
}
