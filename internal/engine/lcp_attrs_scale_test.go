package engine

import (
	"errors"
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Every commit syncs the MTU and addresses of every linux-cp twin. It asked
// the kernel for each twin's addresses separately, and the kernel's answer to
// "the addresses of this link" is every address in the namespace: N twins
// read N*N addresses under the engine lock. A hostname change on a router
// with 4000 VLAN twins took 15 s.

// inOwnNetns runs fn on a thread in a fresh network namespace. The thread is
// never unlocked, so the runtime destroys it (and the namespace) afterwards.
func inOwnNetns(t *testing.T, fn func()) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: creates a network namespace")
	}
	done := make(chan struct{})
	var failed error
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			failed = err
			return
		}
		fn()
	}()
	<-done
	if failed != nil {
		t.Fatalf("unshare: %v", failed)
	}
}

func TestLCPAttrSyncReadsAddressesOnce(t *testing.T) {
	const n = 64
	inOwnNetns(t, func() {
		m := &lcpManager{pairs: map[uint16]*lcpPair{}}
		cfg := &config.Config{Interfaces: map[string]*config.Interface{
			"trunk": {VLANs: map[wire.VLAN]*config.Subinterface{}},
		}}
		old := &config.Config{Interfaces: map[string]*config.Interface{
			"trunk": {VLANs: map[wire.VLAN]*config.Subinterface{}},
		}}
		addr := func(i int) netip.Prefix {
			return netip.MustParsePrefix(fmt.Sprintf("10.%d.%d.1/24", 100+i/256, i%256))
		}
		stale := netip.MustParsePrefix("192.0.2.1/24")
		late := netip.MustParsePrefix("198.51.100.1/24")
		links := map[wire.VLAN]netlink.Link{}
		for i := 0; i < n; i++ {
			vid := wire.VLAN(i + 2)
			name := fmt.Sprintf("tw%d", i)
			if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: 1500}}); err != nil {
				t.Errorf("add %s: %v", name, err)
				return
			}
			l, err := netlink.LinkByName(name)
			if err != nil {
				t.Errorf("%s: %v", name, err)
				return
			}
			links[vid] = l
			if err := addLinkAddr(l, addr(i)); err != nil {
				t.Errorf("address on %s: %v", name, err)
				return
			}
			want := []netip.Prefix{addr(i)}
			had := []netip.Prefix{addr(i)}
			switch i {
			case 3: // the old config had one more, and the twin still holds it
				had = append(had, stale)
				if err := addLinkAddr(l, stale); err != nil {
					t.Errorf("stale address: %v", err)
					return
				}
			case 5: // the new config has one more
				want = append(want, late)
			}
			cfg.Interfaces["trunk"].VLANs[vid] = &config.Subinterface{Addrs: want}
			old.Interfaces["trunk"].VLANs[vid] = &config.Subinterface{Addrs: had}
			m.pairs[uint16(vid)] = &lcpPair{name: name, host: name, vif: l.Attrs().Index, table: "main",
				lif: config.LogicalIf{Device: "trunk", VLAN: vid}}
		}

		dumps, perLink := 0, 0
		real := lcpAddrList
		lcpAddrList = func(l netlink.Link, family int) ([]netlink.Addr, error) {
			if l == nil {
				dumps++
			} else {
				perLink++
			}
			return real(l, family)
		}
		defer func() { lcpAddrList = real }()

		e := &Engine{}
		e.syncLinuxCPAttrsLocked(m, old, cfg)
		if len(e.lcpProblems) != 0 {
			t.Errorf("problems: %v", e.lcpProblems)
		}
		if dumps != 1 || perLink != 0 {
			t.Errorf("%d twins: %d namespace dumps and %d per-twin lists, want 1 and 0", n, dumps, perLink)
		}
		holds := func(vid wire.VLAN) map[netip.Prefix]bool {
			out := map[netip.Prefix]bool{}
			cur, _ := real(links[vid], netlink.FAMILY_V4)
			for _, a := range cur {
				if p, ok := netlinkPrefix(a.IPNet); ok {
					out[p] = true
				}
			}
			return out
		}
		if h := holds(5); h[stale] || len(h) != 1 { // vid 5 is i=3
			t.Errorf("the address deleted from the config is still on its twin: %v", h)
		}
		if h := holds(7); !h[late] || len(h) != 2 { // vid 7 is i=5
			t.Errorf("the address added to the config did not reach its twin: %v", h)
		}
		if h := holds(2); len(h) != 1 || !h[addr(0)] {
			t.Errorf("an unchanged twin changed: %v", h)
		}

		// A dump that does not complete must not be believed: every twin is
		// then asked for itself, and nothing is re-added or removed.
		dumps, perLink = 0, 0
		lcpAddrList = func(l netlink.Link, family int) ([]netlink.Addr, error) {
			if l == nil {
				dumps++
				return nil, errors.New("dump interrupted")
			}
			perLink++
			return real(l, family)
		}
		e.syncLinuxCPAttrsLocked(m, cfg, cfg)
		if dumps != 1 || perLink != n {
			t.Errorf("after a failed dump: %d dumps and %d per-twin lists, want 1 and %d", dumps, perLink, n)
		}
		if h := holds(7); len(h) != 2 {
			t.Errorf("the fallback changed a twin: %v", h)
		}
	})
}
