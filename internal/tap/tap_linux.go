// Package tap wraps a Linux TAP device (/dev/net/tun, IFF_TAP) as a plain
// read/write handle for full Ethernet frames. It is the kernel side of the Linux
// Control Plane: teraplane mirrors a dataplane interface to a TAP so an unmodified
// routing daemon (FRR/BIRD) can run on it. The TAP is non-persistent, so it
// disappears when teraplane exits (auto-cleanup).
//
// Reads/writes use a raw fd (unix.Read/Write), not an *os.File: each TAP reader
// goroutine blocks its own OS thread on its own fd. Wrapping in os.File routes
// reads through Go's netpoller, which does not reliably poll /dev/net/tun --
// with two TAPs one reader can silently stop receiving.
//
// The fd is NONBLOCKING and Read parks in poll(2) on {tap fd, an eventfd}, so a
// blocked reader can be interrupted: Shutdown writes the eventfd and Read
// returns ErrShutdown. This exists because closing a tun fd does NOT unblock a
// blocked read on Linux -- the in-flight read pins the file, the tun name stays
// claimed, and a Linux Control Plane REBUILD (an ordinary commit that changes
// lcp topology) failed its reopen with EBUSY on any TAP that happened to be
// idle. The original design closed TAPs only at process exit, where the leak
// did not matter; runtime rebuilds made it a commit-time failure.
package tap

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ErrShutdown is returned by Read and Write once Shutdown has been called.
var ErrShutdown = errors.New("tap: shut down")

// TAP is an open TAP device (raw fd) plus its netlink link handle.
type TAP struct {
	fd   int
	evfd int // eventfd; written by Shutdown to wake a parked Read
	name string
	link netlink.Link
	down atomic.Bool // Shutdown called; Read/Write refuse from here on
	// ctl is held across an ioctl on fd and across the close of fd. SetCarrier
	// is called from a goroutine teardown does not wait for, and an ioctl on
	// a closed fd number reaches whatever was opened next.
	ctl sync.Mutex
}

// ifReq mirrors struct ifreq for the TUNSETIFF ioctl.
type ifReq struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [40 - unix.IFNAMSIZ - 2]byte
}

// Open creates (or attaches to) a TAP named name and returns a handle. The device
// is created down and unconfigured; set MAC/MTU/addresses, then Up.
func Open(name string) (*TAP, error) {
	if len(name) == 0 || len(name) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("tap: bad name %q", name)
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("tap: open /dev/net/tun: %w", err)
	}
	var req ifReq
	copy(req.Name[:], name)
	req.Flags = unix.IFF_TAP | unix.IFF_NO_PI
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req))); errno != 0 {
		unix.Close(fd)
		return nil, fmt.Errorf("tap: TUNSETIFF %q: %w", name, errno)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tap: set nonblocking %q: %w", name, err)
	}
	evfd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tap: eventfd for %q: %w", name, err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		unix.Close(fd)
		unix.Close(evfd)
		return nil, fmt.Errorf("tap: find %q: %w", name, err)
	}
	return &TAP{fd: fd, evfd: evfd, name: name, link: link}, nil
}

// SetMAC sets the TAP's hardware address (mirror the dataplane interface MAC so the
// daemon's frames carry the router's MAC).
func (t *TAP) SetMAC(mac [6]byte) error {
	return netlink.LinkSetHardwareAddr(t.link, net.HardwareAddr(mac[:]))
}

// SetMTU sets the TAP's MTU.
func (t *TAP) SetMTU(mtu int) error { return netlink.LinkSetMTU(t.link, mtu) }

// Up brings the TAP administratively up, with duplicate address detection off
// first (DisableDAD) so its link-local address is usable the moment it exists.
// A failure to turn DAD off is reported but does not keep the TAP down: a
// read-only /proc/sys costs a slow first IPv6 session, not the interface.
func (t *TAP) Up() error {
	dadErr := DisableDAD(t.link.Attrs().Name)
	if err := netlink.LinkSetUp(t.link); err != nil {
		return err
	}
	return dadErr
}

// DisableDAD turns IPv6 duplicate address detection off for a linux-cp device
// (a TAP or a VLAN mirror stacked on one). Call it before the device comes up:
// the kernel generates the link-local address on link-up, and with DAD on it
// is tentative for a second. zebra does not report a tentative address, and
// FRR cannot open an IPv6 session without the interface's link-local
// ("nexthop_set failed ... intf lcp-ix0"), so it reset every IPv6 peer that
// connected in that second and waited out its retry timer -- at the IX lab,
// the IPv6 sessions to every BIRD member came up a minute or more after IPv4.
// DAD proves nothing here: the dataplane owns these addresses on the wire.
//
// A device with IPv6 disabled has no such sysctl, and that is not an error.
func DisableDAD(name string) error {
	err := os.WriteFile("/proc/sys/net/ipv6/conf/"+name+"/accept_dad", []byte("0"), 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("tap %s: disable IPv6 DAD: %w", name, err)
	}
	return nil
}

// KeepAddrOnDown makes a linux-cp device keep its global IPv6 addresses when it
// is set administratively down. By default Linux removes them (IPv4 addresses
// stay), and nothing puts them back: `ip link set lcp-X down; ip link set
// lcp-X up`, or FRR's `shutdown` / `no shutdown` on the interface, left the
// twin with IPv4 only while the dataplane still owned the IPv6 address on the
// wire, so every IPv6 session on it stayed down until a restart.
//
// A device with IPv6 disabled has no such sysctl, and that is not an error.
func KeepAddrOnDown(name string) error {
	err := os.WriteFile("/proc/sys/net/ipv6/conf/"+name+"/keep_addr_on_down", []byte("1"), 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("tap %s: keep IPv6 addresses on link down: %w", name, err)
	}
	return nil
}

// SetCarrier switches the TAP's carrier, as pulling or seating a cable does a
// NIC's: the device stays administratively up, reads NO-CARRIER while it is
// off, and the 802.1Q devices stacked on it follow. A TAP is created with its
// carrier on. TUNSETCARRIER is Linux 5.0; an older kernel returns an error and
// the carrier stays on.
func (t *TAP) SetCarrier(on bool) error {
	t.ctl.Lock()
	defer t.ctl.Unlock()
	if t.down.Load() {
		return ErrShutdown
	}
	var v uint32
	if on {
		v = 1
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(t.fd), uintptr(unix.TUNSETCARRIER), uintptr(unsafe.Pointer(&v))); errno != 0 {
		return fmt.Errorf("tap: TUNSETCARRIER %q: %w", t.name, errno)
	}
	return nil
}

// IsUp reports whether the TAP is administratively up (IFF_UP). Re-reads the
// link so it reflects the live kernel state, not the cached handle.
func (t *TAP) IsUp() bool {
	l, err := netlink.LinkByIndex(t.link.Attrs().Index)
	if err != nil {
		return false
	}
	return l.Attrs().Flags&net.FlagUp != 0
}

// AddAddr adds an IP address (with prefix) to the TAP, so a daemon can bind it.
//
// Replace rather than add-and-ignore-EEXIST, for the same reason as the VLAN
// twins (engine/lcp.go addLinkAddr): EEXIST emits no netlink event, so a
// routing daemon that missed the original announcement would never learn the
// address. A non-persistent TAP is normally fresh and cannot hit that case,
// which is precisely why the old code's tolerance was untestable and its story
// unverifiable. One rule for both device kinds is easier to keep true.
//
// IPv6 goes on without duplicate address detection, also as the VLAN twins
// do: the dataplane owns the address on the wire, and while DAD runs the
// address is tentative and a daemon's connect from it fails.
func (t *TAP) AddAddr(p netip.Prefix) error {
	ipnet := &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
	a := &netlink.Addr{IPNet: ipnet}
	if p.Addr().Is6() {
		a.Flags = unix.IFA_F_NODAD
	}
	return netlink.AddrReplace(t.link, a)
}

// Read reads one Ethernet frame the daemon/kernel transmitted on the TAP,
// parking the calling goroutine's OS thread in poll(2) until a frame arrives or
// Shutdown wakes it (then it returns ErrShutdown).
func (t *TAP) Read(b []byte) (int, error) {
	for {
		if t.down.Load() {
			return 0, ErrShutdown
		}
		n, err := unix.Read(t.fd, b)
		if err == nil {
			return n, nil
		}
		if err != unix.EAGAIN && err != unix.EINTR {
			return 0, err
		}
		if err := t.wait(unix.POLLIN); err != nil {
			return 0, err
		}
	}
}

// Write injects one Ethernet frame into the TAP (the daemon/kernel receives it).
// The fd is nonblocking, so a full device queue returns EAGAIN; this is control
// traffic, and the caller's own punt queue already drops under pressure, so the
// frame is dropped rather than the writer parked on a queue the kernel may
// never drain during teardown.
func (t *TAP) Write(b []byte) (int, error) {
	if t.down.Load() {
		return 0, ErrShutdown
	}
	return unix.Write(t.fd, b)
}

// wait parks in poll(2) on the tap fd (for events) plus the shutdown eventfd.
func (t *TAP) wait(events int16) error {
	pfds := []unix.PollFd{
		{Fd: int32(t.fd), Events: events},
		{Fd: int32(t.evfd), Events: unix.POLLIN},
	}
	for {
		_, err := unix.Poll(pfds, -1)
		if err == unix.EINTR {
			continue // Go's SIGURG preemption; not an event
		}
		if err != nil {
			return err
		}
		if pfds[1].Revents != 0 || t.down.Load() {
			return ErrShutdown
		}
		return nil
	}
}

// Shutdown wakes any parked Read and makes every subsequent Read/Write return
// ErrShutdown. It does NOT close the fds -- the caller waits for its reader
// goroutine to exit first, then calls Close, so no fd is ever closed while a
// syscall may still be using it (the fd-reuse race Close-under-Read has).
// Idempotent.
func (t *TAP) Shutdown() {
	if t.down.Swap(true) {
		return
	}
	// An eventfd read/write is a host-order uint64; the value only needs to
	// be nonzero.
	var one [8]byte
	*(*uint64)(unsafe.Pointer(&one[0])) = 1
	_, _ = unix.Write(t.evfd, one[:])
}

// Close destroys the (non-persistent) TAP. Call Shutdown first and wait for the
// reader to exit; closing an fd a reader still polls hands its number to the
// next open (the fd-reuse race).
func (t *TAP) Close() error {
	t.Shutdown()
	t.ctl.Lock()
	defer t.ctl.Unlock()
	err := unix.Close(t.fd)
	_ = unix.Close(t.evfd)
	return err
}

// Name is the Linux interface name.
func (t *TAP) Name() string { return t.name }

// Ifindex is the Linux kernel ifindex (the key the netlink listener maps back).
func (t *TAP) Ifindex() int { return t.link.Attrs().Index }
