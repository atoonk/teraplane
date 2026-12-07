package afxdp

// RX queue reconciliation: an AF_XDP socket binds to ONE queue, and the stock
// xsk_redirect program returns XDP_ABORTED for any queue with no socket in its
// map. So a NIC with more RX queues than we bind does not spread work, it
// DROPS it: RSS puts a share of inbound traffic on queues nobody is reading and
// the program aborts every frame, with no counter, no log and no error.
//
// A physical OSPF trial found this the hard way. eno2 had 4 RX queues, the
// config asked for 1, and the router's AF_XDP receive counter sat at zero while
// its peer transmitted hellos -- multicast hashes by IP src/dst to one queue
// deterministically, so "some traffic" was not missing, ALL of it was. Unicast
// BGP worked on the same wire because a single TCP flow hashes to one queue and
// happened to land on queue 0, and AF_PACKET worked because it taps the netdev
// after the driver has serviced every queue.
//
// Nothing caught it: the guard in OpenMulti compares sockets-created against
// sockets-requested, and every lab runs on veth, which has one RX queue.
//
// So before any socket is created, make the NIC agree with the config: reduce
// its channel count to the number of queues we are about to bind, and restore
// it when the last port on that interface closes. Refusing instead and telling
// the operator to run `ethtool -L` is not enough on its own -- that setting does
// not survive a reboot, so the router would come back deaf with a config that
// still validates.

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ethtoolGChannels = 0x0000003c
	ethtoolSChannels = 0x0000003d
	// struct ethtool_channels is nine u32: cmd, max_rx, max_tx, max_other,
	// max_combined, rx_count, tx_count, other_count, combined_count.
	channelsSize = 9 * 4
	chMaxRx      = 1
	chMaxCombine = 4
	chRxCount    = 5
	chOtherCount = 7
	chCombined   = 8
)

// sysfsRoot is "/sys" in production; tests point it at a fixture tree.
var sysfsRoot = "/sys"

// queueAction is what to do about a NIC whose RX queue count does not match the
// number of queues we are binding.
type queueAction int

const (
	queuesMatch  queueAction = iota // nothing to do
	queuesReduce                    // the NIC has more than we bind: narrow it
	queuesTooFew                    // the NIC has fewer than we need
)

// decideQueues is the whole policy, kept pure so it can be tested without a NIC.
//
// The asymmetry is deliberate. More NIC queues than sockets is a silent
// blackhole and must be corrected. Fewer is an ordinary configuration error
// that the caller reports, because narrowing cannot fix it.
func decideQueues(nicRx, want int) queueAction {
	switch {
	case nicRx <= 0 || want <= 0:
		return queuesMatch // unknowable; leave the NIC alone
	case nicRx == want:
		return queuesMatch
	case nicRx > want:
		return queuesReduce
	default:
		return queuesTooFew
	}
}

// rxQueueCount reports how many RX queues a netdev really has, which is what
// RSS spreads across and therefore what has to be covered by sockets.
func rxQueueCount(ifname string) (int, error) {
	dir := filepath.Join(sysfsRoot, "class", "net", ifname, "queues")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "rx-") {
			n++
		}
	}
	return n, nil
}

// --- ethtool channels -------------------------------------------------------

var (
	ethMu sync.Mutex
	ethFD = -1
)

// ethtoolCmd issues one SIOCETHTOOL with buf as the command block, which must
// already carry its u32 command word. Same shape as internal/nicstats.
func ethtoolCmd(ifname string, buf []byte) error {
	ethMu.Lock()
	if ethFD < 0 {
		s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			ethMu.Unlock()
			return err
		}
		ethFD = s
	}
	fd := ethFD
	ethMu.Unlock()

	var ifr [40]byte
	copy(ifr[:15], ifname)
	*(*uintptr)(unsafe.Pointer(&ifr[16])) = uintptr(unsafe.Pointer(&buf[0]))
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL,
		uintptr(unsafe.Pointer(&ifr[0])))
	runtime.KeepAlive(buf)
	if e != 0 {
		return e
	}
	return nil
}

type channels struct{ raw [channelsSize]byte }

func (c *channels) u32(i int) uint32 {
	return *(*uint32)(unsafe.Pointer(&c.raw[i*4]))
}
func (c *channels) setU32(i int, v uint32) {
	*(*uint32)(unsafe.Pointer(&c.raw[i*4])) = v
}

// combinedMode reports whether this driver expresses its queues as COMBINED
// channels (ixgbe, mlx5, most modern NICs) rather than separate rx/tx counts.
// Which field to write depends on it, and writing the wrong one is silently
// ignored by the driver.
func (c *channels) combinedMode() bool { return c.u32(chMaxCombine) > 0 }

func getChannels(ifname string) (*channels, error) {
	var c channels
	c.setU32(0, ethtoolGChannels)
	if err := ethtoolCmd(ifname, c.raw[:]); err != nil {
		return nil, err
	}
	return &c, nil
}

// setChannels narrows (or restores) the interface's queue count to n.
func setChannels(ifname string, n int) error {
	c, err := getChannels(ifname)
	if err != nil {
		return fmt.Errorf("read channels: %w", err)
	}
	if c.combinedMode() {
		if max := int(c.u32(chMaxCombine)); n > max {
			return fmt.Errorf("%d combined channels requested, the driver allows %d", n, max)
		}
		c.setU32(chCombined, uint32(n))
	} else {
		if max := int(c.u32(chMaxRx)); n > max {
			return fmt.Errorf("%d rx channels requested, the driver allows %d", n, max)
		}
		c.setU32(chRxCount, uint32(n))
	}
	c.setU32(0, ethtoolSChannels)
	if err := ethtoolCmd(ifname, c.raw[:]); err != nil {
		return err
	}
	// Confirm rather than assume: a driver may clamp silently.
	got, err := rxQueueCount(ifname)
	if err == nil && got != n {
		return fmt.Errorf("asked for %d rx queues, the NIC reports %d", n, got)
	}
	return nil
}

// --- reconcile / restore ----------------------------------------------------

type queueTuning struct {
	ifname string
	saved  int // the RX queue count before we narrowed it
	now    int // what it was narrowed to
}

type queueRef struct {
	t *queueTuning
	n int
}

var (
	queueMu   sync.Mutex
	queueRefs = map[string]*queueRef{}
)

// reconcileQueues makes the NIC's RX queue count match the number of queues
// about to be bound, and returns a handle that restores it on close.
//
// A nil handle means nothing was changed, which is the common case: it is a
// no-op when the counts already agree, and on veth (one RX queue) it never
// fires at all -- which is exactly why the lab suite never caught the bug this
// exists to prevent.
func reconcileQueues(ifname string, want int) (*queueTuning, error) {
	have, err := rxQueueCount(ifname)
	if err != nil {
		// No sysfs view of the queues (an unusual netdev). Leave it alone
		// rather than guess; the bind either works or fails loudly below.
		return nil, nil
	}
	act := decideQueues(have, want)
	if act == queuesTooFew {
		return nil, fmt.Errorf("afxdp %s: the NIC has %d rx queues but %d were requested; "+
			"lower `queues` or raise the NIC's channel count (ethtool -L %s combined %d)",
			ifname, have, want, ifname, want)
	}

	queueMu.Lock()
	defer queueMu.Unlock()
	// Checked before the queuesMatch early-out, for the same reason as the VLAN
	// twin: a second port on this interface sees the queue count ALREADY
	// narrowed, so decideQueues says "match" and it would take out no
	// reference -- and the first port's Close would then widen the NIC back
	// underneath it, sending its traffic to queues nobody is reading.
	if ref, ok := queueRefs[ifname]; ok {
		ref.n++ // another port on this interface already narrowed it
		return ref.t, nil
	}
	if act == queuesMatch {
		return nil, nil
	}
	// Written before the change: a crash between the two must not lose the
	// original count (hostjournal_linux.go).
	journalRecord(journalEntry{Ifname: ifname, Kind: jChannels, Queues: have})
	if err := setChannels(ifname, want); err != nil {
		journalForget(ifname, jChannels)
		return nil, fmt.Errorf("afxdp %s: the NIC has %d rx queues but only %d would be bound, "+
			"so RSS would silently drop traffic on the other %d (XDP_ABORTED, uncounted). "+
			"Narrowing it failed: %v. Run `ethtool -L %s combined %d` -- note that is NOT "+
			"persistent across a reboot -- or set `queues %d` with %d cores",
			ifname, have, want, have-want, err, ifname, want, have, have)
	}
	t := &queueTuning{ifname: ifname, saved: have, now: want}
	queueRefs[ifname] = &queueRef{t: t, n: 1}
	// Say it, and say the consequence: "reduced channels 4 -> 1" on its own
	// reads like tuning rather than the correctness fix it is.
	slog.Warn("afxdp: narrowed the NIC to match the bound queues", "detail", t.String())
	return t, nil
}

// restore puts the interface's original RX queue count back once the last port
// using it has closed. Safe on a nil receiver so callers need no check.
func (t *queueTuning) restore() {
	if t == nil {
		return
	}
	queueMu.Lock()
	defer queueMu.Unlock()
	ref, ok := queueRefs[t.ifname]
	// Match the handle, not just the name -- see the VLAN twin's restore().
	if !ok || ref.t != t {
		return
	}
	if ref.n--; ref.n > 0 {
		return
	}
	delete(queueRefs, t.ifname)
	_ = setChannels(t.ifname, t.saved)
	journalForget(t.ifname, jChannels)
}

// queueNote is the line worth logging when the NIC was narrowed: it states the
// consequence, not just the change, because "reduced channels 4 -> 1" on its
// own reads like tuning rather than the correctness fix it is.
func (t *queueTuning) String() string {
	if t == nil {
		return ""
	}
	return fmt.Sprintf("%s: rx queues %d -> %d to match the bound AF_XDP sockets "+
		"(a queue with no socket has its traffic dropped, not spread)",
		t.ifname, t.saved, t.now)
}

// PreflightQueues checks, without changing anything, that ifname has EXACTLY
// want RX queues, and says how to fix it when it does not.
//
// This is the strict counterpart of reconcileQueues for topologies where
// narrowing the NIC is not an acceptable answer: when several interfaces are
// bound queue-for-queue to the same workers, every one of them has to already
// be the configured width. For a NIC the mismatch means RSS is not aligned
// with the bound sockets (the silent-blackhole case reconcileQueues was built
// for); for a veth it means `numrxqueues` was never given, which would quietly
// leave a single-queue device behind the multi-queue config.
func PreflightQueues(ifname string, want int) error {
	have, err := rxQueueCount(ifname)
	if err != nil {
		return fmt.Errorf("afxdp %s: cannot read its rx queue count: %w", ifname, err)
	}
	if have == want {
		return nil
	}
	return fmt.Errorf("afxdp %s: has %d rx queues but the config binds %d; in a multi-interface "+
		"multi-queue topology every interface must already match (nothing is narrowed). "+
		"For a NIC: `ethtool -L %s combined %d` (not persistent across reboots). For a veth: "+
		"create it with `ip link add ... numrxqueues %d numtxqueues %d`",
		ifname, have, want, ifname, want, want, want)
}
