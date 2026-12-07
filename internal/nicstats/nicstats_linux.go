// Package nicstats reads NIC-level drop counters that live only in the driver's
// private ethtool -S statistics (not in the standard netdev counters and not in
// the AF_XDP XDP_STATISTICS): rx_out_of_buffer and rx_discards_phy on mlx5, the
// packets a NIC sheds at its receive ring BEFORE the datapath ever sees them.
// At high pps that is the dominant loss, and no dataplane counter can show it,
// so a forwarding monitor that omits it reads as lossless while the wire is not.
//
// Best-effort by design: any driver that does not expose these names, or any
// ioctl failure, yields 0. It never returns an error that could break the
// interface listing.
package nicstats

import (
	"encoding/binary"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ethtoolGDRVINFO  = 0x00000003
	ethtoolGSTRINGS  = 0x0000001b
	ethtoolGSTATS    = 0x0000001d
	ethSSStats       = 1
	ethGStringLen    = 32
	drvinfoNStatsOff = 180 // offset of n_stats in struct ethtool_drvinfo
	drvinfoSize      = 196
)

// dropNames are the private-stat names summed into the NIC ingress-drop total,
// in driver preference order. mlx5 uses the first two; other drivers that name
// their receive-ring overflow differently can be added here.
var dropNames = []string{"rx_out_of_buffer", "rx_discards_phy"}

type resolved struct {
	nStats  int
	indices []int // indices into the stats array for the dropNames present
}

var (
	mu    sync.Mutex
	fd    int = -1
	cache     = map[string]*resolved{} // ifname -> resolved indices (names never change)
)

// Drops returns the sum of the NIC's private receive-drop counters for ifname,
// or 0 if the driver does not expose them or anything fails.
func Drops(ifname string) uint64 {
	mu.Lock()
	defer mu.Unlock()
	if fd < 0 {
		s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
		if err != nil {
			return 0
		}
		fd = s
	}
	r := cache[ifname]
	if r == nil {
		r = resolve(ifname)
		cache[ifname] = r // cache even an empty result: a driver without these names stays cheap
	}
	if len(r.indices) == 0 {
		return 0
	}
	vals := make([]byte, 8+r.nStats*8)
	binary.LittleEndian.PutUint32(vals[0:4], ethtoolGSTATS)
	binary.LittleEndian.PutUint32(vals[4:8], uint32(r.nStats))
	if ioctl(ifname, vals) != nil {
		return 0
	}
	var sum uint64
	for _, idx := range r.indices {
		off := 8 + idx*8
		if off+8 <= len(vals) {
			sum += binary.LittleEndian.Uint64(vals[off : off+8])
		}
	}
	return sum
}

// resolve reads the stat count and names once per interface and records the
// indices of the drop counters that are present.
func resolve(ifname string) *resolved {
	drv := make([]byte, drvinfoSize)
	binary.LittleEndian.PutUint32(drv[0:4], ethtoolGDRVINFO)
	if ioctl(ifname, drv) != nil {
		return &resolved{}
	}
	// mlx5 exposes per-queue stats, so a 63-queue NIC has several thousand;
	// the cap is only a sanity bound against a garbage read, not a real limit.
	n := int(binary.LittleEndian.Uint32(drv[drvinfoNStatsOff : drvinfoNStatsOff+4]))
	if n <= 0 || n > 1<<20 {
		return &resolved{}
	}
	strs := make([]byte, 12+n*ethGStringLen)
	binary.LittleEndian.PutUint32(strs[0:4], ethtoolGSTRINGS)
	binary.LittleEndian.PutUint32(strs[4:8], ethSSStats)
	binary.LittleEndian.PutUint32(strs[8:12], uint32(n))
	if ioctl(ifname, strs) != nil {
		return &resolved{}
	}
	r := &resolved{nStats: n}
	for i := 0; i < n; i++ {
		off := 12 + i*ethGStringLen
		name := strings.TrimRight(string(strs[off:off+ethGStringLen]), "\x00")
		for _, want := range dropNames {
			if name == want {
				r.indices = append(r.indices, i)
			}
		}
	}
	return r
}

// ioctl issues one SIOCETHTOOL with buf as the ethtool command block. buf must
// begin with the u32 command already set.
func ioctl(ifname string, buf []byte) error {
	var ifr [40]byte
	copy(ifr[:15], ifname)
	*(*uintptr)(unsafe.Pointer(&ifr[16])) = uintptr(unsafe.Pointer(&buf[0]))
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr[0])))
	runtime.KeepAlive(buf)
	if e != 0 {
		return e
	}
	return nil
}
