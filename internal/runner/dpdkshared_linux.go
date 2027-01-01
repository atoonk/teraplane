//go:build linux && cgo && dpdk && amd64

package runner

// Forwarding between dpdk ports without a copy. With TERAPLANE_DPDK_INPLACE=1 each worker has one arena, frame
// memory that all of its dpdk ports receive into and send from, and the graph's buffer pool is that memory. A
// packet stays where the first card put it. Without the variable nothing here runs.

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/atoonk/packetio"
	pktdpdk "github.com/atoonk/packetio/dpdk"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/pktio"
)

// The graph reads and writes a packet's record where packetio has it. If the two differ, one of these is negative and
// this does not compile.
const (
	_ = -uint(unsafe.Sizeof(dataplane.PacketBuffer{}) ^ unsafe.Sizeof(pktdpdk.Packet{}))
	_ = -uint(unsafe.Offsetof(dataplane.PacketBuffer{}.DataOff) ^ unsafe.Offsetof(pktdpdk.Packet{}.Offset))
	_ = -uint(unsafe.Offsetof(dataplane.PacketBuffer{}.Length) ^ unsafe.Offsetof(pktdpdk.Packet{}.Length))
	_ = -uint(unsafe.Offsetof(dataplane.PacketBuffer{}.InputIf) ^ unsafe.Offsetof(pktdpdk.Packet{}.Tag))
	_ = -uint(unsafe.Offsetof(dataplane.PacketBuffer{}.OutputIf) ^ unsafe.Offsetof(pktdpdk.Packet{}.Options))
	_ = -uint(unsafe.Offsetof(dataplane.PacketBuffer{}.L3Off) ^ unsafe.Offsetof(pktdpdk.Packet{}.User))
)

// sharedMemory is the arenas of all workers, by worker.
type sharedMemory struct {
	arenas []*pktdpdk.Arena
	pools  []*dataplane.BufferPool
	ports  int // how many took them
	links  []sharedLink
}

// sharedLink is a port that has been opened without waiting for its link.
type sharedLink struct {
	name, device string
	read         func() (up bool, speedMbps uint32, err error)
}

// dpdkLinkWait is how long the ports together may take to get their links, as long as packetio waits for one.
const dpdkLinkWait = 9 * time.Second

// awaitDpdkLinks is called once all ports are open. A port in an arena that others use already is opened without waiting
// for its link, because the others would stand still. Here no worker runs yet, and a commit that returned before the links are
// there would be one after which the router does not forward.
//
// Workers whose ports all copy have no use for the shared memory, so it is given back.
func (r *Runner) awaitDpdkLinks() {
	if r.unshareDpdkMemory(); r.dpdkShared == nil {
		return
	}
	for _, l := range awaitLinks(r.dpdkShared.links, dpdkLinkWait) {
		slog.Warn("dpdk: link is down at open", "interface", l.name, "device", l.device,
			"note", "a vdev or an unplugged port; forwarding waits for carrier")
	}
	r.dpdkShared.links = nil
}

// awaitLinks returns the links that are still down after the timeout. One that cannot be read is not waited for.
func awaitLinks(links []sharedLink, timeout time.Duration) (down []sharedLink) {
	for end := time.Now().Add(timeout); ; time.Sleep(20 * time.Millisecond) {
		down = nil
		for _, l := range links {
			if up, _, err := l.read(); err == nil && !up {
				down = append(down, l)
			}
		}
		if len(down) == 0 || !time.Now().Before(end) {
			return down
		}
	}
}

// graphFrames is how many of a worker's frames are for the graph: what is on its way through it, what waits for a
// neighbour's address, and what is at hand for packets of its own. They have room for as many bytes as those
// of a worker that copies its packets. The frames are larger, so where super-frames size the pool there are fewer of them,
// half as many in most cases. The queues' frames come on top.
func (r *Runner) graphFrames(cfg *config.Config) int {
	const beside = 320 // of a frame, what is not for a packet
	return max(8192, workerPoolSize(cfg, dpdkFrameSizeFor(r.poolBufSize)-beside))
}

// dpdkDepth is the length of each ring. It is packetio's default, and only counted with here: another number makes no
// other rings.
const dpdkDepth = 1024

// shareDpdkMemory is called before the ports are opened, if each of so many workers has queue k of every dpdk port to
// itself, k being its number. For any other plan it is called with 0 workers.
func (r *Runner) shareDpdkMemory(cfg *config.Config, workers int) error {
	if !r.shareDpdk {
		return nil
	}
	ports := 0
	for _, ifc := range cfg.Interfaces {
		if ifc.Driver == "dpdk" {
			ports++
		}
	}
	if ports == 0 {
		return nil
	}
	if workers == 0 {
		slog.Warn("dpdk: packets are copied", "why", "not every worker has a queue of its own on every interface")
		return nil
	}
	s := &sharedMemory{}
	// What the graph leaves to the cards: two refills of each receive ring, and one whole ring. A Mellanox card that once
	// found no frame asks for its whole ring in one go, and until it gets that it receives nothing.
	reserve := ports*128 + dpdkDepth
	frames := r.graphFrames(cfg) + ports*2*(dpdkDepth+64) + reserve
	opts := append([]pktdpdk.Option{pktdpdk.WithFrameSize(dpdkFrameSizeFor(r.poolBufSize))}, dpdkEALOptions(cfg)...)
	dpdkEALStarted.Store(true)
	node := dpdkNode(cfg)
	for range workers {
		a, err := pktdpdk.NewArena(frames, node, opts...)
		if err != nil && node >= 0 && dpdkMemoryHint(err.Error()) != "" {
			a, err = pktdpdk.NewArena(frames, -1, opts...) // slower than near the cards, and better than a copy
		}
		if err != nil {
			s.close()
			if errors.Is(err, packetio.ErrUnsupported) || dpdkMemoryHint(err.Error()) != "" {
				slog.Info("dpdk: packets are copied", "why", err)
				return nil
			}
			return fmt.Errorf("dpdk: the workers' packet memory: %w", dpdkOpenError{err})
		}
		s.arenas = append(s.arenas, a)
		mem, first, stride := a.Memory()
		metas := a.Packets()
		pool, err := dataplane.NewSharedPool(unsafe.Slice((*dataplane.PacketBuffer)(unsafe.Pointer(&metas[0])), len(metas)),
			mem[first:], len(a.Frame(0)), stride, a, reserve)
		if err != nil {
			s.close()
			return err
		}
		s.pools = append(s.pools, pool)
	}
	r.dpdkShared = s
	r.closeAll = append(r.closeAll, s.close) // closeAll goes backwards, so this is after the ports
	return nil
}

// unshareDpdkMemory gives the shared memory back if no port has taken it, and reports whether it did.
func (r *Runner) unshareDpdkMemory() bool {
	s := r.dpdkShared
	if s == nil || s.ports > 0 {
		return false
	}
	slog.Info("dpdk: packets are copied", "why", "no dpdk port can use the workers' packet memory")
	if err := s.close(); err != nil {
		slog.Warn("dpdk: giving back the workers' packet memory", "err", err)
	}
	r.dpdkShared = nil
	return true
}

func (s *sharedMemory) close() error {
	var errs []error
	for i, a := range s.arenas {
		if i < len(s.pools) {
			_, _ = a.Recover(nil) // the worker is gone
		}
		errs = append(errs, a.Close())
	}
	s.arenas, s.pools = nil, nil
	return errors.Join(errs...)
}

// dpdkNode is the memory node that all dpdk ports are on, or -1 if they are on several or it is not known.
func dpdkNode(cfg *config.Config) int {
	node := -1
	for name, ifc := range cfg.Interfaces {
		if ifc.Driver != "dpdk" {
			continue
		}
		device, _ := dpdkDeviceString(name, ifc, 1, 1)
		n, ok := deviceNode(device)
		if !ok || node >= 0 && n != node {
			return -1
		}
		node = n
	}
	return node
}

// deviceNode is the memory node of a PCI device or of a netdev, if the machine says so.
var deviceNode = func(device string) (int, bool) {
	for _, dir := range []string{"/sys/bus/pci/devices/" + device, "/sys/class/net/" + device + "/device"} {
		if b, err := os.ReadFile(filepath.Join(dir, "numa_node")); err == nil {
			n, err := strconv.Atoi(strings.TrimSpace(string(b)))
			return n, err == nil && n >= 0
		}
	}
	return -1, false
}

// workerPool is the pool for worker k's graph, or nil for one of its own.
func (r *Runner) workerPool(k int) *dataplane.BufferPool {
	if s := r.dpdkShared; s != nil && s.ports > 0 {
		return s.pools[k]
	}
	return nil
}

// arenaQueues are a device's queues in the workers' arenas, or nil if it is to have its own memory.
func (r *Runner) arenaQueues(rx, tx int) []pktdpdk.ArenaQueues {
	s := r.dpdkShared
	if s == nil || tx != len(s.arenas) || rx > tx {
		return nil
	}
	out := make([]pktdpdk.ArenaQueues, tx)
	for k := range out {
		out[k] = pktdpdk.ArenaQueues{Arena: s.arenas[k], Tx: 1}
		if k < rx {
			out[k].Rx = 1
		}
	}
	return out
}

// dpdkPort is queue q of a device as a port of the graph, whichever way it was opened.
func (r *Runner) dpdkPort(name string, dev *pktdpdk.Device, q int) *pktio.Port {
	tx := dev.ArenaTx(q)
	if tx == nil {
		return pktio.NewPortOnQueue(name, dev, q)
	}
	var rx pktio.SharedRx // not a nil *ArenaRx in it
	if q := dev.ArenaRx(q); q != nil {
		rx = q
	}
	caps := dev.Capabilities()
	mtu := r.PoolMTUCeiling() // what the device was opened with, see openDpdkDevice
	if most, ok := r.portMTUCap[name]; ok {
		mtu = min(mtu, most)
	}
	caps.MaxFrameSize = min(caps.MaxFrameSize, mtu+14+2*4) // with two tags; Send refuses a whole batch for one that is longer
	return pktio.NewSharedPort(name, q, caps, rx, tx, r.dpdkShared.pools[q])
}
