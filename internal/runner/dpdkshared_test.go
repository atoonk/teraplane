//go:build linux && cgo && dpdk && amd64

package runner

import (
	"errors"
	"testing"
	"time"

	"github.com/atoonk/packetio"
	pktdpdk "github.com/atoonk/packetio/dpdk"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestAwaitLinks: it waits until the last link is there, for a link that cannot
// be read not at all, and for one that does not come until the time is over.
func TestAwaitLinks(t *testing.T) {
	after := func(reads int) sharedLink {
		n := 0
		return sharedLink{name: "late", read: func() (bool, uint32, error) { n++; return n > reads, 0, nil }}
	}
	unknown := sharedLink{name: "unknown", read: func() (bool, uint32, error) { return false, 0, errors.New("unknown") }}
	never := sharedLink{name: "never", read: func() (bool, uint32, error) { return false, 0, nil }}

	last := after(4)
	if down := awaitLinks([]sharedLink{after(0), last, unknown}, time.Minute); len(down) != 0 {
		t.Errorf("%d are down", len(down))
	}
	if up, _, _ := last.read(); !up {
		t.Error("it did not wait for the last link")
	}
	start := time.Now()
	down := awaitLinks([]sharedLink{after(1), never, unknown}, 100*time.Millisecond)
	if took := time.Since(start); len(down) != 1 || down[0].name != "never" || took < 100*time.Millisecond {
		t.Errorf("%d are down after %v", len(down), took)
	}
	if len(awaitLinks(nil, time.Minute)) != 0 {
		t.Error("something of nothing is down")
	}
}

// TestSmallerMTUKeepsSharedMemory: a device that does not open at the largest MTU is opened again at its own, and
// that time on the workers' memory as well. It copied then, and nothing said so.
func TestSmallerMTUKeepsSharedMemory(t *testing.T) {
	opens := 0
	dpdkOpen = func(device string, opts ...pktdpdk.Option) (*pktdpdk.Device, error) {
		if opens++; opens == 1 {
			return nil, errors.New("configuring port 1: -22 (Invalid argument)")
		}
		return pktdpdk.Open(device, opts...)
	}
	defer func() { dpdkOpen = pktdpdk.Open }()

	cfg, r := nullConfig("net_null70")
	if err := r.shareDpdkMemory(cfg, 1); err != nil {
		t.Fatal(err)
	}
	defer r.dpdkShared.close()
	dev, err := r.openDpdkDevice(cfg, "d0", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if opens != 2 || dev.ArenaRx(0) == nil || dev.ArenaTx(0) == nil || r.workerPool(0) == nil {
		t.Errorf("opened %d times, receive %v, transmit %v, pool %v: want 2, and all of them shared",
			opens, dev.ArenaRx(0) != nil, dev.ArenaTx(0) != nil, r.workerPool(0) != nil)
	}
	if got := r.portMTUCap["d0"]; got != 1500 {
		t.Errorf("the port's largest MTU is %d, want 1500", got)
	}
}

func nullConfig(device string) (*config.Config, *Runner) {
	return &config.Config{
		System: config.System{DPDK: &config.DPDKSystemConfig{Hugepages: "off", MemoryMB: 256}},
		Interfaces: map[string]*config.Interface{
			"d0": {Driver: "dpdk", DPDK: &config.DPDKConfig{Device: device}},
		},
	}, &Runner{poolBufSize: config.PoolBufSizeDefault, PortMAC: map[string][6]byte{}, shareDpdk: true}
}

// TestSharedMemoryTooLittle: a router that has too little memory to share starts, and copies.
func TestSharedMemoryTooLittle(t *testing.T) {
	cfg, r := nullConfig("net_null71")
	if err := r.shareDpdkMemory(cfg, 16); err != nil || r.dpdkShared != nil {
		t.Fatalf("16 workers in 256 MB: %v, shared %v", err, r.dpdkShared != nil)
	}
	dev, err := r.openDpdkDevice(cfg, "d0", 1, 1)
	if err != nil {
		t.Fatalf("the memory that did not suffice was not given back: %v", err)
	}
	dev.Close()
}

// TestSharedMemoryNotUsed: what no port can use does not take memory from the ports that copy, and does not stay.
func TestSharedMemoryNotUsed(t *testing.T) {
	defer func() { dpdkOpen = pktdpdk.Open }()
	for _, short := range []bool{false, true} {
		var r *Runner
		opens := 0
		dpdkOpen = func(device string, opts ...pktdpdk.Option) (*pktdpdk.Device, error) {
			opens++
			switch {
			case opens == 1:
				return nil, packetio.ErrUnsupported
			case opens == 2 && short:
				return nil, errors.New("the mempool for 4096 frames: -12 (Cannot allocate memory)")
			case short && r.dpdkShared != nil:
				t.Error("the memory is still there")
			}
			return pktdpdk.Open(device, opts...)
		}
		var cfg *config.Config
		cfg, r = nullConfig("net_null72")
		if err := r.shareDpdkMemory(cfg, 1); err != nil || r.dpdkShared == nil {
			t.Fatal(err)
		}
		dev, err := r.openDpdkDevice(cfg, "d0", 1, 1)
		if err != nil {
			t.Fatalf("short %v: %v", short, err)
		}
		r.awaitDpdkLinks()
		if r.dpdkShared != nil || r.workerPool(0) != nil || dev.ArenaRx(0) != nil {
			t.Errorf("short %v: the memory is still there", short)
		}
		dev.Close()
	}
}

// TestGraphFrames: a worker that shares its memory has at least as many buffers for the graph as one that copies.
func TestGraphFrames(t *testing.T) {
	cfg, r := nullConfig("net_null73")
	if n := r.graphFrames(cfg); n != 8192 {
		t.Errorf("%d frames, want 8192", n)
	}
	cfg.Interfaces["a0"] = &config.Interface{Driver: "afpacket"}
	const vector = dataplane.MaxFrame * (65535 + 18) // of the largest packets there are
	if n := r.graphFrames(cfg); n*(dpdkFrameSizeFor(r.poolBufSize)-320) < 3*vector {
		t.Errorf("%d frames have no room for three vectors", n)
	}
}

// TestGraphLeavesRing: what the graph leaves to the cards comes on top of what it has for itself.
func TestGraphLeavesRing(t *testing.T) {
	cfg, r := nullConfig("net_null86")
	if err := r.shareDpdkMemory(cfg, 1); err != nil || r.dpdkShared == nil {
		t.Fatal(err)
	}
	defer r.dpdkShared.close()
	pool, ids := r.dpdkShared.pools[0], []dataplane.BufferID{}
	for id, ok := pool.Alloc(); ok; id, ok = pool.Alloc() {
		ids = append(ids, id)
	}
	if left, want := r.dpdkShared.arenas[0].NumFree(), dpdkDepth+128; left < want {
		t.Errorf("the graph leaves %d frames to the cards, want %d", left, want)
	}
	n := len(ids)
	pool.FreeN(ids)
	// No port is open, so the two rings are free, too.
	if want := r.graphFrames(cfg) + 2*dpdkDepth; n < want {
		t.Errorf("the graph got %d frames, want %d", n, want)
	}
}

const twoNulls = `
system { dpdk { hugepages off; memory 256; } }
interfaces {
    d0 { driver dpdk; dpdk { device net_null74; } mac 02:00:00:00:00:10; address 192.0.2.1/24; }
    d1 { driver dpdk; dpdk { device net_null75; } mac 02:00:00:00:00:11; address 198.51.100.1/24; }
}
`

// TestStartInplace: a router starts on shared memory, and gives it back. If a port does not open with it, for a reason
// of its own or because the memory is short, all ports are opened again and copy.
func TestStartInplace(t *testing.T) {
	t.Setenv("TERAPLANE_DPDK_INPLACE", "1")
	defer func() { dpdkOpen = pktdpdk.Open }()
	for _, fails := range []int{0, 1, 2} { // which Open does
		opens := 0
		dpdkOpen = func(device string, opts ...pktdpdk.Option) (*pktdpdk.Device, error) {
			if opens++; fails != 0 && (opens == fails || opens == fails+1) { // at its own MTU neither
				return nil, errors.New("starting port 1: -22 (Invalid argument)")
			}
			return pktdpdk.Open(device, opts...)
		}
		cfg, err := config.Parse("test", twoNulls)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Start(cfg, 0)
		if err != nil {
			t.Fatalf("open %d fails: %v", fails, err)
		}
		shared := r.dpdkShared
		if want := fails == 0; want != (shared != nil) {
			t.Errorf("open %d fails: shared memory %v", fails, shared != nil)
		}
		for k, w := range r.Workers {
			if shared != nil && w.dp.Pool != shared.pools[k] {
				t.Errorf("worker %d has a pool of its own", k)
			}
		}
		r.Stop()
		if shared != nil && (shared.arenas != nil || shared.pools != nil) {
			t.Error("the shared memory is not given back")
		}
	}
}

// TestStartInplaceWorkers: with several workers each has one arena, for its graph and for its queue of every port. If one
// got another's, its first packets would end the arena or make the worker panic.
func TestStartInplaceWorkers(t *testing.T) {
	t.Setenv("TERAPLANE_DPDK_INPLACE", "1")
	for name, text := range map[string]string{
		"two ports": `
    d0 { driver dpdk; queues 2; dpdk { device net_null77; } mac 02:00:00:00:00:10; address 192.0.2.1/24; }
    d1 { driver dpdk; queues 2; dpdk { device net_null78; } mac 02:00:00:00:00:11; address 198.51.100.1/24; }`,
		"one port": `
    d0 { driver dpdk; queues 2; dpdk { device net_null79; } mac 02:00:00:00:00:10; address 192.0.2.1/24; }`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.Parse("test", "system { dpdk { hugepages off; memory 512; } }\ninterfaces {"+text+"\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			r, err := Start(cfg, 0)
			if err != nil {
				t.Fatal(err)
			}
			stopped := false
			defer func() {
				if !stopped {
					r.Stop()
				}
			}()
			s := r.dpdkShared
			if s == nil || len(s.arenas) != 2 || len(r.Workers) != 2 {
				t.Fatalf("shared memory %v, %d workers", s != nil, len(r.Workers))
			}
			for k, w := range r.Workers {
				if w.dp.Pool != s.pools[k] {
					t.Errorf("worker %d does not have its own arena's pool", k)
				}
			}
			time.Sleep(300 * time.Millisecond) // net_null has a packet whenever it is asked
			for k, a := range s.arenas {
				if err := a.Err(); err != nil {
					t.Errorf("arena %d: %v", k, err)
				}
			}
			r.Stop()
			stopped = true
			for k, w := range r.Workers {
				if w.dp.Panics != 0 || w.dp.RxPackets == 0 {
					t.Errorf("worker %d: %d panics, %d packets", k, w.dp.Panics, w.dp.RxPackets)
				}
			}
		})
	}
}

// TestOwnQueues: memory is shared only if no queue has two workers.
func TestOwnQueues(t *testing.T) {
	ref := func(q int) []config.QueueRef { return []config.QueueRef{{Queue: q}} }
	own := &config.QueuePlan{Workers: []config.WorkerPlan{{RX: ref(0), TX: ref(0)}, {TX: ref(1)}}}
	if !ownQueues(own) {
		t.Error("each worker has its own queue")
	}
	if ownQueues(&config.QueuePlan{Workers: []config.WorkerPlan{{RX: ref(0), TX: ref(0)}, {TX: ref(0)}}}) {
		t.Error("two workers send on one queue")
	}
	own.Shared = map[config.QueueRef]bool{{Queue: 0}: true}
	if ownQueues(own) {
		t.Error("a queue is shared")
	}
}

// TestDpdkNode: the memory is near the cards if they are all in one place.
func TestDpdkNode(t *testing.T) {
	was := deviceNode
	defer func() { deviceNode = was }()
	nodes := map[string]int{"a": 1, "b": 1, "c": 0}
	deviceNode = func(d string) (int, bool) { n, ok := nodes[d]; return n, ok }
	for _, c := range []struct {
		ports []string
		want  int
	}{{[]string{"a"}, 1}, {[]string{"a", "b"}, 1}, {[]string{"a", "c"}, -1}, {[]string{"a", "unknown"}, -1}, {nil, -1}} {
		cfg := &config.Config{Interfaces: map[string]*config.Interface{"k": {Driver: "afpacket"}}}
		for _, p := range c.ports {
			cfg.Interfaces[p] = &config.Interface{Driver: "dpdk"}
		}
		if got := dpdkNode(cfg); got != c.want {
			t.Errorf("%v: node %d, want %d", c.ports, got, c.want)
		}
	}
}

// TestSharedPortLength: the port and the device agree on what is too long, and it is counted as that.
func TestSharedPortLength(t *testing.T) {
	cfg, r := nullConfig("net_null76")
	if err := r.shareDpdkMemory(cfg, 1); err != nil {
		t.Fatal(err)
	}
	defer r.dpdkShared.close()
	dev, err := r.openDpdkDevice(cfg, "d0", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	p, pool := r.dpdkPort("d0", dev, 0), r.workerPool(0)
	send := func(length int) {
		id, _ := pool.Alloc()
		pool.Meta(id).Length = uint16(length)
		p.WritePlain(nil, 0, []dataplane.BufferID{id})
	}
	send(p.MaxFrame())
	send(p.MaxFrame() + 1)
	if p.TxPackets != 1 || p.TxOversize != 1 || p.TxErrors != 0 {
		t.Errorf("%d sent, %d too long, %d errors: want 1, 1 and 0", p.TxPackets, p.TxOversize, p.TxErrors)
	}
}

// A vector that is no multiple of what a card gives at once would not be filled, or never have room, so then the ports copy.
func TestStartInplaceSmallVector(t *testing.T) {
	t.Setenv("TERAPLANE_DPDK_INPLACE", "1")
	for _, size := range []int{16, 32, 48} {
		cfg, err := config.Parse("test", twoNulls)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Start(cfg, size)
		if err != nil {
			t.Fatal(err)
		}
		if shared := r.dpdkShared != nil; shared != (size == 32) {
			t.Errorf("vectors of %d: shared memory %v", size, shared)
		}
		r.Stop()
	}
}
