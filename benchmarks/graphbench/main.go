// graphbench measures the forwarding graph alone, in CPU cycles per packet:
// real nodes, a source that copies prepared frames into pool buffers (as a
// copying driver does) and a sink that frees them.
//
//	go run ./benchmarks/graphbench -mode v4 -vec 32 -flows 1024 -routes 4096 -cpu 5
//
// It prints one line of key=value pairs. All values are per packet, each the
// median of the measured slices:
//
//	cyc   CPU cycles          l1m   reads that missed the L1 data cache
//	ins   instructions        brm   mispredicted branches
//	                          tlb   reads that missed the L1 data TLB
//	null_...  the same for the source and the sink with no graph between them,
//	          measured in the same process, slice by slice
//	graph     cyc - null_cyc: what the graph costs
//
// With -nodes, a line per node follows, with its share of the cycles. Those are
// TSC cycles, which tick at a constant rate, so they do not add up to graph.
// With -prof there are no null slices, so that the profile shows the graph:
// the null_ values are 0 and graph is not printed.
//
// Only the slices count, not the setup: the program reads the hardware counters
// itself. Linux must let it: run it as root, or with
// /proc/sys/kernel/perf_event_paranoid at 2 or lower. Many virtual machines
// have no such counters. To compare two versions, build both and run them in
// turn, several times: the numbers move by a few cycles from run to run.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"sort"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/wire"
)

var (
	port0MAC = [6]byte{0x02, 0, 0, 0, 0, 1}
	port1MAC = [6]byte{0x02, 0, 0, 0, 0, 2}
)

type source struct {
	tmpl []byte // flows * stride
	n    int
	size int
	lens []uint16 // by frame, when not all are size
	next int
}

const stride = 64

func (s *source) Close() error { return nil }

func (s *source) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	pool := dp.Pool
	for i := 0; i < max; i++ {
		id, ok := pool.Alloc()
		if !ok {
			return i
		}
		o := s.next * stride
		d := pool.Data(id)
		*(*[stride]byte)(d[dataplane.Headroom : dataplane.Headroom+stride]) = *(*[stride]byte)(s.tmpl[o : o+stride])
		ln := uint16(s.size)
		if s.lens != nil {
			ln = s.lens[s.next]
		}
		pool.Meta(id).Reset(dataplane.Headroom, ln, 0)
		if s.next++; s.next == s.n {
			s.next = 0
		}
		f.Buffers[f.N] = id
		f.N++
	}
	return max
}

type sink struct{ pkts uint64 }

func (s *sink) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	s.pkts += uint64(f.N)
	dp.Pool.FreeN(f.Buffers[:f.N])
}
func (s *sink) Close() error { return nil }

type counters struct {
	fds []int
	buf []byte
}

func openCounters() *counters {
	c := &counters{}
	add := func(typ uint32, cfg uint64) {
		attr := unix.PerfEventAttr{Type: typ, Config: cfg, Bits: unix.PerfBitExcludeKernel | unix.PerfBitExcludeHv, Read_format: unix.PERF_FORMAT_GROUP}
		attr.Size = uint32(unix.PERF_ATTR_SIZE_VER5)
		lead := -1
		if len(c.fds) > 0 {
			lead = c.fds[0]
		}
		fd, err := unix.PerfEventOpen(&attr, 0, -1, lead, 0)
		if err != nil {
			fatalf("cannot open the hardware counters: %v (it takes root, or kernel.perf_event_paranoid at 2 or lower, and a machine that has them)", err)
		}
		c.fds = append(c.fds, fd)
	}
	add(unix.PERF_TYPE_HARDWARE, unix.PERF_COUNT_HW_CPU_CYCLES)
	add(unix.PERF_TYPE_HARDWARE, unix.PERF_COUNT_HW_INSTRUCTIONS)
	// L1D read misses, branch misses, L1 dTLB misses
	l1 := uint64(unix.PERF_COUNT_HW_CACHE_L1D | unix.PERF_COUNT_HW_CACHE_OP_READ<<8 | unix.PERF_COUNT_HW_CACHE_RESULT_MISS<<16)
	add(unix.PERF_TYPE_HW_CACHE, l1)
	add(unix.PERF_TYPE_HARDWARE, unix.PERF_COUNT_HW_BRANCH_MISSES)
	tlb := uint64(unix.PERF_COUNT_HW_CACHE_DTLB | unix.PERF_COUNT_HW_CACHE_OP_READ<<8 | unix.PERF_COUNT_HW_CACHE_RESULT_MISS<<16)
	add(unix.PERF_TYPE_HW_CACHE, tlb)
	c.buf = make([]byte, 8*(1+len(c.fds)))
	return c
}

func (c *counters) read() (v [5]uint64) {
	if n, err := unix.Read(c.fds[0], c.buf); err != nil || n != len(c.buf) {
		fatalf("cannot read the hardware counters: %d of %d bytes, %v", n, len(c.buf), err)
	}
	for i := range v {
		v[i] = binary.LittleEndian.Uint64(c.buf[8+8*i:])
	}
	return
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "graphbench: "+format+"\n", args...)
	os.Exit(1)
}

func checksum(h []byte) {
	binary.BigEndian.PutUint16(h[10:], 0)
	binary.BigEndian.PutUint16(h[10:], dataplane.ChecksumIPv4(h))
}

func main() {
	mode := flag.String("mode", "v4", "v4, vlan, v6, nat, mix")
	vec := flag.Int("vec", 32, fmt.Sprintf("packets per vector, 1 to %d", dataplane.MaxFrame))
	flows := flag.Int("flows", 1024, "distinct frames")
	routes := flag.Int("routes", 1, "routes; more than one are /24s, spread over the next hops")
	hops := flag.Int("hops", 8, "next hops")
	outs := flag.Int("outs", 1, "output ports the next hops are on")
	slices := flag.Int("slices", 21, "measured slices; the median is reported")
	pkts := flag.Int("pkts", 1<<17, "packets per slice")
	cpu := flag.Int("cpu", -1, "pin to this CPU")
	prof := flag.String("prof", "", "write a CPU profile of the graph slices to this file; no null slices then")
	spin := flag.Duration("spin", 0, "just run the graph for this long (perf record)")
	nodes := flag.Bool("nodes", false, "print per-node cycles (TSC)")
	check := flag.Bool("check", true, "every packet must be sent")
	every := flag.Int("exc", 0, "with -mode mix: make one frame in this many IPv6 (0: one in four)")
	sizes := flag.Bool("sizes", false, "packet lengths from 60 to 1514 instead of 60")
	spread := flag.Bool("spread", false, "scatter the /24 routes over 20.0.0.0 to 83.255.255.255 instead of side by side")
	ecmp := flag.Bool("ecmp", false, "IPv4 routes have two next hops each")
	mss := flag.Bool("mss", false, "clamp the TCP MSS on the first output (the packets are UDP)")
	tags := flag.Int("tags", 1, "with -mode vlan: this many VLANs, one after the other, frame by frame")
	flag.Parse()
	switch *mode {
	case "v4", "vlan", "v6", "nat", "mix":
	default:
		fatalf("unknown -mode %q: it is v4, vlan, v6, nat or mix", *mode)
	}
	for _, f := range []struct {
		name          string
		val, min, max int
	}{
		{"vec", *vec, 1, dataplane.MaxFrame},
		{"flows", *flows, 1, 1 << 20},
		{"routes", *routes, 1, 1 << 22},
		{"hops", *hops, 1, 200},
		{"outs", *outs, 1, 64},
		{"slices", *slices, 1, 1 << 20},
		{"pkts", *pkts, *vec, 1 << 30}, // at least one vector
		{"exc", *every, 0, 1 << 20},
		{"tags", *tags, 1, 1000},
	} {
		if f.val < f.min || f.val > f.max {
			fatalf("-%s is %d: it can be %d to %d", f.name, f.val, f.min, f.max)
		}
	}
	if flag.NArg() != 0 {
		fatalf("what is %q?", flag.Arg(0))
	}
	slot := func(r int) uint32 { // the r-th route's /24, from 20.0.0.0
		if *spread {
			return uint32(r) * 2654435761 % (1 << 22)
		}
		return uint32(r)
	}

	runtime.LockOSThread()
	if *cpu >= 0 {
		var set unix.CPUSet
		set.Set(*cpu)
		if err := unix.SchedSetaffinity(0, &set); err != nil {
			fatalf("cannot run on CPU %d: %v", *cpu, err)
		}
	}

	var feats []dataplane.Feature
	if *mode == "nat" {
		feats = append(feats, dataplane.Feature{Name: "nat44", Fn: dataplane.Nat44Fn})
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1 + *outs, IPv4Features: feats})
	dp.SetPortMAC(0, port0MAC)
	out := make([]uint16, *outs)
	in := uint16(0)
	for o := range out {
		m := port1MAC
		m[4] = byte(o)
		dp.SetPortMAC(uint16(1+o), m)
		out[o] = uint16(1 + o)
	}
	if *mode == "vlan" {
		in = dp.AddInterface(0, 100)
		for t := 1; t < *tags; t++ {
			dp.SetInterfaceAddr(dp.AddInterface(0, wire.VLAN(100+t)), 0x0c000001|uint32(t)<<16)
		}
		for o := range out {
			out[o] = dp.AddInterface(uint16(1+o), 200)
		}
	}
	dp.SetInterfaceAddr(in, 0x0a000001)
	for o, ifID := range out {
		dp.SetInterfaceAddr(ifID, 0x0b000001|uint32(o)<<16)
	}
	gw6 := func(h int) (ip dataplane.IP6) {
		ip = dataplane.IP6{0x20, 0x01, 0x0d, 0xb8, 0xff}
		ip[7], ip[15] = byte(h%*outs), byte(16+h)
		return
	}
	dst6 := func(r int) (ip dataplane.IP6) {
		ip = dataplane.IP6{0x20, 0x01, 0x0d, 0xb8, 0x10 + byte(r>>8), byte(r)}
		return
	}
	for h := 0; h < *hops; h++ {
		o := h % *outs
		dp.AddNeighborStatic(out[o], 0x0b000010|uint32(o)<<16+uint32(h), [6]byte{2, 2, 2, 2, 3, byte(h)})
		dp.AddNeighbor6Static(out[o], gw6(h), [6]byte{2, 2, 2, 2, 4, byte(h)})
	}
	base := uint32(0x14000000) // 20.0.0.0
	for r := 0; r < *routes; r++ {
		h := r % *hops
		o := h % *outs
		plen := uint8(24)
		if *routes == 1 {
			plen = 16
		}
		gw := func(h int) uint32 { return 0x0b000010 | uint32(h%*outs)<<16 + uint32(h) }
		if *ecmp {
			h2 := (h + 1) % *hops
			dp.AddRouteV4Multi(base+slot(r)<<8, plen, []uint32{gw(h), gw(h2)}, []uint16{out[o], out[h2%*outs]})
		} else {
			dp.AddRouteV4(base+slot(r)<<8, plen, gw(h), out[o])
		}
		if *mode == "v6" || *mode == "mix" {
			dp.AddRoute6(dst6(r), 48, gw6(h), out[o])
		}
	}
	if *mss {
		dp.SetInterfaceTCPMSS(out[0], 1400)
	}
	if *mode == "nat" {
		dp.SetNAT(dataplane.NATConfig{
			Roles: map[uint16]uint8{0: dataplane.NATRoleInside, 1: dataplane.NATRoleOutside},
			Masquerade: []dataplane.NATMasqRule{{
				Name: "masq", Prefix: 0x0a000000, Mask: 0xff000000, ExtAddr: 0x0b000001,
			}},
		})
	}

	src := &source{n: *flows, size: 60, tmpl: make([]byte, *flows*stride)}
	if *sizes {
		src.lens = make([]uint16, *flows)
	}
	x := uint32(1)
	for i := 0; i < *flows; i++ {
		p := src.tmpl[i*stride : (i+1)*stride]
		copy(p, port0MAC[:])
		p[6], p[11] = 2, 9
		l3 := 14
		et := uint16(dataplane.EtherTypeIPv4)
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		route := int(x>>3) % *routes
		if *flows == 1 {
			route = 0
		}
		v6 := *mode == "v6" || (*mode == "mix" && ((*every == 0 && x&3 == 0) || (*every != 0 && i%*every == *every/2)))
		if v6 {
			et = dataplane.EtherTypeIPv6
		}
		if *mode == "vlan" {
			binary.BigEndian.PutUint16(p[12:], dataplane.EtherTypeVlan)
			binary.BigEndian.PutUint16(p[14:], uint16(100+i%*tags))
			l3 = 18
		}
		binary.BigEndian.PutUint16(p[l3-2:], et)
		size := 60
		if *sizes {
			size = 60 + int(x>>5)%1455
			src.lens[i] = uint16(size)
		}
		h := p[l3:]
		if v6 {
			h[0] = 0x60
			binary.BigEndian.PutUint16(h[4:], uint16(size-l3-40))
			h[6], h[7] = 59, 64
			s := dataplane.IP6{0x20, 0x01, 0x0d, 0xb8, 0xaa}
			binary.BigEndian.PutUint32(s[12:], uint32(i+5))
			copy(h[8:], s[:])
			d := dst6(route)
			d[15] = byte(i) | 1
			copy(h[24:], d[:])
			continue
		}
		h = h[:28]
		h[0], h[8], h[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(h[2:], uint16(size-l3))
		binary.BigEndian.PutUint32(h[12:], 0x0a000000+uint32(i+5))
		binary.BigEndian.PutUint32(h[16:], base+slot(route)<<8+1+x>>24&0x7f)
		checksum(h[:20])
		binary.BigEndian.PutUint16(h[20:], uint16(20000+i))
		binary.BigEndian.PutUint16(h[22:], 80)
		binary.BigEndian.PutUint16(h[24:], uint16(size-l3-20))
	}
	sk := &sink{}
	dp.Sink = sk

	debug.SetGCPercent(-1)
	c := openCounters()
	dp.RunVector(src, *vec, 1<<20)
	if *spin > 0 {
		for t0 := time.Now(); time.Since(t0) < *spin; {
			dp.RunVector(src, *vec, *pkts)
		}
		return
	}
	if *prof != "" {
		f, err := os.Create(*prof)
		if err != nil {
			fatalf("%v", err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			fatalf("%v", err)
		}
		defer func() {
			pprof.StopCPUProfile()
			if err := f.Close(); err != nil {
				fatalf("%v", err)
			}
		}()
	}
	n := *pkts / *vec * *vec
	var tot, null [][5]float64
	sample := func(dst *[][5]float64, run func()) {
		a := c.read()
		run()
		b := c.read()
		var d [5]float64
		for i := range d {
			d[i] = float64(b[i]-a[i]) / float64(n)
		}
		*dst = append(*dst, d)
	}
	for s := 0; s < *slices; s++ {
		before := sk.pkts
		sample(&tot, func() { dp.RunVector(src, *vec, n) })
		if *check && sk.pkts-before != uint64(n) {
			fatalf("sent %d of %d packets, drops %v", sk.pkts-before, n, dp.Drops)
		}
		if *prof == "" {
			sample(&null, func() {
				for k := 0; k < n; k += *vec {
					f := dp.GetFrame()
					src.Read(dp, f, *vec)
					sk.Write(dp, f)
					dp.PutFrame(f)
				}
			})
		}
	}
	med := func(v [][5]float64, i int) float64 {
		if len(v) == 0 {
			return 0
		}
		s := make([]float64, len(v))
		for k := range v {
			s[k] = v[k][i]
		}
		sort.Float64s(s)
		return s[len(s)/2]
	}
	fmt.Printf("mode=%s vec=%d flows=%d routes=%d", *mode, *vec, *flows, *routes)
	for i, name := range []string{"cyc", "ins", "l1m", "brm", "tlb"} {
		fmt.Printf(" %s=%.3f null_%s=%.3f", name, med(tot, i), name, med(null, i))
	}
	if *prof == "" {
		fmt.Printf(" graph=%.2f", med(tot, 0)-med(null, 0))
	}
	fmt.Println()
	if *nodes {
		dp.ArmProfiling()
		dp.ResetGraphCounters()
		dp.RunVector(src, *vec, 1<<22)
		for _, s := range dp.StageProfile() {
			if s.Vectors != 0 {
				fmt.Printf("  %-16s %7.1f\n", s.Name, s.CyclesPerVec)
			}
		}
	}
}
