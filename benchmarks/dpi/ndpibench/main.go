//go:build ndpi

// ndpibench is the M0 measurement harness (DESIGN-DPI.md §11 M0): it replays
// pcap captures through the internal/ndpi adapter and measures the numbers the
// design's decisions rest on:
//
//   - packets-to-identification distribution (gate G8)
//   - classification accuracy under three feed models (decision D3):
//     both       every packet, full visibility — nDPI's own baseline
//     initiator  only client→server packets
//     owner      the design's model: the flow-creating worker feeds whatever
//     lands on it — always the initiator direction, plus the
//     reverse direction only when RSS happens to map the reverse
//     tuple to the same worker (1/N chance, N = -workers)
//   - per-call and per-flow classification CPU cost (gates G4 grounding)
//
// Usage: ndpibench [-workers 8] [-budget 32] [-csv out.csv] file.pcap...
// Classic pcap only (convert pcapng with tcpdump -r in -w out); linktypes
// EN10MB, RAW, NULL/LOOP, SLL, SLL2.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/atoonk/teraplane/internal/ndpi"
)

type pkt struct {
	tsMillis uint64
	l3       []byte // IP header onward
	v6       bool
}

type flowKey struct {
	a, b   [16]byte
	pa, pb uint16
	proto  uint8
	v6     bool
}

type flow struct {
	key       flowKey
	initA     bool // initiator is the (a,pa) endpoint of the canonical key
	pkts      []pkt
	dirs      []uint8 // per packet: ndpi.DirC2S / DirS2C
	firstFile string
}

// fnv32 over arbitrary bytes — the worker-placement stand-in for RSS.
func fnv32(bs ...[]byte) uint32 {
	h := uint32(2166136261)
	for _, b := range bs {
		for _, c := range b {
			h ^= uint32(c)
			h *= 16777619
		}
	}
	return h
}

func (k flowKey) hashDir(rev bool) uint32 {
	var sp, dp [2]byte
	a, b, pa, pb := k.a, k.b, k.pa, k.pb
	if rev {
		a, b, pa, pb = k.b, k.a, k.pb, k.pa
	}
	binary.BigEndian.PutUint16(sp[:], pa)
	binary.BigEndian.PutUint16(dp[:], pb)
	return fnv32(a[:], b[:], sp[:], dp[:], []byte{k.proto})
}

// canonical returns the key with (addr,port) pairs ordered so both directions
// map to one key, plus whether the given src was the "a" side.
func canonical(src, dst [16]byte, sp, dp uint16, proto uint8, v6 bool) (flowKey, bool) {
	sw := false
	for i := range src {
		if src[i] != dst[i] {
			sw = src[i] > dst[i]
			goto done
		}
	}
	sw = sp > dp
done:
	if sw {
		return flowKey{a: dst, b: src, pa: dp, pb: sp, proto: proto, v6: v6}, false
	}
	return flowKey{a: src, b: dst, pa: sp, pb: dp, proto: proto, v6: v6}, true
}

// ---- pcap reading -----------------------------------------------------------

func readPcap(path string) (linktype uint32, recs []pcapRec, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, nil, err
	}
	if len(data) < 24 {
		return 0, nil, fmt.Errorf("short pcap")
	}
	magic := binary.LittleEndian.Uint32(data)
	var order binary.ByteOrder = binary.LittleEndian
	nanos := false
	switch magic {
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		nanos = true
	case 0xd4c3b2a1, 0x4d3cb2a1:
		order = binary.BigEndian
		nanos = magic == 0x4d3cb2a1
	default:
		return 0, nil, fmt.Errorf("not a classic pcap (magic %08x)", magic)
	}
	linktype = order.Uint32(data[20:24])
	off := 24
	for off+16 <= len(data) {
		sec := order.Uint32(data[off:])
		frac := order.Uint32(data[off+4:])
		incl := int(order.Uint32(data[off+8:]))
		off += 16
		if incl < 0 || off+incl > len(data) {
			break
		}
		ms := uint64(sec) * 1000
		if nanos {
			ms += uint64(frac) / 1e6
		} else {
			ms += uint64(frac) / 1e3
		}
		recs = append(recs, pcapRec{tsMillis: ms, frame: data[off : off+incl]})
		off += incl
	}
	return linktype, recs, nil
}

type pcapRec struct {
	tsMillis uint64
	frame    []byte
}

// l3Of strips the link-layer header, following VLANs; returns nil if not IP.
func l3Of(linktype uint32, f []byte) (l3 []byte, v6 bool) {
	switch linktype {
	case 1: // EN10MB
		if len(f) < 14 {
			return nil, false
		}
		et := binary.BigEndian.Uint16(f[12:14])
		off := 14
		for et == 0x8100 || et == 0x88a8 {
			if len(f) < off+4 {
				return nil, false
			}
			et = binary.BigEndian.Uint16(f[off+2 : off+4])
			off += 4
		}
		switch et {
		case 0x0800:
			return f[off:], false
		case 0x86dd:
			return f[off:], true
		}
		return nil, false
	case 101: // RAW
		if len(f) > 0 && f[0]>>4 == 6 {
			return f, true
		}
		return f, false
	case 0, 108: // NULL/LOOP: 4-byte family
		if len(f) < 4 {
			return nil, false
		}
		return l3raw(f[4:])
	case 113: // SLL
		if len(f) < 16 {
			return nil, false
		}
		return l3EtherType(binary.BigEndian.Uint16(f[14:16]), f[16:])
	case 276: // SLL2
		if len(f) < 20 {
			return nil, false
		}
		return l3EtherType(binary.BigEndian.Uint16(f[0:2]), f[20:])
	}
	return nil, false
}

func l3EtherType(et uint16, rest []byte) ([]byte, bool) {
	switch et {
	case 0x0800:
		return rest, false
	case 0x86dd:
		return rest, true
	}
	return nil, false
}

func l3raw(b []byte) ([]byte, bool) {
	if len(b) == 0 {
		return nil, false
	}
	switch b[0] >> 4 {
	case 4:
		return b, false
	case 6:
		return b, true
	}
	return nil, false
}

// tuple extracts addresses/ports; ok=false for fragments-without-L4 etc.
func tuple(l3 []byte, v6 bool) (src, dst [16]byte, sp, dp uint16, proto uint8, ok bool) {
	if !v6 {
		if len(l3) < 20 || l3[0]>>4 != 4 {
			return
		}
		ihl := int(l3[0]&0xf) * 4
		if ihl < 20 || len(l3) < ihl {
			return
		}
		proto = l3[9]
		copy(src[:4], l3[12:16])
		copy(dst[:4], l3[16:20])
		fragOff := binary.BigEndian.Uint16(l3[6:8]) & 0x1fff
		if (proto == 6 || proto == 17) && fragOff == 0 && len(l3) >= ihl+4 {
			sp = binary.BigEndian.Uint16(l3[ihl:])
			dp = binary.BigEndian.Uint16(l3[ihl+2:])
		}
		return src, dst, sp, dp, proto, true
	}
	if len(l3) < 40 {
		return
	}
	proto = l3[6] // next header; good enough for TCP/UDP-first chains
	copy(src[:], l3[8:24])
	copy(dst[:], l3[24:40])
	if (proto == 6 || proto == 17) && len(l3) >= 44 {
		sp = binary.BigEndian.Uint16(l3[40:])
		dp = binary.BigEndian.Uint16(l3[42:])
	}
	return src, dst, sp, dp, proto, true
}

// ---- per-mode classification ------------------------------------------------

type verdict struct {
	master, app  uint16
	category     uint16
	name         string
	confidence   ndpi.Confidence
	host         string
	pktsToFirst  int // packets fed until first non-unknown verdict (0 = never)
	pktsToFinal  int // packets fed until StateClassified/Monitoring or budget
	fedPkts      int
	classifyNs   int64 // total ns spent in Process/Giveup for this flow
	guessed      bool  // verdict came from giveup, not DPI
}

type mode int

const (
	modeBoth mode = iota
	modeInitiator
	modeOwner
)

var modeNames = [...]string{"both", "initiator", "owner"}

func classify(d *ndpi.Detector, fl *flow, m mode, workers uint32, budget int) verdict {
	f := ndpi.NewFlow()
	defer f.Free()
	var v verdict
	owner := fl.key.hashDir(!fl.initA) % workers  // worker of the initiator direction
	revW := fl.key.hashDir(fl.initA) % workers    // worker of the reverse direction
	res := ndpi.Result{}
	for i := range fl.pkts {
		if v.fedPkts >= budget {
			break
		}
		dir := fl.dirs[i]
		switch m {
		case modeInitiator:
			if dir != ndpi.DirC2S {
				continue
			}
		case modeOwner:
			if dir != ndpi.DirC2S && revW != owner {
				continue
			}
		}
		t0 := time.Now()
		res = d.Process(f, fl.pkts[i].l3, fl.pkts[i].tsMillis, dir, false)
		v.classifyNs += time.Since(t0).Nanoseconds()
		v.fedPkts++
		if v.pktsToFirst == 0 && !res.Unknown() {
			v.pktsToFirst = v.fedPkts
		}
		if res.State == ndpi.StateClassified || res.State == ndpi.StateMonitoring {
			v.pktsToFinal = v.fedPkts
			break
		}
	}
	if res.Unknown() {
		t0 := time.Now()
		res = d.Giveup(f)
		v.classifyNs += time.Since(t0).Nanoseconds()
		if !res.Unknown() {
			v.guessed = true
		}
	}
	if v.pktsToFinal == 0 {
		v.pktsToFinal = v.fedPkts
	}
	v.master, v.app, v.category = res.Master, res.App, res.Category
	v.confidence = f.FlowConfidence()
	v.host = f.Host()
	if v.app != 0 {
		v.name = d.ProtoName(v.app)
	} else if v.master != 0 {
		v.name = d.ProtoName(v.master)
	} else {
		v.name = "Unknown"
	}
	return v
}

// ---- stats ------------------------------------------------------------------

func pctile(sorted []int, p float64) int {
	if len(sorted) == 0 {
		return 0
	}
	i := int(p*float64(len(sorted)-1) + 0.5)
	return sorted[i]
}

func main() {
	workers := flag.Int("workers", 8, "simulated worker count for owner mode")
	budget := flag.Int("budget", 32, "max packets fed per flow")
	csvPath := flag.String("csv", "", "per-flow CSV output")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: ndpibench [flags] file.pcap ...")
		os.Exit(2)
	}

	flows := map[flowKey]*flow{}
	var order []*flow
	skippedPkts, files := 0, 0
	for _, path := range flag.Args() {
		lt, recs, err := readPcap(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "skip %s: %v\n", path, err)
			continue
		}
		files++
		for _, r := range recs {
			l3, v6 := l3Of(lt, r.frame)
			if l3 == nil {
				skippedPkts++
				continue
			}
			src, dst, sp, dp, proto, ok := tuple(l3, v6)
			if !ok {
				skippedPkts++
				continue
			}
			key, srcIsA := canonical(src, dst, sp, dp, proto, v6)
			fl := flows[key]
			if fl == nil {
				// The first packet seen defines the initiator; a TCP
				// SYN|!ACK from the other side later corrects it.
				fl = &flow{key: key, initA: srcIsA, firstFile: path}
				flows[key] = fl
				order = append(order, fl)
			}
			if proto == 6 {
				ihl := int(l3[0]&0xf) * 4
				if v6 {
					ihl = 40
				}
				if len(l3) >= ihl+14 {
					fla := l3[ihl+13]
					if fla&0x12 == 0x02 { // SYN, not ACK: the true initiator
						fl.initA = srcIsA
					}
				}
			}
			dir := ndpi.DirC2S
			if srcIsA != fl.initA {
				dir = ndpi.DirS2C
			}
			fl.pkts = append(fl.pkts, pkt{tsMillis: r.tsMillis, l3: l3, v6: v6})
			fl.dirs = append(fl.dirs, dir)
		}
	}
	fmt.Printf("corpus: %d files, %d flows, %d packets (%d non-IP/frag skipped)\n\n",
		files, len(order), func() (n int) {
			for _, f := range order {
				n += len(f.pkts)
			}
			return
		}(), skippedPkts)

	var csv *os.File
	if *csvPath != "" {
		var err error
		csv, err = os.Create(*csvPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Fprintln(csv, "mode,file,proto,app,confidence,guessed,fed,pkts_first,pkts_final,ns,host")
		defer csv.Close()
	}

	results := make([][]verdict, 3)
	for m := modeBoth; m <= modeOwner; m++ {
		d, err := ndpi.NewDetector("")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		vs := make([]verdict, len(order))
		for i, fl := range order {
			vs[i] = classify(d, fl, m, uint32(*workers), *budget)
			if csv != nil {
				v := vs[i]
				fmt.Fprintf(csv, "%s,%s,%d,%s,%s,%v,%d,%d,%d,%d,%s\n",
					modeNames[m], fl.firstFile, fl.key.proto, v.name,
					ndpi.ConfidenceName(v.confidence), v.guessed,
					v.fedPkts, v.pktsToFirst, v.pktsToFinal, v.classifyNs, v.host)
			}
		}
		results[m] = vs
		d.Close()
	}

	// ---- report -------------------------------------------------------------
	base := results[modeBoth]
	for m := modeBoth; m <= modeOwner; m++ {
		vs := results[m]
		var appKnown, masterOnly, unknown, guessed int
		var firsts, finals, costs []int
		var totalNs, totalFed int64
		for _, v := range vs {
			switch {
			case v.app != 0 && !v.guessed:
				appKnown++
			case v.master != 0 && !v.guessed:
				masterOnly++
			case v.guessed:
				guessed++
			default:
				unknown++
			}
			if v.pktsToFirst > 0 {
				firsts = append(firsts, v.pktsToFirst)
			}
			finals = append(finals, v.pktsToFinal)
			costs = append(costs, int(v.classifyNs))
			totalNs += v.classifyNs
			totalFed += int64(v.fedPkts)
		}
		sort.Ints(firsts)
		sort.Ints(finals)
		sort.Ints(costs)
		fmt.Printf("== mode %-9s  dpi-app %d (%.1f%%)  dpi-master-only %d  guessed %d  unknown %d\n",
			modeNames[m], appKnown, 100*float64(appKnown)/float64(len(vs)), masterOnly, guessed, unknown)
		fmt.Printf("   pkts-to-first-verdict p50/p95/p99/max: %d/%d/%d/%d   pkts-to-final: %d/%d/%d/%d\n",
			pctile(firsts, .5), pctile(firsts, .95), pctile(firsts, .99), pctile(firsts, 1),
			pctile(finals, .5), pctile(finals, .95), pctile(finals, .99), pctile(finals, 1))
		fmt.Printf("   classify cost/flow p50/p95 µs: %.1f/%.1f   mean ns/fed-pkt: %.0f   total fed: %d\n",
			float64(pctile(costs, .5))/1e3, float64(pctile(costs, .95))/1e3,
			float64(totalNs)/float64(totalFed), totalFed)
		if m != modeBoth {
			same, sameMaster, lost, diff := 0, 0, 0, 0
			for i := range vs {
				b, v := base[i], vs[i]
				switch {
				case v.app == b.app && v.master == b.master:
					same++
				case v.master == b.master && b.master != 0:
					sameMaster++
				case v.app == 0 && v.master == 0 && (b.app != 0 || b.master != 0):
					lost++
				default:
					diff++
				}
			}
			fmt.Printf("   vs both: identical %d (%.1f%%)  master-kept %d  lost-to-unknown %d  different %d\n",
				same, 100*float64(same)/float64(len(vs)), sameMaster, lost, diff)
		}
		fmt.Println()
	}
}
