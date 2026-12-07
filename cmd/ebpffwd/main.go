// ebpffwd loads the minimal TCX pod-to-pod forwarder (E4 of the K8s-datapath
// investigation, docs/RESULTS-K8S-DATAPATH) and attaches it at TCX ingress on
// the host-side veth ends. It is the in-kernel attachment baseline the four-way
// comparison measures against teraplane's afpacket / afpacketmmap / afxdp arms.
//
// It does not touch packets in userspace: the process just loads the object,
// fills the two-entry FIB + the mode config, attaches, and idles until a
// signal, then prints the in-kernel counters (for correctness validation) and
// detaches.
//
// Usage:
//
//	ebpffwd -obj forward.bpf.o -peer \
//	    -route vpa,vpb,<podB-eth0-mac>,<vpb-mac> \
//	    -route vpb,vpa,<podA-eth0-mac>,<vpa-mac>
package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

// must match struct fwd_entry in forward.bpf.c (u32 + 6 + 6 = 16 bytes).
type fwdEntry struct {
	OutIfindex uint32
	Dmac       [6]byte
	Smac       [6]byte
}

type routeArgs []string

func (r *routeArgs) String() string { return strings.Join(*r, " ") }
func (r *routeArgs) Set(s string) error {
	*r = append(*r, s)
	return nil
}

func parseMAC(s string) ([6]byte, error) {
	var out [6]byte
	hw, err := net.ParseMAC(s)
	if err != nil {
		return out, err
	}
	copy(out[:], hw)
	return out, nil
}

func main() {
	objPath := flag.String("obj", "forward.bpf.o", "compiled BPF object")
	peer := flag.Bool("peer", false, "use bpf_redirect_peer (else plain bpf_redirect)")
	changeType := flag.Bool("change-type", false, "force PACKET_HOST on redirect (older-kernel guardrail)")
	stats := flag.Duration("stats", 0, "periodic counter print interval (0 = only on exit)")
	var routes routeArgs
	flag.Var(&routes, "route", "INIF,OUTIF,DMAC,SMAC (repeatable); INIF ingress veth, OUTIF egress veth whose peer is the dest pod")
	flag.Parse()

	if len(routes) == 0 {
		fmt.Fprintln(os.Stderr, "need at least one -route")
		os.Exit(2)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		fmt.Fprintln(os.Stderr, "rlimit:", err)
		os.Exit(1)
	}

	spec, err := ebpf.LoadCollectionSpec(*objPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load spec:", err)
		os.Exit(1)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			fmt.Fprintf(os.Stderr, "verifier:\n%+v\n", ve)
		}
		fmt.Fprintln(os.Stderr, "new collection:", err)
		os.Exit(1)
	}
	defer coll.Close()

	prog := coll.Programs["fwd_ingress"]
	fwdMap := coll.Maps["fwd_map"]
	cfgMap := coll.Maps["cfg_map"]
	cntMap := coll.Maps["cnt_map"]
	if prog == nil || fwdMap == nil || cfgMap == nil || cntMap == nil {
		fmt.Fprintln(os.Stderr, "object missing expected prog/maps")
		os.Exit(1)
	}

	// mode config
	pv := uint32(0)
	if *peer {
		pv = 1
	}
	ctv := uint32(0)
	if *changeType {
		ctv = 1
	}
	_ = cfgMap.Put(uint32(0), pv)
	_ = cfgMap.Put(uint32(1), ctv)

	mode := "bpf_redirect (plain: egress the second veth)"
	if *peer {
		mode = "bpf_redirect_peer (inject into the egress pod, skip second veth)"
	}
	fmt.Printf("mode: %s\n", mode)
	if *changeType {
		fmt.Println("      + bpf_skb_change_type(PACKET_HOST)")
	}

	// build FIB + collect the interfaces to attach ingress on (dedup)
	attachSet := map[uint32]string{}
	fmt.Println("FIB (proof of bpf_redirect target-ifindex semantics):")
	for _, r := range routes {
		f := strings.Split(r, ",")
		if len(f) != 4 {
			fmt.Fprintf(os.Stderr, "bad -route %q (want INIF,OUTIF,DMAC,SMAC)\n", r)
			os.Exit(2)
		}
		inIf, err := net.InterfaceByName(f[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "in iface %q: %v\n", f[0], err)
			os.Exit(1)
		}
		outIf, err := net.InterfaceByName(f[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "out iface %q: %v\n", f[1], err)
			os.Exit(1)
		}
		dmac, err := parseMAC(f[2])
		if err != nil {
			fmt.Fprintf(os.Stderr, "dmac %q: %v\n", f[2], err)
			os.Exit(1)
		}
		smac, err := parseMAC(f[3])
		if err != nil {
			fmt.Fprintf(os.Stderr, "smac %q: %v\n", f[3], err)
			os.Exit(1)
		}
		e := fwdEntry{OutIfindex: uint32(outIf.Index), Dmac: dmac, Smac: smac}
		if err := fwdMap.Put(uint32(inIf.Index), e); err != nil {
			fmt.Fprintln(os.Stderr, "fib put:", err)
			os.Exit(1)
		}
		attachSet[uint32(inIf.Index)] = f[0]
		verb := "redirect"
		if *peer {
			verb = "redirect_peer"
		}
		fmt.Printf("  ingress %s(if%d) -> %s(out_ifindex=%d) dmac=%s smac=%s\n",
			f[0], inIf.Index, verb, outIf.Index, f[2], f[3])
		if *peer {
			fmt.Printf("    (bpf_redirect_peer(%d) delivers to if%d's PEER = the eth0 inside the destination netns)\n",
				outIf.Index, outIf.Index)
		}
	}

	// attach tcx ingress on each ingress veth
	var links []link.Link
	for ifindex, name := range attachSet {
		l, err := link.AttachTCX(link.TCXOptions{
			Interface: int(ifindex),
			Program:   prog,
			Attach:    ebpf.AttachTCXIngress,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "attach tcx on %s(if%d): %v\n", name, ifindex, err)
			os.Exit(1)
		}
		links = append(links, l)
		fmt.Printf("attached tcx/ingress on %s(if%d)\n", name, ifindex)
	}

	printCounters := func(tag string) {
		names := []string{"forwarded", "drop_parse", "drop_ttl", "no_fib"}
		fmt.Printf("counters %s:", tag)
		for i, n := range names {
			var v uint64
			_ = cntMap.Lookup(uint32(i), &v)
			fmt.Printf("  %s=%d", n, v)
		}
		fmt.Println()
	}

	fmt.Println("ready. Ctrl-C to detach.")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

	if *stats > 0 {
		t := time.NewTicker(*stats)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				printCounters("(periodic)")
			case <-sig:
				goto done
			}
		}
	}
	<-sig
done:
	printCounters("(final)")
	for _, l := range links {
		l.Close()
	}
	fmt.Println("detached.")
}
