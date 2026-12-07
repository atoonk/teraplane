// Command memif-peer is a standalone memif SLAVE: it connects to a memif master
// (e.g. a teraplane interface, or real VPP), injects Ethernet frames, and prints
// frames it receives. It is the manual/interop companion to the in-process test
// peer in internal/memif.
//
// Examples:
//
//	# connect and print everything the router forwards to us
//	memif-peer -socket /run/teraplane/m0.sock -id 0 -recv 10s
//
//	# inject one frame given as hex, 100 times, then receive for 2s
//	memif-peer -socket /run/teraplane/m0.sock -id 0 -inject 02fe...0800... -count 100 -recv 2s
//
//	# inject frames read as hex lines from stdin
//	memif-peer -socket /run/teraplane/m0.sock -id 0 -inject - -recv 2s
//
//	# sink everything the router forwards to us at speed for 20s and report
//	# the rate (a memif "next hop" for measuring the router's memif egress)
//	memif-peer -socket /run/teraplane/m0.sock -id 0 -drain 20s
package main

import (
	"bufio"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/atoonk/teraplane/internal/memif"
)

func main() {
	socket := flag.String("socket", "/run/teraplane/memif.sock", "master memif socket to connect to")
	id := flag.Uint("id", 0, "memif interface id")
	log2 := flag.Uint("log2-ring-size", 10, "log2 of the ring size (slots = 1<<n)")
	bufSize := flag.Uint("buffer-size", 2048, "per-buffer bytes")
	secret := flag.String("secret", "", "optional shared secret")
	inject := flag.String("inject", "", "frame as hex, or '-' to read hex lines from stdin")
	count := flag.Int("count", 1, "times to inject each frame")
	recv := flag.Duration("recv", 0, "receive and print forwarded frames for this long after injecting")
	drain := flag.Duration("drain", 0, "consume forwarded frames without copying or printing for this long, then report the count and rate")
	flag.Parse()

	pr, err := memif.Connect(memif.PeerConfig{
		Socket: *socket, ID: uint32(*id), Mode: memif.ModeEthernet,
		Log2RingSize: uint8(*log2), BufferSize: uint32(*bufSize), Secret: *secret,
		Name: "memif-peer",
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		os.Exit(1)
	}
	defer pr.Close()
	fmt.Fprintf(os.Stderr, "connected to %s (id %d)\n", *socket, *id)

	frames, err := loadFrames(*inject)
	if err != nil {
		fmt.Fprintln(os.Stderr, "inject:", err)
		os.Exit(1)
	}
	sent := 0
	for _, fr := range frames {
		for i := 0; i < *count; i++ {
			if err := pr.Inject(fr); err != nil {
				fmt.Fprintln(os.Stderr, "inject:", err)
				break
			}
			sent++
		}
	}
	if sent > 0 {
		fmt.Fprintf(os.Stderr, "injected %d frame(s)\n", sent)
	}

	if *recv > 0 {
		deadline := time.Now().Add(*recv)
		n := 0
		for time.Now().Before(deadline) {
			for _, pkt := range pr.Recv(deadline) {
				fmt.Printf("%x\n", pkt)
				n++
			}
		}
		fmt.Fprintf(os.Stderr, "received %d frame(s)\n", n)
	}
	if *drain > 0 {
		// Busy-poll: the ring has no fd to sleep on from this side, and a
		// sleeping sink would measure its own wake-up latency rather than
		// the master's transmit rate. Pin with taskset when it matters.
		start := time.Now()
		deadline := start.Add(*drain)
		var n uint64
		for i := 0; ; i++ {
			n += uint64(pr.DrainCount())
			if i&1023 == 0 && time.Now().After(deadline) {
				break
			}
		}
		el := time.Since(start)
		fmt.Fprintf(os.Stderr, "drained %d frame(s) in %s: %.3f Mpps\n", n, el.Round(time.Millisecond), float64(n)/el.Seconds()/1e6)
		fmt.Printf("%d\n", n)
	}
}

// loadFrames returns the frames to inject: none, one hex frame, or hex lines
// read from stdin (blank lines and '#' comments skipped).
func loadFrames(spec string) ([][]byte, error) {
	switch {
	case spec == "":
		return nil, nil
	case spec == "-":
		var out [][]byte
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			b, err := hex.DecodeString(line)
			if err != nil {
				return nil, fmt.Errorf("bad hex line: %w", err)
			}
			out = append(out, b)
		}
		return out, sc.Err()
	default:
		b, err := hex.DecodeString(strings.TrimSpace(spec))
		if err != nil {
			return nil, err
		}
		return [][]byte{b}, nil
	}
}
