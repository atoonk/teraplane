// Command wgswarm runs many static WireGuard peers in one process and drives
// load through them, so a Teraplane WireGuard gateway can be measured against
// a peer fleet without a machine per peer. It is tsswarm's shape with the
// tailnet removed: no control plane, no DERP, no netstack — just keys, an
// AF_XDP outer transport, and wireguard-go.
//
// Two subcommands:
//
//	wgswarm keys -n 32
//	    Generate the DUT keypair and N peer keypairs as JSON. The harness
//	    renders both sides' configs from this one file, so no key ever needs
//	    a live exchange.
//
//	wgswarm load -keys keys.json -afxdp eno2 -transport-ip 192.168.49.3 \
//	    -dut 192.168.49.1:51820 -inject -target 10.77.0.10:9001 -pps 500k
//	    Bring up N in-process peers over one shared AF_XDP plane. Each peer
//	    is a real wireguard-go device with a wgconn.Bind outer transport, a
//	    tungen.Device originating paced inner load (-inject), and a
//	    wgconn.FastPath decrypting + counting arrivals inline (the sink for
//	    the encrypt-direction measurement). Peers trickle at -warmup-pps
//	    until every handshake confirms, then ramp to -pps together.
//
// The receive counters are the point: `sunk` is truth-delivered plaintext,
// and `replayed` is the silent-loss counter that wire math cannot see (a
// reordered-past-the-window packet has clean phy counters and no plaintext).
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	_ "net/http/pprof"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/atoonk/teraplane/internal/tungen"
	"github.com/atoonk/teraplane/internal/wgconn"
	"github.com/atoonk/teraplane/internal/xdpudp"

	"github.com/tailscale/wireguard-go/device"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "keys":
		err = keys(os.Args[2:])
	case "load":
		err = load(ctx, os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "wgswarm:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `wgswarm: many static WireGuard peers in one process

  wgswarm keys -n N > keys.json
      Generate the DUT keypair and N peer keypairs.

  wgswarm load -keys keys.json -afxdp IFACE -transport-ip A.B.C.D -dut IP:PORT ...
      Bring up the fleet and (optionally) drive load. See -h of the subcommand.

Run "wgswarm <command> -h" for flags.
`)
}

// keypair is one x25519 keypair, base64 like the wg tooling emits.
type keypair struct {
	Private string `json:"private"`
	Public  string `json:"public"`
}

// keyFile is the whole rig's key material: the harness renders the DUT config
// from Dut.Private + Peers[i].Public and this process consumes the rest.
type keyFile struct {
	Dut   keypair   `json:"dut"`
	Peers []keypair `json:"peers"`
}

func genKeypair() (keypair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return keypair{}, err
	}
	// The standard clamp; wg(8) and wireguard-go both do this to generated keys.
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return keypair{}, err
	}
	return keypair{
		Private: base64.StdEncoding.EncodeToString(priv[:]),
		Public:  base64.StdEncoding.EncodeToString(pub),
	}, nil
}

func keys(args []string) error {
	fs := flag.NewFlagSet("wgswarm keys", flag.ContinueOnError)
	n := fs.Int("n", 32, "number of peer keypairs (plus one DUT keypair)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var kf keyFile
	var err error
	if kf.Dut, err = genKeypair(); err != nil {
		return err
	}
	for i := 0; i < *n; i++ {
		kp, err := genKeypair()
		if err != nil {
			return err
		}
		kf.Peers = append(kf.Peers, kp)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(kf)
}

// countSink is the benchmark PlaintextSink: the RX fastpath hands it decrypted
// inner packets and it counts and drops them. Replay, AEAD and allowed-ips
// checks have already run by the time it is called; delivery is the per-packet
// cost a load sink must not pay.
type countSink struct {
	pkts  atomic.Uint64
	bytes atomic.Uint64
}

func (cs *countSink) count(b []byte) { cs.pkts.Add(1); cs.bytes.Add(uint64(len(b))) }

func (cs *countSink) InjectInnerOne(srcHash uint32, pkt []byte) { cs.count(pkt) }
func (cs *countSink) InjectDirect(worker uint32, pkt []byte)    { cs.count(pkt) }
func (cs *countSink) InjectToWorker(worker uint32, pkt []byte)  { cs.count(pkt) }

// peerNode is one live peer: device + transport + injector + sink.
type peerNode struct {
	idx  int
	dev  *device.Device
	gen  *tungen.Device
	bind *wgconn.Bind
	fp   *wgconn.FastPath
	sink *countSink
	src  netip.Addr // inner source address (10.99.i.1)
}

// peerResult is one peer's share of the run, all counters final.
type peerResult struct {
	Peer      int    `json:"peer"`
	InnerSrc  string `json:"innerSrc"`
	OuterPort int    `json:"outerPort"`
	Sent      uint64 `json:"sent"`     // inner packets handed to wireguard to encrypt
	Sunk      uint64 `json:"sunk"`     // plaintext counted by the fastpath sink
	SlowRecv  uint64 `json:"slowRecv"` // plaintext that took the wireguard-go slow path
	Decrypted uint64 `json:"decrypted"`
	Punted    uint64 `json:"punted"`
	Failed    uint64 `json:"failed"`
	Replayed  uint64 `json:"replayed"`
	Unallowed uint64 `json:"unallowed"`
}

func load(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("wgswarm load", flag.ContinueOnError)
	keysPath := fs.String("keys", "", "keys.json from `wgswarm keys` (required)")
	n := fs.Int("n", 0, "peers to bring up (default: all in -keys)")
	iface := fs.String("afxdp", "", "PARENT NIC (e.g. eno2) for the shared AF_XDP outer transport (required)")
	queues := fs.Int("queues", 0, "NIC RX queues to bind (0 = all)")
	zc := fs.Bool("zc", false, "require native zero-copy (fail otherwise)")
	vlan := fs.Int("vlan", 0, "802.1Q VID for TX frames (0 = untagged)")
	transportIP := fs.String("transport-ip", "", "this box's IPv4 on the VLAN: every peer's outer source address (required)")
	portBase := fs.Int("port-base", 51000, "first outer UDP port; peer i uses base+i")
	dut := fs.String("dut", "", "the DUT's outer endpoint ip:port (required)")
	nextHopMAC := fs.String("next-hop-mac", "", "pin the DUT's MAC instead of kernel-ARP resolution (recommended on the rig)")
	nextHop := fs.String("next-hop", "", "resolve this L3 address's MAC for TX frames (default: the -dut address)")
	rxShards := fs.Int("rx-shards", 1, "wgconn receive shards per peer (power of two)")
	nonceTapPath := fs.String("nonce-tap", "", "diagnostic: record every transport packet's cleartext counter in arrival order per port; write a reorder report to this file at exit")
	txPool := fs.Int("tx-frames", 0, "AF_XDP frames reserved for TX out of the 8192-frame UMEM; the rest serve RX (0 = pick by mode: 3072 injecting, 512 sink-only). Too few starves handshakes, too many starves the fill ring")
	mtu := fs.Int("mtu", 1440, "inner device MTU")
	keepalive := fs.Int("keepalive", 25, "persistent keepalive seconds (0 = off; keeps idle sessions alive across rungs)")
	innerNet := fs.String("inner-net", "10.99.0.0/16", "inner /16 the fleet sources from: peer i injects from x.y.i.1 (must match the DUT's allowed-ips)")
	inject := fs.Bool("inject", false, "originate paced inner UDP load from every peer (the decrypt-direction generator)")
	target := fs.String("target", "", "inject: inner destination ip:port (behind the DUT)")
	size := fs.Int("size", 1200, "inject: inner UDP payload bytes")
	ppsS := fs.String("pps", "0", "inject: PER-PEER inner pps after ramp (k/m ok; 0 = blast)")
	count := fs.Int64("count", 0, "inject: stop each peer after this many packets (0 = run for -duration)")
	dur := fs.Duration("duration", 30*time.Second, "how long to run once ramped")
	warmupPPS := fs.Float64("warmup-pps", 20, "inject: trickle rate per peer until every handshake confirms")
	warmupTimeout := fs.Duration("warmup-timeout", 30*time.Second, "deadline for all handshakes")
	asJSON := fs.Bool("json", false, "emit results as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keysPath == "" || *iface == "" || *transportIP == "" || *dut == "" {
		return fmt.Errorf("-keys, -afxdp, -transport-ip and -dut are required")
	}
	if *inject && *target == "" {
		return fmt.Errorf("-inject requires -target")
	}

	raw, err := os.ReadFile(*keysPath)
	if err != nil {
		return err
	}
	var kf keyFile
	if err := json.Unmarshal(raw, &kf); err != nil {
		return fmt.Errorf("%s: %w", *keysPath, err)
	}
	if *n == 0 {
		*n = len(kf.Peers)
	}
	if *n > len(kf.Peers) {
		return fmt.Errorf("-n %d but %s holds only %d peer keys", *n, *keysPath, len(kf.Peers))
	}
	dutPubHex, err := b64ToHex(kf.Dut.Public)
	if err != nil {
		return fmt.Errorf("dut public key: %w", err)
	}
	dutAP, err := netip.ParseAddrPort(*dut)
	if err != nil {
		return fmt.Errorf("-dut %q: %w", *dut, err)
	}
	addr, err := netip.ParseAddr(*transportIP)
	if err != nil || !addr.Is4() {
		return fmt.Errorf("-transport-ip %q: need an IPv4 address", *transportIP)
	}
	pps, err := parseRate(*ppsS)
	if err != nil {
		return fmt.Errorf("-pps: %w", err)
	}
	var targetAP netip.AddrPort
	if *target != "" {
		if targetAP, err = netip.ParseAddrPort(*target); err != nil {
			return fmt.Errorf("-target %q: %w", *target, err)
		}
	}
	if *portBase <= 0 || *portBase+*n > 65536 {
		return fmt.Errorf("-port-base %d + %d peers overflows the port range", *portBase, *n)
	}
	innerPfx, err := netip.ParsePrefix(*innerNet)
	if err != nil || !innerPfx.Addr().Is4() || innerPfx.Bits() != 16 {
		return fmt.Errorf("-inner-net %q: need an IPv4 /16", *innerNet)
	}
	inner4 := innerPfx.Addr().As4()
	var pinned [6]byte
	if *nextHopMAC != "" {
		hw, err := net.ParseMAC(*nextHopMAC)
		if err != nil || len(hw) != 6 {
			return fmt.Errorf("-next-hop-mac %q: %v", *nextHopMAC, err)
		}
		copy(pinned[:], hw)
	}

	// Optional pprof + counters endpoint, same shape as tsswarm's.
	if addr := os.Getenv("WGSWARM_DEBUG_ADDR"); addr != "" {
		go func() {
			fmt.Fprintf(os.Stderr, "wgswarm: debug on %s: %v\n", addr, http.ListenAndServe(addr, nil))
		}()
	}

	// Reserve every outer port in the kernel BEFORE the XDP attach: a port
	// collision with another process would leave that peer's Bind silently
	// deaf (XDP steals inbound first, so the kernel never complains). A
	// failing kernel bind here is a LOUD fatal instead; on success the idle
	// sockets just keep the ports off-limits to everyone else.
	reserve := make([]*net.UDPConn, 0, *n)
	defer func() {
		for _, c := range reserve {
			c.Close()
		}
	}()
	ports := make([]uint16, *n)
	for i := 0; i < *n; i++ {
		p := uint16(*portBase + i)
		ports[i] = p
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.AsSlice(), Port: int(p)})
		if err != nil {
			return fmt.Errorf("outer port %d is not free: %w", p, err)
		}
		reserve = append(reserve, c)
	}

	// Frame-pool split (the UMEM is 8192 frames; the fill ring is 4096).
	// A sink-only fleet needs the rx pool well ABOVE the fill ring or the
	// driver starves the instant traffic bursts: measured 1.37M pps of
	// rx_out_of_buffer at 2M offered while every one of the fleet's 100
	// threads sat under 10% busy, which reads exactly like a slow sink and
	// is really an empty fill ring. It cannot go fully receive-heavy
	// (64 frames) though: even a sink transmits handshake initiations and
	// keepalives, and with 64 frames not one of 32 peers ever handshaked.
	txFrames := *txPool
	if txFrames == 0 {
		txFrames = 3072
		if !*inject {
			txFrames = 512
		}
	}
	plane, err := xdpudp.Open(xdpudp.Config{
		Iface: *iface, VLAN: uint16(*vlan), SrcIP: addr, Ports: ports,
		Queues: *queues, TxFrames: txFrames, ZeroCopy: *zc,
		NextHopMAC: pinned,
		Logf:       func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	})
	if err != nil {
		return err
	}
	defer plane.Close()

	// Diagnostic arrival-order tap (see noncetap.go); wraps the Dataplane the
	// binds claim through, so it observes exactly what the fleet observes.
	var tap *nonceTap
	var dp wgconn.Dataplane = plane
	if *nonceTapPath != "" {
		tap = newNonceTap(plane, 0)
		dp = tap
	}

	// Without a pinned MAC, resolve the next hop through the kernel (ARP still
	// reaches the kernel: only the claimed UDP ports are stolen).
	if *nextHopMAC == "" {
		hop := dutAP.Addr()
		if *nextHop != "" {
			if hop, err = netip.ParseAddr(*nextHop); err != nil {
				return fmt.Errorf("-next-hop %q: %w", *nextHop, err)
			}
		}
		if !plane.WaitNextHop(hop, 15*time.Second) {
			return fmt.Errorf("could not resolve next hop %s (is the DUT up? try: ping %s)", hop, hop)
		}
	}

	fmt.Fprintf(os.Stderr, "wgswarm: bringing up %d peers, outer %s:%d.., dut %s\n", *n, addr, *portBase, dutAP)
	peers := make([]*peerNode, 0, *n)
	defer func() {
		for _, p := range peers {
			p.dev.Close()
			p.gen.Close()
		}
	}()
	for i := 0; i < *n; i++ {
		privHex, err := b64ToHex(kf.Peers[i].Private)
		if err != nil {
			return fmt.Errorf("peer %d private key: %w", i, err)
		}
		gen := tungen.New(tungen.Config{Name: fmt.Sprintf("wgp%d", i), MTU: *mtu})
		bind := &wgconn.Bind{DP: dp, Addr4: addr, RxShards: *rxShards}
		sink := &countSink{}
		fp := wgconn.NewFastPath(sink)
		bind.SetFastPath(fp)
		// Not device.NewLogger: that writes to STDOUT, which is where the JSON
		// report goes. Errors belong on stderr.
		errPrefix := fmt.Sprintf("peer%d ERROR: ", i)
		wgdev := device.NewDevice(gen, bind, &device.Logger{
			Verbosef: device.DiscardLogf,
			Errorf: func(format string, a ...any) {
				fmt.Fprintf(os.Stderr, errPrefix+format+"\n", a...)
			},
		})
		// Before IpcSet: the fork's observer does not replay existing state,
		// and IpcSet is what creates the peer (same ordering the engine uses).
		wgdev.SetKeypairFunc(func(_ device.NoisePublicKey, kp *device.Keypair, ev device.KeypairEvent) {
			fp.OnKeypair(wgdev, kp, ev)
		})
		var uapi strings.Builder
		fmt.Fprintf(&uapi, "private_key=%s\n", privHex)
		fmt.Fprintf(&uapi, "listen_port=%d\n", *portBase+i)
		fmt.Fprintf(&uapi, "public_key=%s\n", dutPubHex)
		fmt.Fprintf(&uapi, "endpoint=%s\n", dutAP)
		// The peer accepts any inner source: cryptokey routing on the FLEET is
		// not under test (the DUT's is), and return traffic is sourced from
		// whatever sits behind the DUT.
		uapi.WriteString("allowed_ip=0.0.0.0/0\n")
		if *keepalive > 0 {
			fmt.Fprintf(&uapi, "persistent_keepalive_interval=%d\n", *keepalive)
		}
		if err := wgdev.IpcSet(uapi.String()); err != nil {
			wgdev.Close()
			gen.Close()
			return fmt.Errorf("peer %d: IpcSet: %w", i, err)
		}
		if err := wgdev.Up(); err != nil {
			wgdev.Close()
			gen.Close()
			return fmt.Errorf("peer %d: up: %w", i, err)
		}
		peers = append(peers, &peerNode{
			idx: i, dev: wgdev, gen: gen, bind: bind, fp: fp, sink: sink,
			src: netip.AddrFrom4([4]byte{inner4[0], inner4[1], byte(i), 1}),
		})
	}

	// Start every injector at the warmup trickle. The first outbound packet is
	// what triggers the handshake; sink-only fleets (-inject off) rely on the
	// persistent keepalive to initiate instead.
	if *inject {
		for _, p := range peers {
			p.gen.Start(netip.AddrPortFrom(p.src, 40000), targetAP, *size, *warmupPPS, uint64(*count))
		}
	}

	// Handshake gate: never measure a fleet that is still negotiating. Each
	// device has exactly one peer (the DUT), so one confirmed handshake per
	// device is the whole gate.
	deadline := time.Now().Add(*warmupTimeout)
	for {
		up := 0
		for _, p := range peers {
			if handshaken(p.dev) {
				up++
			}
		}
		if up == len(peers) {
			fmt.Fprintf(os.Stderr, "wgswarm: %d/%d handshakes confirmed\n", up, len(peers))
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("only %d/%d peers handshaked within %s (a fleet of unknown size measures nothing)", up, len(peers), *warmupTimeout)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Ramp: every injector jumps from the trickle to the target rate together.
	if *inject {
		for _, p := range peers {
			p.gen.SetRate(pps)
		}
		fmt.Fprintf(os.Stderr, "wgswarm: ramped to %.0f pps/peer x %d peers (%.1f M aggregate), %dB inner, for %s\n",
			pps, len(peers), pps*float64(len(peers))/1e6, *size, *dur)
	} else {
		fmt.Fprintf(os.Stderr, "wgswarm: sink-only fleet up, holding for %s\n", *dur)
	}

	// Progress heartbeat: aggregate sent/sunk rates once a second on stderr.
	hbCtx, hbStop := context.WithCancel(ctx)
	defer hbStop()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		var lastSent, lastSunk uint64
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-t.C:
				var sent, sunk uint64
				for _, p := range peers {
					sent += p.gen.Sent()
					sunk += p.sink.pkts.Load()
				}
				fmt.Fprintf(os.Stderr, "  sent %.3f M/s  sunk %.3f M/s\n",
					float64(sent-lastSent)/1e6, float64(sunk-lastSunk)/1e6)
				lastSent, lastSunk = sent, sunk
			}
		}
	}()

	select {
	case <-time.After(*dur):
	case <-ctx.Done():
	}
	hbStop()

	// Freeze the injectors before reading counters, so "sent" is final.
	for _, p := range peers {
		p.gen.SetRate(0.0001) // effectively paused; Close comes after the report
	}
	time.Sleep(50 * time.Millisecond)

	results := make([]peerResult, len(peers))
	var agg peerResult
	for i, p := range peers {
		r := peerResult{
			Peer: i, InnerSrc: p.src.String(), OuterPort: *portBase + i,
			Sent: p.gen.Sent(), Sunk: p.sink.pkts.Load(), SlowRecv: p.gen.Recv(),
			Decrypted: p.fp.Decrypted.Load(), Punted: p.fp.Punted.Load(),
			Failed: p.fp.Failed.Load(), Replayed: p.fp.Replayed.Load(),
			Unallowed: p.fp.Unallowed.Load(),
		}
		results[i] = r
		agg.Sent += r.Sent
		agg.Sunk += r.Sunk
		agg.SlowRecv += r.SlowRecv
		agg.Decrypted += r.Decrypted
		agg.Punted += r.Punted
		agg.Failed += r.Failed
		agg.Replayed += r.Replayed
		agg.Unallowed += r.Unallowed
	}
	fmt.Fprintln(os.Stderr, plane.StatsLine())
	if tap != nil {
		if err := tap.report(*nonceTapPath); err != nil {
			fmt.Fprintf(os.Stderr, "wgswarm: nonce-tap: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "wgswarm: nonce-tap written to %s\n", *nonceTapPath)
		}
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"peers":    len(peers),
			"seconds":  dur.Seconds(),
			"txQueued": plane.TxPacketsQueued(),
			"total": map[string]uint64{
				"sent": agg.Sent, "sunk": agg.Sunk, "slowRecv": agg.SlowRecv,
				"decrypted": agg.Decrypted, "punted": agg.Punted,
				"failed": agg.Failed, "replayed": agg.Replayed, "unallowed": agg.Unallowed,
			},
			"perPeer": results,
		})
	}
	fmt.Printf("\n%-6s %-12s %12s %12s %10s %10s %8s %8s %9s\n",
		"peer", "inner", "sent", "sunk", "decrypted", "punted", "failed", "replayed", "unallowed")
	for _, r := range results {
		fmt.Printf("%-6d %-12s %12d %12d %10d %10d %8d %8d %9d\n",
			r.Peer, r.InnerSrc, r.Sent, r.Sunk, r.Decrypted, r.Punted, r.Failed, r.Replayed, r.Unallowed)
	}
	fmt.Printf("\naggregate: sent %d  sunk %d  slow-path recv %d  replayed %d  failed %d  unallowed %d\n",
		agg.Sent, agg.Sunk, agg.SlowRecv, agg.Replayed, agg.Failed, agg.Unallowed)
	return nil
}

// handshaken reports whether the device's (single) peer has completed a
// handshake, straight from the uapi state.
func handshaken(dev *device.Device) bool {
	st, err := dev.IpcGet()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(st, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			if sec, err := strconv.ParseInt(v, 10, 64); err == nil && sec > 0 {
				return true
			}
		}
	}
	return false
}

func b64ToHex(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("not base64 of 32 bytes")
	}
	return hex.EncodeToString(b), nil
}

// parseRate reads "250k", "1.5m", "2g" as a per-second rate.
func parseRate(s string) (float64, error) {
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "k"), strings.HasSuffix(s, "K"):
		mult, s = 1e3, s[:len(s)-1]
	case strings.HasSuffix(s, "m"), strings.HasSuffix(s, "M"):
		mult, s = 1e6, s[:len(s)-1]
	case strings.HasSuffix(s, "g"), strings.HasSuffix(s, "G"):
		mult, s = 1e9, s[:len(s)-1]
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("bad rate %q", s)
	}
	return v * mult, nil
}
