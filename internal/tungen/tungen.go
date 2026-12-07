//go:build linux

// Package tungen is a wireguard-go tun.Device that ORIGINATES load: instead of
// an app writing through a kernel or gVisor netstack, it hands pre-crafted inner
// IP/UDP packets straight to wireguard-go's Read (the outbound side wireguard
// pulls from to encrypt). Return traffic on Write is counted and discarded.
//
// This is the generator-side analog of internal/tundev (the router's no-TUN
// seam): the router avoids the netstack on the FORWARDING path, and this avoids
// it on the ORIGINATING path. The tsnet control plane (registration, handshake,
// keys, disco, DERP) is untouched — this only replaces the data path — so the
// load is still a faithful WireGuard stream, just without a client netstack.
//
//	Device.Read   us -> wireguard: paced inner IP/UDP packets to encrypt+send
//	Device.Write  wireguard -> us: decrypted return packets, counted + dropped
package tungen

import (
	"encoding/binary"
	"math"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/tun"
)

const batchSize = 128

// Device implements tun.Device as a paced inner-packet source.
type Device struct {
	name string
	mtu  int

	events chan tun.Event
	closed chan struct{}
	once   sync.Once

	// started gates Read until Start supplies the inner src (the node's tailnet
	// address, known only after tsnet brings the node up).
	started chan struct{}

	// immutable after Start
	tmpl    []byte // one full inner IPv4/UDP packet; only the payload varies
	payLen  int
	countTo uint64 // stop after this many packets; 0 = until Close

	// Pacing state. The rate is changeable mid-run (SetRate): a load fleet
	// trickles until every handshake confirms, then ramps to the target. All
	// three are atomics because Read paces on wireguard-go's outbound worker
	// while SetRate is called from the harness goroutine. A rate change
	// re-anchors the cumulative deadline at (anchorSent, anchorNano), so the
	// new rate applies from now instead of instantly "owing" or "banking"
	// packets against the old schedule.
	rate       atomic.Uint64 // math.Float64bits of pps; 0 = unpaced (blast)
	anchorNano atomic.Int64
	anchorSent atomic.Uint64

	sent    atomic.Uint64
	rxPkts  atomic.Uint64 // return packets from wireguard (counted, dropped)
	rxBytes atomic.Uint64
}

// Config configures the device before tsnet.Server.Up. Start supplies the
// per-node addressing afterwards.
type Config struct {
	Name string
	MTU  int
}

func New(cfg Config) *Device {
	if cfg.MTU <= 0 {
		cfg.MTU = 1280
	}
	if cfg.Name == "" {
		cfg.Name = "gen0"
	}
	d := &Device{
		name:    cfg.Name,
		mtu:     cfg.MTU,
		events:  make(chan tun.Event, 2),
		closed:  make(chan struct{}),
		started: make(chan struct{}),
	}
	d.events <- tun.EventUp
	return d
}

// Start begins emitting packets from src to dst with the given inner UDP payload
// size, paced to pps (0 = unpaced), stopping after count packets (0 = until
// Close). Call once, after the node's address (src) is known.
func (d *Device) Start(src, dst netip.AddrPort, payload int, pps float64, count uint64) {
	if payload < 0 {
		payload = 0
	}
	d.payLen = payload
	d.countTo = count
	d.tmpl = buildInnerUDP(src, dst, payload)
	d.anchorNano.Store(time.Now().UnixNano())
	d.rate.Store(math.Float64bits(pps))
	close(d.started)
}

// SetRate changes the pace mid-run (0 = unpaced), re-anchoring the deadline
// schedule at the current sent count so the change takes effect immediately
// instead of being amortized against everything sent so far.
func (d *Device) SetRate(pps float64) {
	if pps < 0 {
		pps = 0
	}
	d.anchorSent.Store(d.sent.Load())
	d.anchorNano.Store(time.Now().UnixNano())
	d.rate.Store(math.Float64bits(pps))
}

// buildInnerUDP builds one inner IPv4+UDP packet (no Ethernet — this is the
// tunnel's inner payload). UDP checksum 0 (legal for IPv4; the receiver/sink
// does not validate it). This is what a client app's netstack would have
// produced, minus the netstack.
func buildInnerUDP(src, dst netip.AddrPort, payload int) []byte {
	total := 20 + 8 + payload
	p := make([]byte, total)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(total))
	binary.BigEndian.PutUint16(p[6:8], 0x4000) // DF
	p[8] = 64                                  // TTL
	p[9] = 17                                  // UDP
	s4 := src.Addr().As4()
	d4 := dst.Addr().As4()
	copy(p[12:16], s4[:])
	copy(p[16:20], d4[:])
	binary.BigEndian.PutUint16(p[10:12], ipChecksum(p[:20]))
	udp := p[20:]
	binary.BigEndian.PutUint16(udp[0:2], src.Port())
	binary.BigEndian.PutUint16(udp[2:4], dst.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+payload))
	// checksum 0
	// A distinguishable payload head so a capture can tell these apart.
	if payload >= 4 {
		copy(udp[8:], []byte("TGEN"))
	}
	return p
}

// Read fills bufs with freshly stamped inner packets, paced. wireguard-go calls
// it on the outbound worker; it blocks until Start, then paces to perSec.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-d.started:
	case <-d.closed:
		return 0, os.ErrClosed
	}
	if len(bufs) == 0 {
		return 0, nil
	}
	n := 0
	for n < len(bufs) && n < len(sizes) {
		if d.countTo != 0 && d.sent.Load() >= d.countTo {
			if n > 0 {
				break
			}
			// done: block until Close so wireguard doesn't spin on EOF
			<-d.closed
			return 0, os.ErrClosed
		}
		if perSec := math.Float64frombits(d.rate.Load()); perSec > 0 {
			// Cumulative-deadline pace against the current anchor (no drift):
			// wait until this packet's slot is due.
			due := time.Unix(0, d.anchorNano.Load()).
				Add(time.Duration(float64(d.sent.Load()-d.anchorSent.Load()) / perSec * float64(time.Second)))
			if now := time.Now(); now.Before(due) {
				if n > 0 {
					break // don't hold a partial batch waiting; send what we have
				}
				t := time.NewTimer(due.Sub(now))
				select {
				case <-t.C:
				case <-d.closed:
					t.Stop()
					return 0, os.ErrClosed
				}
			}
		}
		dst := bufs[n]
		if offset+len(d.tmpl) > len(dst) {
			return n, nil // caller buffer too small; shouldn't happen at 1280 MTU
		}
		copy(dst[offset:], d.tmpl)
		sizes[n] = len(d.tmpl)
		d.sent.Add(1)
		n++
	}
	return n, nil
}

// Write is the return path: decrypted packets from wireguard. Counted, dropped.
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if len(b) > offset {
			d.rxPkts.Add(1)
			d.rxBytes.Add(uint64(len(b) - offset))
		}
	}
	return len(bufs), nil
}

func (d *Device) File() *os.File           { return nil }
func (d *Device) MTU() (int, error)        { return d.mtu, nil }
func (d *Device) Name() (string, error)    { return d.name, nil }
func (d *Device) Events() <-chan tun.Event { return d.events }
func (d *Device) BatchSize() int           { return batchSize }

func (d *Device) Close() error {
	d.once.Do(func() {
		close(d.closed)
		close(d.events)
	})
	return nil
}

// Sent reports inner packets emitted (the honest "sent": every one was handed to
// wireguard to encrypt). Recv reports decrypted return packets.
func (d *Device) Sent() uint64 { return d.sent.Load() }
func (d *Device) Recv() uint64 { return d.rxPkts.Load() }

func ipChecksum(h []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(h); i += 2 {
		s += uint32(h[i])<<8 | uint32(h[i+1])
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}
