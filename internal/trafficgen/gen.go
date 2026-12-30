package trafficgen

import (
	"context"
	"encoding/binary"
	"fmt"
	"runtime"
	"sync/atomic"
	"time"
)

// GenConfig configures a Generator. Exactly one of PPS / BPS may be set; both
// zero means blast as fast as the backend accepts.
type GenConfig struct {
	PacketSize int      // total frame bytes (min 60)
	Flows      int      // distinct flows (per-flow src IP + sequence stream)
	DstMAC     [6]byte  // destination MAC (the DUT ingress, or broadcast for a direct link)
	SrcMAC     [6]byte  // source MAC (usually the sending interface's own)
	Family     byte     // IP family: 4 (default) or 6
	DstIP      uint32   // destination IPv4 (host order)
	DstScatter int      // if >0, spread dst across DstIP..DstIP+N-1 (exercise a big FIB); 0 = fixed
	SrcIP      uint32   // base source IPv4; per-flow src = SrcIP + flow
	DstIP6     [16]byte // destination IPv6 (Family 6)
	SrcIP6     [16]byte // base source IPv6; per-flow src = base with low 32 bits + flow
	SrcPort    uint16   // UDP source port
	// SrcPortScatter, when > 1, walks the UDP source port across
	// SrcPort..SrcPort+N-1. Flows already vary the source ADDRESS; a stateful
	// device keys on the whole tuple, so this is what multiplies one generator
	// into millions of distinct sessions (flows x scatter) without needing
	// millions of source addresses. 0 or 1 = fixed source port.
	SrcPortScatter int
	DstPort        uint16 // UDP/TCP destination port

	// Proto is the IP protocol to emit: protoUDP (default, and what every
	// existing benchmark gets), protoTCP, or protoICMP. ProtoMix rotates
	// between all three so one run exercises a NAT's three session paths at
	// once, which is what a soak wants — a UDP-only load never touches the TCP
	// state machine or the ICMP identifier path at all.
	Proto byte
	// NewFlowsPerSec, when > 0, makes the generator produce previously-unseen
	// 5-tuples at about this rate for as long as it runs.
	//
	// Without it the tuple is a pure function of a packet counter, so the set of
	// tuples ever produced is exactly Flows x SrcPortScatter and the sequence is
	// periodic: a stateful device sees every session once during the first
	// cycle and nothing but refreshes afterwards. That is right for measuring
	// steady-state forwarding at a fixed table size, and useless for measuring
	// what continuous session churn does to an allocator.
	NewFlowsPerSec float64
	// NewSubscribersPerSec, when > 0, slides the SOURCE ADDRESS window at about
	// this rate, so addresses the device has never seen keep arriving and ones
	// it knows go quiet.
	//
	// This is a different axis from NewFlowsPerSec and a stateful device cares
	// about both. Churning ports alone gives new sessions from a fixed set of
	// hosts that are never idle, so anything keyed on the HOST — a CGNAT's
	// subscriber record, its paired external address, its port block — is
	// allocated once and held for the whole run. Only when a source address
	// stops sending does its subscriber drain, its blocks reach their hold-down
	// and the reclaim path run at all.
	//
	// At any instant the active window is [base, base+Flows); a given address is
	// active for Flows/NewSubscribersPerSec seconds and then falls out of it.
	NewSubscribersPerSec float64
	TTL                  byte   // IPv4 TTL (default 64)
	VLAN                 uint16 // 802.1Q VLAN id to tag frames with (0 = untagged)
	PPS                  uint64 // target packets/sec (0 = unlimited)
	BPS                  uint64 // target bits/sec (0 = unlimited)
	Batch                int    // frames per send call (default/cap 256)
	Duration             time.Duration

	// PayloadTLS, when non-empty, is the SNI suffix for TLS payload mode
	// (payload_tls.go): each TCP tuple's lifecycle carries a ClientHello with
	// hostname flow-NNNNNNN.<suffix> and application-data records, so a DPI
	// engine downstream has something to classify at any churn rate. Requires
	// Proto tcp, IPv4. Self-validation is preserved (the bench header rides
	// inside the TLS-opaque bytes); PacketSize is bumped to fit the ClientHello
	// if too small.
	PayloadTLS string

	// FlowBase offsets the flow id and source IP stamped into each frame, so
	// several generators (one per NIC queue) produce globally-distinct flows
	// that RSS spreads across the sink's queues. Left 0 for a single generator.
	FlowBase uint16

	// Stamp writes a departure timestamp into every packet so the sink can
	// report one-way delay. Off by default so a run whose point is maximum pps
	// does not pay for a measurement it is not taking, and so the sink can tell
	// "not measured" from "zero". Ignored in pcap-replay mode, where frames go
	// out exactly as captured.
	Stamp bool

	// Frames, when non-nil, switches the generator into pcap-replay mode: it
	// transmits these captured frames verbatim (the synthetic fields above are
	// ignored) at the paced rate. Loop replays them forever (bounded by
	// Duration); Loop=false sends exactly one pass and stops.
	Frames [][]byte
	Loop   bool
}

// Generator builds and transmits paced traffic — synthetic self-validating UDP,
// or a replayed pcap when GenConfig.Frames is set.
type Generator struct {
	cfg   GenConfig
	tx    TxBackend
	sent  uint64 // atomic
	bytes uint64 // atomic
}

func NewGenerator(cfg GenConfig, tx TxBackend) *Generator {
	if cfg.PacketSize < minSize {
		cfg.PacketSize = minSize
	}
	if cfg.Flows <= 0 {
		cfg.Flows = 1
	}
	if cfg.Batch <= 0 || cfg.Batch > 256 {
		cfg.Batch = 256
	}
	if cfg.TTL == 0 {
		cfg.TTL = 64
	}
	if _, ok := l4Len(cfg.Proto); !ok {
		cfg.Proto = protoUDP // zero value, and every pre-existing caller
	}
	return &Generator{cfg: cfg, tx: tx}
}

// Sent / Bytes are safe to read from another goroutine (e.g. a progress ticker).
func (g *Generator) Sent() uint64  { return atomic.LoadUint64(&g.sent) }
func (g *Generator) Bytes() uint64 { return atomic.LoadUint64(&g.bytes) }

// Run transmits until Duration elapses, ctx is cancelled, or (in one-pass
// replay mode) the capture is exhausted.
func (g *Generator) Run(ctx context.Context) error {
	c := g.cfg
	if c.Duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Duration)
		defer cancel()
	}

	replay := len(c.Frames) > 0
	batch := make([][]byte, c.Batch)
	var tmpl []byte
	var seq []uint32
	v6 := c.Family == 6
	var tp *tlsPayload
	if c.PayloadTLS != "" {
		if replay || v6 || c.Proto != protoTCP {
			return fmt.Errorf("trafficgen: PayloadTLS requires synthetic IPv4 TCP frames")
		}
		l2 := ethLen
		if c.VLAN != 0 {
			l2 += vlanLen
		}
		host := len("flow-") + sniDigits + 1 + len(c.PayloadTLS)
		if min := l2 + ipLen + tcpLen + tlsMinCH(host); c.PacketSize < min {
			c.PacketSize = min
		}
		var err error
		tp, err = buildTLSPayload(c.PayloadTLS, c.PacketSize-l2-ipLen-tcpLen, l2+ipLen+tcpLen)
		if err != nil {
			return err
		}
	}
	if !replay {
		if v6 {
			tmpl = buildTemplate6(c.PacketSize, c.DstMAC, c.SrcMAC, c.DstIP6, c.TTL, c.SrcPort, c.DstPort, c.VLAN)
		} else {
			tmpl = buildTemplateProto(c.Proto, c.PacketSize, c.DstMAC, c.SrcMAC, c.DstIP, c.TTL, c.SrcPort, c.DstPort, c.VLAN)
		}
		for i := range batch {
			batch[i] = make([]byte, len(tmpl)) // tmpl may be bumped to the family's minimum frame
		}
		seq = make([]uint32, c.Flows)
	}
	var pseq []uint32 // TLS mode: per-flow PAYLOAD-packet sequence (control frames carry none)
	if tp != nil {
		pseq = make([]uint32, c.Flows)
	}

	// Offset of the send-timestamp field, for the stamping pass below. Only
	// synthetic frames have one; a replayed capture goes out verbatim.
	tsOff := -1
	if c.Stamp && !replay {
		l3 := ipLen
		if v6 {
			l3 = ip6Len
		}
		l4 := udpLen
		if !v6 {
			if n, ok := l4Len(c.Proto); ok {
				l4 = n
			}
		}
		tsOff = l2len(tmpl) + l3 + l4 + 10
	}
	var tsOffs []int
	if tp != nil {
		// Per-packet ts locations: SYN/FIN keep the classic offset, TLS
		// payload packets carry theirs inside the record (payload_tls.go).
		tsOffs = make([]int, c.Batch)
	}

	// pacer: pps meters packets, bps meters bytes/sec (rate = BPS/8).
	var pc *pacer
	perPacket := false
	switch {
	case c.PPS > 0:
		pc, perPacket = newPacer(float64(c.PPS)), true
	case c.BPS > 0:
		pc = newPacer(float64(c.BPS) / 8)
	}

	flows := uint64(c.Flows)
	sportN := c.SrcPortScatter
	nframes := uint64(len(c.Frames))
	var idx, fidx uint64

	// Churn. The epoch offsets the per-tuple identity field, so the tuple
	// becomes a function of (packet counter, elapsed time) rather than the
	// counter alone and the device downstream keeps meeting sessions it has
	// never seen. uint16 arithmetic wraps naturally; combined with the source
	// address axis the space before genuine repetition is 2^32 tuples, which is
	// hours at any rate this can send.
	//
	// It steps once per batch, reusing the clock read the pacing pass already
	// makes, so churn costs no extra syscalls. That quantizes the new-flow rate
	// to batch boundaries — use a smaller -batch if you want it finer at low pps.
	churn := c.NewFlowsPerSec > 0
	subChurn := c.NewSubscribersPerSec > 0
	start := time.Now()
	var epoch uint16
	var subEpoch uint32
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		if churn || subChurn {
			el := time.Since(start).Seconds()
			if churn {
				// Distinct tuples produced so far should be about elapsed x
				// rate; each epoch step retires one whole (flows x sportN)
				// plane of them.
				plane := float64(flows) * float64(max(sportN, 1))
				epoch = uint16(el * c.NewFlowsPerSec / plane)
			}
			if subChurn {
				// One address per step, so the window slides smoothly rather
				// than replacing a whole cohort at once. A step function would
				// make every subscriber in a cohort drain in the same second
				// and turn reclaim into a periodic thundering herd, which is
				// not what a subscriber population does.
				subEpoch = uint32(el * c.NewSubscribersPerSec)
			}
		}

		bn, batchBytes := 0, 0
		for bn < c.Batch {
			if replay {
				if !c.Loop && fidx >= nframes {
					break
				}
				f := c.Frames[fidx%nframes]
				batch[bn] = f
				batchBytes += len(f)
				fidx++
			} else {
				const ts = 0              // written after pacing, just before the send
				lf := uint16(idx % flows) // local index into the seq table
				gf := c.FlowBase + lf     // globally-unique flow id on the wire
				if tp != nil {
					batch[bn] = batch[bn][:len(tmpl)] // undo a control-frame truncation
				}
				if v6 {
					src6 := c.SrcIP6 // per-flow src: base with low 32 bits + flow
					binary.BigEndian.PutUint32(src6[12:16], binary.BigEndian.Uint32(c.SrcIP6[12:16])+uint32(gf))
					stampPacket6(batch[bn], tmpl, gf, seq[lf], src6, ts)
				} else {
					dst := c.DstIP
					if c.DstScatter > 0 {
						dst += uint32(idx % uint64(c.DstScatter)) // spread across the FIB
					}
					stampPacket(batch[bn], tmpl, gf, seq[lf], c.SrcIP+uint32(gf)+subEpoch, dst, ts)
					if sportN > 1 || churn {
						// Walk the identity field on a different cadence than
						// the flow index, so the two axes multiply instead of
						// moving in lockstep, then add the churn epoch so the
						// pair never settles into a repeating set.
						ident := c.SrcPort + epoch
						if sportN > 1 {
							ident += uint16((idx / flows) % uint64(sportN))
						}
						setL4Ident(batch[bn], ident)
					}
					if c.Proto == protoTCP {
						// SYN -> data -> FIN across each tuple's packets, so the
						// NAT walks its TCP state machine and its close timeout
						// rather than sitting in one state forever. Keyed on the
						// flow's own sequence, so every tuple gets the full
						// lifecycle regardless of interleaving.
						setTCPFlags(batch[bn], tcpCadence(seq[lf]))
						if tp != nil {
							// TLS payload mode: SYN/FIN go out payload-less
							// (anything else poisons DPI stream parsing), data
							// packets become a ClientHello + appdata stream.
							if cad := seq[lf] % 8; cad == 0 || cad == 7 {
								batch[bn] = tp.truncateCtrl(batch[bn])
								tsOffs[bn] = -1
							} else {
								tsOffs[bn] = tp.stamp(batch[bn], gf, cad, pseq[lf])
								pseq[lf]++
							}
						}
					}
				}
				batchBytes += len(batch[bn])
				seq[lf]++
				idx++
			}
			bn++
		}
		if bn == 0 {
			return nil // one-pass replay finished
		}

		if pc != nil {
			if perPacket {
				pc.reserve(float64(bn))
			} else {
				pc.reserve(float64(batchBytes))
			}
		}

		// Stamp AFTER pacing and immediately before the handoff, so the value is
		// the departure time. Stamping during the build above would instead
		// record the moment the frame was assembled, and the pacer then sleeps
		// between the two: at 100 kpps with a 256-frame batch that is 2.5 ms of
		// our own sleep, which the sink would faithfully report as latency.
		// One clock read serves the batch because it leaves in one sendmmsg;
		// a tail retried under backpressure genuinely does depart later, and
		// keeping the earlier stamp is what makes that visible.
		if tsOff >= 0 {
			now := uint64(time.Now().UnixNano())
			for i := 0; i < bn; i++ {
				off := tsOff
				if tsOffs != nil {
					off = tsOffs[i]
				}
				if off >= 0 { // control frames in TLS mode carry no ts
					binary.BigEndian.PutUint64(batch[i][off:off+8], now)
				}
			}
		}

		// send the whole batch, retrying the unsent tail on backpressure
		for off := 0; off < bn; {
			select {
			case <-ctx.Done():
				g.count(batch[:off])
				return nil
			default:
			}
			n, err := g.tx.SendBatch(batch[off:bn])
			if err != nil {
				// Permanent failure (the socket is closed), NOT backpressure.
				// Retrying would spin this loop at 100% CPU forever, so stop
				// and let the caller report what was actually sent: the n
				// frames that come with the error too.
				g.count(batch[:off+n])
				return err
			}
			if n == 0 {
				runtime.Gosched()
				continue
			}
			off += n
		}
		atomic.AddUint64(&g.sent, uint64(bn))
		atomic.AddUint64(&g.bytes, uint64(batchBytes))

		if replay && !c.Loop && fidx >= nframes {
			return nil
		}
	}
}

// count adds the frames that went out of a batch that was not sent whole.
func (g *Generator) count(sent [][]byte) {
	atomic.AddUint64(&g.sent, uint64(len(sent)))
	for _, f := range sent {
		atomic.AddUint64(&g.bytes, uint64(len(f)))
	}
}

// tcpCadence maps a flow's packet sequence onto a connection lifecycle: the
// first packet opens with SYN, the last of every eight closes with FIN|ACK, and
// the rest carry ACK as established data.
//
// The point is not protocol realism for its own sake — nothing here completes a
// handshake — but to make a stateful device transition. A NAT that only ever
// sees ACKs keeps every session in one state and reclaims ports on the idle
// timeout; one that sees FIN takes the much shorter close timeout, which is the
// path that decides how fast a pool recycles under churn.
func tcpCadence(seq uint32) byte {
	switch seq % 8 {
	case 0:
		return tcpSYN
	case 7:
		return tcpFIN | tcpACK
	}
	return tcpACK
}
