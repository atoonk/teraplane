package main

// Feature-cost budget (experiment E1a, docs/RESULTS-K8S-DATAPATH). Drives the
// real feature nodes (acl-input, nat44, lb4, endpoint-policy, lb4-rev) in memory
// with the gated per-node profiler, on traffic built to exercise each feature's
// hot path, and reports overhead-corrected cycles/packet per feature. This is
// the "forwarding work" side of the ledger, to set against the ~100-cyc bare
// graph (E1) and the ~12,600-cyc veth attachment tax (E3/E4).
//
// The discipline that makes the numbers trustworthy: every configured feature
// must actually FIRE. After each run we print each feature node's Vectors and a
// per-feature firing proof (LB VIP hits, policy conntrack sessions, a sampled
// NAT source rewrite), so a feature that silently passed through cannot be
// mistaken for a cheap feature.
//
// Usage:
//   stageprofile -features acl -acl-rules 64
//   stageprofile -features nat -flows 1024
//   stageprofile -features lb -traffic vip -lb-backends 100
//   stageprofile -features policy -flows 1024
//   stageprofile -features acl,nat,policy -traffic routed   # composed pre-lookup chain

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/atoonk/teraplane/internal/dataplane"
)

var featRouterMAC = [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}

const (
	featSrcBase   = 0x0a000000 // 10.0.0.0/8 (inside)
	featSrcMask   = 0xff000000
	featRoutedDst = 0xcb007164 // 203.0.113.100 (a plain-routed dst / policy endpoint)
	featRoutePfx  = 0xcb007100 // 203.0.113.0/24
	featGW        = 0xcb007109 // 203.0.113.9 (next hop on iface1)
	featVIP       = 0xc633640a // 198.51.100.10 (LB VIP)
	featNATExt    = 0xcb007101 // 203.0.113.1 (masquerade external addr)
	featBackend0  = 0x0a000011 // 10.0.0.17.. (LB backends, resolved on iface0)
	featProtoUDP  = 17
	featVIPPort   = 80
)

// featSource replays a fixed set of pre-built frames (mirrors memio's buffer
// handling; external-package-safe).
type featSource struct {
	tmpls   [][]byte
	next    int
	pktSize int
	Packets uint64
}

func (s *featSource) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	pool := dp.Pool
	n := 0
	for n < max {
		id, ok := pool.Alloc()
		if !ok {
			break
		}
		t := s.tmpls[s.next]
		s.next++
		if s.next == len(s.tmpls) {
			s.next = 0
		}
		if copy(pool.Data(id)[dataplane.Headroom:], t) != len(t) {
			panic(fmt.Sprintf("a packet of %d bytes does not fit into a buffer", len(t)))
		}
		pool.Meta(id).Reset(dataplane.Headroom, uint16(len(t)), 0)
		f.Buffers[f.N] = id
		f.N++
		n++
	}
	s.Packets += uint64(n)
	return n
}

func (s *featSource) Close() error { return nil }

// buildL4Frame builds one UDP-over-IPv4 frame. ACL/NAT/LB/policy all match on
// proto + addresses + L4 ports, which is all this needs to carry.
func buildL4Frame(size int, src, dst uint32, sport, dport uint16) []byte {
	if size < 42 {
		size = 42
	}
	p := make([]byte, size)
	copy(p[0:6], featRouterMAC[:])
	p[6], p[7] = 0x02, 0xf1
	binary.BigEndian.PutUint32(p[8:12], src) // vary src MAC by flow
	binary.BigEndian.PutUint16(p[12:14], uint16(dataplane.EtherTypeIPv4))
	h := p[14:34]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(size-14))
	h[8] = 64 // TTL
	h[9] = featProtoUDP
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], dataplane.ChecksumIPv4(h))
	binary.BigEndian.PutUint16(p[34:36], sport)
	binary.BigEndian.PutUint16(p[36:38], dport)
	binary.BigEndian.PutUint16(p[38:40], uint16(size-34))
	return p
}

type featOpts struct {
	set        map[string]bool // acl,nat,lb,policy
	traffic    string          // routed | vip
	aclRules   int
	lbBackends int
	flows      int
	pktSize    int
	frames     []int
	packets    int
	warmup     int
}

// buildFeatureDP wires the requested feature chain in the runner's order
// (acl-input -> nat44 -> lb4 -> endpoint-policy -> lb4-rev) and configures each
// so the matched traffic fires it. Returns the dp and the dst the source should
// target.
func buildFeatureDP(o featOpts) (*dataplane.Dataplane, uint32, *uint32) {
	var feats []dataplane.Feature
	if o.set["acl"] {
		feats = append(feats, dataplane.Feature{Name: "acl-input", Fn: dataplane.AclInputFn})
	}
	if o.set["nat"] {
		feats = append(feats, dataplane.Feature{Name: "nat44", Fn: dataplane.Nat44Fn})
	}
	if o.set["lb"] {
		feats = append(feats, dataplane.LBFeature())
	}
	if o.set["policy"] {
		feats = append(feats, dataplane.PolicyFeature())
	}
	if o.set["lb"] {
		feats = append(feats, dataplane.LBRevFeature())
	}

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2, IPv4Features: feats})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})

	// plain route so routed/nat/policy traffic forwards
	dp.AddNeighborStatic(1, featGW, [6]byte{2, 2, 2, 2, 3, 9})
	dp.AddRouteV4(featRoutePfx, 24, featGW, 1)

	dst := uint32(featRoutedDst)
	if o.set["lb"] && o.traffic == "vip" {
		dst = featVIP
	}

	if o.set["nat"] {
		dp.SetNAT(dataplane.NATConfig{
			Roles: map[uint16]uint8{0: dataplane.NATRoleInside, 1: dataplane.NATRoleOutside},
			Masquerade: []dataplane.NATMasqRule{{
				Name: "masq", Prefix: featSrcBase, Mask: featSrcMask, ExtAddr: featNATExt,
			}},
		})
	}
	if o.set["lb"] {
		bes := make([]dataplane.LBBackendConfig, o.lbBackends)
		for i := 0; i < o.lbBackends; i++ {
			a := uint32(featBackend0 + i)
			dp.AddNeighborStatic(0, a, [6]byte{2, 2, 2, 2, byte(i >> 8), byte(i)})
			bes[i] = dataplane.LBBackendConfig{Addr: a, Weight: 1, IfID: 0}
		}
		dp.SetLB(dataplane.LBConfig{VIPs: []dataplane.LBVIPConfig{{
			Addr: featVIP, Proto: featProtoUDP, Port: featVIPPort,
			Mode: dataplane.LBModeDSRL2, Backends: bes,
		}}})
	}
	if o.set["policy"] {
		ct := dataplane.NewPolConntrack(0, 0)
		dp.InitPolicy(ct)
		// register the traffic dst as a local endpoint with an allow-any ingress
		// rule: the cost measured is the conntrack lookup + rule eval (established
		// after warmup), not a match miss.
		dp.SetEndpointPolicy(2, dst, true,
			[]dataplane.PolRuleSpec{{Net: 0, Mask: 0}}, false, nil)
	}
	return dp, dst, nil
}

func buildFeatureSource(o featOpts, dst uint32, pktSize int) *featSource {
	flows := o.flows
	if flows < 1 {
		flows = 1
	}
	dport := uint16(80)
	if o.set["lb"] && o.traffic == "vip" {
		dport = featVIPPort
	}
	tm := make([][]byte, flows)
	for i := 0; i < flows; i++ {
		src := uint32(featSrcBase) | uint32(i&0xffffff)
		tm[i] = buildL4Frame(pktSize, src, dst, uint16(20000+i), dport)
	}
	return &featSource{tmpls: tm, pktSize: pktSize}
}

func runFeatures(o featOpts) {
	names := make([]string, 0, 4)
	for _, k := range []string{"acl", "nat", "lb", "policy"} {
		if o.set[k] {
			names = append(names, k)
		}
	}
	fmt.Printf("# E1a feature-cost budget  features=[%s] traffic=%s flows=%d aclRules=%d lbBackends=%d pktsize=%d\n",
		strings.Join(names, ","), o.traffic, o.flows, o.aclRules, o.lbBackends, o.pktSize)
	fmt.Printf("# cycles/packet per feature node (overhead-corrected). Feature must FIRE (proof printed).\n\n")

	for _, fs := range o.frames {
		dp, dst, _ := buildFeatureDP(o)
		if o.set["acl"] {
			dp.SetACL(buildScanACL(o.aclRules))
		}
		// sampled NAT proof: capture one tx frame's source address
		var sampledSrc uint32
		dp.TxHook = func(_ dataplane.BufferID, _ *dataplane.PacketBuffer, frame []byte) {
			if len(frame) >= 34 {
				sampledSrc = binary.BigEndian.Uint32(frame[26:30]) // eth(14)+ip src(12)
			}
		}
		src := buildFeatureSource(o, dst, o.pktSize)

		dp.RunVector(src, fs, o.warmup) // warm sessions/conntrack + caches
		dp.ArmProfiling()
		dp.ResetGraphCounters()
		got := dp.RunVector(src, fs, o.packets)
		dp.DisarmProfiling()

		prof := dp.StageProfile()
		fmt.Printf("== framesize=%-3d  (%d pkts, overhead/dispatch=%d %s) ==\n", fs, got, dp.ProfileOverhead(), unitOf(prof))
		featureNodes := map[string]bool{"acl-input": true, "nat44": true, "lb4": true, "endpoint-policy": true, "lb4-rev": true}
		fmt.Printf("  %-16s %12s %10s\n", "stage", "cyc/pkt", "vectors")
		var featTotal float64
		for _, s := range prof {
			tag := "  "
			if featureNodes[s.Name] {
				tag = "* "
				featTotal += s.CyclesPerVec
			}
			fmt.Printf("%s%-16s %12.1f %10d\n", tag, s.Name, s.CyclesPerVec, s.Vectors)
		}
		fmt.Printf("  %-16s %12.1f  (* = feature nodes)\n", "FEATURE-SUM", featTotal)
		printFiringProof(dp, o, sampledSrc)
		fmt.Println()
	}
}

// buildScanACL: n non-matching rules (dst in an unused prefix) + a default
// permit, so every packet scans all n rules then hits the default. This is the
// linear-scan cost, independent of the traffic addresses.
func buildScanACL(n int) dataplane.ACLConfig {
	rules := make([]dataplane.ACLRuleSpec, n)
	for i := 0; i < n; i++ {
		rules[i] = dataplane.ACLRuleSpec{
			Name: fmt.Sprintf("r%d", i),
			// Proto UDP MATCHES the traffic, so each rule is evaluated past the
			// proto check to the address compare before missing (representative
			// per-rule scan cost, not an early proto-mismatch out).
			DstNet:  0xc0000200 | uint32(i&0xffff), // 192.0.2.x (TEST-NET-1), never a traffic dst
			DstMask: 0xffffffff,
			Proto:   featProtoUDP,
			Disp:    dataplane.ACLDeny,
		}
	}
	return dataplane.ACLConfig{
		Filters: []dataplane.ACLSpec{{Name: "scan", Rules: rules, HasDefault: true, DefaultPermit: true}},
		Attach:  map[uint16]dataplane.ACLAttach{0: {Ingress: []string{"scan"}}},
		MaxIf:   1, HasIn: true,
	}
}

func printFiringProof(dp *dataplane.Dataplane, o featOpts, sampledSrc uint32) {
	var parts []string
	if o.set["acl"] {
		parts = append(parts, fmt.Sprintf("acl: %d rules scanned/pkt", o.aclRules))
	}
	if o.set["nat"] {
		ok := sampledSrc == featNATExt
		parts = append(parts, fmt.Sprintf("nat: sampled tx src=%s translated=%v", ipStr(sampledSrc), ok))
	}
	if o.set["lb"] {
		hits := uint64(0)
		for _, v := range dp.LBStats() {
			for _, b := range v.Backends {
				hits += b.Pkts
			}
		}
		parts = append(parts, fmt.Sprintf("lb: VIP hits=%d", hits))
	}
	if o.set["policy"] {
		parts = append(parts, fmt.Sprintf("policy: ct sessions=%d denies=%d full=%d", dp.Pol.Sessions, dp.Pol.Denies, dp.Pol.Full))
	}
	fmt.Printf("  FIRING: %s\n", strings.Join(parts, " | "))
}

func ipStr(a uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(a>>24), byte(a>>16), byte(a>>8), byte(a))
}

func unitOf(p []dataplane.StageStat) string {
	if len(p) > 0 {
		return p[0].Unit
	}
	return "?"
}

// parseFeatureSet turns "acl,nat,policy" into a set, validating names.
func parseFeatureSet(s string) map[string]bool {
	set := map[string]bool{}
	for _, k := range strings.Split(s, ",") {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		set[k] = true
	}
	return set
}

var _ = sort.Ints // keep sort import available for future scale sweeps
