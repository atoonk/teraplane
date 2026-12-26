package dataplane

// Benchmarks of the two session tables a service connection crosses: the DNAT
// reverse-session store of the load balancer (lb_dnat.go) and the endpoint
// policy conntrack (pol_conntrack.go).
//
// The SvcChain benchmarks drive the full datapath in memory with the
// pre-lookup features in the order the runner installs them (acl-input,
// nat44, lb4, endpoint-policy, lb4-rev), 64-byte frames, one worker:
//
//	ForwardEstablished  client to the VIP, an open connection: DNAT session
//	                    refresh, policy session hit
//	ReverseHit          the backend's packets of that connection: policy
//	                    session hit, source restored to the VIP
//	ReverseMiss         a backend's packets of a connection made straight to
//	                    its own address: policy session hit, no DNAT session
//	Unpolicied          routed traffic neither table knows
//
// The store benchmarks call one table directly: a packet of a known session
// in either direction, a packet no session matches, and the creation of a
// session in a table with room.

import (
	"sync"
	"testing"
)

const (
	svcVIP     = 0xc6336402 // 198.51.100.2
	svcClient  = 0x0a2a0014 // 10.42.0.20, on port 0
	svcBackend = 0x0a2a000b // 10.42.0.11, on port 1, with a policy
	svcOther   = 0xcb007109 // 203.0.113.9, on port 2, no policy
	svcPort    = 80         // the service port on the VIP
	svcTarget  = 8080       // the port the backend listens on
)

var (
	svcClientMAC  = [6]byte{2, 2, 2, 2, 2, 0x14}
	svcBackendMAC = [6]byte{2, 2, 2, 2, 2, 0x0b}
	svcOtherMAC   = [6]byte{2, 2, 2, 2, 2, 0x09}
)

// svcChainFeatures is the IPv4 pre-lookup chain in the runner's order.
func svcChainFeatures() []Feature {
	return []Feature{
		{Name: "acl-input", Fn: AclInputFn},
		{Name: "nat44", Fn: Nat44Fn},
		LBFeature(),
		PolicyFeature(),
		LBRevFeature(),
	}
}

// svcChainDP builds a forwarder with the whole pre-lookup chain: a client on
// port 0, a backend on port 1, an unrelated host on port 2. The VIP
// translates tcp/80 to the backend's tcp/8080. The backend's policy admits
// the client on tcp/8080 and nothing else, in either direction, so every
// reply depends on the policy session and every reply through the VIP on the
// DNAT session as well.
func svcChainDP() *Dataplane {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3, IPv4Features: svcChainFeatures()})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetPortMAC(2, [6]byte{0x02, 0, 0, 0, 0, 3})
	dp.AddNeighborStatic(0, svcClient, svcClientMAC)
	dp.AddNeighborStatic(1, svcBackend, svcBackendMAC)
	dp.AddNeighborStatic(2, svcOther, svcOtherMAC)
	dp.AddRouteV4(svcClient, 32, svcClient, 0)
	dp.AddRouteV4(svcBackend, 32, svcBackend, 1)
	dp.AddRouteV4(svcOther, 32, svcOther, 2)
	dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{
		Addr: svcVIP, Proto: protoTCP, Port: svcPort, Mode: LBModeDNAT,
		Backends: []LBBackendConfig{{Addr: svcBackend, Port: svcTarget, Weight: 1}}}}})
	dp.InitPolicy(NewPolConntrack(0, 0))
	dp.SetEndpointPolicy(1, svcBackend, true, []PolRuleSpec{
		{Net: svcClient, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: svcTarget, PortHi: svcTarget},
	}, true, nil)
	return dp
}

// svcBenchSrc replays a fixed set of frames as received on one port.
type svcBenchSrc struct {
	tmpls [][]byte
	port  uint16
	next  int
}

func (s *svcBenchSrc) Read(dp *Dataplane, f *Frame, max int) int {
	n := 0
	for n < max {
		id, ok := dp.Pool.Alloc()
		if !ok {
			break
		}
		t := s.tmpls[s.next]
		s.next++
		if s.next == len(s.tmpls) {
			s.next = 0
		}
		copy(dp.Pool.Data(id)[Headroom:], t)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(t)), s.port)
		f.Buffers[f.N] = id
		f.N++
		n++
	}
	return n
}

func (s *svcBenchSrc) Close() error { return nil }

const svcBenchFlows = 256

// svcBenchFrames builds one frame per connection: the connections differ in
// the client's port, which is the source port of a client's packet and the
// destination port of a backend's.
func svcBenchFrames(src, dst uint32, sport, dport uint16, fromClient bool, flags uint8) [][]byte {
	out := make([][]byte, svcBenchFlows)
	for i := range out {
		sp, dp := sport, dport
		if fromClient {
			sp += uint16(i)
		} else {
			dp += uint16(i)
		}
		out[i] = padTo(mkTCPFlags(src, dst, sp, dp, flags), 64)
	}
	return out
}

// svcBenchOpen completes the handshake of every connection: the client's SYN
// to dst (the VIP, or the backend's own address), the backend's SYN-ACK, the
// client's ACK. All of it must be forwarded.
func svcBenchOpen(b *testing.B, d *Dataplane, dst uint32, dport uint16) {
	b.Helper()
	steps := []*svcBenchSrc{
		{tmpls: svcBenchFrames(svcClient, dst, 20000, dport, true, tcpFlagSYN), port: 0},
		{tmpls: svcBenchFrames(svcBackend, svcClient, svcTarget, 20000, false, tcpFlagSYN|tcpFlagACK), port: 1},
		{tmpls: svcBenchFrames(svcClient, dst, 20000, dport, true, tcpFlagACK), port: 0},
	}
	for i, s := range steps {
		d.RunVector(s, svcBenchFlows, svcBenchFlows)
		if want := uint64(i+1) * svcBenchFlows; d.TxPackets != want {
			b.Fatalf("handshake step %d: %d packets forwarded, want %d (drops %v)", i, d.TxPackets, want, d.Drops)
		}
	}
}

func runSvcBench(b *testing.B, d *Dataplane, src *svcBenchSrc) {
	const per = 256 // packets per burst (a full vector)
	before := d.TxPackets
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.RunVector(src, per, per)
	}
	b.StopTimer()
	pkts := uint64(per) * uint64(b.N)
	if got := d.TxPackets - before; got != pkts {
		b.Fatalf("%d of %d packets forwarded (drops %v)", got, pkts, d.Drops)
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(pkts), "ns/pkt")
}

func svcBenchDP() *Dataplane {
	d := svcChainDP()
	d.TxHook = func(BufferID, *PacketBuffer, []byte) {}
	return d
}

func BenchmarkSvcChainForwardEstablished(b *testing.B) {
	d := svcBenchDP()
	svcBenchOpen(b, d, svcVIP, svcPort)
	runSvcBench(b, d, &svcBenchSrc{tmpls: svcBenchFrames(svcClient, svcVIP, 20000, svcPort, true, tcpFlagACK), port: 0})
}

func BenchmarkSvcChainReverseHit(b *testing.B) {
	d := svcBenchDP()
	svcBenchOpen(b, d, svcVIP, svcPort)
	runSvcBench(b, d, &svcBenchSrc{tmpls: svcBenchFrames(svcBackend, svcClient, svcTarget, 20000, false, tcpFlagACK), port: 1})
}

func BenchmarkSvcChainReverseMiss(b *testing.B) {
	d := svcBenchDP()
	svcBenchOpen(b, d, svcBackend, svcTarget) // straight to the backend: no DNAT session
	if n := d.lb4.dnat.Active(); n != 0 {
		b.Fatalf("%d DNAT sessions, want none", n)
	}
	runSvcBench(b, d, &svcBenchSrc{tmpls: svcBenchFrames(svcBackend, svcClient, svcTarget, 20000, false, tcpFlagACK), port: 1})
}

func BenchmarkSvcChainUnpolicied(b *testing.B) {
	d := svcBenchDP()
	runSvcBench(b, d, &svcBenchSrc{tmpls: svcBenchFrames(svcClient, svcOther, 20000, 443, true, tcpFlagACK), port: 0})
	if d.Pol.Sessions != 0 || d.lb4.dnat.Active() != 0 {
		b.Fatalf("unpolicied traffic made sessions: policy %d, DNAT %d", d.Pol.Sessions, d.lb4.dnat.Active())
	}
}

// --- the stores on their own -------------------------------------------------

// benchMix spreads a counter over 64 bits (splitmix64), so benchmark keys
// fall evenly across the shards however the shard hash treats its input.
func benchMix(i uint64) uint64 {
	i += 0x9e3779b97f4a7c15
	i = (i ^ (i >> 30)) * 0xbf58476d1ce4e5b9
	i = (i ^ (i >> 27)) * 0x94d049bb133111eb
	return i ^ (i >> 31)
}

// dnatBenchKey is the reverse key of the i-th client's connection to one
// backend: the backend's address and port first, then the client's.
func dnatBenchKey(i int) natSessKey {
	r := benchMix(uint64(i))
	return natSessKey{proto: protoTCP, srcA: svcBackend, dstA: uint32(r), srcP: svcTarget, dstP: uint16(r >> 32)}
}

const storeBenchWarm = 4096 // sessions in the table of a hit or miss benchmark

func dnatBenchStore() (*LBDNATStore, []natSessKey, int64) {
	s := NewLBDNATStore()
	now := SessionNowNS()
	keys := make([]natSessKey, storeBenchWarm)
	for i := range keys {
		keys[i] = dnatBenchKey(i)
		s.forward(keys[i], svcVIP, svcPort, tcpFlagSYN, now)
		s.reverse(keys[i], tcpFlagSYN|tcpFlagACK, now)
		s.forward(keys[i], svcVIP, svcPort, tcpFlagACK, now)
	}
	if n := s.Active(); n != storeBenchWarm {
		panic("DNAT benchmark store is not warm")
	}
	return s, keys, now
}

// BenchmarkLBDNATForwardHit: a client's packet of an established connection.
func BenchmarkLBDNATForwardHit(b *testing.B) {
	s, keys, now := dnatBenchStore()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.forward(keys[i%storeBenchWarm], svcVIP, svcPort, tcpFlagACK, now)
	}
}

// BenchmarkLBDNATReverseHit: the backend's packet of an established connection.
func BenchmarkLBDNATReverseHit(b *testing.B) {
	s, keys, now := dnatBenchStore()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, ok := s.reverse(keys[i%storeBenchWarm], tcpFlagACK, now); !ok {
			b.Fatal("miss on a warm table")
		}
	}
}

// BenchmarkLBDNATReverseMiss: a backend's packet that belongs to no session.
func BenchmarkLBDNATReverseMiss(b *testing.B) {
	s, _, now := dnatBenchStore()
	miss := make([]natSessKey, storeBenchWarm)
	for i := range miss {
		miss[i] = dnatBenchKey(storeBenchWarm + i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, ok := s.reverse(miss[i%storeBenchWarm], tcpFlagACK, now); ok {
			b.Fatal("hit on a key the table does not hold")
		}
	}
}

// storeBenchBatch is how many sessions a creation benchmark puts into one
// table before it starts on an empty one: 1/16 of the default limit, so no
// table and no shard comes near its bound and every call creates a session.
const storeBenchBatch = 1 << 16

// BenchmarkLBDNATCreate: the first packet of a connection, in a table with room.
func BenchmarkLBDNATCreate(b *testing.B) {
	keys := make([]natSessKey, storeBenchBatch)
	for i := range keys {
		keys[i] = dnatBenchKey(i)
	}
	now := SessionNowNS()
	var s *LBDNATStore
	check := func(want int) {
		if n := s.Active(); n != want {
			b.Fatalf("%d sessions after %d creations", n, want)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		j := i % storeBenchBatch
		if j == 0 {
			b.StopTimer()
			if s != nil {
				check(storeBenchBatch)
			}
			s = NewLBDNATStore()
			b.StartTimer()
		}
		s.forward(keys[j], svcVIP, svcPort, tcpFlagSYN, now)
	}
	b.StopTimer()
	check((b.N-1)%storeBenchBatch + 1)
}

// BenchmarkPolConntrackOpen: the first packet of a permitted connection, in a
// table with room.
func BenchmarkPolConntrackOpen(b *testing.B) {
	type tuple struct {
		src   uint32
		sport uint16
	}
	tuples := make([]tuple, storeBenchBatch)
	for i := range tuples {
		r := benchMix(uint64(i))
		tuples[i] = tuple{src: uint32(r), sport: uint16(r >> 32)}
	}
	now := int64(1e9)
	var ct *PolConntrack
	check := func(want int) {
		if n := ct.Active(); n != want {
			b.Fatalf("%d sessions after %d creations", n, want)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		j := i % storeBenchBatch
		if j == 0 {
			b.StopTimer()
			if ct != nil {
				check(storeBenchBatch)
			}
			ct = benchPolTable()
			b.StartTimer()
		}
		benchPolOpen(ct, tuples[j].src, tuples[j].sport, now)
	}
	b.StopTimer()
	check((b.N-1)%storeBenchBatch + 1)
}

// benchPolOpen opens the policy session of one client's connection to the
// backend, as the first packet of the connection does.
func benchPolOpen(ct *PolConntrack, src uint32, sport uint16, now int64) PolOpenResult {
	return ct.Open(protoTCP, src, svcBackend, sport, svcTarget, 0, 1, now, 64, tcpFlagSYN)
}

// benchPolTable is an empty policy conntrack with room for whatever a
// benchmark creates.
func benchPolTable() *PolConntrack {
	ct := NewPolConntrack(0, 0)
	ct.SetLimit(1 << 26)
	return ct
}

// benchWorkers runs fn on n goroutines, each given its number and its share
// of b.N, and times them together.
func benchWorkers(b *testing.B, n int, fn func(worker, ops int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := 0; w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			fn(w, b.N/n)
		}()
	}
	b.ReportAllocs()
	b.ResetTimer()
	close(start)
	wg.Wait()
	b.StopTimer()
}

// benchPolOpenWorkers: n workers open sessions of their own in one table
// with room, at once. Per operation this is what one creation costs when
// creations contend. Run it with a fixed count (-benchtime=400000x): the
// table grows with b.N.
func benchPolOpenWorkers(b *testing.B, n int) {
	ct := benchPolTable()
	now := int64(1e9)
	benchWorkers(b, n, func(w, ops int) {
		for i := 0; i < ops; i++ {
			r := benchMix(uint64(w)<<40 | uint64(i))
			benchPolOpen(ct, uint32(r), uint16(r>>32), now)
		}
	})
	if got, want := ct.Active(), b.N/n*n; got < want*999/1000 {
		b.Fatalf("%d sessions after %d creations", got, want)
	}
}

func BenchmarkPolConntrackOpen4Workers(b *testing.B) { benchPolOpenWorkers(b, 4) }
func BenchmarkPolConntrackOpen8Workers(b *testing.B) { benchPolOpenWorkers(b, 8) }

// benchDNATStore is an empty DNAT store with room for whatever a benchmark
// creates.
func benchDNATStore() *LBDNATStore {
	s := NewLBDNATStore()
	s.SetLimit(1 << 26)
	return s
}

// benchDNATOpenWorkers: n workers create sessions of their own in one store
// with room, at once. Run it with a fixed count (-benchtime=400000x).
func benchDNATOpenWorkers(b *testing.B, n int) {
	s := benchDNATStore()
	now := SessionNowNS()
	benchWorkers(b, n, func(w, ops int) {
		for i := 0; i < ops; i++ {
			s.forward(dnatBenchKey(w<<40|i), svcVIP, svcPort, tcpFlagSYN, now)
		}
	})
	if got, want := s.Active(), b.N/n*n; got < want*999/1000 {
		b.Fatalf("%d sessions after %d creations", got, want)
	}
}

func BenchmarkLBDNATCreate4Workers(b *testing.B) { benchDNATOpenWorkers(b, 4) }
func BenchmarkLBDNATCreate8Workers(b *testing.B) { benchDNATOpenWorkers(b, 8) }

// --- the whole graph on one core, with new connections ------------------------
//
// One worker, the full datapath, the feature chain of a service with a
// policy: of every hundred packets a share opens a new connection to the
// VIP, each from a client and port of its own, and the rest are packets of
// 256 established connections, in both directions. Packets per second on one
// core is the number. Run with a fixed count (-benchtime=8000x is two million
// packets): the new connections stay in the tables.

type svcNewSrc struct {
	est     [2][][]byte // established frames by arrival port
	syn     []byte      // the SYN that is given a new client and port each time
	percent int
	n       uint64
}

func (s *svcNewSrc) Read(dp *Dataplane, f *Frame, max int) int {
	n := 0
	for n < max {
		id, ok := dp.Pool.Alloc()
		if !ok {
			break
		}
		s.n++
		buf := dp.Pool.Data(id)[Headroom:]
		port := uint16(0)
		var t []byte
		if int(s.n%100) < s.percent {
			t = s.syn
			copy(buf, t)
			ip := buf[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
			r := benchMix(s.n)
			// a client in 10.43.0.0/16, and a port of its own
			ip[14], ip[15] = byte(r), byte(r>>8)
			ip[10], ip[11] = 0, 0
			sum := ChecksumIPv4(ip)
			ip[10], ip[11] = byte(sum>>8), byte(sum)
			buf[EthHeaderLen+IPv4HeaderLen], buf[EthHeaderLen+IPv4HeaderLen+1] = byte(r>>16), byte(r>>24)
		} else {
			port = uint16(s.n & 1)
			set := s.est[port]
			t = set[int(s.n>>1)%len(set)]
			copy(buf, t)
		}
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(t)), port)
		f.Buffers[f.N] = id
		f.N++
		n++
	}
	return n
}

func (s *svcNewSrc) Close() error { return nil }

func benchSvcChainNew(b *testing.B, percent int) {
	d := svcBenchDP()
	// The backend's policy also admits the clients the new connections come
	// from.
	d.SetEndpointPolicy(1, svcBackend, true, []PolRuleSpec{
		{Net: svcClient, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: svcTarget, PortHi: svcTarget},
		{Net: 0x0a2b0000, Mask: 0xffff0000, Proto: uint16(protoTCP), PortLo: svcTarget, PortHi: svcTarget},
	}, true, nil)
	svcBenchOpen(b, d, svcVIP, svcPort)
	src := &svcNewSrc{percent: percent,
		syn: padTo(mkTCPFlags(0x0a2b0001, svcVIP, 1024, svcPort, tcpFlagSYN), 64)}
	src.est[0] = svcBenchFrames(svcClient, svcVIP, 20000, svcPort, true, tcpFlagACK)
	src.est[1] = svcBenchFrames(svcBackend, svcClient, svcTarget, 20000, false, tcpFlagACK)
	const per = 256
	before := d.TxPackets
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.RunVector(src, per, per)
	}
	b.StopTimer()
	pkts := uint64(per) * uint64(b.N)
	if got := d.TxPackets - before; got != pkts {
		b.Fatalf("%d of %d packets forwarded (drops %v)", got, pkts, d.Drops)
	}
	b.ReportMetric(float64(pkts)/b.Elapsed().Seconds()/1e6, "Mpps/core")
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(pkts), "ns/pkt")
}

func BenchmarkSvcChainNew0pct(b *testing.B)  { benchSvcChainNew(b, 0) }
func BenchmarkSvcChainNew1pct(b *testing.B)  { benchSvcChainNew(b, 1) }
func BenchmarkSvcChainNew5pct(b *testing.B)  { benchSvcChainNew(b, 5) }
func BenchmarkSvcChainNew25pct(b *testing.B) { benchSvcChainNew(b, 25) }
