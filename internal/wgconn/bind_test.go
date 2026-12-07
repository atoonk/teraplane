package wgconn

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
)

// fakeDP records the Bind's calls against the Dataplane seam.
type fakeDP struct {
	claimed4 map[uint16]func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)
	claimed6 map[uint16]func(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int)
	batches  [][][]byte
	src, dst netip.AddrPort
}

func newFakeDP() *fakeDP {
	return &fakeDP{
		claimed4: map[uint16]func([]byte, uint32, uint16, uint32, int){},
		claimed6: map[uint16]func([]byte, [16]byte, uint16, [16]byte, int){},
	}
}

func (f *fakeDP) ClaimUDPPort(port uint16, deliver func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)) {
	if deliver == nil {
		delete(f.claimed4, port)
		return
	}
	f.claimed4[port] = deliver
}

func (f *fakeDP) ClaimUDPPort6(port uint16, deliver func(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int)) {
	if deliver == nil {
		delete(f.claimed6, port)
		return
	}
	f.claimed6[port] = deliver
}

func (f *fakeDP) QueueUDP(src, dst netip.AddrPort, payload []byte) error {
	return f.QueueUDPBatch(src, dst, [][]byte{payload})
}

func (f *fakeDP) QueueUDPBatch(src, dst netip.AddrPort, payloads [][]byte) error {
	f.src, f.dst = src, dst
	cp := make([][]byte, len(payloads))
	for i, p := range payloads {
		cp[i] = append([]byte(nil), p...)
	}
	f.batches = append(f.batches, cp)
	return nil
}

var (
	bindAddr4 = netip.MustParseAddr("192.0.2.1")
	bindAddr6 = netip.MustParseAddr("2001:db8::1")
	peer4     = netip.MustParseAddrPort("198.51.100.2:53000")
)

func deliver4(dp *fakeDP, port uint16, from netip.AddrPort, payload []byte) {
	fn := dp.claimed4[port]
	if fn == nil {
		panic("v4 port not claimed")
	}
	a := from.Addr().As4()
	var srcIP uint32
	for _, b := range a {
		srcIP = srcIP<<8 | uint32(b)
	}
	fn(payload, srcIP, from.Port(), 0, 0)
}

func recvMsgBufs(n int) ([][]byte, []int, []conn.Endpoint) {
	pkts := make([][]byte, n)
	for i := range pkts {
		pkts[i] = make([]byte, MaxDatagram)
	}
	return pkts, make([]int, n), make([]conn.Endpoint, n)
}

func TestBindRefusals(t *testing.T) {
	b := &Bind{DP: newFakeDP(), Addr4: bindAddr4}
	if _, _, err := b.Open(0); err == nil {
		t.Fatal("ephemeral port accepted; peers must get a stable endpoint")
	}
	none := &Bind{DP: newFakeDP()}
	if _, _, err := none.Open(51820); err == nil {
		t.Fatal("bind with no listen address accepted")
	}
}

func TestBindOpenReceiveSendClose(t *testing.T) {
	dp := newFakeDP()
	b := &Bind{DP: dp, Addr4: bindAddr4, RxShards: 1}
	fns, port, err := b.Open(51820)
	if err != nil || port != 51820 || len(fns) != 1 {
		t.Fatalf("Open: fns=%d port=%d err=%v", len(fns), port, err)
	}
	if dp.claimed4[51820] == nil {
		t.Fatal("v4 port not claimed")
	}
	if dp.claimed6[51820] != nil {
		t.Fatal("v6 claimed without Addr6")
	}
	if _, _, err := b.Open(51820); !errors.Is(err, conn.ErrBindAlreadyOpen) {
		t.Fatalf("double Open err = %v, want ErrBindAlreadyOpen", err)
	}

	// RX: two datagrams, one blocking read drains both (batching).
	deliver4(dp, 51820, peer4, []byte("cipher-1"))
	deliver4(dp, 51820, peer4, []byte("cipher-22"))
	pkts, sizes, eps := recvMsgBufs(8)
	n, err := fns[0](pkts, sizes, eps)
	if err != nil || n != 2 {
		t.Fatalf("recv: n=%d err=%v", n, err)
	}
	if string(pkts[0][:sizes[0]]) != "cipher-1" || string(pkts[1][:sizes[1]]) != "cipher-22" {
		t.Fatalf("payloads: %q %q", pkts[0][:sizes[0]], pkts[1][:sizes[1]])
	}
	if eps[0].(*Endpoint).AP != peer4 {
		t.Fatalf("endpoint = %v, want %v", eps[0].(*Endpoint).AP, peer4)
	}

	// TX: batch goes out under the configured source; family refusal counted.
	ep, err := b.ParseEndpoint("198.51.100.2:53000")
	if err != nil {
		t.Fatal(err)
	}
	const off = device.MessageEncapsulatingTransportSize
	buf := append(make([]byte, off), "transport-msg"...)
	if err := b.Send([][]byte{buf}, ep, off); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(dp.batches) != 1 || string(dp.batches[0][0]) != "transport-msg" {
		t.Fatalf("batch = %v (offset not applied?)", dp.batches)
	}
	if dp.src != netip.AddrPortFrom(bindAddr4, 51820) {
		t.Fatalf("outer source = %v, want %v:51820", dp.src, bindAddr4)
	}
	ep6, _ := b.ParseEndpoint("[2001:db8::9]:7")
	if err := b.Send([][]byte{buf}, ep6, off); err == nil {
		t.Fatal("v6 send accepted without Addr6")
	}

	// Close unblocks a parked reader with net.ErrClosed and releases claims.
	done := make(chan error, 1)
	go func() {
		p, s, e := recvMsgBufs(1)
		_, err := fns[0](p, s, e)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("reader err after Close = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock the reader")
	}
	if dp.claimed4[51820] != nil {
		t.Fatal("Close did not release the claim")
	}
	if err := b.Send([][]byte{buf}, ep, off); err == nil {
		t.Fatal("send accepted on a closed bind")
	}

	// Reopen (device Down/Up cycles re-run Open).
	fns, port, err = b.Open(51821)
	if err != nil || port != 51821 {
		t.Fatalf("reopen: %v", err)
	}
	if dp.claimed4[51821] == nil {
		t.Fatal("reopen did not claim")
	}
	b.Close()
}

func TestBindDualFamilyAndRebind(t *testing.T) {
	dp := newFakeDP()
	b := &Bind{DP: dp, Addr4: bindAddr4, Addr6: bindAddr6, RxShards: 2}
	fns, _, err := b.Open(51820)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if len(fns) != 2 {
		t.Fatalf("shards = %d, want 2", len(fns))
	}
	if dp.claimed4[51820] == nil || dp.claimed6[51820] == nil {
		t.Fatal("dual-family bind must claim both ports")
	}
	// Both families feed ONE shard set: a v6 datagram lands in a shard too.
	src6 := netip.MustParseAddrPort("[2001:db8::9]:5000")
	dp.claimed6[51820]([]byte("cipher6"), src6.Addr().As16(), src6.Port(), bindAddr6.As16(), 0)
	shard := b.core.ShardIndexFor(src6)
	pkts, sizes, eps := recvMsgBufs(1)
	n, err := fns[shard](pkts, sizes, eps)
	if err != nil || n != 1 || string(pkts[0][:sizes[0]]) != "cipher6" {
		t.Fatalf("v6 recv: n=%d err=%v", n, err)
	}
	// v6 send sources from Addr6.
	ep6, _ := b.ParseEndpoint("[2001:db8::9]:5000")
	const off = device.MessageEncapsulatingTransportSize
	if err := b.Send([][]byte{append(make([]byte, off), 'x')}, ep6, off); err != nil {
		t.Fatal(err)
	}
	if dp.src != netip.AddrPortFrom(bindAddr6, 51820) {
		t.Fatalf("v6 outer source = %v", dp.src)
	}

	// Rebind: claims move to the fresh dataplane, sends go through it.
	fresh := newFakeDP()
	b.Rebind(fresh)
	if fresh.claimed4[51820] == nil || fresh.claimed6[51820] == nil {
		t.Fatal("Rebind did not re-claim on the fresh dataplane")
	}
	ep4, _ := b.ParseEndpoint("198.51.100.2:9")
	if err := b.Send([][]byte{append(make([]byte, off), 'y')}, ep4, off); err != nil {
		t.Fatal(err)
	}
	if len(fresh.batches) != 1 {
		t.Fatal("send after Rebind did not use the fresh dataplane")
	}
}

func TestHandshakeAdmit(t *testing.T) {
	mk := func(typ byte, size int) []byte {
		p := make([]byte, size)
		p[0] = typ
		return p
	}
	for _, tc := range []struct {
		name string
		p    []byte
		want bool
	}{
		{"initiation", mk(device.MessageInitiationType, msgInitiationSize), true},
		{"response", mk(device.MessageResponseType, msgResponseSize), true},
		{"cookie", mk(device.MessageCookieReplyType, msgCookieReplySize), true},
		{"transport", mk(device.MessageTransportType, 200), false},
		{"initiation wrong size", mk(device.MessageInitiationType, msgInitiationSize+1), false},
		{"reserved nonzero", append(mk(device.MessageInitiationType, msgInitiationSize)[:1], append([]byte{1, 0, 0}, make([]byte, msgInitiationSize-4)...)...), false},
		{"short", []byte{1, 0}, false},
	} {
		if got := handshakeAdmit(tc.p); got != tc.want {
			t.Errorf("%s: handshakeAdmit = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestWGAdmitKillSwitch: the queue-full handshake eviction is a deliberate,
// measured policy (a rekey that cannot get through a queue its own bulk is
// saturating kills the session), but it decides on PUBLIC bytes -- type plus
// exact length -- before wireguard-go authenticates anything. Disco has had an
// off switch since that eviction was introduced; static WireGuard was wired
// unconditionally. This is the parity.
//
// The switch is read once per bind rather than once per process, so both
// settings are testable in one binary; that is what this asserts by running
// them back to back.
func TestWGAdmitKillSwitch(t *testing.T) {
	handshake := make([]byte, msgInitiationSize)
	handshake[0] = device.MessageInitiationType

	for _, tc := range []struct {
		name       string
		env        string
		wantEvicts bool
	}{
		{"default admits (evicts to make room)", "", true},
		{"explicit 1 admits", "1", true},
		{"0 restores pure drop-newest", "0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// envknob treats "" as unset, so Setenv alone expresses "knob
			// absent" AND restores the caller's environment afterwards.
			t.Setenv("TERAPLANE_WG_ADMIT", tc.env)
			// Drive the REAL wiring through Bind.Open rather than
			// re-implementing it here. The first version of this test copied
			// the `if !wgAdmitEnabled() { admit = nil }` decision out of
			// bind.go, so deleting that decision -- restoring the
			// unconditional admission this commit exists to make switchable --
			// left the test green. A test that re-implements what it checks
			// checks nothing.
			c := coreFromBind(t)
			defer c.Close()

			// Fill the single shard's queue with bulk.
			bulk := make([]byte, 200)
			bulk[0] = 4 // transport type: never admitted
			for i := 0; i < 8; i++ {
				c.Enqueue(bulk, netip.MustParseAddrPort("192.0.2.1:1234"), 0)
			}
			before := c.EvictCount()
			for i := 0; i < 4; i++ {
				c.Enqueue(handshake, netip.MustParseAddrPort("192.0.2.2:1234"), 0)
			}
			got := c.EvictCount() > before
			if got != tc.wantEvicts {
				t.Errorf("evicted=%v, want %v (evictions %d -> %d)",
					got, tc.wantEvicts, before, c.EvictCount())
			}
		})
	}
}

// coreFromBind opens a Bind the way production does and returns the Core it
// built, so a test observes the admission wiring rather than restating it.
func coreFromBind(t *testing.T) *Core {
	t.Helper()
	b := &Bind{DP: nil, Addr4: netip.MustParseAddr("127.0.0.1"), RxShards: 1}
	c := b.newCore(2) // tiny queue so it fills
	if c == nil {
		t.Fatal("Bind did not build a Core")
	}
	return c
}
