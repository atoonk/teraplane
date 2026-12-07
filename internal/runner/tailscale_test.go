package runner

import (
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// countSink records the packets handed to it and frees their buffers, standing
// in for either a physical port or a tunnel device.
type countSink struct {
	frames  int
	packets int
	ifIDs   []uint16
}

func (c *countSink) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	c.frames++
	c.packets += f.N
	for i := 0; i < f.N; i++ {
		c.ifIDs = append(c.ifIDs, dp.Pool.Meta(f.Buffers[i]).OutputIf)
	}
	dp.Pool.FreeN(f.Buffers[:f.N])
	f.N = 0
}

func (c *countSink) Close() error { return nil }

// mkFrame builds a frame whose packets carry the given OutputIf values.
func mkFrame(t *testing.T, dp *dataplane.Dataplane, outIfs ...uint16) *dataplane.Frame {
	t.Helper()
	f := dp.GetFrame()
	for _, o := range outIfs {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool exhausted")
		}
		m := dp.Pool.Meta(id)
		m.Reset(dataplane.Headroom, 64, 0)
		m.OutputIf = o
		f.Buffers[f.N] = id
		f.N++
	}
	return f
}

// TestSplitSinkPassthrough: with no tunnel registered, every frame goes to the
// physical sink untouched (the fast path).
func TestSplitSinkPassthrough(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 4})
	base := &countSink{}
	s := newTunnelSplitSink(base, 3)

	free0 := dp.Pool.NumFree()
	s.Write(dp, mkFrame(t, dp, 0, 1, 2))
	if base.frames != 1 || base.packets != 3 {
		t.Errorf("base got %d frames / %d packets, want 1/3", base.frames, base.packets)
	}
	if got := dp.Pool.NumFree(); got != free0 {
		t.Errorf("buffers leaked: free %d -> %d", free0, got)
	}
}

// TestSplitSinkSplits: packets for a tailscale interface are peeled off to its
// device; the rest continue to the wire. No buffer may be lost or double-freed.
func TestSplitSinkSplits(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 4})
	base, tun := &countSink{}, &countSink{}
	const tsIfID = 2
	s := newTunnelSplitSink(base, tsIfID)
	s.set(tsIfID, tun)

	free0 := dp.Pool.NumFree()
	// interleaved: wire, tunnel, wire, tunnel, wire
	s.Write(dp, mkFrame(t, dp, 0, tsIfID, 1, tsIfID, 0))

	if tun.packets != 2 {
		t.Errorf("tunnel got %d packets, want 2", tun.packets)
	}
	for _, o := range tun.ifIDs {
		if o != tsIfID {
			t.Errorf("tunnel got a packet for ifID %d", o)
		}
	}
	if base.packets != 3 {
		t.Errorf("base got %d packets, want 3", base.packets)
	}
	for _, o := range base.ifIDs {
		if o == tsIfID {
			t.Error("a tunnel packet leaked to the wire")
		}
	}
	if got := dp.Pool.NumFree(); got != free0 {
		t.Errorf("buffers leaked or double-freed: free %d -> %d", free0, got)
	}
}

// TestSplitSinkAllTunnel: a frame entirely for the tunnel must not reach the
// physical sink at all, and its frame must be returned to the pool.
func TestSplitSinkAllTunnel(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 4})
	base, tun := &countSink{}, &countSink{}
	const tsIfID = 1
	s := newTunnelSplitSink(base, tsIfID)
	s.set(tsIfID, tun)

	free0 := dp.Pool.NumFree()
	s.Write(dp, mkFrame(t, dp, tsIfID, tsIfID, tsIfID))
	if base.frames != 0 {
		t.Errorf("base was written %d times, want 0", base.frames)
	}
	if tun.packets != 3 {
		t.Errorf("tunnel got %d packets, want 3", tun.packets)
	}
	if got := dp.Pool.NumFree(); got != free0 {
		t.Errorf("buffers leaked: free %d -> %d", free0, got)
	}
}

// TestSplitSinkTwoTunnels: two tailscale interfaces get their own frames.
func TestSplitSinkTwoTunnels(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 6})
	base, tunA, tunB := &countSink{}, &countSink{}, &countSink{}
	s := newTunnelSplitSink(base, 3, 4)
	s.set(3, tunA)
	s.set(4, tunB)

	free0 := dp.Pool.NumFree()
	s.Write(dp, mkFrame(t, dp, 3, 4, 0, 3, 4, 4))
	if tunA.packets != 2 {
		t.Errorf("tunA got %d packets, want 2", tunA.packets)
	}
	if tunB.packets != 3 {
		t.Errorf("tunB got %d packets, want 3", tunB.packets)
	}
	if base.packets != 1 {
		t.Errorf("base got %d packets, want 1", base.packets)
	}
	if got := dp.Pool.NumFree(); got != free0 {
		t.Errorf("buffers leaked: free %d -> %d", free0, got)
	}
}

// TestSplitSinkUnregister: clearing a device stops its traffic, and the traffic
// is dropped and counted. It goes neither into the dead queue nor to the
// physical sink.
//
// This test used to assert the opposite ("clearing a device sends its traffic
// back to the wire"), on the idea that the physical sink frees what it has no
// port for. A MultiPort does. But a router with one physical interface and
// several queues gives each worker the raw port as its sink, and a raw port
// transmits whatever it is handed: the packet meant for the tunnel left the NIC
// unencrypted, behind the tunnel adjacency's placeholder Ethernet header.
func TestSplitSinkUnregister(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 4})
	base, tun := &countSink{}, &countSink{}
	s := newTunnelSplitSink(base, 2)
	s.set(2, tun)
	s.Write(dp, mkFrame(t, dp, 2))
	if tun.packets != 1 {
		t.Fatalf("tunnel got %d packets, want 1", tun.packets)
	}
	free0 := dp.Pool.NumFree()
	s.set(2, nil)
	s.Write(dp, mkFrame(t, dp, 2))
	if tun.packets != 1 {
		t.Errorf("tunnel still received traffic after being cleared")
	}
	if base.packets != 0 {
		t.Errorf("the physical sink got %d packets meant for a tunnel with no device", base.packets)
	}
	if got := dp.Drops[dataplane.ErrTunnelDown]; got != 1 {
		t.Errorf("tunnel-down counted %d, want 1", got)
	}
	if got := dp.Pool.NumFree(); got != free0 {
		t.Errorf("buffers leaked or double-freed: free %d -> %d", free0, got)
	}
}

// TestSplitSinkNoDevice: a tunnel interface that never had a device (its node
// failed to start, or has not started yet) is the same case from the other
// side. Its packets are dropped and counted one by one out of a mixed frame;
// the wire's and the live tunnel's packets around them are delivered.
func TestSplitSinkNoDevice(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 6})
	base, live := &countSink{}, &countSink{}
	s := newTunnelSplitSink(base, 2, 4)
	s.set(4, live)

	free0 := dp.Pool.NumFree()
	s.Write(dp, mkFrame(t, dp, 2, 0, 4, 2, 1, 2, 4))
	if base.packets != 2 {
		t.Errorf("base got %d packets, want 2", base.packets)
	}
	for _, o := range base.ifIDs {
		if o != 0 && o != 1 {
			t.Errorf("the physical sink got a packet for tunnel interface %d", o)
		}
	}
	if live.packets != 2 {
		t.Errorf("the live tunnel got %d packets, want 2", live.packets)
	}
	if got := dp.Drops[dataplane.ErrTunnelDown]; got != 3 {
		t.Errorf("tunnel-down counted %d, want 3", got)
	}
	if got := dp.Pool.NumFree(); got != free0 {
		t.Errorf("buffers leaked or double-freed: free %d -> %d", free0, got)
	}

	// A frame that is all for the dead tunnel never reaches the physical sink.
	frames := base.frames
	s.Write(dp, mkFrame(t, dp, 2, 2, 2))
	if base.frames != frames {
		t.Errorf("the physical sink was written for a frame of dead-tunnel packets")
	}
	if got := dp.Drops[dataplane.ErrTunnelDown]; got != 6 {
		t.Errorf("tunnel-down counted %d, want 6", got)
	}
	if got := dp.Pool.NumFree(); got != free0 {
		t.Errorf("buffers leaked or double-freed: free %d -> %d", free0, got)
	}
}

// TestSplitSinkNoDeviceFreesAChain: a GSO super-frame dropped at a dead tunnel
// gives back every buffer of its chain, not only the head.
func TestSplitSinkNoDeviceFreesAChain(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 4})
	base := &countSink{}
	s := newTunnelSplitSink(base, 2)

	free0 := dp.Pool.NumFree()
	head, ok := dp.Pool.AllocChainFrom(make([]byte, 6000))
	if !ok {
		t.Fatal("pool exhausted")
	}
	if dp.Pool.NumFree() > free0-2 {
		t.Fatalf("the test packet is not a chain: free %d -> %d", free0, dp.Pool.NumFree())
	}
	dp.Pool.Meta(head).OutputIf = 2
	f := dp.GetFrame()
	f.Buffers[0], f.N = head, 1
	s.Write(dp, f)
	if base.packets != 0 {
		t.Errorf("the physical sink got %d packets", base.packets)
	}
	if got := dp.Pool.NumFree(); got != free0 {
		t.Errorf("a chain dropped at a dead tunnel leaked: free %d -> %d", free0, got)
	}
}

// TestSplitSinkSetUnknownInterface: a sink registered for an interface that is
// not a tunnel is refused and changes nothing: its packets still go to the wire.
func TestSplitSinkSetUnknownInterface(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 8})
	base, stray := &countSink{}, &countSink{}
	s := newTunnelSplitSink(base, 3)
	for _, id := range []uint16{1, 7} { // inside and past the table
		if s.set(id, stray) {
			t.Errorf("set(%d) accepted a sink for an interface that is not a tunnel", id)
		}
	}
	if !s.set(3, &countSink{}) {
		t.Error("set(3) refused the tunnel interface")
	}
	s.Write(dp, mkFrame(t, dp, 1, 7))
	if base.packets != 2 || stray.packets != 0 {
		t.Errorf("base got %d packets and the refused sink %d, want 2 and 0", base.packets, stray.packets)
	}
}

// TestWrapSinkKnowsEveryTunnelInterface: the splitter a runner builds knows
// each configured tunnel interface, not only the one with the highest id. With
// two WireGuard interfaces and neither node started, a packet for either one
// is dropped as tunnel-down and the physical sink sees nothing.
func TestWrapSinkKnowsEveryTunnelInterface(t *testing.T) {
	cfg := &config.Config{Interfaces: map[string]*config.Interface{
		"eth0": {Driver: "afpacket"},
		"wg0":  {Driver: "wireguard", Wireguard: &config.WireguardConfig{}},
		"ts0":  {Driver: "tailscale", Tailscale: &config.TailscaleConfig{}},
	}}
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{
		{Device: "eth0"}: 0, {Device: "wg0"}: 1, {Device: "ts0"}: 2,
	}}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 4})
	base := &countSink{}
	sink := r.wrapSink(cfg, base)
	if len(r.tunnelSplitters) != 1 {
		t.Fatalf("wrapSink recorded %d splitters, want 1", len(r.tunnelSplitters))
	}
	free0 := dp.Pool.NumFree()
	sink.Write(dp, mkFrame(t, dp, 1, 0, 2, 1))
	if base.packets != 1 || base.ifIDs[0] != 0 {
		t.Errorf("the physical sink got packets for interfaces %v, want only [0]", base.ifIDs)
	}
	if got := dp.Drops[dataplane.ErrTunnelDown]; got != 3 {
		t.Errorf("tunnel-down counted %d, want 3", got)
	}
	if got := dp.Pool.NumFree(); got != free0 {
		t.Errorf("buffers leaked: free %d -> %d", free0, got)
	}

	// A device attached through the runner takes its interface's packets.
	live := &countSink{}
	r.SetTunnelSink(1, live)
	sink.Write(dp, mkFrame(t, dp, 1, 2))
	if live.packets != 1 || base.packets != 1 {
		t.Errorf("after attaching wg0: device got %d, physical sink %d (want 1 and still 1)", live.packets, base.packets)
	}

	// No tunnel interface configured: the physical sink is used as it is.
	plain := &config.Config{Interfaces: map[string]*config.Interface{"eth0": {Driver: "afpacket"}}}
	if got := (&Runner{}).wrapSink(plain, base); got != dataplane.Sink(base) {
		t.Error("wrapSink wrapped the sink of a router with no tunnel interface")
	}
}

// TestTSIfaceMACStable: the synthetic MAC must be deterministic (identity
// survives restarts) and locally administered.
func TestTSIfaceMACStable(t *testing.T) {
	a := tsIfaceMAC("ts0")
	b := tsIfaceMAC("ts0")
	if a != b {
		t.Errorf("tsIfaceMAC not deterministic: %v vs %v", a, b)
	}
	if a[0]&0x02 == 0 {
		t.Errorf("MAC %v is not locally administered", a)
	}
	if a[0]&0x01 != 0 {
		t.Errorf("MAC %v is a multicast address", a)
	}
	if a == tsIfaceMAC("ts1") {
		t.Error("different interface names produced the same MAC")
	}
}
