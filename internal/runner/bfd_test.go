package runner

import (
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bfd"
	"github.com/atoonk/teraplane/internal/config"
)

// bfdRig is a two-worker runner running BFD sessions, its clock in the test's
// hands, what it injects captured, and a peer (a bfd.Session) on eth0 that
// answers it.
type bfdRig struct {
	t     *testing.T
	r     *Runner
	now   time.Time
	sent  []LocalInject
	hooks int
	peer  *bfd.Session
	ttl   uint8 // the peer's packets arrive with this TTL
}

var (
	bfdLocal  = netip.MustParseAddr("192.0.2.1")
	bfdPeer   = netip.MustParseAddr("192.0.2.2")
	bfdParams = bfd.Params{Interval: 300 * time.Millisecond, Multiplier: 3}
	bfdWant   = BFDWant{If: config.LogicalIf{Device: "eth0"}, Peer: bfdPeer, Local: bfdLocal, Params: bfdParams}
)

func newBFDRig(t *testing.T) *bfdRig {
	t.Helper()
	b := &bfdRig{t: t, now: time.Unix(9000, 0), ttl: 255}
	cfg := vrrpParse(t, dhcpSrc("address 192.0.2.1/24;"))
	b.r = vrrpRunner(t, cfg)
	b.r.clock = func() time.Time { return b.now }
	b.r.bfdTx = func(p []LocalInject) {
		for _, x := range p {
			b.sent = append(b.sent, LocalInject{IP: append([]byte(nil), x.IP...), InputIf: x.InputIf})
		}
	}
	b.r.SetBFDHook(func() { b.hooks++ })
	b.peer = bfd.NewSession(0x7777, bfdParams, b.now)
	return b
}

// bfdSentPkt is a packet the router injected, taken apart.
type bfdSentPkt struct {
	src, dst netip.AddrPort
	inputIf  uint16
	p        bfd.Packet
}

func (b *bfdRig) take() []bfdSentPkt {
	b.t.Helper()
	var out []bfdSentPkt
	for _, x := range b.sent {
		src, dst, ttl, payload, ok := bfd.Unframe(x.IP)
		if !ok || ttl != 255 || dst.Port() != bfd.Port || src.Port() < 49152 {
			b.t.Fatalf("the router sent no BFD packet: ok %v ttl %d %v -> %v", ok, ttl, src, dst)
		}
		p, err := bfd.ParsePacket(payload)
		if err != nil {
			b.t.Fatal(err)
		}
		out = append(out, bfdSentPkt{src, dst, x.InputIf, p})
	}
	b.sent = nil
	return out
}

// step moves the clock by dt: the peer sends what is due (padded, as Ethernet
// pads short frames), the monitor takes a turn, the peer hears the router.
func (b *bfdRig) step(dt time.Duration) []bfdSentPkt {
	b.now = b.now.Add(dt)
	if w := b.peer.Wake(); !w.IsZero() && !b.now.Before(w) {
		b.peer.Advance(b.now)
	}
	for _, p := range b.peer.Packets() {
		f := bfd.Frame(netip.AddrPortFrom(bfdPeer, 49999), netip.AddrPortFrom(bfdLocal, bfd.Port), p.Marshal())
		f[8] = b.ttl
		b.r.bfdRx.BFDPacket(0, append(f, 0, 0, 0, 0))
	}
	var pkts []bfdPkt
	for len(b.r.bfdRx) > 0 {
		pkts = append(pkts, <-b.r.bfdRx)
	}
	b.r.bfdTurn(pkts)
	sent := b.take()
	for _, s := range sent {
		b.peer.Receive(s.p, b.now)
	}
	return sent
}

func (b *bfdRig) run(d time.Duration) {
	for end := b.now.Add(d); b.now.Before(end); {
		b.step(50 * time.Millisecond)
	}
}

func (b *bfdRig) only() BFDStatus {
	b.t.Helper()
	st := b.r.BFDSessions()
	if len(st) != 1 {
		b.t.Fatalf("sessions %+v, want one", st)
	}
	return st[0]
}

func up(t *testing.T) *bfdRig {
	t.Helper()
	b := newBFDRig(t)
	b.r.SetBFD([]BFDWant{bfdWant})
	b.run(5 * time.Second)
	if s := b.only(); s.State != bfd.StateUp || !s.Usable || b.peer.State() != bfd.StateUp {
		t.Fatalf("not up: %+v, peer %v", s, b.peer.State())
	}
	return b
}

func TestBFDSessionComesUp(t *testing.T) {
	b := newBFDRig(t)
	b.r.SetBFD([]BFDWant{bfdWant})
	sent := b.take()
	if len(sent) != 1 || sent[0].inputIf != 0 || sent[0].src.Addr() != bfdLocal || sent[0].dst.Addr() != bfdPeer ||
		sent[0].p.State != bfd.StateDown || sent[0].p.MyDisc == 0 {
		t.Fatalf("on start: %+v, want one Down packet on eth0 from %s to %s", sent, bfdLocal, bfdPeer)
	}
	b.peer.Receive(sent[0].p, b.now)
	b.run(5 * time.Second)
	s := b.only()
	if s.State != bfd.StateUp || s.Remote != bfd.StateUp || !s.Usable || s.If != bfdWant.If || s.Peer != bfdPeer ||
		s.Tx != 300*time.Millisecond || s.Detect != 900*time.Millisecond || s.Downs != 0 {
		t.Fatalf("status %+v", s)
	}
	if b.peer.State() != bfd.StateUp || b.hooks == 0 {
		t.Fatalf("peer %v, hooks %d", b.peer.State(), b.hooks)
	}
	// The peer goes quiet: detection takes the session down.
	b.peer.Shutdown(b.now)
	b.peer.Packets()
	b.peer = bfd.NewSession(0x8888, bfdParams, b.now.Add(time.Hour))
	hooks := b.hooks
	b.run(2 * time.Second)
	s = b.only()
	if s.State != bfd.StateDown || s.Usable || s.Downs != 1 || !s.LastDownFailed || s.Diag != bfd.DiagTimeExpired || b.hooks == hooks {
		t.Fatalf("after silence: %+v, hooks %d -> %d", s, hooks, b.hooks)
	}
}

func TestSetBFDKeepsSession(t *testing.T) {
	b := up(t)
	sess := b.r.bfd.sess[0].s
	b.r.DrainNotices()
	b.r.SetBFD([]BFDWant{bfdWant})
	slower := bfdWant
	slower.Params.Interval = 500 * time.Millisecond
	b.r.SetBFD([]BFDWant{slower})
	b.run(5 * time.Second)
	s := b.only()
	if b.r.bfd.sess[0].s != sess || s.State != bfd.StateUp || s.Downs != 0 || b.peer.State() != bfd.StateUp {
		t.Fatalf("resubmitted: same %v, %+v, peer %v", b.r.bfd.sess[0].s == sess, s, b.peer.State())
	}
	if s.Tx != 500*time.Millisecond {
		t.Fatalf("tx %v, want the new interval", s.Tx)
	}
	for _, n := range b.r.DrainNotices() {
		if c, ok := n.(BFDChange); ok {
			t.Fatalf("a kept session changed state: %+v", c)
		}
	}
	// Another local address is another session.
	moved := bfdWant
	moved.Local = netip.MustParseAddr("192.0.2.3")
	b.r.SetBFD([]BFDWant{moved})
	if st := b.r.BFDSessions(); len(st) != 2 {
		t.Fatalf("after a change of local address: %+v, want the old one going and a new one", st)
	}
}

func TestBFDDropsBadTTL(t *testing.T) {
	b := newBFDRig(t)
	b.ttl = 254
	b.r.SetBFD([]BFDWant{bfdWant})
	b.run(5 * time.Second)
	if s := b.only(); s.State != bfd.StateDown || s.Remote != bfd.StateDown {
		t.Fatalf("a TTL 254 peer was heard: %+v", s)
	}
}

func TestBFDRemovedSendsAdminDown(t *testing.T) {
	b := up(t)
	b.r.SetBFD(nil)
	sent := b.take()
	if len(sent) != 1 || sent[0].p.State != bfd.StateAdminDown || sent[0].p.Diag != bfd.DiagAdminDown {
		t.Fatalf("on removal: %+v, want one AdminDown", sent)
	}
	if s := b.only(); s.State != bfd.StateAdminDown {
		t.Fatalf("a removed session: %+v, want it listed admin-down", s)
	}
	b.run(2 * time.Second)
	if st := b.r.BFDSessions(); len(st) != 0 || len(b.sent) != 0 {
		t.Fatalf("after a detection time: %+v, sent %d", st, len(b.sent))
	}
	if b.r.bfd.ifs[0] {
		t.Fatalf("eth0 still runs BFD")
	}
}

func TestBFDUnresolvedListed(t *testing.T) {
	b := newBFDRig(t)
	b.r.SetBFD([]BFDWant{{Peer: netip.MustParseAddr("203.0.113.9"), Params: bfdParams, Reason: "no connected network"}})
	b.run(3 * time.Second)
	s := b.only()
	if s.State != bfd.StateDown || s.Reason != "no connected network" || s.Peer != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("status %+v", s)
	}
	if len(b.sent) != 0 || len(b.r.bfd.ifs) != 0 {
		t.Fatalf("an unresolved session sent %d packets, interfaces %v", len(b.sent), b.r.bfd.ifs)
	}
}

func TestBFDChangeNoted(t *testing.T) {
	b := newBFDRig(t)
	b.r.SetBFD([]BFDWant{bfdWant})
	b.run(5 * time.Second)
	var got []bfd.State
	for _, n := range b.r.DrainNotices() {
		if c, ok := n.(BFDChange); ok {
			if c.If != bfdWant.If || c.Peer != bfdPeer || (len(got) > 0 && c.From != got[len(got)-1]) {
				t.Fatalf("notice %+v", c)
			}
			if len(got) == 0 {
				got = append(got, c.From)
			}
			got = append(got, c.To)
		}
	}
	if len(got) != 3 || got[0] != bfd.StateDown || got[1] != bfd.StateInit || got[2] != bfd.StateUp {
		t.Fatalf("notices %v, want Down -> Init -> Up", got)
	}
}

// A port restart's old runner says AdminDown once per live session before
// it stops: the new runner's sessions start over with new discriminators,
// and the peer must not take that for a failure. Stop itself stays silent.
func TestBFDAdminDownBeforeRestart(t *testing.T) {
	b := up(t)
	b.r.BFDAdminDown()
	if sent := b.take(); len(sent) != 1 || sent[0].p.State != bfd.StateAdminDown || sent[0].p.Diag != bfd.DiagAdminDown {
		t.Fatalf("before a restart: %+v, want one AdminDown", sent)
	}
	b.r.Stop()
	if sent := b.take(); len(sent) != 0 {
		t.Fatalf("stop after the AdminDown: %+v, want nothing more", sent)
	}
}

// Stop (on the daemon's exit) says nothing: the forwarding stops with it, so the
// peer must detect the loss. An AdminDown would tell it not to act (RFC 5882
// 3.2) and keep its routes through us.
func TestBFDStopIsSilent(t *testing.T) {
	b := up(t)
	b.r.Stop()
	if sent := b.take(); len(sent) != 0 {
		t.Fatalf("on stop: %+v, want nothing", sent)
	}
	b.r.SetBFD([]BFDWant{bfdWant}) // a stopped runner starts nothing
	if len(b.sent) != 0 {
		t.Fatalf("a stopped runner sent %d packets", len(b.sent))
	}
}

// Without a test clock the monitor runs on its own.
func TestBFDMonitor(t *testing.T) {
	r := vrrpRunner(t, vrrpParse(t, dhcpSrc("address 192.0.2.1/24;")))
	got := make(chan []byte, 64)
	r.bfdTx = func(p []LocalInject) {
		for _, x := range p {
			select {
			case got <- append([]byte(nil), x.IP...):
			default:
			}
		}
	}
	fast := bfdWant
	fast.Params.Interval = 50 * time.Millisecond
	r.SetBFD([]BFDWant{fast})
	next := func() bfd.Packet {
		t.Helper()
		select {
		case f := <-got:
			_, _, _, payload, _ := bfd.Unframe(f)
			p, err := bfd.ParsePacket(payload)
			if err != nil {
				t.Fatal(err)
			}
			return p
		case <-time.After(5 * time.Second):
			t.Fatalf("nothing sent")
		}
		return bfd.Packet{}
	}
	next()
	next()   // the second comes from the monitor's timer, a second later
	r.Stop() // ends the monitor, silently
	for len(got) > 0 {
		_, _, _, payload, _ := bfd.Unframe(<-got)
		if p, _ := bfd.ParsePacket(payload); p.State == bfd.StateAdminDown {
			t.Fatal("AdminDown on stop")
		}
	}
}

// A want whose interface was not there runs once it is; a session whose
// interface came back under another ifID is replaced.
func TestBFDReresolvesInterface(t *testing.T) {
	b := newBFDRig(t)
	vlan := bfdWant
	vlan.If = config.LogicalIf{Device: "eth0", VLAN: 100}
	b.r.SetBFD([]BFDWant{vlan})
	b.r.SetBFD([]BFDWant{vlan})
	if s := b.only(); s.Reason != "interface not there" || len(b.sent) != 0 {
		t.Fatalf("missing interface: %+v, sent %d", s, len(b.sent))
	}
	setIfID := func(lif config.LogicalIf, id uint16) {
		b.r.mapMu.Lock()
		b.r.IfIDs[lif] = id
		b.r.mapMu.Unlock()
	}
	setIfID(vlan.If, 0)
	b.r.SetBFD([]BFDWant{vlan})
	if s := b.only(); s.Reason != "" || len(b.take()) != 1 {
		t.Fatalf("the interface came: %+v, want it run", s)
	}

	b = up(t)
	setIfID(bfdWant.If, 1)
	b.r.SetBFD([]BFDWant{bfdWant})
	sent := b.take()
	if len(sent) == 2 && sent[0].inputIf == 1 {
		sent[0], sent[1] = sent[1], sent[0]
	}
	if len(sent) != 2 || sent[0].inputIf != 0 || sent[0].p.State != bfd.StateAdminDown ||
		sent[1].inputIf != 1 || sent[1].p.State != bfd.StateDown {
		t.Fatalf("after the ifID changed: %+v, want AdminDown on 0 and a new session on 1", sent)
	}
	if st := b.r.BFDSessions(); len(st) != 2 {
		t.Fatalf("sessions %+v", st)
	}
}

// A full queue drops a packet without copying it first: a flood that fills
// it costs the workers no allocation per packet thrown away.
func TestBFDSinkFullNoAlloc(t *testing.T) {
	s := make(bfdSink, 2)
	pkt := make([]byte, 52)
	s.BFDPacket(1, pkt)
	s.BFDPacket(1, pkt)
	if n := testing.AllocsPerRun(100, func() { s.BFDPacket(1, pkt) }); n != 0 {
		t.Fatalf("%v allocations per packet dropped by a full queue", n)
	}
	if len(s) != 2 {
		t.Fatalf("queue holds %d, want 2", len(s))
	}
}

// With every source port of the range in use, a new session still gets one
// (RFC 5881 section 4: unique SHOULD be, not must), at once: the draw holds
// bfdMu, and the engine waits on it.
func TestBFDIDsRangeFull(t *testing.T) {
	r := &Runner{}
	for p := 49152; p <= 65535; p++ {
		r.bfd.sess = append(r.bfd.sess, &bfdSess{disc: uint32(p), sport: uint16(p)})
	}
	done := make(chan uint16, 1)
	go func() { _, port := r.bfdIDs(); done <- port }()
	select {
	case p := <-done:
		if p < 49152 {
			t.Fatalf("port %d is outside 49152..65535", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bfdIDs did not return with every port in use")
	}
}
