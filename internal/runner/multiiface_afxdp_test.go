package runner

// Structural proof of the multi-interface topology (multiiface.go) on AF_XDP:
// worker k owns queue k of EVERY interface and nothing else where the widths
// agree -- the invariant that keeps every XSK ring single-reader/single-writer
// with no lock and no handoff -- and, where they do not, the narrow side's
// queues are shared under a lock. Mirrors TestMQBridgeTopology, which pins the same thing for
// vhost-user; the mixed-driver shapes are in multiiface_test.go.

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/robustness"
)

// mqVeths creates n veth pairs with q queues each, named <prefix>N/<prefix>NP.
func mqVeths(t *testing.T, prefix string, n, q int) []string {
	t.Helper()
	var names []string
	for i := 0; i < n; i++ {
		a := fmt.Sprintf("%s%d", prefix, i)
		b := a + "p"
		exec.Command("ip", "link", "del", a).Run()
		qs := fmt.Sprint(q)
		out, err := exec.Command("ip", "link", "add", a,
			"numrxqueues", qs, "numtxqueues", qs,
			"type", "veth", "peer", "name", b, "numrxqueues", qs, "numtxqueues", qs).CombinedOutput()
		if err != nil {
			t.Fatalf("create %s: %v: %s", a, err, out)
		}
		t.Cleanup(func() { exec.Command("ip", "link", "del", a).Run() })
		exec.Command("ip", "link", "set", a, "up").Run()
		exec.Command("ip", "link", "set", b, "up").Run()
		names = append(names, a)
	}
	return names
}

// TestMultiIfaceMQTopology: two 4-queue AF_XDP interfaces, one routed and one
// bridged -- the shape the physical EVPN lab needs, which the runner used to
// refuse. Asserts the ownership invariant directly rather than through traffic.
func TestMultiIfaceMQTopology(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths and AF_XDP sockets")
	}
	defer robustness.LockE2E()()
	ifs := mqVeths(t, "mqx", 2, 4)

	conf := fmt.Sprintf(`system { hostname t; }
bridge-domains { tenant { } }
interfaces {
    %s { driver afxdp; generic; queues 4; address 10.0.0.1/30; }
    %s { driver afxdp; generic; queues 4; bridge-domain tenant; }
}
routing { table main { } }
`, ifs[0], ifs[1])

	c, err := config.Parse("t", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(c.Effective()); err != nil {
		t.Fatalf("validate refused the symmetric shape: %v", err)
	}
	r, err := Start(c.Effective(), 64)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer r.Stop()

	if len(r.Workers) != 4 {
		t.Fatalf("workers = %d, want 4 (one per queue)", len(r.Workers))
	}
	type owner struct {
		iface string
		queue int
	}
	rxSeen := map[owner]int{}
	for k, w := range r.Workers {
		mp, ok := w.io.(*workerPort)
		if !ok {
			t.Fatalf("worker %d io is %T, want *workerPort", k, w.io)
		}
		if len(mp.ports) != 2 {
			t.Fatalf("worker %d can transmit on %d ports, want 2 (it must reach every interface)",
				k, len(mp.ports))
		}
		if len(mp.rx) != 2 {
			t.Fatalf("worker %d sweeps %d queues, want 2 (one per interface)", k, len(mp.rx))
		}
		// TX order IS the dataplane port order: the member stamps Port on
		// receive metadata, and the graph routes by OutputIf.
		for i, m := range mp.ports {
			p, ok := m.(afxdpMember)
			if !ok {
				t.Fatalf("worker %d: port %d is %T, want an AF_XDP member", k, i, m)
			}
			if p.Port.Port != uint16(i) {
				t.Errorf("worker %d: TX port %d carries logical id %d", k, i, p.Port.Port)
			}
			if p.Name() != ifs[i] {
				t.Errorf("worker %d: dataplane port %d is %s, want %s (sorted order)",
					k, i, p.Name(), ifs[i])
			}
			if p.Queue() != k {
				t.Errorf("worker %d transmits on %s queue %d, want its own index",
					k, p.Name(), p.Queue())
			}
		}
		for _, m := range mp.rx {
			p := m.(afxdpMember)
			o := owner{p.Name(), p.Queue()}
			if prev, dup := rxSeen[o]; dup {
				t.Fatalf("%s q%d is swept by workers %d and %d: the RX ring has two consumers",
					o.iface, o.queue, prev, k)
			}
			rxSeen[o] = k
			if p.Queue() != k {
				t.Errorf("worker %d sweeps %s queue %d, want its own index", k, p.Name(), p.Queue())
			}
		}
	}
	if len(rxSeen) != 8 {
		t.Errorf("%d distinct queues owned, want 8 (2 interfaces x 4 queues)", len(rxSeen))
	}

	// Every interface must have its OWN dataplane output. With one output the
	// second interface's ifID does not exist and TxPerIf[OutputIf] indexes past
	// its slice -- a panic on the first packet routed out port 1, which no
	// construction-only assertion would otherwise reach.
	for _, ws := range r.Stats() {
		if len(ws.TxPerIf) != 2 {
			t.Errorf("worker %d has %d dataplane outputs, want 2: a frame leaving the second "+
				"interface would index past the counters", ws.ID, len(ws.TxPerIf))
		}
	}

	// Per-interface XSK accounting: each interface's four sockets must be
	// tracked under ITS port, or `show interfaces` reports one interface's
	// ring-full/fill-empty/kernel drops against the other and the other reads
	// zero.
	xsk := r.XskStats()
	if len(xsk) != 2 {
		t.Errorf("XSK stats are tracked for %d ports, want 2 (one per interface)", len(xsk))
	}
	for port := uint16(0); port < 2; port++ {
		if _, ok := xsk[port]; !ok {
			t.Errorf("no XSK sockets tracked for port %d (%s)", port, ifs[port])
		}
	}

	// Placement must be visible: without it two configs that forward the same
	// put queues on entirely different workers with nothing to show for it.
	for _, ws := range r.Stats() {
		if len(ws.Queues) != 2 {
			t.Errorf("worker %d reports queues %v, want two entries", ws.ID, ws.Queues)
			continue
		}
		want := fmt.Sprintf("%s:q%d", ifs[0], ws.ID)
		if !strings.Contains(strings.Join(ws.Queues, ","), want) {
			t.Errorf("worker %d reports %v, want it to include %s", ws.ID, ws.Queues, want)
		}
	}

	// Neither interface may have been narrowed: this topology preflights the
	// queue count and changes nothing.
	for _, n := range ifs {
		if err := afxdp.PreflightQueues(n, 4); err != nil {
			t.Errorf("%s no longer has 4 rx queues after start: %v", n, err)
		}
	}
}

// TestMultiIfaceMQPreflightsQueueWidth: an interface that is not already the
// configured width fails at START, before any socket exists, and says how to
// widen it. Nothing is narrowed to fit -- narrowing one interface to match a
// worker count derived from another is how a NIC silently loses its RSS.
func TestMultiIfaceMQPreflightsQueueWidth(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths")
	}
	defer robustness.LockE2E()()
	// Both interfaces say `queues 4`, so the planner accepts the config -- but
	// the second veth was only created with 2 queues.
	wide := mqVeths(t, "mqp", 1, 4)[0]
	thin := mqVeths(t, "mqt", 1, 2)[0]

	conf := fmt.Sprintf(`system { hostname t; }
bridge-domains { tenant { } }
interfaces {
    %s { driver afxdp; generic; queues 4; address 10.0.0.1/30; }
    %s { driver afxdp; generic; queues 4; bridge-domain tenant; }
}
routing { table main { } }
`, wide, thin)
	c, err := config.Parse("t", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(c.Effective()); err != nil {
		t.Fatalf("the config is well-formed; only the hardware disagrees: %v", err)
	}
	r, err := Start(c.Effective(), 64)
	if err == nil {
		r.Stop()
		t.Fatal("started on an interface that has fewer queues than the config binds")
	}
	for _, want := range []string{thin, "2 rx queues", "binds 4", "numrxqueues"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the failure does not mention %q, so it is not actionable: %v", want, err)
		}
	}
	// And the WIDE interface must be untouched: the preflight runs before any
	// socket is opened, so a failure leaves nothing behind.
	if got := rxQueues(t, wide); got != 4 {
		t.Errorf("%s has %d rx queues after a refused start, want 4", wide, got)
	}
}

// TestMultiIfaceMQSharedTX: the shape the EVPN lab first asked for (a
// 4-queue NIC and a 1-queue veth), which used to be refused. The narrow
// side's one socket is now the transmit queue of all four workers, shared
// under one lock; the wide side keeps a queue per worker. Asserts the
// structure -- one sharedMember, the same mutex on every worker, the bare
// member on the owner's receive side -- and then that 64 flows spread over
// the wide side's four queues all leave through the shared queue, which
// only works if three workers write it without owning it.
func TestMultiIfaceMQSharedTX(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths")
	}
	defer robustness.LockE2E()()
	wide := mqVeths(t, "mqw", 1, 4)[0]
	narrow := mqVeths(t, "mqn", 1, 1)[0]

	conf := fmt.Sprintf(`system { hostname t; }
bridge-domains { tenant { } }
interfaces {
    %s { driver afxdp; generic; queues 4; bridge-domain tenant; }
    %s { driver afxdp; generic; bridge-domain tenant; }
}
routing { table main { } }
`, wide, narrow)
	c, err := config.Parse("t", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(c.Effective()); err != nil {
		t.Fatalf("validate refused the unequal shape: %v", err)
	}
	before := rxQueues(t, wide)
	r, err := Start(c.Effective(), 64)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer r.Stop()
	if got := rxQueues(t, wide); got != before {
		t.Fatalf("%s went from %d to %d rx queues: the wide interface was narrowed to fit", wide, before, got)
	}

	// Sorted: mqn0 is port 0, mqw0 is port 1.
	narrowIdx, wideIdx := 0, 1
	if len(r.Workers) != 4 {
		t.Fatalf("workers = %d, want 4", len(r.Workers))
	}
	var mu *queueLock
	var sharedPort *afxdp.Port
	for k, w := range r.Workers {
		mp := w.io.(*workerPort)
		sm, ok := mp.ports[narrowIdx].(sharedMember)
		if !ok {
			t.Fatalf("worker %d: the narrow port is %T, want sharedMember", k, mp.ports[narrowIdx])
		}
		if mu == nil {
			mu = sm.mu
			sharedPort = sm.queueMember.(afxdpMember).Port
		}
		if sm.mu != mu {
			t.Errorf("worker %d holds a different lock for the shared queue", k)
		}
		if sm.queueMember.(afxdpMember).Port != sharedPort {
			t.Errorf("worker %d transmits on a different socket for the narrow port", k)
		}
		if _, shared := mp.ports[wideIdx].(sharedMember); shared {
			t.Errorf("worker %d: the wide port is behind a lock it does not need", k)
		}
		wantRx := 1
		if k == 0 {
			wantRx = 2
		}
		if len(mp.rx) != wantRx {
			t.Fatalf("worker %d sweeps %d queues, want %d", k, len(mp.rx), wantRx)
		}
		for _, m := range mp.rx {
			if _, locked := m.(sharedMember); locked {
				t.Errorf("worker %d sweeps through the transmit lock", k)
			}
		}
	}
	for _, ws := range r.Stats() {
		if len(ws.TxPerIf) != 2 {
			t.Errorf("worker %d has %d dataplane outputs, want 2", ws.ID, len(ws.TxPerIf))
		}
	}

	wideSock := openRaw(t, wide+"p")
	narrowSock := openRaw(t, narrow+"p")
	hostN := [6]byte{0x02, 0xa0, 0, 0, 0, 0x01} // behind the narrow interface
	hostW := [6]byte{0x02, 0xb0, 0, 0, 0, 0x02} // behind the wide one
	isFlow := func(dst [6]byte, lo, hi uint16) func([]byte) bool {
		return func(b []byte) bool {
			if len(b) < 14+20+8 || binary.BigEndian.Uint16(b[12:]) != 0x0800 {
				return false
			}
			var d [6]byte
			copy(d[:], b[:6])
			sp := binary.BigEndian.Uint16(b[34:])
			return d == dst && sp >= lo && sp < hi
		}
	}
	// Narrow -> wide: unknown unicast floods across the domain, out of the
	// wide side's queue 0 (worker 0 owns both queue 0s).
	narrowSock.send(t, udpFrame(hostW, hostN, 40000, []byte("n-to-w")))
	if wideSock.recvMatch(time.Now().Add(3*time.Second), isFlow(hostW, 40000, 40001)) == nil {
		t.Fatal("a frame from the narrow side never reached the wide peer")
	}
	// Wide -> narrow, 64 flows over four queues, all through the one shared
	// transmit queue.
	const flows = 64
	for i := 0; i < flows; i++ {
		wideSock.send(t, udpFrame(hostN, hostW, 50000+uint16(i), []byte("w-to-n")))
	}
	got := 0
	deadline := time.Now().Add(5 * time.Second)
	for got < flows && time.Now().Before(deadline) {
		if narrowSock.recvMatch(deadline, isFlow(hostN, 50000, 50000+flows)) != nil {
			got++
		}
	}
	if got != flows {
		t.Fatalf("%d of %d flows crossed the shared transmit queue", got, flows)
	}
	writers := 0
	for _, ws := range r.Stats() {
		if ws.TxPerIf[narrowIdx] > 0 {
			writers++
		}
	}
	if writers < 2 {
		t.Fatalf("%d workers transmitted on the shared queue; 64 flows over 4 queues should have "+
			"reached several", writers)
	}
	if sharedPort.TxPackets < flows {
		t.Errorf("the shared socket sent %d frames, want at least %d", sharedPort.TxPackets, flows)
	}
	t.Logf("%d workers transmitted through the shared queue", writers)
}

// rxQueues counts an interface's rx queues the way the kernel publishes them.
func rxQueues(t *testing.T, ifname string) int {
	t.Helper()
	ents, err := os.ReadDir("/sys/class/net/" + ifname + "/queues")
	if err != nil {
		t.Fatalf("read queues for %s: %v", ifname, err)
	}
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "rx-") {
			n++
		}
	}
	return n
}
