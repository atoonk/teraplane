package runner

// `masquerade X { to interface <if>; }`: the external is the address the
// interface has now, and the NAT program follows it (nat.go natResolved,
// RefreshNAT).

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

const natIfSrc = `interfaces {
    eth0 { driver afpacket; dhcp; nat outside; }
    eth1 { driver afpacket; address 198.51.100.2/24; nat inside; }
}
routing { table main { } table blue { } }
nat { masquerade lan { from 198.51.100.0/24; to interface eth0; } }
`

var (
	natLeaseB   = netip.MustParsePrefix("192.0.2.20/24")
	natLeaseC   = netip.MustParsePrefix("192.0.2.30/24")
	natRemote   = netip.MustParseAddr("192.0.2.99")
	natInsideIP = netip.MustParseAddr("198.51.100.10")
)

func masqTo(t *testing.T, cfg *config.Config) netip.Addr {
	t.Helper()
	r := cfg.NAT.Masquerade["lan"]
	if r == nil {
		t.Fatal("no rule lan")
	}
	return r.To
}

// newNATIfRig is a runner with a WAN in dhcp and a masquerade to it, the NAT
// program pushed, no lease yet.
func newNATIfRig(t *testing.T, src string) *dhcpRig {
	t.Helper()
	d := newDHCPRigF(t, src, []dataplane.Feature{{Name: "nat44", Fn: dataplane.Nat44Fn}})
	d.r.SetNAT(d.cfg)
	remote := be32(natRemote)
	wan := d.r.IfIDs[dhcpEth0]
	d.r.Exec(func(dp *dataplane.Dataplane) { dp.AddNeighborStatic(wan, remote, [6]byte{2, 0, 0, 0, 0, 0x99}) })
	return d
}

// send makes the inside host send one UDP datagram to the remote on the WAN
// through the workers and returns the source it left with; ok is false when
// the router did not forward it.
func (d *dhcpRig) send(sport uint16) (src netip.AddrPort, ok bool) {
	d.t.Helper()
	pkt := buildUDPv4(netip.AddrPortFrom(natInsideIP, sport), netip.AddrPortFrom(natRemote, 53), []byte("x"), true)
	mac := vrrpPortMAC["eth1"]
	fr := append(append(append([]byte{}, mac[:]...), 2, 0, 0, 0, 0, 0x10, 0x08, 0x00), pkt...)
	var out []byte
	d.r.ExecOne(func(dp *dataplane.Dataplane) {
		id, got := dp.Pool.Alloc()
		if !got {
			return
		}
		copy(dp.Pool.Data(id)[dataplane.Headroom:], fr)
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(fr)), 1)
		dp.TxHook = func(_ dataplane.BufferID, _ *dataplane.PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
		f := dp.GetFrame()
		f.Buffers[0] = id
		f.N = 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
		dp.TxHook = d.wire.hook
	})
	if len(out) < 14+28 {
		return netip.AddrPort{}, false
	}
	ip := out[14:]
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip[12:16])), uint16(ip[20])<<8|uint16(ip[21])), true
}

// changeLease has the server refuse the renewal and give another address.
func (d *dhcpRig) changeLease(to netip.Prefix) {
	d.t.Helper()
	d.nak = true
	d.now = d.now.Add(1801 * time.Second) // past T1
	d.r.dhcpTurn(nil)
	d.now = d.now.Add(dhcpHoldFor)
	d.r.dhcpTurn(nil)
	d.step() // the NAK
	d.nak, d.lease = false, to
	d.serve()
	if l, ok := d.r.DHCPLeases()[dhcpEth0]; !ok || l.Addr != to {
		d.t.Fatalf("not bound to %s: %+v", to, d.r.DHCPLeases())
	}
}

func natStoreActive(r *Runner) int {
	if r.natCGStore == nil {
		return -1
	}
	return r.natCGStore.Active()
}

func TestNATResolvedStaticInterface(t *testing.T) {
	r := &Runner{}
	cfg := mustParse(t, `interfaces {
    eno1 { driver afpacket; address 10.0.0.1/24; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; address 203.0.114.1/30; nat outside; }
}
nat { masquerade lan { from 10.0.0.0/24; to interface eno2; } }
`)
	got := r.natResolved(cfg)
	if to := masqTo(t, got); to != netip.MustParseAddr("203.0.113.1") {
		t.Fatalf("resolved to %s, want the first IPv4 address of eno2", to)
	}
	if masqTo(t, cfg).IsValid() {
		t.Fatal("natResolved changed the configuration it was given")
	}
}

// The virtual address of a VRRP group is the group's, not the interface's: a
// backup router must not translate behind an address it does not own.
func TestNATResolvedNeverAVirtualAddress(t *testing.T) {
	r := &Runner{}
	cfg := mustParse(t, `interfaces {
    eno1 { driver afpacket; address 10.0.0.1/24; nat inside; }
    eno2 { driver afpacket; address 203.0.113.2/24; vrrp 10 { address 203.0.113.1; priority 100; } nat outside; }
}
nat { masquerade lan { from 10.0.0.0/24; to interface eno2; } }
`)
	if to := masqTo(t, r.natResolved(cfg)); to != netip.MustParseAddr("203.0.113.2") {
		t.Fatalf("resolved to %s, want the interface's own 203.0.113.2, not the virtual 203.0.113.1", to)
	}
}

func TestNATResolvedNoRuleIsIdentity(t *testing.T) {
	r := &Runner{}
	cfg := mustParse(t, natBase+"nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }\n")
	if r.natResolved(cfg) != cfg {
		t.Fatal("a configuration with no `to interface` was copied")
	}
}

func TestNATResolvedLease(t *testing.T) {
	d := newNATIfRig(t, natIfSrc)
	if to := masqTo(t, d.r.natResolved(d.cfg)); to.IsValid() {
		t.Fatalf("resolved to %s with no lease", to)
	}
	d.serve()
	if to := masqTo(t, d.r.natResolved(d.cfg)); to != dhcpLeased.Addr() {
		t.Fatalf("resolved to %s, want the lease %s", to, dhcpLeased.Addr())
	}
}

// A lease the router holds and does not use (it collides with another
// interface's network) is no address for NAT.
func TestNATResolvedUnusedLeaseIsNoAddress(t *testing.T) {
	d := newNATIfRig(t, `interfaces {
    eth0 { driver afpacket; dhcp; nat outside; }
    eth1 { driver afpacket; address 192.0.2.77/24; nat inside; }
}
routing { table main { } table blue { } }
nat { masquerade lan { from 192.0.2.0/24; to interface eth0; } }
`)
	d.serve()
	st := d.r.DHCPStatus()
	if len(st) != 1 || !st[0].Bound || st[0].Unused == "" {
		t.Fatalf("the lease is not held unused: %+v", st)
	}
	if to := masqTo(t, d.r.natResolved(d.cfg)); to.IsValid() {
		t.Fatalf("resolved to %s, a lease that is not used", to)
	}
}

// No address at boot: the rule is in the program with no external, and
// nothing divides by it. (A zero address used to reach be32.)
func TestNATResolvedNoAddressBoots(t *testing.T) {
	r := &Runner{}
	cfg := mustParse(t, `interfaces {
    eno1 { driver afpacket; address 10.0.0.1/24; nat inside; }
    wan { driver afpacket; dhcp; nat outside; }
}
nat { masquerade lan { from 10.0.0.0/24; to interface wan; } }
`)
	r.buildNATStore(cfg)
	nc := r.natConfigFor(cfg)
	if len(nc.Masquerade) != 1 {
		t.Fatalf("%d rules", len(nc.Masquerade))
	}
	if m := nc.Masquerade[0]; !m.NoExternal || m.ExtAddr != 0 || m.Pool != nil {
		t.Fatalf("rule %+v, want NoExternal with no address and no pool", m)
	}
	if r.natCGStore == nil {
		t.Fatal("no store: the first lease would have none to join")
	}
	if got := r.natCGStore.Stats().Ports; len(got) != 0 {
		t.Fatalf("the store has pools for %v with no address", got)
	}
}

// The leased external is one of the router's own addresses: a UDP port the
// dataplane listens on is kept off it, as for an address in the config.
func TestNATStoreShapeReservesListenersOnResolvedExternal(t *testing.T) {
	cfg := mustParse(t, `interfaces {
    eno1 { driver afpacket; address 10.0.0.1/24; nat inside; }
    wan { driver afpacket; dhcp; nat outside; }
    wg0 { driver wireguard; wireguard { listen-port 51820; private-key "EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA="; } address 10.9.0.1/24; }
}
nat { masquerade lan { from 10.0.0.0/24; to interface wan; } }
`)
	ext := netip.MustParseAddr("192.0.2.53")
	cfg.NAT.Masquerade["lan"].To = ext // what natResolved does with the lease
	_, reserved, _ := natStoreShape(cfg)
	if !slicesContains(reserved[be32(ext)], 51820) {
		t.Fatalf("reserved on %s: %v, want 51820", ext, reserved[be32(ext)])
	}
}

func slicesContains(s []uint16, v uint16) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestRefreshNATFollowsLeaseChange(t *testing.T) {
	d := newNATIfRig(t, natIfSrc)
	if changed, _ := d.r.RefreshNAT(nil); changed {
		t.Fatal("changed with nothing to follow")
	}
	d.serve()
	if changed, _ := d.r.RefreshNAT(nil); !changed {
		t.Fatal("a lease arrived and the NAT did not follow")
	}
	if src, ok := d.send(5000); !ok || src.Addr() != dhcpLeased.Addr() {
		t.Fatalf("first datagram left from %s (ok %v), want %s", src, ok, dhcpLeased.Addr())
	}
	if n := natStoreActive(d.r); n != 1 {
		t.Fatalf("%d sessions, want 1", n)
	}
	d.changeLease(natLeaseB)
	changed, ended := d.r.RefreshNAT(nil)
	if !changed || ended != 1 {
		t.Fatalf("after the change: changed %v, ended %d; want true, 1", changed, ended)
	}
	if n := natStoreActive(d.r); n != 0 {
		t.Fatalf("%d sessions of the old address left", n)
	}
	if src, ok := d.send(5000); !ok || src.Addr() != natLeaseB.Addr() {
		t.Fatalf("after the change a datagram left from %s (ok %v), want %s", src, ok, natLeaseB.Addr())
	}
	if n := natStoreActive(d.r); n != 1 {
		t.Fatalf("%d sessions, want the one on the new address", n)
	}
}

func TestRefreshNATRepeatedChanges(t *testing.T) {
	d := newNATIfRig(t, natIfSrc)
	d.serve()
	d.r.RefreshNAT(nil)
	for i, to := range []netip.Prefix{natLeaseB, natLeaseC, dhcpLeased, natLeaseB} {
		if _, ok := d.send(5000 + uint16(i)); !ok {
			t.Fatalf("round %d: not forwarded", i)
		}
		d.changeLease(to)
		if changed, _ := d.r.RefreshNAT(nil); !changed {
			t.Fatalf("round %d: a new address was not followed", i)
		}
		if n := natStoreActive(d.r); n != 0 {
			t.Fatalf("round %d: %d sessions of the earlier address", i, n)
		}
		if src, ok := d.send(6000); !ok || src.Addr() != to.Addr() {
			t.Fatalf("round %d: left from %s (ok %v), want %s", i, src, ok, to.Addr())
		}
	}
}

// A renewal that keeps the address changes the lease's times, not the NAT:
// same store, same sessions.
func TestRefreshNATSameAddressRenewal(t *testing.T) {
	d := newNATIfRig(t, natIfSrc)
	d.serve()
	d.r.RefreshNAT(nil)
	if _, ok := d.send(5000); !ok {
		t.Fatal("not forwarded")
	}
	store := d.r.natStoreIdentity()
	d.now = d.now.Add(1801 * time.Second) // past T1
	d.r.dhcpTurn(nil)
	d.now = d.now.Add(dhcpHoldFor)
	d.r.dhcpTurn(nil)
	d.step() // ACK, the same address
	if l := d.r.DHCPLeases()[dhcpEth0]; l.Addr != dhcpLeased {
		t.Fatalf("lease %+v", l)
	}
	if changed, _ := d.r.RefreshNAT(nil); changed {
		t.Fatal("a renewal with the same address was followed")
	}
	if d.r.natStoreIdentity() != store || natStoreActive(d.r) != 1 {
		t.Fatal("the store was rebuilt or its session ended by a renewal")
	}
}

func TestRefreshNATLeaseLost(t *testing.T) {
	d := newNATIfRig(t, natIfSrc)
	d.serve()
	d.r.RefreshNAT(nil)
	if _, ok := d.send(5000); !ok {
		t.Fatal("not forwarded")
	}
	d.nak = true
	d.now = d.now.Add(1801 * time.Second)
	d.r.dhcpTurn(nil)
	d.now = d.now.Add(dhcpHoldFor)
	d.r.dhcpTurn(nil)
	d.step() // refused
	if len(d.r.DHCPLeases()) != 0 {
		t.Fatalf("still leased: %+v", d.r.DHCPLeases())
	}
	if changed, ended := d.r.RefreshNAT(nil); !changed || ended != 1 {
		t.Fatalf("lease lost: changed %v ended %d, want true 1", changed, ended)
	}
	if src, ok := d.send(5000); ok {
		t.Fatalf("a datagram left (from %s) with no address to translate behind", src)
	}
	if n := d.r.NATStats().NoExternal; n == 0 {
		t.Fatal("the drop was not counted")
	}
	// The lease comes back with the same address: followed again, no loss of
	// the rule.
	d.nak = false
	d.serve()
	if changed, _ := d.r.RefreshNAT(nil); !changed {
		t.Fatal("the lease came back and the NAT did not follow")
	}
	if src, ok := d.send(5000); !ok || src.Addr() != dhcpLeased.Addr() {
		t.Fatalf("after the lease came back: from %s (ok %v)", src, ok)
	}
}

// The gate of the post-commit walk compares what the rules resolve to, so a
// commit that changes nothing about NAT does not walk the store.
func TestNATSourcesChangedOnResolvedConfigs(t *testing.T) {
	r := &Runner{}
	a := mustParse(t, natIfSrc)
	b := mustParse(t, natIfSrc)
	if natSourcesChanged(r.natResolved(a), r.natResolved(b)) {
		t.Fatal("the same rule is a change")
	}
	b.NAT.Masquerade["lan"].To = netip.MustParseAddr("192.0.2.10")
	if !natSourcesChanged(r.natResolved(a), b) {
		t.Fatal("an external that went from none to an address is not a change")
	}
}

// A lease that flaps moves the rule as often as the client can; the log says so
// once per natFollowEvery, and the next line counts what it left out.
func TestNATFollowLogIsRateLimited(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	now := time.Unix(5000, 0)
	r := &Runner{clock: func() time.Time { return now }}
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	lines := func() int { return bytes.Count(buf.Bytes(), []byte("masquerade follows its interface")) }
	for i := 0; i < 5; i++ {
		r.logNATFollow(natMove{rule: "lan", ifc: "eth0", from: a, to: b}, 3)
		now = now.Add(time.Second)
	}
	if n := lines(); n != 1 {
		t.Fatalf("%d lines for five moves within %s, want 1", n, natFollowEvery)
	}
	r.logNATFollow(natMove{rule: "other", ifc: "eth1", from: a, to: b}, 0)
	if n := lines(); n != 2 {
		t.Fatalf("%d lines: another rule's move was held back by lan's", n)
	}
	now = now.Add(natFollowEvery)
	r.logNATFollow(natMove{rule: "lan", ifc: "eth0", from: b, to: a}, 1)
	if n := lines(); n != 3 || !bytes.Contains(buf.Bytes(), []byte("earlier-changes-not-logged=4")) {
		t.Fatalf("after the interval: %d lines, want 3 with the 4 left out counted:\n%s", n, buf.String())
	}
}

// What the program was built from is read as it is, not against the leases of
// the moment: the PCP snapshot of a push is of the rules the workers got.
func TestNATResolvedKeepsItsOwnResult(t *testing.T) {
	d := newNATIfRig(t, natIfSrc)
	d.serve()
	d.r.RefreshNAT(nil)
	pushed := d.r.lastNATConfig
	if masqTo(t, pushed) != dhcpLeased.Addr() {
		t.Fatalf("the program has %s, want %s", masqTo(t, pushed), dhcpLeased.Addr())
	}
	d.changeLease(natLeaseB) // no RefreshNAT: the program is still of the old address
	if got := d.r.natResolved(pushed); got != pushed || masqTo(t, got) != dhcpLeased.Addr() {
		t.Fatalf("natResolved of the pushed config read the new lease: %s", masqTo(t, got))
	}
	if to := masqTo(t, d.r.natResolved(d.r.natSource)); to != natLeaseB.Addr() {
		t.Fatalf("the source resolves to %s, want the lease now, %s", to, natLeaseB.Addr())
	}
}

// A commit that changes nothing of the NAT walks nothing and ends nothing,
// whatever the rule says: the gate compares what the rules resolve to.
func TestEndUncoveredNATKeepsSessionsOfAnUnchangedRule(t *testing.T) {
	d := newNATIfRig(t, natIfSrc)
	d.serve()
	d.r.RefreshNAT(nil)
	if _, ok := d.send(5000); !ok {
		t.Fatal("not forwarded")
	}
	if n := d.r.EndUncoveredNAT(d.cfg); n != 0 {
		t.Fatalf("ended %d sessions of a rule nobody changed", n)
	}
	if n := natStoreActive(d.r); n != 1 {
		t.Fatalf("%d sessions, want the one", n)
	}
}

// A NAT step that moves the external replaces the session store, and the undo
// of a commit that fails later replaces it again: the sessions are gone either
// way. It is what `to <new address>` does on main; `to interface` on an
// interface whose address the same commit changes does the same. Written down
// as a limit (Not yet), not as a wish.
func TestNATStoreReplacedByEachMoveOfTheExternal(t *testing.T) {
	text := func(addr, to string) *config.Config {
		return mustParse(t, `interfaces {
    eno1 { driver afpacket; address 10.0.0.1/24; nat inside; }
    eno2 { driver afpacket; address `+addr+`; nat outside; }
}
nat { masquerade lan { from 10.0.0.0/24; to `+to+`; } }
`)
	}
	for name, c := range map[string]struct{ old, new *config.Config }{
		"to address":   {text("203.0.113.1/24", "203.0.113.1"), text("203.0.113.1/24", "203.0.113.7")},
		"to interface": {text("203.0.113.1/24", "interface eno2"), text("203.0.113.7/24", "interface eno2")},
	} {
		r := &Runner{}
		r.buildNATStore(c.old)
		first := r.natCGStore
		r.buildNATStore(c.new)
		second := r.natCGStore
		r.buildNATStore(c.old)
		if first == nil || second == first || r.natCGStore == second || r.natCGStore == first {
			t.Errorf("%s: the store is not a new one at each move of the external", name)
		}
	}
}

// PCP's view is of the program the workers have: an ACL push or a worker being
// programmed refreshes it with the configuration as written, and must not
// read the leases again, or it would hold another address than the store has
// until the next move.
func TestPCPRefreshReadsTheProgram(t *testing.T) {
	d := newNATIfRig(t, strings.Replace(natIfSrc, "to interface eth0; }", "to interface eth0; } pool wan { prefix 203.0.113.64/29; } cgnat subs { from 100.64.0.0/10; pool wan; } pcp { }", 1))
	d.serve()
	d.r.RefreshNAT(nil)
	svc := d.r.pcp.Load()
	if svc == nil {
		t.Fatal("no pcp service")
	}
	ext := func() netip.Addr {
		svc.mu.RLock()
		defer svc.mu.RUnlock()
		for _, r := range svc.snap.rules {
			return netip.AddrFrom4(u32be(r.ExtAddr))
		}
		return netip.Addr{}
	}
	if ext() != dhcpLeased.Addr() {
		t.Fatalf("pcp sees %s, want %s", ext(), dhcpLeased.Addr())
	}
	d.changeLease(natLeaseB) // the program is still of the old address
	svc.refresh(d.cfg)       // as SetACL and programPCP do
	if ext() != dhcpLeased.Addr() {
		t.Fatalf("pcp read the lease again: %s, the program has %s", ext(), dhcpLeased.Addr())
	}
}

// The leases are indexed by the LogicalIf the DHCP client has; the rule finds
// its interface by IfRef. They must be the same key for a device, a VLAN unit,
// a bond and an irb unit.
func TestNATInterfaceRefIsTheClientsKey(t *testing.T) {
	cfg := mustParse(t, `interfaces {
    wan { driver afpacket; dhcp; }
    eth0 { driver afpacket; vlan 100 { dhcp; } }
    eth5 { driver afpacket; }
    eth6 { driver afpacket; }
    bond0 { dhcp; bond { member eth5; member eth6; } }
    eth1 { driver afpacket; bridge-domain bd1; }
    irb { unit 10 { dhcp; } }
}
bridge-domains { bd1 { l3-interface irb.10; } }
routing { table main { } }
`)
	clients := dhcpConfigured(cfg)
	for _, ref := range []string{"wan", "eth0.100", "bond0", "irb.10"} {
		lif, _, d, ok := config.IfRef(cfg, ref)
		if !ok || d == nil || clients[lif] != d {
			t.Errorf("%s: IfRef gives %v (dhcp %v, ok %v), the client's key is another", ref, lif, d != nil, ok)
		}
	}
}

// The link of the interface going down and coming back is not a move of the
// external: link-follow takes the connected network out of routing, not the
// address (the lease the client holds until it expires, or the configured
// one), so the rule keeps its external, the session it has stays and no
// session of the box ends. What ends them is the address going.
func TestNATExternalSurvivesLinkFlap(t *testing.T) {
	d := newNATIfRig(t, natIfSrc)
	d.serve()
	d.r.RefreshNAT(nil)
	first, ok := d.send(5000)
	if !ok || first.Addr() != dhcpLeased.Addr() {
		t.Fatalf("first datagram left from %v (forwarded %v), want %s", first, ok, dhcpLeased.Addr())
	}
	sessions := natStoreActive(d.r)
	for _, eligible := range []bool{false, true} {
		d.r.SetTestEligible(dhcpEth0.Device, eligible)
		if changed, ended := d.r.RefreshNAT(nil); changed || ended != 0 {
			t.Errorf("eligible=%v: RefreshNAT changed=%v ended=%d, want neither", eligible, changed, ended)
		}
		again, ok := d.send(5000)
		if !ok || again != first {
			t.Errorf("eligible=%v: the session left from %v (forwarded %v), want %v", eligible, again, ok, first)
		}
		if got := natStoreActive(d.r); got != sessions {
			t.Errorf("eligible=%v: %d sessions, want %d", eligible, got, sessions)
		}
	}
}

// What the engine does under its lock at every lease event and every commit
// when nothing moved: it must not depend on how many interfaces the box has.
func BenchmarkRefreshNATNothingMoved(b *testing.B) {
	for _, n := range []int{10, 5000} {
		b.Run(strconv.Itoa(n)+"-interfaces", func(b *testing.B) {
			var sb strings.Builder
			sb.WriteString("interfaces {\n eth0 { driver afpacket; address 192.0.2.1/24; nat outside; }\n eth1 { driver afpacket; address 198.51.100.2/24; nat inside; }\n")
			for i := 0; i < n; i++ {
				fmt.Fprintf(&sb, " d%d { driver afpacket; address 10.%d.%d.1/24; }\n", i, i/256, i%256)
			}
			sb.WriteString("}\nnat { masquerade lan { from 198.51.100.0/24; to interface eth0; } }\n")
			cfg, err := config.Parse("b.conf", sb.String())
			if err != nil {
				b.Fatal(err)
			}
			r := &Runner{}
			r.natSource = cfg
			r.lastNATConfig = r.natResolved(cfg)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if changed, _ := r.RefreshNAT(cfg); changed {
					b.Fatal("changed")
				}
			}
		})
	}
}

// A push that gives a rule no address, or another one, says so, whoever made
// it (a boot, a commit): the drops it causes are counted, and the log is where
// an operator asks why. It is not the limited line of the follow, which a lease
// arriving a second later would otherwise hide.
func TestNATProgramLogsWhatItLeavesWithoutAnAddress(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(old)
	d := newNATIfRig(t, natIfSrc) // pushed with no lease yet
	if !strings.Contains(buf.String(), "masquerade has no address") || !strings.Contains(buf.String(), "rule=lan") {
		t.Fatalf("no line for a rule pushed with no address:\n%s", buf.String())
	}
	buf.Reset()
	d.serve()
	d.r.RefreshNAT(nil)
	if n := strings.Count(buf.String(), "masquerade follows its interface"); n != 1 {
		t.Fatalf("%d follow lines when the lease came, want 1:\n%s", n, buf.String())
	}
	buf.Reset()
	d.r.SetNAT(d.cfg) // the same program again: nothing moved, nothing said
	if strings.Contains(buf.String(), "masquerade") {
		t.Fatalf("a push that moved nothing logged:\n%s", buf.String())
	}
}
