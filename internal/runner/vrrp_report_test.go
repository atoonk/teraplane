package runner

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/vrrp"
)

// notes drains the runner's notices and prints the VRRP ones, one a line.
func (v *vrrpRig) notes() string {
	var b []string
	for _, n := range v.r.DrainNotices() {
		if c, ok := n.(VRRPChange); ok {
			fam := "ipv4"
			if c.V6 {
				fam = "ipv6"
			}
			b = append(b, fmt.Sprintf("%s/%d/%s %s %s>%s (%s)", c.If.Device, c.VRID, fam, c.What, c.From, c.To, c.Detail))
		}
	}
	return strings.Join(b, "\n")
}

// Every change of a virtual router is reported once, with its reason: the
// log and the event stream are how an operator learns of a failover.
func TestVRRPChangesAreReported(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only+" track eth1 decrement 30;", ""))
	v.step()
	if got, want := v.notes(), "eth0/10/ipv4 state init>backup ()"; got != want {
		t.Fatalf("at boot:\n%s\nwant\n%s", got, want)
	}
	v.run(3700 * time.Millisecond)
	if got, want := v.notes(), "eth0/10/ipv4 state backup>active (no other router was heard)"; got != want {
		t.Fatalf("alone:\n%s\nwant\n%s", got, want)
	}
	v.run(5 * time.Second)
	if got := v.notes(); got != "" {
		t.Fatalf("with nothing changing:\n%s", got)
	}
	// A better router arrives.
	p := v.peer4(200)
	v.run(4 * time.Second)
	if got, want := v.notes(), "eth0/10/ipv4 state active>backup (the Active Router is 192.0.2.3, priority 200)"; got != want {
		t.Fatalf("a better router:\n%s\nwant\n%s", got, want)
	}
	// A tracked interface goes down: the priority, and nothing else.
	v.link("eth1", false)
	v.run(200 * time.Millisecond)
	if got, want := v.notes(), "eth0/10/ipv4 priority 100>70 (tracked interfaces down: eth1)"; got != want {
		t.Fatalf("tracked interface down:\n%s\nwant\n%s", got, want)
	}
	v.link("eth1", true)
	v.run(200 * time.Millisecond)
	if got, want := v.notes(), "eth0/10/ipv4 priority 70>100 (configured)"; got != want {
		t.Fatalf("tracked interface up:\n%s\nwant\n%s", got, want)
	}
	// The better router goes silent.
	p.mute = true
	v.run(4 * time.Second)
	if got, want := v.notes(), "eth0/10/ipv4 state backup>active (took over from 192.0.2.3)"; got != want {
		t.Fatalf("the Active Router gone:\n%s\nwant\n%s", got, want)
	}
	// Its own link goes down, and comes back.
	v.link("eth0", false)
	v.run(200 * time.Millisecond)
	if got, want := v.notes(), "eth0/10/ipv4 state active>init (link down)"; got != want {
		t.Fatalf("link down:\n%s\nwant\n%s", got, want)
	}
	v.link("eth0", true)
	v.run(200 * time.Millisecond)
	if got, want := v.notes(), "eth0/10/ipv4 state init>backup ()"; got != want {
		t.Fatalf("link up:\n%s\nwant\n%s", got, want)
	}
	// Removed from the configuration.
	v.commit(vrrpSrc("", ""))
	if got, want := v.notes(), "eth0/10/ipv4 state backup>removed (the configuration no longer has it as it was)"; got != want {
		t.Fatalf("removed:\n%s\nwant\n%s", got, want)
	}
}

// The checksum form: followed from a peer when the configuration leaves it
// open, reported when it changes, and the configuration's when it says.
func TestVRRPChecksumConfigured(t *testing.T) {
	form := func(v *vrrpRig) (pseudo, fixed bool) {
		for _, rt := range v.r.VRRPStatus().Routers {
			if rt.If == vrrpEth0 && rt.VRID == 10 && !rt.V6 {
				return rt.Pseudo, rt.FixedForm
			}
		}
		t.Fatal("no router in the status")
		return
	}
	peer := vrrp.Config{VRID: 10, Version: 3, Priority: 200, Interval: time.Second, Pseudo: true, FixedForm: true,
		Source: netip.MustParseAddr("192.0.2.3"), Addrs: []netip.Addr{vrrpVIP}}

	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	v.active(vrrpK4)
	v.notes()
	if p, f := form(v); p || f {
		t.Fatalf("unconfigured and alone: pseudo %v, fixed %v", p, f)
	}
	v.peer(vrrpEth0, peer)
	v.run(4 * time.Second)
	if p, f := form(v); !p || f {
		t.Fatalf("after yielding to a router that sends the pseudo-header: pseudo %v, fixed %v", p, f)
	}
	if got := v.notes(); !strings.Contains(got, "eth0/10/ipv4 checksum rfc>pseudo-header (a peer does not hear the other form)") {
		t.Fatalf("the change of form was not reported:\n%s", got)
	}
	// Configured: in place, on the same instance, and at once.
	inst := v.router(vrrpK4).inst
	v.commit(vrrpSrc(vrrpV4Only+" checksum rfc;", ""))
	v.step()
	if p, f := form(v); p || !f {
		t.Fatalf("checksum rfc: pseudo %v, fixed %v", p, f)
	}
	if v.router(vrrpK4).inst != inst {
		t.Fatal("setting the checksum restarted the virtual router")
	}
	if got, want := v.notes(), "eth0/10/ipv4 checksum pseudo-header>rfc (configured)"; got != want {
		t.Fatalf("configured:\n%s\nwant\n%s", got, want)
	}
	v.run(3 * time.Second)
	if p, _ := form(v); p {
		t.Fatal("a configured form followed the peer")
	}
	v.commit(vrrpSrc(vrrpV4Only+" checksum pseudo-header;", ""))
	v.step()
	if p, f := form(v); !p || !f {
		t.Fatalf("checksum pseudo-header: pseudo %v, fixed %v", p, f)
	}
	// IPv6 has one form: the setting is not its business.
	v6 := newVRRPRig(t, vrrpSrc(vrrpBoth+" checksum pseudo-header;", ""))
	for _, rt := range v6.r.VRRPStatus().Routers {
		if rt.V6 && rt.FixedForm {
			t.Fatal("the IPv6 router has a configured checksum form")
		}
	}
}

// A configured virtual router that cannot run is in the status with the
// reason, not only in the log.
func TestVRRPNotRunningIsShown(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpBoth, ""))
	if n := v.r.VRRPStatus().NotRunning; len(n) != 0 {
		t.Fatalf("not running: %v", n)
	}
	// No link-local to send from: the IPv6 half does not run.
	_, skipped := v.r.vrrpResolve(v.cfg, func(uint16) (netip.Addr, bool) { return netip.Addr{}, false }, nil)
	want := []VRRPNotRunning{{If: vrrpEth0, VRID: 10, V6: true, Why: vrrpNoSource}}
	if fmt.Sprint(skipped) != fmt.Sprint(want) {
		t.Fatalf("without a link-local: %v, want %v", skipped, want)
	}
	// An interface the dataplane does not have: both halves, and SetVRRP
	// keeps them for the status until a commit that has them running.
	cfg := vrrpParse(t, vrrpSrc(vrrpBoth, ""))
	cfg.Interfaces["eth9"] = cfg.Interfaces["eth0"]
	delete(cfg.Interfaces, "eth0")
	v.r.SetVRRP(cfg)
	eth9 := config.LogicalIf{Device: "eth9"}
	want = []VRRPNotRunning{{If: eth9, VRID: 10, Why: vrrpNoInterface}, {If: eth9, VRID: 10, V6: true, Why: vrrpNoInterface}}
	if got := v.r.VRRPStatus().NotRunning; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("on an interface that is not there: %v, want %v", got, want)
	}
	v.commit(vrrpSrc(vrrpBoth, ""))
	if n := v.r.VRRPStatus().NotRunning; len(n) != 0 {
		t.Fatalf("after a commit that runs them: %v", n)
	}
}

// A Backup with the higher priority takes over from a lesser router it
// hears: the reason given is not that it heard nobody.
func TestVRRPPreemptionIsReportedAsSuch(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	v.link("eth0", false) // the lesser router becomes Active while this one is away
	v.peer4(50)
	v.run(5 * time.Second)
	v.link("eth0", true)
	v.notes()
	v.run(5 * time.Second)
	want := "eth0/10/ipv4 state backup>active (the routers heard have a lower priority)"
	if got := v.notes(); !strings.HasSuffix(got, want) {
		t.Fatalf("a lesser router on the LAN:\n%s\nwant, last\n%s", got, want)
	}
}

// Two routers with one address never hear each other and both stay Active
// (two gateways of a bridge domain with the same MAC have the same IPv6
// link-local address). The router says so, once.
func TestVRRPWarnsOfItsOwnAddressOnce(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	k := vrrpKey{lif: vrrpEth0, vrid: 10}
	if v.router(k).warnedOwn {
		t.Fatal("warned before anything arrived")
	}
	v.peer(vrrpEth0, vrrp.Config{VRID: 10, Version: 3, Priority: 200, Interval: time.Second,
		Source: netip.MustParseAddr("192.0.2.2"), Addrs: []netip.Addr{vrrpVIP}})
	v.run(8 * time.Second)
	rt := v.router(k)
	if rt.inst.Status().Counters.OwnSource == 0 {
		t.Fatal("no advertisement from the router's own address was counted")
	}
	if !rt.warnedOwn {
		t.Fatal("advertisements from the router's own address, and no warning")
	}
	v.want("beside a router with its address", k, vrrp.Active)
}
