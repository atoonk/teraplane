package runner

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/dhcp"
)

// How a DHCP client starts from the lease a daemon kept across a restart, and
// what the runner hands the daemon to keep.

// savedRec is the lease dhcpLeased, as eth0's client kept it a minute ago.
func savedRec(lif config.LogicalIf, mac [6]byte, clientID string, now time.Time) DHCPRecord {
	return DHCPRecord{If: lif, MAC: mac, ClientID: clientID, Lease: dhcp.Lease{
		Addr: dhcpLeased, Router: netip.MustParseAddr("192.0.2.1"), Server: dhcpServer,
		Duration: time.Hour, T1: 30 * time.Minute, T2: 52*time.Minute + 30*time.Second, Since: now.Add(-time.Minute)}}
}

// resumeRig is newDHCPRig for a daemon that starts with leases saved: the
// records are what the runner is handed before its first SetDHCP (StartCarrying).
func resumeRig(t *testing.T, src string, recs func(r *Runner, now time.Time) []DHCPRecord) *dhcpRig {
	t.Helper()
	d := &dhcpRig{t: t, now: time.Unix(9000, 0), wire: &txRecord{}}
	d.cfg = vrrpParse(t, src)
	d.r = vrrpRunner(t, d.cfg)
	d.r.Exec(func(dp *dataplane.Dataplane) { dp.TxHook = d.wire.hook })
	d.r.clock = func() time.Time { return d.now }
	d.r.slowTx = func(f []dataplane.RawFrame) { d.sent = append(d.sent, f...) }
	d.r.SetDHCPHook(func() { d.hooks++ })
	d.r.dhcp.saved = CarrySavedDHCP(recs(d.r, d.now)).saved
	d.r.SetDHCP(d.cfg)
	return d
}

func eth0Rec(r *Runner, now time.Time) []DHCPRecord {
	return []DHCPRecord{savedRec(dhcpEth0, vrrpPortMAC["eth0"], "", now)}
}

// The first thing a client with a saved lease says is a REQUEST for it, to
// everyone and with no server identifier (INIT-REBOOT), and it uses nothing
// until the ACK.
func TestDHCPResumeAsksForTheSavedLease(t *testing.T) {
	d := resumeRig(t, dhcpSrc("dhcp;"), eth0Rec)
	sent := d.take()
	if len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeRequest || sent[0].port != 0 ||
		!sent[0].m.RequestedIPAddress().Equal(dhcpLeased.Addr().AsSlice()) ||
		sent[0].m.GetOneOption(dhcpv4.OptionServerIdentifier) != nil {
		t.Fatalf("on start: %+v, want one REQUEST for %s with no server identifier", sent, dhcpLeased.Addr())
	}
	if len(d.r.DHCPLeases()) != 0 || d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("the saved lease is in use before an ACK: %+v", d.r.DHCPLeases())
	}
	if st := d.r.DHCPStatus(); len(st) != 1 || st[0].State != dhcp.Rebooting || st[0].Bound {
		t.Fatalf("status %+v, want rebooting with no lease", st)
	}
	d.r.dhcpRx.DHCPPacket(0, dhcpReply(sent[0].m, dhcpv4.MessageTypeAck, dhcpLeased))
	d.r.dhcpTurn([]dhcpPkt{<-d.r.dhcpRx})
	if l, ok := d.r.DHCPLeases()[dhcpEth0]; !ok || l.Addr != dhcpLeased || !d.local("main", dhcpLeased.Addr()) || d.hooks != 1 {
		t.Fatalf("after the ACK: leases %+v, hooks %d", d.r.DHCPLeases(), d.hooks)
	}
	if hasMsg(d.take(), dhcpv4.MessageTypeDiscover) {
		t.Fatal("a DISCOVER was sent")
	}
}

// A saved lease is the client's when the server would know the client as the
// same: its client identifier, or with none its MAC. Anything else asks for an
// address from scratch, and nothing is given back: the lease it was got by
// another client runs out.
func TestDHCPResumeIdentity(t *testing.T) {
	other := [6]byte{2, 0, 0, 0, 0, 9}
	id := string([]byte{1, 2, 3})
	for _, c := range []struct {
		name string
		src  string
		rec  func(now time.Time) DHCPRecord
		want dhcpv4.MessageType
	}{
		{"same client", dhcpSrc("dhcp;"), func(n time.Time) DHCPRecord { return savedRec(dhcpEth0, vrrpPortMAC["eth0"], "", n) }, dhcpv4.MessageTypeRequest},
		{"another MAC", dhcpSrc("dhcp;"), func(n time.Time) DHCPRecord { return savedRec(dhcpEth0, other, "", n) }, dhcpv4.MessageTypeDiscover},
		{"a client identifier it no longer sends", dhcpSrc("dhcp;"), func(n time.Time) DHCPRecord { return savedRec(dhcpEth0, vrrpPortMAC["eth0"], id, n) }, dhcpv4.MessageTypeDiscover},
		{"a client identifier it now sends", dhcpSrc("dhcp { client-id 01:02:03; }"), func(n time.Time) DHCPRecord { return savedRec(dhcpEth0, vrrpPortMAC["eth0"], "", n) }, dhcpv4.MessageTypeDiscover},
		{"another client identifier", dhcpSrc("dhcp { client-id 01:02:04; }"), func(n time.Time) DHCPRecord { return savedRec(dhcpEth0, vrrpPortMAC["eth0"], id, n) }, dhcpv4.MessageTypeDiscover},
		{"the same client identifier from another MAC", dhcpSrc("dhcp { client-id 01:02:03; }"), func(n time.Time) DHCPRecord { return savedRec(dhcpEth0, other, id, n) }, dhcpv4.MessageTypeRequest},
		{"another hostname", dhcpSrc("dhcp { hostname other; }"), func(n time.Time) DHCPRecord { return savedRec(dhcpEth0, vrrpPortMAC["eth0"], "", n) }, dhcpv4.MessageTypeRequest},
		{"saved on a VLAN, the client is on the port", dhcpSrc("dhcp;"), func(n time.Time) DHCPRecord {
			return savedRec(config.LogicalIf{Device: "eth0", VLAN: 100}, vrrpPortMAC["eth0"], "", n)
		}, dhcpv4.MessageTypeDiscover},
		{"saved on a port that has no dhcp", dhcpSrc("dhcp;"), func(n time.Time) DHCPRecord {
			return savedRec(config.LogicalIf{Device: "eth1"}, vrrpPortMAC["eth1"], "", n)
		}, dhcpv4.MessageTypeDiscover},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := resumeRig(t, c.src, func(_ *Runner, n time.Time) []DHCPRecord { return []DHCPRecord{c.rec(n)} })
			sent := d.take()
			if len(sent) != 1 || sent[0].m.MessageType() != c.want {
				t.Fatalf("on start: %+v, want one %v", sent, c.want)
			}
			if c.want == dhcpv4.MessageTypeDiscover && sent[0].m.GetOneOption(dhcpv4.OptionRequestedIPAddress) != nil {
				t.Fatal("a lease of another client is asked for")
			}
		})
	}
}

// A VLAN and a bond start the same way, from where the lease was kept.
func TestDHCPResumeVLANAndBond(t *testing.T) {
	t.Run("vlan", func(t *testing.T) {
		lif := config.LogicalIf{Device: "eth0", VLAN: 100}
		d := resumeRig(t, dhcpSrc("vlan 100 { dhcp; }"), func(_ *Runner, n time.Time) []DHCPRecord {
			return []DHCPRecord{savedRec(lif, vrrpPortMAC["eth0"], "", n)}
		})
		sent := d.take()
		if len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeRequest || sent[0].vlan != 100 || sent[0].port != 0 {
			t.Fatalf("on start: %+v, want a REQUEST tagged 100 on eth0", sent)
		}
	})
	t.Run("bond", func(t *testing.T) {
		lif := config.LogicalIf{Device: "bond0"}
		d := resumeRig(t, "interfaces {\n    eth0 { driver afpacket; }\n    eth1 { driver afpacket; }\n"+
			"    bond0 { bond { member eth0; member eth1; } dhcp; }\n}\nrouting { table main { } }\n",
			func(r *Runner, n time.Time) []DHCPRecord {
				return []DHCPRecord{savedRec(lif, r.bonds["bond0"].mac, "", n)}
			})
		sent := d.take()
		if len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeRequest || sent[0].port != d.r.bonds["bond0"].ifID {
			t.Fatalf("on start: %+v, want a REQUEST on the bond", sent)
		}
	})
}

// An irb unit asks on its domain, with the gateway's MAC.
func TestDHCPResumeIRB(t *testing.T) {
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	// As at boot: the BVI is programmed, then the first SetDHCP.
	execBootSerial(d.r, func(dp *dataplane.Dataplane) { d.r.programBVI(dp, d.cfg, "bd", d.cfg.Bridges["bd"]) })
	mac, _ := d.r.BVIMAC(d.cfg, "irb.10")
	d.r.dhcp.saved = CarrySavedDHCP([]DHCPRecord{savedRec(dhcpIRB10, mac, "", d.now)}).saved
	d.r.SetDHCP(d.cfg)
	types, _ := msgs(d)
	if len(types) != 1 || types[0] != dhcpv4.MessageTypeRequest {
		t.Fatalf("on start: %v, want one REQUEST", types)
	}
}

// The records are used by the first SetDHCP only: a client that is made again
// later starts from scratch.
func TestDHCPResumeOnce(t *testing.T) {
	d := resumeRig(t, dhcpSrc("dhcp;"), eth0Rec)
	d.take()
	d.r.SetDHCP(vrrpParse(t, dhcpSrc("")))
	d.take()
	d.r.SetDHCP(d.cfg)
	sent := d.take()
	if len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Fatalf("a client made again: %+v, want a DISCOVER", sent)
	}
}

// The table and no-default-route are the configuration's now, not the saved
// lease's: the address is local in the table the interface is in.
func TestDHCPResumeTableAndNoDefaultRoute(t *testing.T) {
	d := resumeRig(t, dhcpSrc("table blue; dhcp { no-default-route; }"), eth0Rec)
	sent := d.take()
	if len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeRequest {
		t.Fatalf("on start: %+v", sent)
	}
	d.r.dhcpRx.DHCPPacket(0, dhcpReply(sent[0].m, dhcpv4.MessageTypeAck, dhcpLeased))
	d.r.dhcpTurn([]dhcpPkt{<-d.r.dhcpRx})
	if !d.local("blue", dhcpLeased.Addr()) || d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the address is not local in table blue only")
	}
}

// silentFor runs d's clock for secs seconds, a turn a second, and gives what
// the client said.
func silentFor(d *dhcpRig, secs int) []dhcpSent {
	var out []dhcpSent
	for i := 0; i < secs; i++ {
		d.now = d.now.Add(time.Second)
		d.r.dhcpTurn(nil)
		out = append(out, d.take()...)
	}
	return out
}

// logTo catches the log at Info for the test.
func logTo(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// Without `reuse-lease-if-silent`, a server that says nothing gets a DISCOVER
// that prefers the address, and the address is not used meanwhile.
func TestDHCPResumeSilentOptionOff(t *testing.T) {
	d := resumeRig(t, dhcpSrc("dhcp;"), eth0Rec)
	d.take()
	sent := silentFor(d, 20)
	if !hasMsg(sent, dhcpv4.MessageTypeDiscover) {
		t.Fatalf("no DISCOVER after 20 s of silence: %+v", sent)
	}
	if len(d.r.DHCPLeases()) != 0 || d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the saved lease is used with the option off")
	}
}

// With it, the lease of before is the one in use once the requests for it have
// gone unanswered: the address answers, `show dhcp` says the server did not
// confirm it, no DISCOVER goes out, and the log says it once.
func TestDHCPResumeSilentReuse(t *testing.T) {
	log := logTo(t)
	d := resumeRig(t, dhcpSrc("dhcp { reuse-lease-if-silent; }"), eth0Rec)
	first := d.take()
	sent := silentFor(d, 20)
	if hasMsg(sent, dhcpv4.MessageTypeDiscover) || len(first) != 1 || !hasMsg(sent, dhcpv4.MessageTypeRequest) {
		t.Fatalf("the requests went %+v then %+v, want REQUESTs and no DISCOVER", first, sent)
	}
	if l, ok := d.r.DHCPLeases()[dhcpEth0]; !ok || l.Addr != dhcpLeased || !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("the lease of before is not in use: %+v", d.r.DHCPLeases())
	}
	if st := d.r.DHCPStatus(); len(st) != 1 || st[0].State != dhcp.Unconfirmed || !st[0].Bound || st[0].Lease.Addr != dhcpLeased {
		t.Fatalf("status %+v, want unconfirmed with the lease", st)
	}
	if n := bytes.Count(log.Bytes(), []byte("is used until a server answers")); n != 1 {
		t.Fatalf("the switch is logged %d times:\n%s", n, log)
	}
	// The server comes back: it was asked again (16 s after the switch, a
	// broadcast REQUEST for the address, not a renewal at T1), and its ACK
	// gives a normal lease.
	d.now = d.now.Add(15 * time.Second)
	d.r.dhcpTurn(nil)
	var req *dhcpv4.DHCPv4
	for _, s := range d.take() {
		req = s.m
	}
	if req == nil || req.MessageType() != dhcpv4.MessageTypeRequest || !req.ClientIPAddr.IsUnspecified() ||
		!req.RequestedIPAddress().Equal(dhcpLeased.Addr().AsSlice()) || req.GetOneOption(dhcpv4.OptionServerIdentifier) != nil {
		t.Fatalf("20 s after the switch: %v, want the INIT-REBOOT request again", req)
	}
	d.r.dhcpRx.DHCPPacket(0, dhcpReply(req, dhcpv4.MessageTypeAck, dhcpLeased))
	d.r.dhcpTurn([]dhcpPkt{<-d.r.dhcpRx})
	if st := d.r.DHCPStatus(); st[0].State != dhcp.Bound || !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("after the ACK: %+v", st)
	}
}

// The log says why the lease of before is not used: a refusal is not told as
// silence, and a lease that ran out is not told as a refusal.
func TestDHCPResumeLogsWhy(t *testing.T) {
	t.Run("rebooting, refused", func(t *testing.T) {
		log := logTo(t)
		d := resumeRig(t, dhcpSrc("dhcp;"), eth0Rec)
		req := d.take()[0].m
		d.r.dhcpRx.DHCPPacket(0, dhcpReply(req, dhcpv4.MessageTypeNak, dhcpLeased))
		d.r.dhcpTurn([]dhcpPkt{<-d.r.dhcpRx})
		if !bytes.Contains(log.Bytes(), []byte(`because="the server refused (DHCPNAK)"`)) {
			t.Fatalf("the log:\n%s", log)
		}
	})
	t.Run("rebooting, no answer", func(t *testing.T) {
		log := logTo(t)
		d := resumeRig(t, dhcpSrc("dhcp;"), eth0Rec)
		d.take()
		silentFor(d, 20)
		if !bytes.Contains(log.Bytes(), []byte(`because="no answer"`)) || bytes.Contains(log.Bytes(), []byte("DHCPNAK")) {
			t.Fatalf("the log:\n%s", log)
		}
	})
	t.Run("unconfirmed, refused", func(t *testing.T) {
		d := resumeRig(t, dhcpSrc("dhcp { reuse-lease-if-silent; }"), eth0Rec)
		d.take()
		silentFor(d, 20)
		log := logTo(t)
		d.now = d.now.Add(15 * time.Second)
		d.r.dhcpTurn(nil)
		req := d.take()[0].m
		d.r.dhcpRx.DHCPPacket(0, dhcpReply(req, dhcpv4.MessageTypeNak, dhcpLeased))
		d.r.dhcpTurn([]dhcpPkt{<-d.r.dhcpRx})
		if !bytes.Contains(log.Bytes(), []byte(`because="the server refused it (DHCPNAK)"`)) {
			t.Fatalf("the log:\n%s", log)
		}
	})
	t.Run("unconfirmed, expired", func(t *testing.T) {
		d := resumeRig(t, dhcpSrc("dhcp { reuse-lease-if-silent; }"), eth0Rec)
		d.take()
		silentFor(d, 20)
		log := logTo(t)
		d.now = d.now.Add(2 * time.Hour)
		d.r.dhcpTurn(nil)
		if !bytes.Contains(log.Bytes(), []byte(`because="it expired"`)) {
			t.Fatalf("the log:\n%s", log)
		}
	})
}

// A commit being applied that changes a client (its hostname, say) parks the
// one it replaces, and the one that replaces it has no lease: the lease is
// still what is kept, the whole time, so that a crash in that window loses
// nothing, and the undo tells nobody.
func TestDHCPKeepThroughStagedChange(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	k := (&keepRec{}).attach(d)
	n := len(k.calls)
	d.r.StageDHCP(vrrpParse(t, dhcpSrc("dhcp { hostname other; }")))
	if len(k.calls) != n {
		t.Fatalf("a parked client: %d calls, last %+v", len(k.calls)-n, k.latest())
	}
	d.r.SetDHCP(d.cfg)
	if len(k.calls) != n || len(k.latest()) != 1 {
		t.Fatalf("after the undo: %d calls, last %+v", len(k.calls)-n, k.latest())
	}
}

// A NAK, whenever it comes, takes the address away at once, and the client
// goes on from scratch.
func TestDHCPResumeSilentReuseThenNak(t *testing.T) {
	d := resumeRig(t, dhcpSrc("dhcp { reuse-lease-if-silent; }"), eth0Rec)
	d.take()
	silentFor(d, 20)
	if !d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the lease of before is not in use")
	}
	d.now = d.now.Add(15 * time.Second)
	d.r.dhcpTurn(nil)
	var req *dhcpv4.DHCPv4
	for _, s := range d.take() {
		req = s.m
	}
	d.r.dhcpRx.DHCPPacket(0, dhcpReply(req, dhcpv4.MessageTypeNak, dhcpLeased))
	d.r.dhcpTurn([]dhcpPkt{<-d.r.dhcpRx})
	if d.local("main", dhcpLeased.Addr()) || len(d.r.DHCPLeases()) != 0 {
		t.Fatalf("the address stays after a NAK: %+v", d.r.DHCPLeases())
	}
	if !hasMsg(d.take(), dhcpv4.MessageTypeDiscover) {
		t.Fatal("no DISCOVER after the NAK")
	}
}

// A lease that is over, or that no request is made for, is never used.
func TestDHCPResumeSilentReuseNeverExpired(t *testing.T) {
	d := resumeRig(t, dhcpSrc("dhcp { reuse-lease-if-silent; }"), func(_ *Runner, now time.Time) []DHCPRecord {
		rec := savedRec(dhcpEth0, vrrpPortMAC["eth0"], "", now)
		rec.Lease.Since = now.Add(-time.Hour - 5*time.Second) // over before the requests end
		return []DHCPRecord{rec}
	})
	d.take()
	sent := silentFor(d, 20)
	if !hasMsg(sent, dhcpv4.MessageTypeDiscover) || len(d.r.DHCPLeases()) != 0 || d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("a lease that is over is used: %+v", sent)
	}
}

// Another client's lease is not used either, with the option on: it is not
// this client's (the identity rule), so it is a plain start.
func TestDHCPResumeSilentReuseNeedsIdentity(t *testing.T) {
	d := resumeRig(t, dhcpSrc("dhcp { reuse-lease-if-silent; }"), func(_ *Runner, now time.Time) []DHCPRecord {
		return []DHCPRecord{savedRec(dhcpEth0, [6]byte{2, 0, 0, 0, 0, 9}, "", now)}
	})
	sent := d.take()
	if len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Fatalf("on start: %+v", sent)
	}
	silentFor(d, 20)
	if len(d.r.DHCPLeases()) != 0 || d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the lease of another client is used")
	}
}

// keepRec is the daemon's side of SetDHCPKeep: it notes what it is told.
type keepRec struct {
	calls [][]DHCPRecord
	lasts [][]DHCPRecord
	keep  bool // what last answers
}

func (k *keepRec) changed(r []DHCPRecord) { k.calls = append(k.calls, slices.Clone(r)) }
func (k *keepRec) last(r []DHCPRecord) bool {
	k.lasts = append(k.lasts, slices.Clone(r))
	return k.keep
}

func (k *keepRec) latest() []DHCPRecord { return k.calls[len(k.calls)-1] }

// attach hands d's runner the daemon's side.
func (k *keepRec) attach(d *dhcpRig) *keepRec {
	d.r.SetDHCPKeep(k.changed, k.last)
	return k
}

// The runner says what to keep when it changes, and not when it does not: a
// renewal moves the lease's instants, and is said though the RIB is not rung.
func TestDHCPKeepPublishes(t *testing.T) {
	d := newDHCPRig(t, dhcpSrc("dhcp;"))
	k := (&keepRec{}).attach(d)
	if len(k.calls) != 1 || len(k.calls[0]) != 0 {
		t.Fatalf("at once: %+v, want one empty list: a client that asks has nothing to keep", k.calls)
	}
	d.serve()
	if len(k.calls) != 2 || len(k.latest()) != 1 {
		t.Fatalf("bound: %d calls, last %+v", len(k.calls), k.latest())
	}
	rec := k.latest()[0]
	if rec.If != dhcpEth0 || rec.MAC != vrrpPortMAC["eth0"] || rec.Lease.Addr != dhcpLeased || rec.Lease.Server != dhcpServer || rec.ClientID != "" {
		t.Fatalf("record %+v", rec)
	}
	n, hooks := len(k.calls), d.hooks
	d.r.dhcpTurn(nil)
	if len(k.calls) != n {
		t.Fatalf("a turn with nothing to say made %d calls", len(k.calls)-n)
	}
	d.now = d.now.Add(1801 * time.Second) // T1
	d.r.dhcpTurn(nil)
	d.now = d.now.Add(dhcpHoldFor)
	d.r.dhcpTurn(nil)
	d.serve()
	if len(k.calls) != n+1 || k.latest()[0].Lease.Since != d.now {
		t.Fatalf("after the renewal: %d calls, record %+v, want one more with the new time", len(k.calls)-n, k.latest())
	}
	if d.hooks != hooks {
		t.Fatalf("the renewal rang the RIB's bell %d times", d.hooks-hooks)
	}
	d.r.SetDHCP(vrrpParse(t, dhcpSrc("")))
	if len(k.latest()) != 0 {
		t.Fatalf("dhcp removed: %+v still kept", k.latest())
	}
}

// A commit that takes a client away and is undone keeps its lease the whole
// time: the daemon is not told it is gone.
func TestDHCPKeepThroughStage(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	k := (&keepRec{}).attach(d)
	n := len(k.calls)
	none := vrrpParse(t, dhcpSrc(""))
	d.r.StageDHCP(none)
	if len(k.calls) != n {
		t.Fatalf("a parked client: %d calls, last %+v", len(k.calls)-n, k.latest())
	}
	d.r.SetDHCP(d.cfg)
	if len(k.calls) != n || len(k.latest()) != 1 {
		t.Fatalf("after the undo: %d calls, last %+v", len(k.calls)-n, k.latest())
	}
}

// A lease that is asked for and not answered is still the one to keep, until
// the server says no.
func TestDHCPSavedKeptWhileUnanswered(t *testing.T) {
	d := resumeRig(t, dhcpSrc("dhcp;"), eth0Rec)
	k := (&keepRec{}).attach(d)
	first := d.take()
	for range 60 { // rebooting, then selecting: nobody answers
		d.now = d.now.Add(time.Second)
		d.r.dhcpTurn(nil)
	}
	d.take()
	if len(k.latest()) != 1 || k.latest()[0].Lease.Addr != dhcpLeased {
		t.Fatalf("after a minute with no answer: %+v, want the lease still kept", k.latest())
	}
	n := resumeRig(t, dhcpSrc("dhcp;"), eth0Rec)
	k2 := (&keepRec{}).attach(n)
	req := n.take()[0].m
	n.r.dhcpRx.DHCPPacket(0, dhcpReply(req, dhcpv4.MessageTypeNak, netip.PrefixFrom(dhcpServer, 24)))
	n.r.dhcpTurn([]dhcpPkt{<-n.r.dhcpRx})
	if len(k2.latest()) != 0 {
		t.Fatalf("after a NAK: %+v, want nothing kept", k2.latest())
	}
	_ = first
}

// A stop keeps the lease when the daemon says it is on disk, and gives it
// back when it is not.
func TestDHCPStopKept(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	k := (&keepRec{keep: true}).attach(d)
	d.r.Stop()
	d.r.dhcpStop() // a second stop says nothing more
	if hasMsg(d.take(), dhcpv4.MessageTypeRelease) {
		t.Fatal("a kept lease was given back")
	}
	if len(k.lasts) != 1 || len(k.lasts[0]) != 1 || k.lasts[0][0].Lease.Addr != dhcpLeased {
		t.Fatalf("last: %+v, want once, with the lease", k.lasts)
	}
}

func TestDHCPStopNotKept(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	k := (&keepRec{keep: false}).attach(d)
	d.r.Stop()
	if !hasMsg(d.take(), dhcpv4.MessageTypeRelease) {
		t.Fatal("a lease the daemon could not keep was not given back")
	}
	if len(k.lasts) != 1 {
		t.Fatalf("last called %d times", len(k.lasts))
	}
}

// What a commit gave back and could not send yet still goes at a stop that
// keeps the leases: nothing else will send it.
func TestDHCPStopKeptSendsPending(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.r.linkState = func(string) bool { return false }
	d.r.SetDHCP(vrrpParse(t, dhcpSrc("")))
	if len(d.r.dhcp.pending) != 1 {
		t.Fatalf("%d releases waiting, want 1", len(d.r.dhcp.pending))
	}
	(&keepRec{keep: true}).attach(d)
	d.r.Stop()
	if !hasMsg(d.take(), dhcpv4.MessageTypeRelease) {
		t.Fatal("the release that waited for its link was not sent at the stop")
	}
}

// ...unless a client that is alive holds that binding again.
func TestDHCPStopKeptDropsPendingForHeldBinding(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.r.linkState = func(string) bool { return false }
	d.r.SetDHCP(vrrpParse(t, dhcpSrc("")))
	d.r.SetDHCP(d.cfg)
	d.serve()
	if _, ok := d.r.DHCPLeases()[dhcpEth0]; !ok || len(d.r.dhcp.pending) != 1 {
		t.Fatalf("not bound again, or %d waiting: %+v", len(d.r.dhcp.pending), d.r.DHCPStatus())
	}
	(&keepRec{keep: true}).attach(d)
	d.r.Stop()
	if hasMsg(d.take(), dhcpv4.MessageTypeRelease) {
		t.Fatal("the release that waited took the lease the client holds and the daemon keeps")
	}
}

// A port restart is not a stop: the runner that goes tells the daemon nothing,
// and the leases are kept as they were.
func TestDHCPHandOverDoesNotForget(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	k := (&keepRec{keep: true}).attach(d)
	n := len(k.calls)
	d.r.DHCPHandOver()
	d.r.Stop()
	if len(k.lasts) != 0 || len(k.calls) != n {
		t.Fatalf("handing over: last called %d times, %d changes told", len(k.lasts), len(k.calls)-n)
	}
	if len(d.take()) != 0 {
		t.Fatal("frames sent")
	}
}

// BenchmarkDHCPRecords is what a turn of the monitor adds, under dhcpMu, for
// the daemon to keep its leases: the records of every client, and the
// comparison with what was told last. At 256 clients it is measured at under
// 100 µs; a turn that changes nothing tells nobody.
func BenchmarkDHCPRecords(b *testing.B) {
	for _, n := range []int{1, 256} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			r := &Runner{}
			now := time.Unix(9000, 0)
			for i := range n {
				mac := [6]byte{2, 0, 0, 0, byte(i >> 8), byte(i)}
				c := dhcp.New(dhcp.Options{MAC: mac, Rand: func() uint32 { return 7 }})
				c.Resume(dhcp.Lease{Addr: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 5}), 24),
					Server: dhcpServer, Duration: time.Hour, T1: 30 * time.Minute, T2: 52 * time.Minute, Since: now.Add(-time.Minute)}, true)
				c.Start(now)
				r.dhcp.order = append(r.dhcp.order, &dhcpIf{lif: config.LogicalIf{Device: fmt.Sprintf("p%03d", i)}, id: dhcpID{mac: mac}, c: c})
			}
			told := r.dhcpRecords()
			b.ResetTimer()
			for range b.N {
				if recs := r.dhcpRecords(); !slices.Equal(recs, told) {
					b.Fatal("records differ")
				}
			}
		})
	}
}

// Taking `reuse-lease-if-silent` away from a client that uses a lease nobody
// confirmed ends that use at once: the address goes, the client discovers (the
// address of before as a preference), and nothing is given back, for the
// server never said it had the lease. It is the same client.
func TestDHCPReuseRemovedWithdrawsUnconfirmed(t *testing.T) {
	d := resumeRig(t, dhcpSrc("dhcp { reuse-lease-if-silent; }"), eth0Rec)
	d.take()
	silentFor(d, 20)
	if st := d.r.DHCPStatus(); st[0].State != dhcp.Unconfirmed || !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("not unconfirmed: %+v", st)
	}
	c := d.r.dhcp.order[0].c
	log := logTo(t)
	d.r.SetDHCP(vrrpParse(t, dhcpSrc("dhcp;")))
	sent := d.take()
	if d.local("main", dhcpLeased.Addr()) || len(d.r.DHCPLeases()) != 0 {
		t.Fatalf("the address stays: %+v", d.r.DHCPLeases())
	}
	if hasMsg(sent, dhcpv4.MessageTypeRelease) || len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Fatalf("sent %+v, want one DISCOVER and no RELEASE", sent)
	}
	if st := d.r.DHCPStatus(); st[0].State != dhcp.Selecting || d.r.dhcp.order[0].c != c {
		t.Fatalf("state %s, same client %v", st[0].State, d.r.dhcp.order[0].c == c)
	}
	if !bytes.Contains(log.Bytes(), []byte("reuse-lease-if-silent was removed")) || bytes.Contains(log.Bytes(), []byte("it expired")) {
		t.Fatalf("the log:\n%s", log)
	}
}

// Putting it on while the client asks for the lease of before takes effect;
// in every other state, a change of it does nothing and restarts nothing.
func TestDHCPReuseChangedLive(t *testing.T) {
	t.Run("added while rebooting", func(t *testing.T) {
		d := resumeRig(t, dhcpSrc("dhcp;"), eth0Rec)
		d.take()
		d.r.SetDHCP(vrrpParse(t, dhcpSrc("dhcp { reuse-lease-if-silent; }")))
		if sent := d.take(); len(sent) != 0 {
			t.Fatalf("the client was restarted: %+v", sent)
		}
		silentFor(d, 20)
		if st := d.r.DHCPStatus(); st[0].State != dhcp.Unconfirmed {
			t.Fatalf("state %s, want unconfirmed", st[0].State)
		}
	})
	t.Run("bound", func(t *testing.T) {
		d := bound(t, dhcpSrc("dhcp;"))
		c := d.r.dhcp.order[0].c
		for _, src := range []string{dhcpSrc("dhcp { reuse-lease-if-silent; }"), dhcpSrc("dhcp;")} {
			d.r.SetDHCP(vrrpParse(t, src))
			if sent := d.take(); len(sent) != 0 || d.r.dhcp.order[0].c != c || d.r.DHCPStatus()[0].State != dhcp.Bound || !d.local("main", dhcpLeased.Addr()) {
				t.Fatalf("sent %+v, state %+v", sent, d.r.DHCPStatus())
			}
		}
	})
	t.Run("added while unconfirmed", func(t *testing.T) {
		d := resumeRig(t, dhcpSrc("dhcp { reuse-lease-if-silent; }"), eth0Rec)
		d.take()
		silentFor(d, 20)
		d.r.SetDHCP(vrrpParse(t, dhcpSrc("dhcp { reuse-lease-if-silent; }")))
		if st := d.r.DHCPStatus(); st[0].State != dhcp.Unconfirmed || !d.local("main", dhcpLeased.Addr()) {
			t.Fatalf("%+v", st)
		}
	})
}

// The stop says how many leases it keeps, and nothing when there are none.
func TestDHCPStopKeptSaysHowMany(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	(&keepRec{keep: true}).attach(d)
	log := logTo(t)
	d.r.Stop()
	if !bytes.Contains(log.Bytes(), []byte(`the leases are kept for the next start" leases=1`)) {
		t.Fatalf("the log:\n%s", log)
	}
	n := newDHCPRig(t, dhcpSrc(""))
	(&keepRec{keep: true}).attach(n)
	log = logTo(t)
	n.r.Stop()
	if bytes.Contains(log.Bytes(), []byte("kept")) {
		t.Fatalf("no client, and the log says:\n%s", log)
	}
}

// A client that is leaving (its `dhcp` statement deleted) did not see its
// lease expire, whatever the state it was in.
func TestDHCPUnconfirmedLeavingSaysNothingOfExpiry(t *testing.T) {
	d := resumeRig(t, dhcpSrc("dhcp { reuse-lease-if-silent; }"), eth0Rec)
	d.take()
	silentFor(d, 20)
	log := logTo(t)
	d.r.SetDHCP(vrrpParse(t, dhcpSrc("")))
	if bytes.Contains(log.Bytes(), []byte("ended")) || bytes.Contains(log.Bytes(), []byte("expired")) {
		t.Fatalf("the log:\n%s", log)
	}
}

// A lease that collides with the table is not used when it is taken for use
// after the silence, and the log does not say it is.
func TestDHCPResumeSilentReuseCollides(t *testing.T) {
	src := "interfaces {\n    eth0 { driver afpacket; dhcp { reuse-lease-if-silent; } }\n" +
		"    eth1 { driver afpacket; address 192.0.2.77/24; }\n}\nrouting { table main { } }\n"
	d := resumeRig(t, src, eth0Rec)
	d.take()
	log := logTo(t)
	silentFor(d, 20)
	if d.local("main", dhcpLeased.Addr()) {
		t.Fatal("a colliding lease is used")
	}
	if bytes.Contains(log.Bytes(), []byte("is used until a server answers")) {
		t.Fatalf("the log says the lease is used:\n%s", log)
	}
	if !bytes.Contains(log.Bytes(), []byte("kept, and not used")) {
		t.Fatalf("the log:\n%s", log)
	}
}
