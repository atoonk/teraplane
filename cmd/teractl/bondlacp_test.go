package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
)

func TestPrintBondLACP(t *testing.T) {
	static := api.BondInfo{Name: "bond1", Members: []api.BondMemberInfo{{Name: "eth9"}}}
	var buf bytes.Buffer
	printBondLACP(&buf, []api.BondInfo{static})
	if buf.Len() != 0 {
		t.Fatalf("static bonds only, printed %q", buf.String())
	}

	partner := &api.BondLACPPartner{SystemPriority: 65535, System: "c2:6a:36:42:2c:6f", Key: 15, Port: 2, Flags: "AFGSCD--"}
	bs := []api.BondInfo{static, {
		Name: "bond0", MinLinks: 2,
		Lacp: &api.BondLACPInfo{Mode: "active", Rate: "fast", SystemPriority: 32768, System: "02:bd:00:00:00:01", Key: 5, RxDropped: 4},
		Members: []api.BondMemberInfo{
			{Name: "eth0", Lacp: &api.BondMemberLACP{State: "distributing", Selected: "selected", Flags: "AFGSCD--", Partner: partner, RxPDUs: 10, TxPDUs: 11, Expiries: 1}},
			{Name: "eth1", Lacp: &api.BondMemberLACP{State: "detached", Selected: "unselected", Flags: "AFG---d-", TxPDUs: 3}},
			{Name: "eth2", Lacp: &api.BondMemberLACP{State: "detached", Detail: "detached (looped)", Selected: "unselected", Flags: "AFG---d-", RxLoop: 5}},
			{Name: "eth3", Lacp: &api.BondMemberLACP{State: "detached", Detail: "detached (other partner)", Selected: "standby", Flags: "AFG-----", Partner: partner}},
			{Name: "eth4", Lacp: &api.BondMemberLACP{State: "attached", Detail: "attached (link down)", Selected: "selected", Receive: "port-disabled", Flags: "AFGS----", Partner: partner}},
		},
	}}
	printBondLACP(&buf, bs)
	out := buf.String()
	for _, want := range []string{
		"bond0: lacp active, rate fast, system 32768 02:bd:00:00:00:01, key 5, min-links 2, 4 slow-protocol frames dropped\n",
		"BOND   MEMBER  STATE",
		"flags: A active",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	rows := map[string][]string{}
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 2 && f[0] == "bond0" {
			rows[f[1]] = f
		}
	}
	join := func(m string) string { return strings.Join(rows[m], " ") }
	if got, want := join("eth0"), "bond0 eth0 distributing AFGSCD-- 65535 c2:6a:36:42:2c:6f 15 2 AFGSCD-- 10 11 0 1"; got != want {
		t.Errorf("eth0 row\n got %q\nwant %q", got, want)
	}
	if got, want := join("eth1"), "bond0 eth1 detached AFG---d- - - - - 0 3 0 0"; got != want {
		t.Errorf("eth1 row\n got %q\nwant %q", got, want)
	}
	if got := join("eth2"); !strings.Contains(got, "detached (looped)") {
		t.Errorf("a member hearing only itself: %q", got)
	}
	if got := join("eth3"); !strings.Contains(got, "detached (other partner)") {
		t.Errorf("a member on another system: %q", got)
	}
	if got := join("eth4"); !strings.Contains(got, "attached (link down)") {
		t.Errorf("a member whose link is down: %q", got)
	}
	if strings.Contains(out, "bond1") {
		t.Errorf("the static bond is in the LACP part:\n%s", out)
	}
	// Scripts read the first table's third column as the member name.
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 2 && strings.HasPrefix(f[2], "eth") {
			t.Errorf("a member name in the third column: %q", line)
		}
	}
}
