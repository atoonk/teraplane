package server

import (
	"testing"

	"github.com/atoonk/teraplane/internal/lacp"
	"github.com/atoonk/teraplane/internal/runner"
)

// bondLACPInfo shows a partner only where one has been heard: while a member
// is defaulted the protocol's partner fields are placeholders, and printing
// "0 00:00:00:00:00:00" as a partner sends an operator looking for it.
func TestBondLACPInfo(t *testing.T) {
	up := lacp.Activity | lacp.Timeout | lacp.Aggregation | lacp.Synchronization | lacp.Collecting | lacp.Distributing
	st := runner.BondLACP{
		Config:  lacp.Config{System: [6]byte{2, 0xbd, 1, 2, 3, 4}, SystemPriority: 100, Key: 5, Passive: true},
		Dropped: 7,
		Members: []runner.BondLACPMember{
			{Name: "eth0", PortStatus: lacp.PortStatus{
				Actor:   lacp.Info{Port: 1, State: up},
				Partner: lacp.Info{SystemPriority: 65535, System: [6]byte{0xc2, 0x6a, 0x36, 0x42, 0x2c, 0x6f}, Key: 15, PortPriority: 255, Port: 2, State: up &^ lacp.Activity},
				Rx:      lacp.RxCurrent, Mux: lacp.MuxDistributing, Selected: lacp.IsSelected,
				RxPDUs: 10, TxPDUs: 11, RxBad: 1, RxLoop: 2, Expiries: 3,
			}},
			{Name: "eth1", PortStatus: lacp.PortStatus{
				Actor: lacp.Info{Port: 2, State: lacp.Aggregation | lacp.Defaulted},
				Rx:    lacp.RxDefaulted, Mux: lacp.MuxDetached,
			}},
		},
	}
	bi, ms := bondLACPInfo(st, false)
	if bi.Mode != "passive" || bi.Rate != "slow" || bi.SystemPriority != 100 || bi.System != "02:bd:01:02:03:04" || bi.Key != 5 || bi.RxDropped != 7 {
		t.Errorf("bond: %+v", bi)
	}
	a := ms["eth0"]
	if a == nil || a.State != "distributing" || a.Selected != "selected" || a.Receive != "current" || a.Port != 1 || a.Flags != "AFGSCD--" ||
		a.RxPDUs != 10 || a.TxPDUs != 11 || a.RxBad != 1 || a.RxLoop != 2 || a.Expiries != 3 {
		t.Fatalf("eth0: %+v", a)
	}
	if p := a.Partner; p == nil || p.SystemPriority != 65535 || p.System != "c2:6a:36:42:2c:6f" || p.Key != 15 || p.PortPriority != 255 || p.Port != 2 || p.Flags != "-FGSCD--" {
		t.Errorf("eth0 partner: %+v", a.Partner)
	}
	b := ms["eth1"]
	if b == nil || b.State != "detached" || b.Receive != "defaulted" || b.Flags != "--G---d-" {
		t.Fatalf("eth1: %+v", b)
	}
	if b.Partner != nil {
		t.Errorf("eth1 has heard nothing and shows a partner: %+v", b.Partner)
	}

	// An active, fast bond.
	st.Config.Passive, st.Config.Fast = false, true
	if bi, _ := bondLACPInfo(st, false); bi.Mode != "active" || bi.Rate != "fast" {
		t.Errorf("active fast bond shown as %s %s", bi.Mode, bi.Rate)
	}
}
