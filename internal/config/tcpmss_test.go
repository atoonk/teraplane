package config

import (
	"reflect"
	"strings"
	"testing"
)

const tcpMSSSample = `interfaces {
    wan0 {
        driver afpacket;
        mtu 1492;
        tcp-mss mtu;
        address 203.0.113.1/30;
        vlan 100 {
            address 10.0.0.1/24;
            tcp-mss 1400;
        }
    }
}
routing {
    table main { }
}
`

func TestTCPMSSParsePrintRoundTrip(t *testing.T) {
	cfg, err := Parse("t", tcpMSSSample)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if got := cfg.Interfaces["wan0"].TCPMSS; got != TCPMSSFromMTU {
		t.Fatalf("wan0 tcp-mss = %d, want TCPMSSFromMTU", got)
	}
	if got := cfg.Interfaces["wan0"].VLANs[100].TCPMSS; got != 1400 {
		t.Fatalf("wan0.100 tcp-mss = %d, want 1400", got)
	}
	text := Print(cfg)
	if !strings.Contains(text, "tcp-mss mtu;") || !strings.Contains(text, "tcp-mss 1400;") {
		t.Fatalf("tcp-mss not printed:\n%s", text)
	}
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if !reflect.DeepEqual(cfg.Interfaces["wan0"].TCPMSS, cfg2.Interfaces["wan0"].TCPMSS) || Print(cfg2) != text {
		t.Fatalf("round-trip not stable:\n%s\n---\n%s", text, Print(cfg2))
	}
}

func TestTCPMSSParseRejects(t *testing.T) {
	for _, v := range []string{"535", "9177", "abc", "-1", "0"} {
		src := "interfaces { a { driver afpacket; tcp-mss " + v + "; address 10.0.0.1/24; } }\nrouting { table main { } }\n"
		if _, err := Parse("t", src); err == nil || !strings.Contains(err.Error(), "tcp-mss") {
			t.Errorf("tcp-mss %s: want a tcp-mss parse error, got %v", v, err)
		}
	}
}

func TestTCPMSSSetDelete(t *testing.T) {
	cfg, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	for _, line := range []string{"set interfaces a tcp-mss 1452", "set interfaces a vlan 7 tcp-mss mtu"} {
		if err := ApplySet(cfg, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	if a := cfg.Interfaces["a"]; a.TCPMSS != 1452 || a.VLANs[7].TCPMSS != TCPMSSFromMTU {
		t.Fatalf("after set: %d / %d", a.TCPMSS, a.VLANs[7].TCPMSS)
	}
	if err := ApplySet(cfg, "delete interfaces a tcp-mss"); err != nil || cfg.Interfaces["a"].TCPMSS != 0 {
		t.Fatalf("delete: %v, value %d", err, cfg.Interfaces["a"].TCPMSS)
	}
	if err := ApplySet(cfg, "set interfaces a tcp-mss 10"); err == nil {
		t.Fatal("tcp-mss 10 accepted")
	}
}

func TestTCPMSSValidateRefusals(t *testing.T) {
	cases := map[string]string{
		`interfaces { a { driver afpacket; bridge-domain lan; tcp-mss 1452; } }
		 bridge-domains { lan { } }
		 routing { table main { } }`: "tcp-mss",
		`interfaces { a { driver afpacket; vlan 5 { bridge-domain lan; tcp-mss 1452; } } }
		 bridge-domains { lan { } }
		 routing { table main { } }`: "tcp-mss",
		`interfaces {
		    eth0 { driver afpacket; tcp-mss 1452; }
		    eth1 { driver afpacket; }
		    bond0 { bond { member eth0; member eth1; } address 10.0.9.1/24; }
		 }
		 routing { table main { } }`: "tcp-mss",
	}
	for src, want := range cases {
		cfg, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if err := Validate(cfg.Effective()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got: %v\n%s", want, err, src)
		}
	}
}

func TestTCPMSSDiffIsLive(t *testing.T) {
	base, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; vlan 100 { address 10.1.0.1/24; } } }\nrouting { table main { } }\n")
	edited := base.Clone()
	edited.Interfaces["a"].TCPMSS = 1452
	edited.Interfaces["a"].VLANs[100].TCPMSS = TCPMSSFromMTU
	var got []Change
	for _, c := range Diff(base.Effective(), edited.Effective()) {
		if c.Kind == KindTCPMSS {
			got = append(got, c)
		}
	}
	if len(got) != 2 {
		t.Fatalf("want 2 KindTCPMSS changes, got %+v", got)
	}
	for _, c := range got {
		if c.PortRestart || c.If == nil {
			t.Fatalf("must be a live change with a payload: %+v", c)
		}
	}
	if got[0].Path != "tcp-mss a" && got[1].Path != "tcp-mss a" {
		t.Fatalf("paths: %q %q", got[0].Path, got[1].Path)
	}
	for _, c := range got {
		switch c.Path {
		case "tcp-mss a":
			if c.If.TCPMSS != 1452 || c.New != "1452" {
				t.Fatalf("a: %+v", c)
			}
		case "tcp-mss a vlan 100":
			if c.If.TCPMSS != TCPMSSFromMTU || c.If.VID != 100 || c.New != "mtu" {
				t.Fatalf("a.100: %+v", c)
			}
		default:
			t.Fatalf("unexpected path %q", c.Path)
		}
	}
	// and back: clearing it is a change to 0
	for _, c := range Diff(edited.Effective(), base.Effective()) {
		if c.Kind == KindTCPMSS && c.If.TCPMSS != 0 {
			t.Fatalf("clearing carries %d", c.If.TCPMSS)
		}
	}
}

func TestTCPMSSDiffNoChangeOnMTUOnly(t *testing.T) {
	base, _ := Parse("t", "interfaces { a { driver afpacket; mtu 1500; tcp-mss mtu; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	edited := base.Clone()
	edited.Interfaces["a"].MTU = 1492
	cs := Diff(base.Effective(), edited.Effective())
	if findKind(cs, KindTCPMSS) != nil || findKind(cs, KindMTU) == nil {
		t.Fatalf("an mtu-only edit: %+v", cs)
	}
}
