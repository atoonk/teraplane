package main

import (
	"bytes"
	"testing"

	"github.com/atoonk/teraplane/api"
)

func TestShowDHCP(t *testing.T) {
	var buf bytes.Buffer
	printDHCP(&buf, api.DHCPState{})
	if buf.String() != "no dhcp clients configured\n" {
		t.Fatalf("got %q", buf.String())
	}
	buf.Reset()
	printDHCP(&buf, api.DHCPState{Leases: []api.DHCPInfo{
		{Interface: "eth0", State: "bound", Address: "192.0.2.7/24", Router: "192.0.2.1", Server: "192.0.2.254", LeaseSeconds: 3600, ExpiresIn: 3000},
		{Interface: "eth0.100", State: "selecting"},
		{Interface: "eth1", State: "bound", Address: "198.51.100.2/24", Server: "198.51.100.1", LeaseSeconds: 4294967295, ExpiresIn: -1,
			Unused: "198.51.100.0/24 is the network of eth2"},
	}})
	want := "INTERFACE  STATE      ADDRESS          ROUTER     SERVER        EXPIRES\n" +
		"eth0       bound      192.0.2.7/24     192.0.2.1  192.0.2.254   50m0s\n" +
		"eth0.100   selecting  -                -          -             -\n" +
		"eth1       bound      198.51.100.2/24  -          198.51.100.1  never\n" +
		"eth1: the lease is not used: 198.51.100.0/24 is the network of eth2\n"
	if buf.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", buf.String(), want)
	}
}
