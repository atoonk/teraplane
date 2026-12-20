package runner

import (
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
)

func TestLinkWatchOf(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    p0 { driver afpacket; address 192.0.2.1/24; }
    x0 { driver afxdp; address 198.51.100.1/24; }
    m0 { driver memif; memif { socket /run/m0.sock; id 0; } mac 02:00:00:00:00:01; address 203.0.113.1/26; }
    d0 { driver dpdk; address 203.0.113.65/26; }
    closed0 { driver afpacket; address 203.0.113.129/26; }
}
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	ports := map[string]uint16{"p0": 0, "x0": 1, "m0": 2, "d0": 3}
	pif := []int{11, 12, 0, 14}
	got := linkWatchOf(cfg, ports, pif)
	want := map[string]linkWatch{"p0": {"p0", "afpacket", 11}, "x0": {"x0", "afxdp", 12}}
	if !maps.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestOperUp(t *testing.T) {
	for s, want := range map[netlink.LinkOperState]bool{netlink.OperUp: true, netlink.OperUnknown: true,
		netlink.OperDown: false, netlink.OperLowerLayerDown: false, netlink.OperNotPresent: false, netlink.OperDormant: false} {
		if operUp(s) != want {
			t.Errorf("%v: %v", s, !want)
		}
	}
}

func TestLinkSeen(t *testing.T) {
	r := &Runner{linkWatches: map[string]linkWatch{"eth0": {"eth0", "afpacket", 7}}}
	t0 := time.Unix(1_700_000_000, 0)
	r.linkSeen("eth0", 7, true, t0) // first reading: state, no event
	if up, since, ok := r.LinkState("eth0"); !ok || !up || !since.Equal(t0) {
		t.Fatalf("first: %v %v %v", up, since, ok)
	}
	if n := r.DrainNotices(); len(n) != 0 {
		t.Fatalf("first reading noted: %+v", n)
	}
	r.linkSeen("eth0", 7, true, t0.Add(time.Second)) // a re-read with nothing new (resync)
	if _, since, _ := r.LinkState("eth0"); !since.Equal(t0) {
		t.Fatalf("since moved without a change: %v", since)
	}
	r.linkSeen("eth0", 7, false, t0.Add(2*time.Second)) // carrier lost
	if up, since, _ := r.LinkState("eth0"); up || !since.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("down: %v %v", up, since)
	}
	if n := r.DrainNotices(); len(n) != 1 || n[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("notes: %+v", n)
	}
	r.linkSeen("eth0", 7, true, t0.Add(3*time.Second))
	r.linkSeen("eth0", 0, false, t0.Add(4*time.Second)) // deleted
	r.linkSeen("eth0", 9, true, t0.Add(5*time.Second))  // same name, another device: the port is not bound to it
	if up, since, _ := r.LinkState("eth0"); up || !since.Equal(t0.Add(4*time.Second)) {
		t.Fatalf("re-created: %v %v", up, since)
	}
	r.linkSeen("other0", 3, false, t0) // not a port
	if _, _, ok := r.LinkState("other0"); ok {
		t.Fatal("followed a netdev that is no port")
	}
	if _, _, ok := (&Runner{}).LinkState("eth0"); ok {
		t.Fatal("a runner with no monitor answered")
	}
}

// Readers (HTTP handlers, /metrics, the sampler) and the monitor at once; run under -race.
func TestLinkStateConcurrent(t *testing.T) {
	r := &Runner{linkWatches: map[string]linkWatch{"eth0": {"eth0", "afpacket", 7}}}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 400 {
			r.linkSeen("eth0", 7, i%2 == 0, time.Now())
		}
	}()
	for range 400 {
		r.LinkState("eth0")
	}
	wg.Wait()
	r.DrainNotices()
}
