package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/client"
)

func TestIfaceState(t *testing.T) {
	for _, c := range []struct {
		i    api.Interface
		want string
	}{
		{api.Interface{Driver: "afpacket"}, "up"},
		{api.Interface{Driver: "afpacket", Link: "up"}, "up"},
		{api.Interface{Driver: "afxdp", Link: "down"}, "down"},
		{api.Interface{Driver: "afpacket", Parent: "eth0", Link: "down"}, "down"},
		{api.Interface{Driver: "afpacket", Link: "down", Inactive: true}, "inactive"},
		{api.Interface{Driver: "afxdp", Link: "unknown"}, "unknown"},
		{api.Interface{Driver: "memif"}, "down(no-peer)"},
		{api.Interface{Driver: "vhostuser"}, "down(no-guest)"},
		// A dpdk port's link is live: the monitor's (Link) where it follows
		// the port, the PMD's now where it does not.
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_ixgbe", Link: "down"}, "down"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_ixgbe", Link: "up", DpdkLinkUp: true}, "up"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_ixgbe", Link: "unknown", DpdkLinkUnknown: true}, "unknown"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_null"}, "down"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_null", DpdkLinkUnknown: true}, "unknown"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_null", DpdkLinkUp: true}, "up"},
	} {
		if got := ifaceState(c.i); got != c.want {
			t.Errorf("%+v: %q, want %q", c.i, got, c.want)
		}
	}
}

// The live link and its eligibility win over the words for a daemon that
// gives no link: a dpdk port whose link was up at open and is down now, or
// read unknown; a memif or vhost-user VLAN unit, whose row has the parent's
// driver and link but not its connection booleans; and a memif or vhost-user
// port connected, read down since.
func TestIfaceStateLiveLinkWins(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		i    api.Interface
		want string
	}{
		{api.Interface{Driver: "dpdk", Name: "d0", DpdkDriver: "net_ixgbe", Link: api.LinkDown, Eligible: &no, OperReason: "carrier"}, "down(carrier)"},
		{api.Interface{Driver: "dpdk", Name: "d0", DpdkDriver: "net_ixgbe", Link: api.LinkUnknown, Eligible: &no, OperReason: "stale"}, "unknown(stale)"},
		{api.Interface{Driver: "dpdk", Name: "d0", DpdkDriver: "net_ixgbe", Link: api.LinkUp, Eligible: &yes}, "up"},
		{api.Interface{Driver: "memif", Name: "m0.5", Parent: "m0", Link: api.LinkUp, Eligible: &yes}, "up"},
		{api.Interface{Driver: "vhostuser", Name: "v0.5", Parent: "v0", Link: api.LinkUp, Eligible: &yes}, "up"},
		{api.Interface{Driver: "memif", Name: "m0", MemifConnected: true, Link: api.LinkDown, Eligible: &no, OperReason: "disconnected"}, "down(disconnected)"},
		{api.Interface{Driver: "vhostuser", Name: "v0", Link: api.LinkUp, Eligible: &no, OperReason: "hold-up", HoldRemainingMs: 400}, "up(hold-up:0.4s)"},
	} {
		if got := ifaceState(c.i); got != c.want {
			t.Errorf("%+v: %q, want %q", c.i, got, c.want)
		}
	}
}

func TestLinkLine(t *testing.T) {
	for _, c := range []struct {
		i    api.Interface
		want string
	}{
		{api.Interface{Name: "eth0", Link: api.LinkDown, LinkSince: "2026-12-20T03:24:50Z"}, "eth0 link down since 2026-12-20T03:24:50Z"},
		{api.Interface{Name: "eth0", Link: api.LinkDown, LinkSince: "2026-12-20T03:24:50Z", LinkReason: api.LinkReasonNetdevGone},
			"eth0 link down since 2026-12-20T03:24:50Z: the netdev this port opened was deleted; a commit that restarts the ports opens it again"},
		{api.Interface{Name: "eth0", Link: api.LinkUnknown, LinkReason: api.LinkReasonPortsNotOpen},
			"eth0 link unknown: the ports are not open (a port restart in progress, or one whose restore failed: then the dataplane is down)"},
	} {
		if got := linkLine(c.i); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}

// TestQueuesFailed: only interfaces with failed queues are listed, under a
// heading that says what is lost and what brings it back, and `show interfaces`
// prints it.
func TestQueuesFailed(t *testing.T) {
	if s := queuesFailed([]api.Interface{{Name: "eth0"}}); s != "" {
		t.Errorf("no queue has failed: %q", s)
	}
	ifs := []api.Interface{{Name: "eth0"}, {Name: "eth1", FailedQueues: 2, QueueError: "receive queue 3: packetio: queue failed: x"}}
	got := queuesFailed(ifs)
	want := "Failed queues, receive and transmit counted separately. " + api.FailedQueueAdvice + "\n" +
		"  eth1       2 failed; receive queue 3: packetio: queue failed: x\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if out := showInterfacesText(t, ifs); !strings.Contains(out, "\n\n"+want) {
		t.Errorf("`show interfaces` does not have it:\n%s", out)
	}
	// With a reason that no restart removes, the two do not contradict each other.
	ifs[1].FailedQueues, ifs[1].QueueError = 1, "receive queue 0: packetio: queue failed: receive queue 0 of DPDK port 0 (mlx5_pci): "+
		"the driver delivered a packet in other memory than the buffer it was given (for example an external or indirect mbuf), "+
		"which is not supported. A restart does not help: the driver would do the same again. Look at the devargs of the interface"
	want = "\n\nFailed queues, receive and transmit counted separately. Restart Teraplane to use a failed queue again, unless its reason " +
		"says that this does not help. A commit that restarts the ports does the same, but is refused while a net_ena port is open. " +
		"Until then the queue's traffic is lost; other queues and ports go on.\n" +
		"  eth1       1 failed; " + ifs[1].QueueError + "\n"
	if out := showInterfacesText(t, ifs); !strings.HasSuffix(out, want) {
		t.Errorf("`show interfaces` with a driver that uses other memory:\n%s", out)
	}
	if out := showInterfacesText(t, ifs[:1]); strings.Contains(out, "Failed queues") {
		t.Errorf("`show interfaces` with no failed queue:\n%s", out)
	}
}

// showInterfacesText is what `show interfaces` prints when the daemon has ifs.
func showInterfacesText(t *testing.T, ifs []api.Interface) string {
	t.Helper()
	return showText(t, "interfaces", ifs)
}

// showText is what `show <what>` prints when the daemon answers with res.
func showText(t *testing.T, what string, answer any) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		res, _ := json.Marshal(answer)
		json.NewEncoder(w).Encode(map[string]json.RawMessage{"result": res})
	})}
	go srv.Serve(ln)
	defer srv.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	err = show(context.Background(), client.New(sock), what, nil, false)
	os.Stdout = stdout
	w.Close()
	out, _ := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestShowNATSessionCounts(t *testing.T) {
	const line = "PAT: 1 active sessions, 9 created, 3 expired, 5 cleared, 7 out-of-ports\n"
	if got := showText(t, "nat", api.NATState{Enabled: true, SessActive: 1, SessCreated: 9, SessExpired: 3,
		SessCleared: 5, OutOfPorts: 7}); !strings.Contains(got, line) {
		t.Errorf("got %q, want the line %q", got, line)
	}
}

// With no rule left the counts are shown, if there are any.
func TestShowNATCountsWithoutARule(t *testing.T) {
	if got, want := showText(t, "nat", api.NATState{}), "NAT not configured\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	got := showText(t, "nat", api.NATState{SNAT: 4, SessCreated: 9})
	if !strings.HasPrefix(got, "NAT not configured\n") || !strings.Contains(got, " 9 created,") {
		t.Errorf("got %q", got)
	}
}

// Counts of session stores that are gone are shown too, each for itself.
func TestShowNATCountsOfTheStoreBefore(t *testing.T) {
	const line = "0 mappings, 0 hairpinned, 7 inbound accepted"
	if got := showText(t, "nat", api.NATState{Enabled: true, EIFAccepted: 7}); !strings.Contains(got, line) {
		t.Errorf("not shown: %q", got)
	}
	if got := showText(t, "nat", api.NATState{Enabled: true}); strings.Contains(got, "mappings") {
		t.Errorf("shown with nothing to count: %q", got)
	}
}

// TestPeerMemoryLost: only interfaces that gave up a connection are listed,
// under a heading of their own, and one connection is not "connections".
func TestPeerMemoryLost(t *testing.T) {
	if s := peerMemoryLost([]api.Interface{{Name: "eth0"}, {Name: "m0"}}); s != "" {
		t.Errorf("nothing was lost: %q", s)
	}
	got := peerMemoryLost([]api.Interface{{Name: "eth0"}, {Name: "m0", PeerMemoryFaults: 1}, {Name: "vm0", PeerMemoryFaults: 12}})
	const why = " the shared memory became inaccessible.\n" +
		"             The cause is not known here; look at the peer and at the\n" +
		"             host's memory.\n"
	want := "Peer connections given up:\n" +
		"  m0         peer-memory 1 connection:" + why +
		"  vm0        peer-memory 12 connections:" + why
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}
