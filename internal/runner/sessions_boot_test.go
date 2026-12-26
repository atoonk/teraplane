package runner

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestBootGivesTheDNATVIPTheLimitedSharedStore goes through program(), the
// function a starting daemon programs every worker's dataplane with, for a
// configuration with a DNAT VIP and session limits. The VIP's program must
// use the runner's one store, the store must have the configured limit from
// its first session on, and the expiry timer must reach it: a connection
// through the VIP is counted in the runner's table, a second one is refused
// by the limit of one, the session is gone when the timer's clock has passed
// its idle limit, and the log says that the table refused a connection.
func TestBootGivesTheDNATVIPTheLimitedSharedStore(t *testing.T) {
	logged := sessLogSafe(t)
	cfg, err := config.Parse("t", `system { session-limits { lb-dnat 1; endpoint-policy 7; } }
interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
loadbalancer { vip api { address 10.43.0.1; protocol udp; port 443; mode dnat; backend 10.0.0.11; } }`)
	if err != nil {
		t.Fatal(err)
	}
	c := dataplane.Config{Routes: -1, Outputs: 2, PoolSize: 256}
	forwarderFeatures(&c, cfg)
	dp := dataplane.NewForwarder(c)
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{{Device: "lan"}: 0}, FibIDs: map[string]dataplane.FibID{"main": 0}}
	if err := r.program(dp, cfg); err != nil {
		t.Fatal(err)
	}
	defer r.stopFlowSweep()
	table := func() SessionTable {
		for _, st := range r.SessionTables() {
			if st.Name == SessionTableLBDNAT {
				return st
			}
		}
		t.Fatal("the runner has no lb-dnat table after boot with a DNAT VIP")
		return SessionTable{}
	}
	if st := table(); !st.Present || st.Limit != 1 || st.Active != 0 {
		t.Fatalf("after boot: %+v, want the table present with the configured limit of 1", st)
	}
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	for _, h := range []string{svcBackend, svcClient} {
		a := be32(netip.MustParseAddr(h))
		dp.AddNeighborStatic(0, a, [6]byte{2, 2, 2, 2, 0, byte(a)})
	}
	sent := 0
	dp.TxHook = func(dataplane.BufferID, *dataplane.PacketBuffer, []byte) { sent++ }
	send := func(sport uint16) int {
		sent = 0
		pkt := svcUDP(svcClient, svcVIP, sport, svcPort)
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool exhausted")
		}
		copy(dp.Pool.Data(id)[dataplane.Headroom:], pkt)
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pkt)), 0)
		f := dp.GetFrame()
		f.Buffers[0] = id
		f.N = 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
		return sent
	}
	if n := send(40000); n != 1 {
		t.Fatalf("the first connection through the VIP: %d packets forwarded, want 1", n)
	}
	if st := table(); st.Active != 1 || st.Created != 1 {
		t.Fatalf("after one connection through the VIP: %+v: the program does not use the runner's store", st)
	}
	if n := send(40001); n != 0 {
		t.Fatalf("a second connection in a table of one was forwarded")
	}
	if st := table(); st.Active != 1 || st.Refused != 1 {
		t.Fatalf("after a second connection: %+v, want it refused by the limit", st)
	}
	// The timer, with a clock an hour ahead of the session's last packet.
	r.sessNow = func() int64 { return dataplane.SessionNowNS() + int64(time.Hour) }
	r.startSessionExpiry()
	defer r.stopSessionExpiry()
	for end := time.Now().Add(5 * time.Second); table().Active != 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the session is still there after 5 s of the expiry timer: %+v", table())
		}
	}
	if st := table(); st.Expired != 1 {
		t.Fatalf("after expiry: %+v", st)
	}
	// The same timer looks at the counters once a second and says that the
	// table refused a connection.
	const line = "lb-dnat session table full, refusing new connections"
	for end := time.Now().Add(5 * time.Second); !strings.Contains(logged.String(), line); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no warning of the refusal in the log after 5 s:\n%s", logged.String())
		}
	}
}
