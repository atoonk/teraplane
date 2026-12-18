package engine

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bfd"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// A BFD peer in the subnet a following virtual router brings resolves when
// the router takes that subnet over, not at the next commit.
func TestBFDFollowsVRRPSubnet(t *testing.T) {
	g := acBoot(t, vfText(vfFollow, "route 203.0.113.0/24 { next-hop 198.51.100.2; bfd; }"))
	vrWait(t, "the followed subnet active", func() bool { return vfRIB(g, "198.51.100.0/24", rib.SourceConnected) })
	vrWait(t, "the session on the interface the subnet is on", func() bool {
		for _, s := range g.r.BFDSessions() {
			if s.Peer == netip.MustParseAddr("198.51.100.2") && s.If == vfIfB {
				return true
			}
		}
		return false
	})
}

// A commit that removes a route with bfd and a DHCP lease, and is then
// rejected (a geoip database that is not there, after the DHCP step), leaves
// the session to the route's next-hop as it was: Up, its route installed,
// and no AdminDown sent for it. The DHCP step works on the candidate, which
// the commit may still throw away.
func TestBFDRejectedCommitKeepsSession(t *testing.T) {
	const a = "address 192.0.2.1/24;"
	g := dhBoot(t, dhText(a, "", ""))
	tx := make(chan bfd.Packet, 256)
	g.r.SetTestBFDTx(func(x []runner.LocalInject) {
		for _, i := range x {
			_, _, _, data, _ := bfd.Unframe(i.IP)
			if p, err := bfd.ParsePacket(data); err == nil {
				select {
				case tx <- p:
				default:
				}
			}
		}
	})
	rt := strings.Replace(bfRoute, "198.51.100", "203.0.113", 1)
	if err := g.commit(dhText(a, "dhcp;", rt)); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the lease", func() bool { return dhMirrored(g, "main", dhIfB, dhLeaseB) })
	var first bfd.Packet
	select {
	case first = <-tx:
	case <-time.After(2 * time.Second):
		t.Fatal("no BFD packet sent")
	}
	reply := bfd.Packet{State: bfd.StateInit, MyDisc: 77, YourDisc: first.MyDisc, DetectMult: 5,
		DesiredMinTx: time.Second, RequiredMinRx: time.Second}
	ip := bfd.Frame(netip.AddrPortFrom(bfPeerA, 49999), netip.AddrPortFrom(bfLocal, bfd.Port), reply.Marshal())
	dhInject(g, 0, append([]byte{2, 13, 87, 0, 0, 1, 2, 0, 0, 0, 0, 254, 8, 0}, ip...))
	vrWait(t, "Up and installed", func() bool { return bfUp(g) && bfInstalled(g, bfDest2) })
	for len(tx) > 0 {
		<-tx
	}
	if err := g.commit(acBadGeo + dhText(a, "", "")); err == nil {
		t.Fatal("the commit with a missing geoip database stood")
	}
	if !bfUp(g) || !bfInstalled(g, bfDest2) {
		t.Fatalf("after the rejected commit: up %v, installed %v", bfUp(g), bfInstalled(g, bfDest2))
	}
	if s, _ := bfSession(g); s.Downs != 0 {
		t.Fatalf("the session went down %d times", s.Downs)
	}
	for len(tx) > 0 {
		if p := <-tx; p.State == bfd.StateAdminDown {
			t.Fatalf("an AdminDown was sent for a commit that did not stand (discriminator %d)", p.MyDisc)
		}
	}
}
