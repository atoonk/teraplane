package runner

// Regression (two-node k3s in VMs): CoreDNS answered NXDOMAIN for a Service
// many seconds after it was created. Its watch on the apiserver runs through
// the `kubernetes` ClusterIP, and every Service or EndpointSlice change threw
// away the reverse sessions of every ClusterIP connection on the node: the
// shared session store was created only for a config VIP in dnat mode, so a
// node whose DNAT VIPs all come from Kubernetes got a fresh, empty, per-worker
// store on each push. The apiserver's next watch event then reached the pod
// with the backend's address as its source, and the pod reset the connection.
//
// These drive the real path: SetLBServices -> pushLB -> dp.SetLB, with a
// connection open across the push.

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

const (
	svcVIP     = "10.43.0.1"
	svcBackend = "10.0.0.11"
	svcClient  = "10.0.0.20"
	svcPort    = 443
	svcTarget  = 6443
	svcCliPort = 40000
)

type svcSeen struct {
	src, dst     netip.Addr
	sport, dport uint16
}

// svcRunner builds an n-worker runner with no config VIP at all: every DNAT
// VIP comes from SetLBServices, as on a Kubernetes node. Each worker records
// what it transmits.
func svcRunner(t *testing.T, n int) (*Runner, []*[]svcSeen, func()) {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{{Device: "lan"}: 0}}
	r.lbCfg = cfg
	var seen []*[]svcSeen
	var stops []func()
	for i := 0; i < n; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2,
			IPv4Features: []dataplane.Feature{dataplane.LBFeature(), dataplane.LBRevFeature()}})
		dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
		for _, h := range []string{svcBackend, svcClient} {
			a := be32(netip.MustParseAddr(h))
			dp.AddNeighborStatic(0, a, [6]byte{2, 2, 2, 2, 0, byte(a)})
			dp.AddRouteV4(a, 32, a, 0)
		}
		got := &[]svcSeen{}
		dp.TxHook = func(_ dataplane.BufferID, _ *dataplane.PacketBuffer, b []byte) {
			h := b[dataplane.EthHeaderLen:]
			*got = append(*got, svcSeen{
				src:   netip.AddrFrom4([4]byte(h[12:16])),
				dst:   netip.AddrFrom4([4]byte(h[16:20])),
				sport: binary.BigEndian.Uint16(h[20:22]),
				dport: binary.BigEndian.Uint16(h[22:24]),
			})
		}
		w, stop := runWorker(dp, &spinIO{})
		r.Workers = append(r.Workers, w)
		seen = append(seen, got)
		stops = append(stops, stop)
	}
	return r, seen, func() {
		for _, s := range stops {
			s()
		}
	}
}

func svcUDP(src, dst string, sport, dport uint16) []byte {
	p := make([]byte, dataplane.EthHeaderLen+dataplane.IPv4HeaderLen+8+10)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1}) // the port's MAC
	binary.BigEndian.PutUint16(p[12:14], dataplane.EtherTypeIPv4)
	h := p[dataplane.EthHeaderLen:]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(len(p)-dataplane.EthHeaderLen))
	h[8] = 64
	h[9] = 17
	binary.BigEndian.PutUint32(h[12:16], be32(netip.MustParseAddr(src)))
	binary.BigEndian.PutUint32(h[16:20], be32(netip.MustParseAddr(dst)))
	binary.BigEndian.PutUint16(h[10:12], dataplane.ChecksumIPv4(h[:dataplane.IPv4HeaderLen]))
	l4 := h[dataplane.IPv4HeaderLen:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	binary.BigEndian.PutUint16(l4[4:6], uint16(len(l4)))
	return p
}

// svcSend runs one packet through a worker and returns what it transmitted.
func svcSend(t *testing.T, w *Worker, seen *[]svcSeen, pkt []byte) svcSeen {
	t.Helper()
	var out []svcSeen
	ask(w, func(dp *dataplane.Dataplane) {
		*seen = (*seen)[:0]
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Error("pool exhausted")
			return
		}
		copy(dp.Pool.Data(id)[dataplane.Headroom:], pkt)
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pkt)), 0)
		f := dp.GetFrame()
		f.Buffers[0] = id
		f.N = 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
		out = append(out, *seen...)
	})
	if len(out) != 1 {
		t.Fatalf("worker transmitted %d packets, want 1: %+v", len(out), out)
	}
	return out[0]
}

func apiserverSvc() ServiceVIP {
	return ServiceVIP{Addr: netip.MustParseAddr(svcVIP), Port: svcPort, Proto: 17,
		Backends: []ServiceBackend{{Addr: netip.MustParseAddr(svcBackend), TargetPort: svcTarget}}}
}

// wantForward checks a client packet left for the backend's own address and port.
func wantForward(t *testing.T, got svcSeen) {
	t.Helper()
	if got.dst != netip.MustParseAddr(svcBackend) || got.dport != svcTarget {
		t.Fatalf("forward packet left for %v:%d, want the backend %s:%d", got.dst, got.dport, svcBackend, svcTarget)
	}
}

// wantReply checks a backend packet reached the client from the VIP.
func wantReply(t *testing.T, got svcSeen, when string) {
	t.Helper()
	if got.src != netip.MustParseAddr(svcVIP) || got.sport != svcPort {
		t.Fatalf("%s: the backend's packet reached the client from %v:%d, want the VIP %s:%d "+
			"(the client has no connection to that address and resets it)",
			when, got.src, got.sport, svcVIP, svcPort)
	}
}

// TestServiceSessionSurvivesAnotherServiceChange: a connection through a
// ClusterIP keeps its return translation when an unrelated Service appears.
// The backend speaks first after the change, as an apiserver pushing a watch
// event does, so nothing on the forward path can re-create the session.
func TestServiceSessionSurvivesAnotherServiceChange(t *testing.T) {
	r, seen, stop := svcRunner(t, 1)
	defer stop()
	w := r.Workers[0]

	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	wantForward(t, svcSend(t, w, seen[0], svcUDP(svcClient, svcVIP, svcCliPort, svcPort)))
	reply := svcUDP(svcBackend, svcClient, svcTarget, svcCliPort)
	wantReply(t, svcSend(t, w, seen[0], reply), "before any change")

	other := ServiceVIP{Addr: netip.MustParseAddr("10.43.7.7"), Port: 80, Proto: 6,
		Backends: []ServiceBackend{{Addr: netip.MustParseAddr(svcBackend), TargetPort: 8080}}}
	r.SetLBServices([]ServiceVIP{apiserverSvc(), other})
	wantReply(t, svcSend(t, w, seen[0], reply), "after another Service was created")

	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	wantReply(t, svcSend(t, w, seen[0], reply), "after that Service was deleted")
}

// TestServiceSessionIsSharedAcrossWorkers: the forward packet and the reply
// of one connection may arrive on different workers (a pod's port and the
// node uplink are separate ports); the reply must still find the session.
func TestServiceSessionIsSharedAcrossWorkers(t *testing.T) {
	r, seen, stop := svcRunner(t, 2)
	defer stop()

	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	wantForward(t, svcSend(t, r.Workers[0], seen[0], svcUDP(svcClient, svcVIP, svcCliPort, svcPort)))
	wantReply(t, svcSend(t, r.Workers[1], seen[1], svcUDP(svcBackend, svcClient, svcTarget, svcCliPort)),
		"reply on the other worker")
}

// TestServiceSessionStoreGoesWithTheLastDNATVIP: the store is dropped when no
// DNAT VIP is left, from config or from Kubernetes, and is not kept alive by
// a DSR VIP.
func TestServiceSessionStoreGoesWithTheLastDNATVIP(t *testing.T) {
	r, _, stop := svcRunner(t, 1)
	defer stop()

	r.SetLBServices([]ServiceVIP{apiserverSvc()})
	if dnat, _ := r.sessionTables(); dnat == nil {
		t.Fatal("no shared session store while a Kubernetes Service is programmed")
	}
	r.SetLBServices(nil)
	if dnat, _ := r.sessionTables(); dnat != nil {
		t.Fatal("the session store outlived the last DNAT VIP")
	}
}
