package memif

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// BenchmarkMemifVXLANEncap measures single-core VXLAN encapsulation throughput
// through REAL memif rings: a generator injects tenant frames on the access
// memif (a bridge-domain member), the forwarder encapsulates each to a VXLAN
// tunnel and the outer packet egresses on the underlay memif to a sink. This is
// the teraplane side of the teraplane-vs-VPP VXLAN comparison (software, no NIC).
func BenchmarkMemifVXLANEncap(b *testing.B) {
	dir := b.TempDir()
	s0, s1 := filepath.Join(dir, "0.sock"), filepath.Join(dir, "1.sock")
	p0, _ := Open(Config{Name: "memif0", Socket: s0, ID: 0, Mode: ModeEthernet}) // access
	p1, _ := Open(Config{Name: "memif1", Socket: s1, ID: 0, Mode: ModeEthernet}) // underlay
	defer p0.Close()
	defer p1.Close()
	mp := NewMultiPort(p0, p1)
	pr0, err := Connect(PeerConfig{Socket: s0, ID: 0, Mode: ModeEthernet, Log2RingSize: 10})
	if err != nil {
		b.Fatal(err)
	}
	defer pr0.Close()
	pr1, err := Connect(PeerConfig{Socket: s1, ID: 0, Mode: ModeEthernet, Log2RingSize: 10})
	if err != nil {
		b.Fatal(err)
	}
	defer pr1.Close()
	for i := 0; i < 200 && !(p0.Connected() && p1.Connected()); i++ {
		time.Sleep(time.Millisecond)
	}

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.Sink = mp
	const (
		localVTEP  = uint32(0x0a000001) // 10.0.0.1
		remoteVTEP = uint32(0x0a000009) // 10.0.0.9
		vni        = uint32(100)
	)
	underlayNbr := [6]byte{2, 0, 0, 0, 0, 0x22}
	tenantDst := [6]byte{2, 0xbb, 0, 0, 0, 0x02} // a MAC learned behind the tunnel
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 0x10})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 0x11})
	// underlay (port 1): local VTEP + resolved route to the remote VTEP.
	dp.SetInterfaceAddr(1, localVTEP)
	dp.AddNeighborStatic(1, remoteVTEP, underlayNbr)
	dp.AddRouteV4(remoteVTEP, 32, remoteVTEP, 1)
	// access (port 0) is a bridge member; add a VXLAN tunnel to the same BD and
	// pin the tenant dst MAC behind it (known-unicast -> encapsulate, no flood).
	dp.SetInterfaceL2Bridge(0, 1)
	tunIf := dp.AddVXLANTunnel(1, localVTEP, remoteVTEP, vni)
	dp.AddL2FibStatic(1, tenantDst, tunIf)

	// tenant frames: 256 flows (varied 5-tuple for entropy), dst = the pinned MAC.
	frames := make([][]byte, 256)
	for i := range frames {
		frames[i] = memifFrameUDP(tenantDst, [6]byte{2, 0xaa, 0, 0, 0, byte(i)},
			0x0a000100|uint32(i&0xff), 0x14000000|uint32(i&0xffff)<<4|0x05,
			uint16(1000+i%64), uint16(2000+i%64))
	}
	const batch = 32
	drive := func(count int) {
		for i := 0; i < count; {
			k := batch
			if i+k > count {
				k = count - i
			}
			for j := 0; j < k; j++ {
				_ = pr0.Inject(frames[(i+j)%len(frames)])
			}
			dp.RunVector(mp, 64, 4096)
			pr1.DrainCount()
			i += k
		}
	}
	drive(20000) // warm up
	if dp.TxPackets == 0 {
		b.Fatal("no packets encapsulated — check the tunnel/route")
	}
	b.ResetTimer()
	drive(b.N)
	b.StopTimer()
	reportRates(b, b.N, len(frames[0]))
}
