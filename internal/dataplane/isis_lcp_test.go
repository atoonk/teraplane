package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// llcFrame builds an 802.3 frame: destination, source, an optional 802.1Q tag,
// a LENGTH where an EtherType would be, then the LLC header and a body padded
// to the Ethernet minimum.
func llcFrame(dst [6]byte, vid uint16, dsap, ssap, ctl byte, body []byte) []byte {
	src := [6]byte{0x02, 0xdd, 0, 0, 0, 0x02}
	llc := append([]byte{dsap, ssap, ctl}, body...)
	for len(llc) < 46 {
		llc = append(llc, 0)
	}
	f := append([]byte(nil), dst[:]...)
	f = append(f, src[:]...)
	if vid != 0 {
		f = binary.BigEndian.AppendUint16(f, EtherTypeVlan)
		f = binary.BigEndian.AppendUint16(f, vid)
	}
	f = binary.BigEndian.AppendUint16(f, uint16(len(llc)))
	return append(f, llc...)
}

// isisHello is a level-2 LAN hello as isisd sends it: to AllL2ISs, LLC
// FE FE 03, then the IS-IS discriminator 0x83.
func isisHello(vid uint16) []byte {
	allL2 := [6]byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x15}
	return llcFrame(allL2, vid, 0xfe, 0xfe, 0x03, []byte{0x83, 27, 1, 6, 0x10, 1, 0, 0})
}

// TestISISReachesTheLinuxTwin is the regression test for IS-IS over linux-cp.
// IS-IS is not an IP protocol, and ethernet-input dropped every frame that was
// not IPv4, IPv6, ARP or MPLS, so isisd on the twin sent hellos its neighbour
// heard and never heard one itself: the adjacency sat in Initializing on the
// far side and did not exist on ours. The docs claimed IS-IS worked.
func TestISISReachesTheLinuxTwin(t *testing.T) {
	const vid = 100
	rig := func() (*Dataplane, *punts, uint16) {
		dp := NewForwarder(Config{Routes: -1, Outputs: 2})
		sub := dp.AddInterface(0, vid)
		dp.SetInterfaceAddr(0, 0x0a000001)
		dp.SetInterfaceAddr(sub, 0x0a010001)
		dp.SetInterfaceAddr(1, 0x0a020001)
		sink := &punts{}
		dp.SetPuntSink(sink)
		return dp, sink, sub
	}
	stp := llcFrame([6]byte{0x01, 0x80, 0xc2, 0, 0, 0}, 0, 0x42, 0x42, 0x03, []byte{0, 0, 0, 0})

	t.Run("an untagged hello is handed over whole", func(t *testing.T) {
		dp, sink, _ := rig()
		dp.SetInterfaceLCP(0, true)
		h := isisHello(0)
		if out, _ := inject(t, dp, 0, h); out != nil {
			t.Fatal("an IS-IS hello was forwarded")
		}
		if len(sink.frames) != 1 || !bytes.Equal(sink.frames[0], h) {
			t.Fatalf("%d frames reached the twin, want the hello byte for byte (drops: %v)", len(sink.frames), dropNames(dp))
		}
		if dp.Drops[ErrLocalConsumed] != 1 || dp.Drops[ErrNotIPv4] != 0 {
			t.Errorf("counted as %v, want local-consumed: a delivered hello is not loss", dropNames(dp))
		}
	})
	t.Run("a tagged hello keeps its tag for the trunk's twin", func(t *testing.T) {
		dp, sink, sub := rig()
		dp.SetInterfaceLCP(sub, true)
		h := isisHello(vid)
		inject(t, dp, 0, h)
		if len(sink.frames) != 1 || !bytes.Equal(sink.frames[0], h) {
			t.Fatalf("%d frames reached the twin, want the tagged hello (drops: %v)", len(sink.frames), dropNames(dp))
		}
	})
	t.Run("a VLAN without linux-cp does not borrow its trunk's", func(t *testing.T) {
		dp, sink, _ := rig()
		dp.SetInterfaceLCP(0, true) // the trunk only
		inject(t, dp, 0, isisHello(vid))
		if len(sink.frames) != 0 || dp.Drops[ErrNotIPv4] != 1 {
			t.Fatalf("%d frames punted for a VLAN that never asked (drops: %v)", len(sink.frames), dropNames(dp))
		}
	})
	t.Run("an interface without linux-cp still drops it", func(t *testing.T) {
		dp, sink, _ := rig()
		dp.SetInterfaceLCP(0, true)
		inject(t, dp, 1, isisHello(0)) // port 1 has no twin
		if len(sink.frames) != 0 || dp.Drops[ErrNotIPv4] != 1 {
			t.Fatalf("%d frames punted from an interface with no twin (drops: %v)", len(sink.frames), dropNames(dp))
		}
	})
	t.Run("other LLC traffic stays out of the control-plane queue", func(t *testing.T) {
		dp, sink, _ := rig()
		dp.SetInterfaceLCP(0, true)
		inject(t, dp, 0, stp)
		// An EtherType the router does not speak is not a length at all.
		lldp := isisHello(0)
		binary.BigEndian.PutUint16(lldp[12:14], 0x88cc)
		inject(t, dp, 0, lldp)
		if len(sink.frames) != 0 || dp.Drops[ErrNotIPv4] != 2 {
			t.Fatalf("%d frames punted, want none: only the OSI access point has a consumer (drops: %v)", len(sink.frames), dropNames(dp))
		}
	})
	t.Run("a frame cut off inside the LLC header is dropped, not read", func(t *testing.T) {
		dp, sink, _ := rig()
		dp.SetInterfaceLCP(0, true)
		inject(t, dp, 0, isisHello(0)[:16])
		if len(sink.frames) != 0 || dp.Drops[ErrNotIPv4] != 1 {
			t.Fatalf("%d frames punted from a 16-byte frame (drops: %v)", len(sink.frames), dropNames(dp))
		}
	})
	t.Run("with no sink attached nothing is claimed", func(t *testing.T) {
		dp, _, _ := rig()
		dp.SetInterfaceLCP(0, true)
		dp.SetPuntSink(nil)
		inject(t, dp, 0, isisHello(0))
		if dp.Drops[ErrLocalConsumed] != 0 || dp.Drops[ErrNotIPv4] != 1 {
			t.Fatalf("a hello nobody received was counted as delivered (drops: %v)", dropNames(dp))
		}
	})
	t.Run("the scalar path shares the decision", func(t *testing.T) {
		dp, sink, _ := rig()
		dp.SetInterfaceLCP(0, true)
		h := isisHello(0)
		dp.RunScalar(&rawSource{port: 0, pkts: [][]byte{h, stp}}, 16, 2)
		if len(sink.frames) != 1 || !bytes.Equal(sink.frames[0], h) {
			t.Fatalf("%d frames reached the twin on the scalar path, want the hello only (drops: %v)", len(sink.frames), dropNames(dp))
		}
		if dp.Drops[ErrLocalConsumed] != 1 || dp.Drops[ErrNotIPv4] != 1 {
			t.Errorf("scalar path counted %v, want one local-consumed and one not-ipv4", dropNames(dp))
		}
	})
}
