package dataplane

import (
	"testing"
	"time"
)

// martianRig6: if0 has lanGw6, default route out if1 through nh6.
func martianRig6(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddRoute6(IP6{}, 0, nh6, 1)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	return dp
}

func TestMartianIPv6NotForwarded(t *testing.T) {
	host := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	far := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}
	loop := IP6{15: 1}
	mapped := IP6{10: 0xff, 11: 0xff, 12: 10, 15: 2}
	compat := IP6{12: 10, 15: 2} // ::10.0.0.2, deprecated but not special
	low64 := IP6{8: 1, 15: 1}    // ::1:0:0:1, first 64 bits zero
	group := IP6{0: 0xff, 1: 0x0e, 15: 1}
	for _, c := range []struct {
		name     string
		src, dst IP6
		want     ErrorCode // ErrNone: forwarded
	}{
		{"ordinary", host, far, ErrNone},
		{"source ::10.0.0.2", compat, far, ErrNone},
		{"source ::1:0:0:1", low64, far, ErrNone},
		{"destination ::10.0.0.2", host, compat, ErrNone},
		{"destination ::1:0:0:1", host, low64, ErrNone},

		{"source ff0e::1", group, far, ErrMartianSrc},
		{"source ::1", loop, far, ErrMartianSrc},
		{"source ::ffff:10.0.0.2", mapped, far, ErrMartianSrc},
		{"source ::", IP6{}, far, ErrMartianSrc},
		{"source :: to the router", IP6{}, lanGw6, ErrMartianSrc},

		{"destination ::", host, IP6{}, ErrMartianDst},
		{"destination ::1", host, loop, ErrMartianDst},
		{"destination ::ffff:10.0.0.2", host, mapped, ErrMartianDst},

		// :: to a group passes input (it is what DAD and MLD send); the
		// lookup still never forwards a group.
		{"source :: to ff0e::1", IP6{}, group, ErrMulticast},
	} {
		dp := martianRig6(t)
		out, _ := inject(t, dp, 0, mkV6UDP(c.src, c.dst, 1234, 9, []byte("martian?")))
		if c.want == ErrNone {
			if out == nil {
				t.Errorf("%s: dropped (%v), want forwarded", c.name, dropNames(dp))
			}
			continue
		}
		if out != nil {
			t.Errorf("%s: forwarded, want dropped as %s", c.name, ErrorNames[c.want])
		}
		if dp.Drops[c.want] != 1 {
			t.Errorf("%s: %s counted %d, want 1 (drops: %v)", c.name, ErrorNames[c.want], dp.Drops[c.want], dropNames(dp))
		}
	}
}

// Duplicate address detection solicits from ::, to the target's solicited-node
// group. It must still reach nd-input and be answered: the answer is how the
// other host learns the address is taken.
func TestDADSolicitFromUnspecifiedIsAnswered(t *testing.T) {
	dp := martianRig6(t)
	ns := mkNS(0, IP6{}, lanGw6, [6]byte{0x02, 0xee, 0, 0, 0, 0x02})
	out, _ := inject(t, dp, 0, ns)
	if dp.Drops[ErrMartianSrc] != 0 {
		t.Fatalf("a DAD solicit was dropped as a martian source")
	}
	if out == nil {
		t.Fatalf("no advertisement for the router's own address (drops: %v)", dropNames(dp))
	}
	if l3 := EthHeaderLen; out[l3+6] != protoICMPv6 || out[l3+IPv6HeaderLen] != icmp6NeighAdv {
		t.Fatalf("answer is not a neighbor advertisement: % x", out)
	}
}
