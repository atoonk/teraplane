package dataplane

// Addresses that are never forwarded. The rigs carry a default route, which is
// what made each of these leave the router before: without one they were a
// no-route drop and looked handled.

import (
	"testing"
	"time"
)

// martianRig4: if0 10.0.0.1, default route out if1 through 203.0.113.2.
func martianRig4(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.AddNeighborStatic(1, 0xcb007102, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddRouteV4(0, 0, 0xcb007102, 1)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	return dp
}

func TestMartianIPv4NotForwarded(t *testing.T) {
	const host, far = 0x0a000002, 0xc6336407 // 10.0.0.2, 198.51.100.7
	for _, c := range []struct {
		name     string
		src, dst uint32
		want     ErrorCode // ErrNone: forwarded
	}{
		{"ordinary", host, far, ErrNone},
		{"source 1.0.0.1", 0x01000001, far, ErrNone},
		{"source 126.255.255.255", 0x7effffff, far, ErrNone},
		{"source 128.0.0.1", 0x80000001, far, ErrNone},
		{"source 223.255.255.255", 0xdfffffff, far, ErrNone},
		{"source 240.0.0.1", 0xf0000001, far, ErrNone},
		{"source 255.255.255.254", 0xfffffffe, far, ErrNone},
		{"destination 1.0.0.1", host, 0x01000001, ErrNone},
		{"destination 126.255.255.255", host, 0x7effffff, ErrNone},
		{"destination 128.0.0.1", host, 0x80000001, ErrNone},
		{"destination 223.255.255.255", host, 0xdfffffff, ErrNone},
		{"destination 240.0.0.1", host, 0xf0000001, ErrNone},
		{"destination 255.255.255.254", host, 0xfffffffe, ErrNone},

		{"source 0.0.0.0", 0, far, ErrMartianSrc},
		{"source 0.1.2.3", 0x00010203, far, ErrMartianSrc},
		{"source 127.0.0.1", 0x7f000001, far, ErrMartianSrc},
		{"source 127.255.255.255", 0x7fffffff, far, ErrMartianSrc},
		{"source 224.0.0.5", 0xe0000005, far, ErrMartianSrc},
		{"source 239.255.255.255", 0xefffffff, far, ErrMartianSrc},
		{"source 255.255.255.255", 0xffffffff, far, ErrMartianSrc},

		{"destination 0.1.2.3", host, 0x00010203, ErrMartianDst},
		{"destination 127.0.0.1", host, 0x7f000001, ErrMartianDst},
		{"destination 224.1.2.3", host, 0xe0010203, ErrMulticast},
		{"destination 239.255.255.250", host, 0xeffffffa, ErrMulticast},
		{"destination 255.255.255.255", host, 0xffffffff, ErrLocal},
		// A DHCP client's broadcast is not a spoofed packet.
		{"0.0.0.0 to 255.255.255.255", 0, 0xffffffff, ErrLocal},
	} {
		dp := martianRig4(t)
		out, _ := inject(t, dp, 0, mkV4Flow(c.dst, c.src, 1234, 9, 17))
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

// dropNames lists the non-zero drop counters by name, for a failure message.
func dropNames(dp *Dataplane) map[string]uint64 {
	m := map[string]uint64{}
	for i, n := range dp.Drops {
		if n != 0 {
			m[ErrorNames[i]] = n
		}
	}
	return m
}
