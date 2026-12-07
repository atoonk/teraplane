package config

import (
	"fmt"
	"strings"
	"testing"
)

func wgConfWithMTU(mtu int) string {
	m := ""
	if mtu != 0 {
		m = fmt.Sprintf("mtu %d;", mtu)
	}
	return `interfaces {
    a { driver afpacket; address 203.0.113.10/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA=;
            listen-port 51820;
            listen-address 203.0.113.10;
            peer p { public-key c93dX8kSAKZoqvQyx7b9hZyG7rkds4Wvf3OI3EuiBBo=;
                     endpoint 198.51.100.20:51820; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
        ` + m + `
    }
}
routing { table main { } }`
}

// TestTunnelMTUMustFitItsOwnEncapsulation.
//
// MaxMTU bounds what a dataplane buffer can DELIVER. A tunnel also has to fit
// its own encapsulation into one on the way out, and nothing checked that: an
// interface at the maximum 1966 was accepted and then built a 2040-byte
// datagram over IPv4 (2060 over IPv6) against 1984 usable bytes, so every
// full-size packet was punted or dropped instead of sent. A tunnel that only
// carries small packets is a hard fault to read from the outside.
func TestTunnelMTUMustFitItsOwnEncapsulation(t *testing.T) {
	cases := []struct {
		mtu     int
		wantErr bool
	}{
		{0, false},            // default (1420)
		{1420, false},         // the interop convention
		{MaxTunnelMTU, false}, // exactly the ceiling
		{MaxTunnelMTU + 1, true},
		{1900, true},
		{MaxMTU, true}, // accepted before: the largest a plain interface may use
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.mtu), func(t *testing.T) {
			c, err := Parse("t", wgConfWithMTU(tc.mtu))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = Validate(c.Effective())
			switch {
			case tc.wantErr && err == nil:
				t.Errorf("mtu %d accepted: every full-size packet on this tunnel "+
					"would be dropped rather than sent", tc.mtu)
			case !tc.wantErr && err != nil:
				t.Errorf("mtu %d refused: %v", tc.mtu, err)
			case tc.wantErr && !strings.Contains(err.Error(), "too large for a wireguard"):
				t.Errorf("mtu %d refused for the wrong reason: %v", tc.mtu, err)
			}
		})
	}
}

// TestPlainInterfaceKeepsTheFullMTU: the tunnel ceiling must not leak onto
// ordinary interfaces, which have no encapsulation to fit.
func TestPlainInterfaceKeepsTheFullMTU(t *testing.T) {
	text := fmt.Sprintf(`interfaces { a { driver afpacket; address 10.0.0.1/24; mtu %d; } }
routing { table main { } }`, MaxMTU)
	c, err := Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Errorf("a plain interface at MaxMTU was refused: %v", err)
	}
}
