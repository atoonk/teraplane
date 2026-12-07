package config

import (
	"strings"
	"testing"
)

// TestMemifMTUMustFitTheBuffer: memif v1 does not chain on transmit, so a
// packet larger than one buffer cannot be sent whole. The dataplane used to
// clamp it to the buffer size and send the fragment anyway, which puts a
// cut-off frame on the wire looking like a complete one. It now drops and
// counts -- and a config where EVERY full-size packet would be dropped is
// worth refusing at the commit rather than leaving to be discovered as a
// counter.
func TestMemifMTUMustFitTheBuffer(t *testing.T) {
	cfg := func(extra string) string {
		return `interfaces {
    memif0 {
        driver memif; mac 02:00:00:00:00:01;
        memif { socket "/run/teraplane/m0.sock"; id 0; ` + extra + ` }
        address 10.0.0.1/24;
        ` + "" + `
    }
}
routing { table main { } }`
	}
	withMTU := func(extra, mtu string) string {
		return strings.Replace(cfg(extra), "address 10.0.0.1/24;",
			"address 10.0.0.1/24; mtu "+mtu+";", 1)
	}

	// The 2048-byte default buffer carries mtu 2034 (14 bytes of Ethernet
	// ride along); a jumbo interface needs `buffer-size` raised with it, and
	// the same rule catches a buffer deliberately set small.
	cases := []struct {
		name, text string
		wantErr    bool
	}{
		{"defaults", cfg(""), false},
		{"default buffer, the largest mtu it carries", withMTU("", "2034"), false},
		{"default buffer, one byte over", withMTU("", "2035"), true},
		{"default buffer, a jumbo mtu", withMTU("", "9000"), true},
		{"jumbo buffer, a jumbo mtu", withMTU("buffer-size 10240;", "9000"), false},
		{"jumbo buffer, the largest mtu", withMTU("buffer-size 10240;", "9216"), false},
		{"buffer sized to the byte", withMTU("buffer-size 9230;", "9216"), false},
		{"buffer one byte short", withMTU("buffer-size 9229;", "9216"), true},
		{"small buffer, default mtu", cfg("buffer-size 512;"), true},
		{"small buffer, explicit 1500 mtu", withMTU("buffer-size 512;", "1500"), true},
		{"small buffer with an mtu that fits it", withMTU("buffer-size 512;", "498"), false},
		{"mtu one byte over the buffer", withMTU("buffer-size 512;", "499"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.text)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = Validate(c.Effective())
			switch {
			case tc.wantErr && err == nil:
				t.Error("accepted: every full-size packet on this interface would be dropped")
			case !tc.wantErr && err != nil:
				t.Errorf("refused a workable config: %v", err)
			case tc.wantErr && err != nil && !strings.Contains(err.Error(), "memif buffer"):
				t.Errorf("refused for a reason that does not name the cause: %v", err)
			}
		})
	}
}
