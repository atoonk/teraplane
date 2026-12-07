package config

import (
	"strings"
	"testing"
)

func TestMetricsConfig(t *testing.T) {
	src := `system {
		hostname r1;
		metrics { listen 127.0.0.1; port 9100; }
	}
	interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
	routing { table main { } }`
	c, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if c.System.Metrics == nil {
		t.Fatal("metrics block not parsed")
	}
	if c.System.Metrics.Listen != "127.0.0.1" || c.System.Metrics.Port != 9100 {
		t.Fatalf("metrics = %+v, want {127.0.0.1 9100}", *c.System.Metrics)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("valid metrics config rejected: %v", err)
	}
	// round-trip through the printer (candidate persistence must keep the block)
	c2, err := Parse("t2", Print(c))
	if err != nil {
		t.Fatalf("reparse of printed config failed: %v\n%s", err, Print(c))
	}
	if c2.System.Metrics == nil || c2.System.Metrics.Port != 9100 || c2.System.Metrics.Listen != "127.0.0.1" {
		t.Fatalf("metrics lost in round-trip:\n%s", Print(c))
	}
	// Clone must not alias the pointer
	cl := c.Clone()
	cl.System.Metrics.Port = 1
	if c.System.Metrics.Port != 9100 {
		t.Error("Clone aliased the metrics pointer")
	}
}

func TestMetricsConfigRejects(t *testing.T) {
	cases := []struct{ name, src, want string }{
		{"bad port",
			`system { metrics { port 99999; } } interfaces { e { driver afpacket; } } routing { table main { } }`,
			"1-65535"},
		{"bad listen address",
			`system { metrics { listen not-an-ip; port 9100; } } interfaces { e { driver afpacket; } } routing { table main { } }`,
			"not a valid IP"},
		{"unknown field",
			`system { metrics { bind 9100; } } interfaces { e { driver afpacket; } } routing { table main { } }`,
			"unknown metrics statement"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.src)
			if err != nil {
				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("parse err %q, want %q", err, tc.want)
				}
				return
			}
			if err := Validate(c); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}
