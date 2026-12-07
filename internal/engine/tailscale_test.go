package engine

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// TestTsSoftChange locks the restart decision: advertisement-only differences
// re-push prefs on the running node, everything else (identity, control
// plane, transport, port) restarts it. Getting this wrong either blackholes
// the tunnel behind an unnecessary re-registration or leaves a hard change
// silently unapplied.
func TestTsSoftChange(t *testing.T) {
	base := func() *config.TailscaleConfig {
		return &config.TailscaleConfig{
			Hostname:        "gw",
			AuthKeyFile:     "/etc/k",
			Port:            41999,
			AdvertiseRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
		}
	}
	cases := []struct {
		name string
		mut  func(*config.TailscaleConfig)
		soft bool
	}{
		{"identical", func(c *config.TailscaleConfig) {}, true},
		{"add advertised route", func(c *config.TailscaleConfig) {
			c.AdvertiseRoutes = append(c.AdvertiseRoutes, netip.MustParsePrefix("192.0.2.0/24"))
		}, true},
		{"advertise exit node", func(c *config.TailscaleConfig) { c.AdvertiseExitNode = true }, true},
		{"accept routes", func(c *config.TailscaleConfig) { c.AcceptRoutes = true }, true},
		{"hostname", func(c *config.TailscaleConfig) { c.Hostname = "other" }, false},
		{"port", func(c *config.TailscaleConfig) { c.Port = 42000 }, false},
		{"login server", func(c *config.TailscaleConfig) { c.LoginServer = "https://hs.example" }, false},
		{"transport", func(c *config.TailscaleConfig) { c.Transport = "dataplane" }, false},
		{"auth key file", func(c *config.TailscaleConfig) { c.AuthKeyFile = "/etc/k2" }, false},
		{"ephemeral", func(c *config.TailscaleConfig) { c.Ephemeral = true }, false},
	}
	for _, tc := range cases {
		a, b := base(), base()
		tc.mut(b)
		if got := tsSoftChange(a, b); got != tc.soft {
			t.Errorf("%s: tsSoftChange = %v, want %v", tc.name, got, tc.soft)
		}
	}
}
