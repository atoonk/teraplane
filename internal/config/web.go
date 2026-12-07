package config

import (
	"net/netip"
)

// WebConfig is `system { web { ... } }`: a plain-HTTP listener that serves
// the built-in status page, the read-only JSON behind it, a live event
// stream and /metrics. Nothing on it writes.
//
// It is a second listener beside `system metrics`, kept separate so a
// Prometheus scrape target can stay where it is. Like BMP it is gated by a
// source allow-list and nothing else: TLS and logins are a reverse proxy's
// job, and the page shows configuration (with secrets redacted), so the
// allow-list is not optional off loopback (validateWeb).
type WebConfig struct {
	// Listen is the kernel-side address to bind: the management NIC,
	// loopback, or a linux-cp TAP address. "" = every address.
	Listen string `json:"listen,omitempty"`
	// Port is the TCP port; 0 = DefaultWebPort.
	Port int `json:"port,omitempty"`
	// Allow is the set of prefixes a browser may connect FROM. Anything
	// else gets 403 without being served. Empty is accepted only on a
	// loopback address.
	Allow   []string `json:"allow,omitempty"`
	Comment string   `json:"comment,omitempty"`
}

const DefaultWebPort = 8080

func (w *WebConfig) EffectivePort() int {
	if w == nil || w.Port == 0 {
		return DefaultWebPort
	}
	return w.Port
}

// AllowPrefixes returns the parsed allow-list. Prefixes are validated at
// parse and at commit, so this cannot fail by the time the server reads it.
func (w *WebConfig) AllowPrefixes() []netip.Prefix {
	if w == nil {
		return nil
	}
	out := make([]netip.Prefix, 0, len(w.Allow))
	for _, a := range w.Allow {
		if p, err := parseAllowPrefix(a); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func (w *WebConfig) clone() *WebConfig {
	if w == nil {
		return nil
	}
	out := *w
	out.Allow = append([]string(nil), w.Allow...)
	return &out
}

func validateWeb(c *Config, addf func(string, ...any)) {
	w := c.System.Web
	if w == nil {
		return
	}
	if w.Port < 0 || w.Port > 65535 {
		addf("system web: port must be 1-65535, got %d", w.Port)
	}
	loopback := false
	if w.Listen != "" {
		a, err := netip.ParseAddr(w.Listen)
		if err != nil {
			addf("system web: listen %q is not a valid IP address", w.Listen)
		} else {
			loopback = a.IsLoopback()
		}
	}
	for _, a := range w.Allow {
		if _, err := parseAllowPrefix(a); err != nil {
			addf("system web: allow: %v", err)
		}
	}
	// The page shows the running configuration, every neighbor and every
	// flow this router carries. Off loopback, who may read that is a
	// decision the operator has to make, not one an empty list makes.
	if len(w.Allow) == 0 && !loopback {
		addf("system web: listening on %s with no `allow` list. The page exposes "+
			"the running configuration, neighbors and flows to anyone who can reach "+
			"the port. Add `allow <prefix>;` for the hosts that may read it, or "+
			"listen on a loopback address.", listenOrAny(w.Listen))
	}
	if m := c.System.Metrics; m != nil && m.Port == w.EffectivePort() &&
		(m.Listen == w.Listen || m.Listen == "" || w.Listen == "") {
		addf("system web: port %d is already the metrics listener's", w.EffectivePort())
	}
}

func listenOrAny(l string) string {
	if l == "" {
		return "all addresses"
	}
	return l
}
