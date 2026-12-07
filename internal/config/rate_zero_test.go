package config

import (
	"strings"
	"testing"
)

// `action rate-limit 0;` parsed and validated, limited nothing, and printed
// as `action rate-limit ;`, which does not parse: a router booted from a file
// holding it ran, and then refused every commit because its own configuration
// could no longer be written. Neither that nor a zero cap on a policer is
// accepted now.
func TestRateLimitZeroIsRefused(t *testing.T) {
	const head = "interfaces { eth0 { driver afpacket; } }\n"
	for _, tc := range []struct{ name, text string }{
		{"inline", head + "acl { filter f { term t { action rate-limit 0; } } }"},
		{"inline pps", head + "acl { filter f { term t { action rate-limit 0 pps; } } }"},
		{"inline scaled", head + "acl { filter f { term t { action rate-limit 0m; } } }"},
		{"policer", head + "policers { p { rate-limit 0; } }"},
		{"policer second cap", head + "policers { p { rate-limit 10m; rate-limit 0 pps; } }"},
	} {
		_, err := Parse("t.conf", tc.text)
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), "not a limit") {
			t.Errorf("%s: refused with %q, want the message to say why", tc.name, err)
		}
	}
	for _, ok := range []string{
		head + "acl { filter f { term t { action rate-limit 1; } } }",
		head + "acl { filter f { term t { action rate-limit 10m pps; } } }",
		head + "policers { p { rate-limit 1k; } }\nacl { filter f { term t { action rate-limit p; } } }",
	} {
		if _, err := Parse("t.conf", ok); err != nil {
			t.Errorf("a legal rate is refused: %v\n%s", err, ok)
		}
	}
}
