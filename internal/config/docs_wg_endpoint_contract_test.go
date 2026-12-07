package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWireguardEndpointContractIsStatedHonestly reads the published WireGuard
// pages and the design doc at test time (the docs_pages_test.go convention)
// and holds them to the endpoint contract the code actually implements.
//
// Since the move to the zx2c4 packetio fork (2026-10-31, commit 0e893e9) the
// contract is standard WireGuard's: `endpoint` is still required at commit (a
// passive peer is refused rather than accepted and never contactable), and
// after that the peer is followed to the address its authenticated packets
// arrive from. The Tailscale-fork era said the opposite ("no automatic
// roaming"), and this test used to enforce that wording; it now guards against
// that claim coming back, and against the endpoint being called optional.
func TestWireguardEndpointContractIsStatedHonestly(t *testing.T) {
	docsTree(t, "docs-site")
	docsTree(t, "docs")
	root := filepath.Join("..", "..")
	// Whitespace-normalised: the published site keeps paragraphs unwrapped
	// while a repo editor may hard-wrap them, and a contract must not depend
	// on where a line breaks.
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		return strings.Join(strings.Fields(string(b)), " ")
	}

	// Claims that are false for this binary. Any one of these is the bug.
	falseClaims := []string{
		// The endpoint is not optional: validation refuses a peer without one.
		"optional (passive peer)",
		"endpoint is optional",
		// The Tailscale-fork era's no-roaming contract, untrue since 0e893e9.
		"Automatic roaming is unsupported",
		"does not learn a peer's address",
		"does not learn endpoints from traffic",
		"There is no automatic roaming.",
	}
	// What each page must say, positively.
	mustSay := map[string][]string{
		"docs-site/configuration/wireguard.mdx": {
			"**endpoint** is required",
			"follows the peer the way standard WireGuard does",
		},
		"docs-site/how-to/wireguard-site-to-site.mdx": {
			"follows the peer the way standard WireGuard does",
		},
		"docs/DESIGN-WIREGUARD.md": {
			"`endpoint` is required.",
			"Roaming is standard WireGuard.",
		},
	}

	for page, wants := range mustSay {
		text := read(page)
		for _, p := range falseClaims {
			if strings.Contains(text, p) {
				t.Errorf("%s carries the false claim %q", page, p)
			}
		}
		for _, w := range wants {
			if !strings.Contains(text, w) {
				t.Errorf("%s no longer states the contract %q", page, w)
			}
		}
	}

	// And the config syntax line itself must not call the endpoint optional.
	cfgPage := read("docs-site/configuration/wireguard.mdx")
	if strings.Contains(cfgPage, `"[v6]:port" quoted; optional`) {
		t.Error("the syntax block on configuration/wireguard.mdx still marks endpoint optional")
	}
}
