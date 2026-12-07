package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The published pages themselves, not copies of them.
//
// docs_ibf_check_test.go keeps hand-copied snippets, and its own comment says
// "if a page is edited, edit the case here with it" -- which is a rule nobody
// can enforce. Two examples had drifted out from under it: the IBF page's
// "shortest config that works" named next-hops on no connected subnet, and its
// eligibility example imported a filter it never defined (BGP is default-deny,
// so that neighbour would have accepted nothing). Both parsed. Both failed to
// commit. Both were published.
//
// So this test reads the .mdx files at test time. A published example that an
// operator cannot paste is a bug in the documentation, and it should fail here
// rather than in their terminal.

// docsTree returns the path of a documentation tree kept beside the code:
// docs-site holds the source of the published pages, docs the design notes.
// Neither is part of the repository, so a checkout without the tree skips the
// test. A tree that is present and lacks the page a test names still fails, in
// the caller: a renamed page must not turn its checks off.
func docsTree(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join("..", "..", name)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		t.Skipf("%s is not in this checkout; the checks on the published pages run where their source is kept", name)
	}
	return dir
}

var docsCodeBlock = regexp.MustCompile("(?s)```bash\n(.*?)```")

// docsPageBase supplies what a fragment assumes around it. Deliberately /24s,
// because that is the shape the pages use: an exchange LAN where the peers, the
// route server and the participants all sit on one subnet. A narrower mask here
// would fail examples that are correct. `flows`/`dpi` are here for the same
// reason as `geoip`: an ACL fragment matching on `application` assumes the
// enabling block the page established earlier, and refusing it here would be
// testing the harness rather than the page.
const docsPageBase = `
system { geoip { country-database /var/lib/teraplane/dbip-country.mmdb;
                 asn-database /var/lib/teraplane/dbip-asn.mmdb; }
         flows { enable; }
         dpi   { enable; } }
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; }
    wan0 { driver afxdp; address 192.0.2.254/24; }
    wan1 { driver afxdp; address 198.51.100.254/24; }
    wan2 { driver afxdp; address 203.0.113.254/24; }
    wan3 { driver afxdp; address 100.100.0.254/24; }
}
routing { table main { } }
`

// docsConfigPages are the pages whose examples must be real configuration.
var docsConfigPages = []string{
	"configuration/intent-based-forwarding.mdx",
	"configuration/application-aware-firewalling.mdx",
	"how-to/application-steering.mdx",
	"how-to/multi-isp-forwarding.mdx",
	"configuration/stateful-firewall.mdx",
	"configuration/pcp.mdx",
	"operations/web-ui.mdx",
}

// docsTopLevel are the section keywords that mark a block as configuration
// rather than a shell transcript.
var docsTopLevel = map[string]bool{
	"interfaces": true, "routing": true, "forwarding": true, "system": true, "acl": true,
}

// docsFragmentOK lists blocks that are DELIBERATELY incomplete, keyed by a
// distinctive substring, each with the reason. Keep this list short: every
// entry is an example a reader cannot paste.
var docsFragmentOK = map[string]string{
	"group all-isps {\n        bgp-eligibility;\n        member isp-a { next-hop 198.51.100.2; weight 3; }": "the how-to says \"add one statement to the group\"; the page's BGP block is established earlier",
}

func TestPublishedPagesValidate(t *testing.T) {
	// Whether this test binary was linked against nDPI is a build fact, not a
	// documentation one, and skipping on it would leave the application
	// examples unchecked on every ordinary `go test`. Assert the classifier is
	// present and validate them like anything else -- the pages already tell
	// the reader they need `make build NDPI=static`.
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return true }
	t.Cleanup(func() { ClassifierAvailable = orig })

	root := docsTree(t, "docs-site")
	for _, page := range docsConfigPages {
		raw, err := os.ReadFile(filepath.Join(root, page))
		if err != nil {
			t.Fatalf("%s: %v", page, err)
		}
		text := string(raw)
		for _, m := range docsCodeBlock.FindAllStringSubmatchIndex(text, -1) {
			body := text[m[2]:m[3]]
			if !isDocsConfig(body) {
				continue
			}
			line := strings.Count(text[:m[0]], "\n") + 1
			name := page + ":" + strconv.Itoa(line)
			if why, ok := docsFragmentSkip(body); ok {
				t.Logf("%s: skipped (%s)", name, why)
				continue
			}
			t.Run(name, func(t *testing.T) {
				full := body
				if !strings.Contains(full, "interfaces {") {
					full += docsPageBase
				}
				cfg, err := Parse(name, full)
				if err != nil {
					t.Fatalf("a published example does not parse:\n%v\n\n%s", err, body)
				}
				if err := Validate(cfg.Effective()); err != nil {
					t.Fatalf("a published example does not commit:\n%v\n\n%s", err, body)
				}
			})
		}
	}
}

func isDocsConfig(body string) bool {
	if !strings.Contains(body, "{") {
		return false
	}
	for _, l := range strings.Split(body, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		return docsTopLevel[strings.TrimSuffix(strings.Fields(l)[0], "{")]
	}
	return false
}

func docsFragmentSkip(body string) (string, bool) {
	for frag, why := range docsFragmentOK {
		if strings.Contains(body, frag) {
			return why, true
		}
	}
	return "", false
}
