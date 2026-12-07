//go:build ndpi

package ndpi

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// The adapter is the boundary: nDPI's numbering goes in, Teraplane AppIDs come
// out, and the translation happens exactly here.
func TestAdapterClassifiesThroughRegistry(t *testing.T) {
	a, err := NewAdapter("")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	cat := a.Catalog()
	if len(cat) < 200 {
		t.Fatalf("catalog has %d entries", len(cat))
	}
	reg := dataplane.NewAppRegistry(cat)
	a.Bind(reg)

	github, ok := reg.Lookup("GitHub")
	if !ok {
		t.Fatal("GitHub missing from the registry")
	}
	tls, ok := reg.Lookup("TLS")
	if !ok {
		t.Fatal("TLS missing from the registry")
	}

	cf := a.NewFlow()
	defer a.Free(cf)
	pkt := mkIPTCP(clientHello("www.github.com"), cli, srv, 44321, 443, 0x18)
	v := a.Feed(cf, pkt, 1000, true, true)
	if v.App != github {
		t.Fatalf("app = %d (%s), want GitHub", v.App, reg.Name(v.App))
	}
	if v.Master != tls {
		t.Fatalf("master = %s, want TLS", reg.Name(v.Master))
	}
	if v.Host != "www.github.com" {
		t.Fatalf("host = %q", v.Host)
	}
	if !v.Progress {
		t.Fatal("a named verdict is not progress")
	}
}

// A custom protocols-file registers an application that the registry then
// knows by name — the hermetic-test mechanism, end to end through the adapter.
func TestAdapterCustomProtocol(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "protos.txt")
	if err := os.WriteFile(path, []byte("host:\"e2e.test\"@E2ETest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := NewAdapter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	reg := dataplane.NewAppRegistry(a.Catalog())
	a.Bind(reg)

	want, ok := reg.Lookup("E2ETest")
	if !ok {
		t.Fatal("the custom protocol did not reach the registry")
	}
	cf := a.NewFlow()
	defer a.Free(cf)
	v := a.Feed(cf, mkIPTCP(clientHello("svc.e2e.test"), cli, srv, 40001, 443, 0x18), 1000, true, true)
	if v.App != want {
		t.Fatalf("app = %s, want E2ETest", reg.Name(v.App))
	}
}

// Traffic nDPI cannot name yields no application, and Giveup ends it.
func TestAdapterUnknownGivesUp(t *testing.T) {
	a, err := NewAdapter("")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	reg := dataplane.NewAppRegistry(a.Catalog())
	a.Bind(reg)

	cf := a.NewFlow()
	defer a.Free(cf)
	v := a.Feed(cf, mkIPTCP([]byte("\x00\x01teraplane-nothing"), cli, srv, 40002, 12345, 0x18), 1000, true, true)
	if v.App != dataplane.AppUnknown {
		t.Fatalf("junk classified as %s", reg.Name(v.App))
	}
	g := a.Giveup(cf)
	if !g.Final {
		t.Fatal("giveup is not final")
	}
}

// The adapter satisfies the dataplane's interface — a compile-time assertion
// that matters, because the interface is what makes nDPI replaceable.
var _ dataplane.Classifier = (*Adapter)(nil)
