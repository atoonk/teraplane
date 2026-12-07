//go:build ndpi

package ndpi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mkIPTCP builds a bare IPv4+TCP packet (no Ethernet — the adapter takes L3)
// carrying payload, the shape the dataplane will feed from acl-input.
func mkIPTCP(payload []byte, src, dst [4]byte, sport, dport int, flags byte) []byte {
	iplen := 40 + len(payload)
	b := make([]byte, iplen)
	b[0] = 0x45
	b[2], b[3] = byte(iplen>>8), byte(iplen)
	b[8], b[9] = 64, 6
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	t := b[20:]
	t[0], t[1] = byte(sport>>8), byte(sport)
	t[2], t[3] = byte(dport>>8), byte(dport)
	t[12], t[13] = 0x50, flags
	copy(t[20:], payload)
	return b
}

// clientHello crafts a minimal TLS 1.2 ClientHello with the given SNI.
func clientHello(sni string) []byte {
	s := []byte(sni)
	ext := []byte{0, 0, byte((len(s) + 5) >> 8), byte(len(s) + 5),
		byte((len(s) + 3) >> 8), byte(len(s) + 3), 0, byte(len(s) >> 8), byte(len(s))}
	ext = append(ext, s...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = append(body, 0, 4, 0xc0, 0x2f, 0x00, 0x35)
	body = append(body, 1, 0)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

var (
	cli = [4]byte{192, 168, 1, 10}
	srv = [4]byte{93, 184, 216, 34}
)

func TestDetectorLifecycle(t *testing.T) {
	d, err := NewDetector("")
	if err != nil {
		t.Fatalf("NewDetector: %v", err)
	}
	defer d.Close()
	if !Available() {
		t.Fatal("Available() must be true under the ndpi tag")
	}
	if v := Version(); v == "" {
		t.Fatal("empty nDPI version")
	}
	if n := d.NumProtocols(); n < 400 {
		t.Fatalf("suspiciously small protocol catalog: %d", n)
	}
	id, ok := d.ProtoByName("GitHub")
	if !ok || id == 0 {
		t.Fatalf("GitHub not in catalog (id=%d ok=%v)", id, ok)
	}
	if name := d.ProtoName(id); !strings.EqualFold(name, "github") {
		t.Fatalf("round-trip name mismatch: %q", name)
	}
	if _, ok := d.ProtoByName("no-such-protocol-xyz"); ok {
		t.Fatal("unknown name resolved")
	}
	if FlowStructSize < 500 || FlowStructSize > 4096 {
		t.Fatalf("flow struct size out of expected range: %d", FlowStructSize)
	}
}

func TestClassifyTLSSNI(t *testing.T) {
	d, err := NewDetector("")
	if err != nil {
		t.Fatalf("NewDetector: %v", err)
	}
	defer d.Close()
	f := NewFlow()
	defer f.Free()

	pkt := mkIPTCP(clientHello("www.github.com"), cli, srv, 44321, 443, 0x18)
	r := d.Process(f, pkt, 1000, DirC2S, true)
	if r.Unknown() {
		t.Fatalf("ClientHello with SNI not classified: %+v", r)
	}
	tls, _ := d.ProtoByName("TLS")
	gh, _ := d.ProtoByName("GitHub")
	if r.Master != tls || r.App != gh {
		t.Fatalf("want TLS(%d).GitHub(%d), got master=%d app=%d (%s.%s)",
			tls, gh, r.Master, r.App, d.ProtoName(r.Master), d.ProtoName(r.App))
	}
	if h := f.Host(); h != "www.github.com" {
		t.Fatalf("host = %q", h)
	}
	if c := f.FlowConfidence(); c != ConfDPI {
		t.Fatalf("confidence = %v (%s), want DPI", c, ConfidenceName(c))
	}
	// The verdict exists but nDPI still wants the server side (cert, JA3S):
	// state must not claim CLASSIFIED off one packet, or we'd stop too early
	// in monitoring-hungry flows. Whatever it reports must be a defined state.
	if r.State > StateClassified {
		t.Fatalf("undefined state %d", r.State)
	}
}

func TestCustomProtocolsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "protos.txt")
	// The hermetic-e2e mechanism from DESIGN-DPI.md §9: product tests pin
	// custom names so classification never depends on nDPI's evolving lists.
	if err := os.WriteFile(path, []byte("host:\"e2e-allowed.test\"@E2E-Allowed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := NewDetector(path)
	if err != nil {
		t.Fatalf("NewDetector(protos): %v", err)
	}
	defer d.Close()
	id, ok := d.ProtoByName("E2E-Allowed")
	if !ok || id == 0 {
		t.Fatalf("custom protocol not registered (id=%d ok=%v)", id, ok)
	}
	f := NewFlow()
	defer f.Free()
	pkt := mkIPTCP(clientHello("e2e-allowed.test"), cli, srv, 40001, 443, 0x18)
	r := d.Process(f, pkt, 1000, DirC2S, true)
	if r.App != id {
		t.Fatalf("custom SNI classified as app=%d (%s), want E2E-Allowed(%d)",
			r.App, d.ProtoName(r.App), id)
	}
}

func TestGiveupOnUnknown(t *testing.T) {
	d, err := NewDetector("")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f := NewFlow()
	defer f.Free()
	// Garbage payload on an unremarkable port: no DPI verdict expected.
	junk := []byte("\x00\x01\x02teraplane-not-a-protocol\x7f\x7f")
	pkt := mkIPTCP(junk, cli, srv, 40002, 12345, 0x18)
	r := d.Process(f, pkt, 1000, DirC2S, true)
	if !r.Unknown() {
		t.Fatalf("junk classified as %s.%s", d.ProtoName(r.Master), d.ProtoName(r.App))
	}
	g := d.Giveup(f)
	if g.State != StateClassified {
		t.Fatalf("giveup state = %v", g.State)
	}
}
