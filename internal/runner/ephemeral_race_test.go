//go:build linux

package runner

import (
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// TestAttachDetachRacesReaders hammers the hot-plug path against the readers
// that resolve ports by name while it runs.
//
// This is the test whose absence let the races live: the only other ephemeral
// test drives attach and detach on a single goroutine, so -race never had two
// goroutines to compare. Ports/IfIDs/PortMAC are Go maps, so an unsynchronized
// reader here is not a stale-value problem — the runtime throws "concurrent map
// read and map write" and the daemon dies. portIfIndex is worse still: attach
// used to grow it with append, reassigning the slice header, so a lock-free
// ResolveEgressInTable could read a new length against the old backing array.
//
// Run with -race for it to mean anything.
func TestAttachDetachRacesReaders(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (veth + AF_PACKET)")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	const base = "ephrace"
	exec.Command("ip", "link", "del", base+"A").Run() // stale from a crashed run
	ip("link", "add", base+"A", "type", "veth", "peer", "name", base+"B")
	t.Cleanup(func() { exec.Command("ip", "link", "del", base+"A").Run() })
	ip("link", "set", base+"A", "up")
	ip("link", "set", base+"B", "up")

	// Several hot-plug candidates, so attach/detach keeps rewriting the maps
	// and the port->ifindex table rather than reusing one slot.
	const nEph = 4
	names := make([]string, 0, nEph)
	for i := 0; i < nEph; i++ {
		a := base + "C" + string(rune('0'+i))
		b := base + "D" + string(rune('0'+i))
		exec.Command("ip", "link", "del", a).Run()
		ip("link", "add", a, "type", "veth", "peer", "name", b)
		nm := a
		t.Cleanup(func() { exec.Command("ip", "link", "del", nm).Run() })
		ip("link", "set", a, "up")
		ip("link", "set", b, "up")
		names = append(names, a)
	}

	cfg, err := config.Parse("ephrace.conf", `
system { hostname ephrace; }
interfaces { `+base+`A { driver afpacket; address 10.210.0.1/24; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	r, err := Start(cfg, 64)
	if err != nil {
		t.Fatalf("runner start: %v", err)
	}
	defer r.Stop()

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Writers: attach and detach continuously.
	for i, nm := range names {
		wg.Add(1)
		go func(i int, nm string) {
			defer wg.Done()
			spec := PortSpec{Addr: netip.MustParsePrefix("10.211." + string(rune('0'+i)) + ".1/30")}
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, _, err := r.AttachPort(nm, spec); err == nil {
					_ = r.DetachPort(nm)
				}
			}
		}(i, nm)
	}

	// Readers: every accessor that resolves runner state by name, plus the
	// host-stack egress resolver that reads the port->ifindex table.
	readers := []func(){
		func() { r.PortOf(base + "A") },
		func() { r.PortIndex(base + "A") },
		func() { r.MACOf(base + "A") },
		func() { r.MACBytes(base + "A") },
		func() { r.EphemeralPorts() },
		func() { r.ResolveEgressInTable(netip.MustParseAddr("10.210.0.9"), "main") },
	}
	for _, fn := range readers {
		wg.Add(1)
		go func(fn func()) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				fn()
			}
		}(fn)
	}

	time.Sleep(2 * time.Second)
	close(stop)
	wg.Wait()
}
