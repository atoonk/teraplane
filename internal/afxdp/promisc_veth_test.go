package afxdp_test

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/robustness"
)

// A veth delivers every frame regardless, so a lab cannot show the NIC filter
// dropping a solicited-node multicast NS; what it CAN show is whether the port
// was taken promiscuous, which is the only thing that stops a real NIC doing
// so. IFF_PROMISC is read from sysfs because net.Interface.Flags omits it.
func promiscuous(t *testing.T, ifName string) bool {
	t.Helper()
	raw, err := os.ReadFile("/sys/class/net/" + ifName + "/flags")
	if err != nil {
		t.Fatal(err)
	}
	flags, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 0, 32)
	if err != nil {
		t.Fatal(err)
	}
	return flags&0x100 != 0 // IFF_PROMISC
}

func TestPortsHoldTheNICPromiscuous(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()()
	const a, b = "terapr0", "terapr1"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run()
	run("link", "add", a, "type", "veth", "peer", "name", b)
	defer exec.Command("ip", "link", "del", a).Run()
	run("link", "set", a, "up")
	run("link", "set", b, "up")
	if promiscuous(t, a) || promiscuous(t, b) {
		t.Fatal("a fresh veth is promiscuous before anything opened it")
	}

	port, err := afxdp.Open(a, afxdp.Config{Generic: true})
	if err != nil {
		t.Fatal(err)
	}
	if !promiscuous(t, a) {
		t.Fatal("afxdp.Open left the port non-promiscuous: a NIC would drop solicited-node multicast")
	}
	if err := port.Close(); err != nil {
		t.Fatal(err)
	}
	if promiscuous(t, a) {
		t.Fatal("afxdp Port.Close did not release promiscuous mode")
	}

	ports, closeAll, err := afxdp.OpenMulti(a, 1, afxdp.Config{Generic: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 1 || !promiscuous(t, a) {
		t.Fatal("afxdp.OpenMulti left the port non-promiscuous")
	}
	if err := closeAll(); err != nil {
		t.Fatal(err)
	}
	if promiscuous(t, a) {
		t.Fatal("afxdp fleet close did not release promiscuous mode")
	}

	h, err := afpacket.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	if !promiscuous(t, b) {
		t.Fatal("afpacket.Open left the port non-promiscuous")
	}
	h.Close()
	if promiscuous(t, b) {
		t.Fatal("afpacket Handle.Close did not release promiscuous mode")
	}
}
