package runner

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

// waitPeerLink waits for a port's link to be up or down.
func waitPeerLink(t *testing.T, state func() (bool, uint64), want bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if up, _ := state(); up == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the link never read up=%v", want)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestIdlePollFindsPeerMemoryGone: a worker with nothing to forward polls its
// ports with ArmWait and Pending, outside the recovery a batch has. The peers'
// memory goes away while it does. The worker goes on polling, each port loses
// its peer, and packets of the next peers arrive.
func TestIdlePollFindsPeerMemoryGone(t *testing.T) {
	dir := t.TempDir()
	m, err := memif.Open(memif.Config{Name: "m0", Socket: filepath.Join(dir, "m.sock"), Mode: memif.ModeEthernet, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	v, err := vhostuser.Open(vhostuser.Config{Name: "vm0", Socket: filepath.Join(dir, "v.sock"), Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	peers := func() (*memif.Peer, *vhostuser.Frontend) {
		t.Helper()
		p, err := memif.Connect(memif.PeerConfig{Socket: m.Socket(), Mode: memif.ModeEthernet, Unsealed: true})
		if err != nil {
			t.Fatal(err)
		}
		f, err := vhostuser.Connect(v.Socket(), vhostuser.FrontendConfig{Unsealed: true})
		if err != nil {
			t.Fatal(err)
		}
		waitPeerLink(t, m.LinkState, true)
		waitPeerLink(t, v.LinkState, true)
		return p, f
	}

	members := []queueMember{memifMember{m}, vhostMember{v}}
	wp := newWorkerPort(members, members)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.Pool.EnableDebug()
	f := dp.GetFrame()

	p1, f1 := peers()
	defer p1.Close()
	defer f1.Close()
	if n := wp.Sweep(dp, f, 32); n != 0 {
		t.Fatalf("Sweep = %d with nothing sent", n)
	}
	if err := p1.Truncate(0); err != nil {
		t.Fatal(err)
	}
	if err := f1.Truncate(0); err != nil {
		t.Fatal(err)
	}
	wp.Wait(wp.WaitTimeout()) // the idle poll alone, with no Read before it
	if m.PeerFaults() != 1 || v.PeerFaults() != 1 {
		t.Fatalf("faults: memif %d, vhost-user %d, want 1 and 1", m.PeerFaults(), v.PeerFaults())
	}
	for i := 0; i < 10; i++ {
		if n := wp.Read(dp, f, 32); n != 0 {
			t.Fatalf("Read = %d with no peer", n)
		}
	}
	waitPeerLink(t, m.LinkState, false)
	waitPeerLink(t, v.LinkState, false)

	p2, f2 := peers()
	defer p2.Close()
	defer f2.Close()
	fr := make([]byte, 64)
	if err := p2.Inject(fr); err != nil {
		t.Fatal(err)
	}
	if err := f2.Inject(fr); err != nil {
		t.Fatal(err)
	}
	f.N = 0
	for deadline := time.Now().Add(5 * time.Second); f.N < 2 && time.Now().Before(deadline); {
		wp.Read(dp, f, 32)
	}
	if f.N != 2 {
		t.Fatalf("%d frames from the next peers, want 2", f.N)
	}
	dp.Pool.FreeN(f.Buffers[:f.N])
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Errorf("%d of %d buffers free", dp.Pool.NumFree(), dp.Pool.Cap())
	}
	if m.PeerFaults() != 1 || v.PeerFaults() != 1 {
		t.Errorf("faults: memif %d, vhost-user %d, want 1 and 1", m.PeerFaults(), v.PeerFaults())
	}
}
