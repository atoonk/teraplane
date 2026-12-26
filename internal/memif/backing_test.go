package memif

import (
	"bytes"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// openRegularFile opens a new file on a filesystem, which has no seals.
func openRegularFile(t *testing.T) (int, error) {
	return unix.Open(t.TempDir()+"/region", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
}

// hugepageBacking opens hugepage memory, or is nil where there is none free.
func hugepageBacking(t *testing.T) func() (int, error) {
	fd, err := unix.MemfdCreate("m", unix.MFD_CLOEXEC|unix.MFD_HUGETLB)
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	const probe = 16 << 20
	if err := unix.Ftruncate(fd, probe); err != nil {
		return nil
	}
	m, err := unix.Mmap(fd, 0, probe, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return nil // no pages to reserve
	}
	_ = unix.Munmap(m)
	return func() (int, error) { return unix.MemfdCreate("m", unix.MFD_CLOEXEC|unix.MFD_HUGETLB) }
}

// TestOwnRegionIsSealed: the memory the peer makes cannot be shrunk under a
// master, by the peer or by anyone it passed the descriptor to.
func TestOwnRegionIsSealed(t *testing.T) {
	p := openMaster(t, "sealed", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitConnected(t, p)
	if err := pr.Truncate(0); err != unix.EPERM {
		t.Fatalf("shrinking a sealed region: %v, want EPERM", err)
	}
}

// TestRegionWithoutSealAccepted: a peer's region needs no seal. Ordinary
// files, memfds created without sealing and memfds nobody sealed all connect
// and carry traffic.
func TestRegionWithoutSealAccepted(t *testing.T) {
	for name, backing := range map[string]func() (int, error){
		"unsealed memfd": func() (int, error) {
			return unix.MemfdCreate("m", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		},
		"hugepage memfd":   hugepageBacking(t),
		"unsealable memfd": func() (int, error) { return unix.MemfdCreate("m", unix.MFD_CLOEXEC) },
		"ordinary file":    func() (int, error) { return openRegularFile(t) },
	} {
		t.Run(name, func(t *testing.T) {
			if backing == nil {
				t.Skip("no free hugepages")
			}
			p := openMaster(t, "backing", 0)
			pr, err := Connect(PeerConfig{Socket: p.Socket(), Mode: ModeEthernet, Log2RingSize: 8, backing: backing})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer pr.Close()
			waitConnected(t, p)
			dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
			want := tagged(3)
			if err := pr.Inject(want); err != nil {
				t.Fatal(err)
			}
			f := dp.GetFrame()
			if n := p.Read(dp, f, 16); n != 1 {
				t.Fatalf("read %d frames, want 1", n)
			}
			p.Write(dp, f)
			got := pr.RecvAll(1, connectDeadline)
			if len(got) != 1 || !bytes.Equal(got[0], want) {
				t.Fatalf("the frame did not come back whole: %d frames", len(got))
			}
		})
	}
}
