package vhostuser

import (
	"bytes"
	"testing"

	"golang.org/x/sys/unix"
)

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

// openRegularFile opens a new file on a filesystem, which has no seals.
func openRegularFile(t *testing.T) (int, error) {
	return unix.Open(t.TempDir()+"/ram", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
}

// TestOwnGuestMemoryIsSealed: the memory the frontend makes cannot be shrunk
// under a backend.
func TestOwnGuestMemoryIsSealed(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	if err := f.Truncate(0); err != unix.EPERM {
		t.Fatalf("shrinking sealed guest memory: %v, want EPERM", err)
	}
}

// TestGuestMemoryWithoutSealAccepted: guest memory needs no seal. An ordinary
// file (QEMU's memory-backend-file), a memfd created without sealing
// (seal=off) and a memfd nobody sealed all connect and carry traffic.
func TestGuestMemoryWithoutSealAccepted(t *testing.T) {
	for name, backing := range map[string]func() (int, error){
		"unsealed memfd": func() (int, error) {
			return unix.MemfdCreate("m", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		},
		"hugepage memfd":   hugepageBacking(t),
		"unsealable memfd": func() (int, error) { return unix.MemfdCreate("m", unix.MFD_CLOEXEC) },
		"ordinary file": func() (int, error) {
			return openRegularFile(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if backing == nil {
				t.Skip("no free hugepages")
			}
			s := serve(t)
			f, err := Connect(s.Socket(), FrontendConfig{backing: backing})
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			defer f.Close()
			d := waitReady(t, s)
			want := ethFrame(0x31, 128)
			if err := f.Inject(want); err != nil {
				t.Fatal(err)
			}
			got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1)
			if len(got) != 1 || !bytes.Equal(got[0], want) {
				t.Fatalf("the frame did not arrive whole: %d frames", len(got))
			}
		})
	}
}
