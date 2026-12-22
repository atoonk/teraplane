package shmguard

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestRegionSizeIsStable(t *testing.T) {
	fd, err := unix.MemfdCreate("region", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 4096); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := Stat(fd, &st); err == nil {
		t.Fatal("accepted unsealed region")
	}
	if err := Seal(fd); err != nil {
		t.Fatal(err)
	}
	if err := Stat(fd, &st); err != nil || st.Size != 4096 {
		t.Fatalf("size %d, err %v", st.Size, err)
	}
	if err := unix.Ftruncate(fd, 0); err != unix.EPERM {
		t.Fatalf("expected shrink protection, got %v", err)
	}
	if _, err := unix.Pwrite(fd, []byte{1}, 0); err != nil {
		t.Fatalf("region must stay writable: %v", err)
	}
}

func TestOrdinaryFileRejected(t *testing.T) {
	fd, err := unix.Open(t.TempDir()+"/region", unix.O_CREAT|unix.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := Stat(fd, &unix.Stat_t{}); err == nil {
		t.Fatal("accepted ordinary file")
	}
}
