package shmguard

import (
	"testing"

	"golang.org/x/sys/unix"
)

// A sealed file cannot be shrunk, and can still be written.
func TestSealRefusesAShrink(t *testing.T) {
	fd, err := unix.MemfdCreate("region", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 4096); err != nil {
		t.Fatal(err)
	}
	if err := Seal(fd); err != nil {
		t.Fatal(err)
	}
	if err := unix.Ftruncate(fd, 0); err != unix.EPERM {
		t.Fatalf("expected shrink protection, got %v", err)
	}
	if _, err := unix.Pwrite(fd, []byte{1}, 0); err != nil {
		t.Fatalf("region must stay writable: %v", err)
	}
}

// A descriptor that cannot be sealed is an error for the memory we create.
func TestSealRefused(t *testing.T) {
	fd, err := unix.MemfdCreate("region", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := Seal(fd); err == nil {
		t.Fatal("sealed a memfd created without MFD_ALLOW_SEALING")
	}
}
