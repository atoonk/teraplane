// Package shmguard checks the backing store for shared packet memory.
package shmguard

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Seal is for memory we created and sized ourselves. Do not add irreversible
// seals to arbitrary descriptors received from another process.
func Seal(fd int) error {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK)
	if err != nil {
		return fmt.Errorf("seal shared memory against shrink: %w", err)
	}
	return nil
}

// Stat checks the seal before reading the length. The kernel cannot remove
// the seal, so the returned length stays a lower bound for the mapping.
func Stat(fd int, st *unix.Stat_t) error {
	seals, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	if err != nil {
		return fmt.Errorf("shared memory requires a sealable memfd: %w", err)
	}
	if seals&unix.F_SEAL_SHRINK == 0 {
		return fmt.Errorf("shared memory requires F_SEAL_SHRINK")
	}
	return unix.Fstat(fd, st)
}
