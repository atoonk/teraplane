// Package shmguard is what the memif and vhost-user drivers share about
// packet memory that another process owns: the seal for memory we create, and
// the containment of a fault in memory a peer gave us (fault.go).
package shmguard

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Seal is for memory we created and sized ourselves. Do not add irreversible
// seals to arbitrary descriptors received from another process, and do not
// require one of them: hugepage memory, an ordinary file and a memfd created
// without MFD_ALLOW_SEALING are all valid backing stores and carry none.
func Seal(fd int) error {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_SHRINK)
	if err != nil {
		return fmt.Errorf("seal shared memory against shrink: %w", err)
	}
	return nil
}
