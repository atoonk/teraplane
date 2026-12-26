package shmguard

import (
	"runtime"
	"runtime/debug"
	"unsafe"
)

// A peer owns the memory it shares with us, and a mapping is only as good as
// the file behind it. When the peer shrinks the file, or a page of it cannot
// be supplied (a hole in hugepage memory with no page left, a memory cgroup
// at its limit), the next access faults: SIGBUS, which ends the process.
//
// Arm turns such a fault into a panic for as long as it is armed, and
// FaultAddr and Within tell a deferred function whether the panic it
// recovered is a fault in the memory it was working in. A driver does, around
// one synchronous operation on a peer's memory:
//
//	defer p.contain(c, shmguard.Arm())
//
//	func (p *Port) contain(c *conn, old bool) {
//		shmguard.Restore(old)
//		if r := recover(); r != nil {
//			if addr, ok := shmguard.FaultAddr(r); !ok || !c.maps(addr) {
//				panic(r)
//			}
//			... give up this connection
//		}
//	}
//
// The defer statement evaluates its arguments when it runs, so Arm is called
// at that line, and only contain at the end: the operation is armed from the
// next line on.
//
// contain must be the deferred function itself, or recover returns nil, and
// it must not touch the mapping again. The setting is the goroutine's, so it
// is not armed for longer than the operation: a fault anywhere else is a
// defect of ours and must not read as a peer's.
//
// For a driver that shares memory with a peer:
//
//   - defer the cleanup of what the operation owns before contain, so that it
//     runs after it, for a fault and for any other panic;
//   - guard the first look at the memory too, during the handshake;
//   - after waiting for a lock shared with other workers, look again whether
//     the connection was given up meanwhile;
//   - end a connection as memif and vhostuser do: a worker only marks it and
//     shuts its own control socket down, and the control goroutine releases
//     it through peerconn.Retirer;
//   - report the connections lost, and add the driver to
//     runner.PeerMemoryFaults;
//   - in tests, take the memory away through shmtest.Gate: under the race
//     detector an atomic access to it runs in C code.
//
// What this contains is a fault in Go code that the runtime can turn into a
// panic. A fault in C code, a hugepage or cgroup condition that kills the
// process, and any other SIGBUS stay as they were.

// Arm makes a memory fault on this goroutine a panic, and returns the setting
// it replaced, for Restore.
func Arm() (old bool) { return debug.SetPanicOnFault(true) }

// Restore puts back the setting Arm returned.
func Restore(old bool) { debug.SetPanicOnFault(old) }

// FaultAddr is the address of the memory fault behind a recovered panic value,
// or false when the panic is anything else, a nil dereference included, which
// carries no address.
func FaultAddr(r any) (uintptr, bool) {
	e, ok := r.(interface {
		runtime.Error
		Addr() uintptr
	})
	if !ok {
		return 0, false
	}
	return e.Addr(), true
}

// Within reports whether addr lies in the mapping m. It reads m's slice
// header and none of its bytes.
func Within(m []byte, addr uintptr) bool {
	base := uintptr(unsafe.Pointer(unsafe.SliceData(m)))
	return addr >= base && addr-base < uintptr(len(m))
}
