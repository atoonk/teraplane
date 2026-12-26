package shmguard

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const regionLen = 1 << 20

// region maps a new memfd of regionLen bytes and returns the mapping and the
// file behind it.
func region(t *testing.T) ([]byte, int) {
	t.Helper()
	fd, err := unix.MemfdCreate("region", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if err := unix.Ftruncate(fd, regionLen); err != nil {
		t.Fatal(err)
	}
	m, err := unix.Mmap(fd, 0, regionLen, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Munmap(m) })
	return m, fd
}

func goneRegion(t *testing.T) []byte {
	t.Helper()
	m, fd := region(t)
	m[70000] = 1
	if err := unix.Ftruncate(fd, 0); err != nil {
		t.Fatal(err)
	}
	return m
}

// contain is the pattern the drivers use: it recovers a fault in own and
// panics again with anything else.
func contain(own []byte, old bool, addr *uintptr) {
	Restore(old)
	if r := recover(); r != nil {
		a, ok := FaultAddr(r)
		if !ok || !Within(own, a) {
			panic(r)
		}
		*addr = a
	}
}

func guarded(own []byte, f func()) (addr uintptr) {
	defer contain(own, Arm(), &addr)
	f()
	return 0
}

// setting reads the goroutine's current setting.
func setting() bool {
	v := debug.SetPanicOnFault(true)
	debug.SetPanicOnFault(v)
	return v
}

// TestFaultContained: every kind of access a driver makes to shared memory,
// at sizes and alignments its copies have, faults into a panic with an
// address inside the mapping.
func TestFaultContained(t *testing.T) {
	m := goneRegion(t)
	buf := make([]byte, 65536)
	word := (*uint32)(unsafe.Pointer(&m[65536]))
	cases := map[string]func(){
		"load":         func() { buf[0] = m[70000] },
		"store":        func() { m[70000] = 2 },
		"atomic load":  func() { atomic.LoadUint32(word) },
		"atomic store": func() { atomic.StoreUint32(word, 1) },
		"clear":        func() { clear(m[65536 : 65536+128]) },
	}
	for _, n := range []int{1, 2, 7, 12, 16, 60, 64, 128, 1500, 2048, 9216, 65000} {
		for _, off := range []int{0, 1, 14, 63} {
			cases[fmt.Sprintf("copy %d out at %d", n, off)] = func() { copy(buf[:n], m[65536+off:]) }
			cases[fmt.Sprintf("copy %d in at %d", n, off)] = func() { copy(m[65536+off:], buf[:n]) }
		}
	}
	for name, f := range cases {
		for i := 0; i < 20; i++ {
			if a := guarded(m, f); a == 0 {
				t.Fatalf("%s: no fault", name)
			}
		}
	}
	if setting() {
		t.Fatal("still armed after the operations")
	}
}

// TestFaultAtTheCut: the file keeps its first pages. What is before the cut
// still works and an access that runs over it faults.
func TestFaultAtTheCut(t *testing.T) {
	m, fd := region(t)
	cut := 2 * os.Getpagesize()
	if err := unix.Ftruncate(fd, int64(cut)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	if a := guarded(m, func() { copy(buf, m[cut-len(buf):]) }); a != 0 {
		t.Fatalf("a copy before the cut faulted at %#x", a)
	}
	if a := guarded(m, func() { copy(buf, m[cut-100:]) }); a == 0 {
		t.Fatal("a copy over the cut did not fault")
	}
}

// TestRestore: the setting before the operation is the setting after it, for
// both settings and however the operation ends.
func TestRestore(t *testing.T) {
	gone, other := goneRegion(t), goneRegion(t)
	ends := map[string]func(){
		"returns":        func() {},
		"faults":         func() { gone[70000]++ },
		"panics":         func() { panic("ours") },
		"faults outside": func() { other[70000]++ },
		"nested return":  func() { guarded(other, func() {}) },
		"nested fault":   func() { guarded(other, func() { other[70000]++ }) },
	}
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(false))
	for _, before := range []bool{false, true} {
		for name, f := range ends {
			debug.SetPanicOnFault(before)
			func() {
				defer func() { _ = recover() }()
				guarded(gone, func() {
					f()
					if !setting() {
						t.Errorf("%s: a nested operation disarmed the outer one", name)
					}
				})
			}()
			if setting() != before {
				t.Errorf("%s: setting is %v, was %v before", name, !before, before)
			}
		}
	}
}

// TestOthersPanicAgain: a panic that is not a fault in the operation's own
// memory comes out with its value.
func TestOthersPanicAgain(t *testing.T) {
	own, other := goneRegion(t), goneRegion(t)
	boom := errors.New("boom")
	var nilp *[16]byte
	short, past := make([]byte, 4), 4
	for name, tc := range map[string]struct {
		f  func()
		is func(r any) bool
	}{
		"value": {func() { panic(boom) }, func(r any) bool { return r == any(boom) }},
		"index": {func() { _ = short[past] }, func(r any) bool { _, ok := r.(runtime.Error); return ok }},
		"nil":   {func() { nilp[3] = 1 }, func(r any) bool { _, ok := FaultAddr(r); return r != nil && !ok }},
		"fault elsewhere": {func() { other[70000]++ }, func(r any) bool {
			a, ok := FaultAddr(r)
			return ok && Within(other, a) && !Within(own, a)
		}},
	} {
		func() {
			defer func() {
				if r := recover(); !tc.is(r) {
					t.Errorf("%s: came out as %v", name, r)
				}
			}()
			guarded(own, tc.f)
			t.Errorf("%s: contained", name)
		}()
	}
}

func TestWithin(t *testing.T) {
	m := make([]byte, 100)
	base := uintptr(unsafe.Pointer(&m[0]))
	for addr, want := range map[uintptr]bool{base: true, base + 99: true, base + 100: false, base - 1: false, 0: false} {
		if Within(m, addr) != want {
			t.Errorf("Within(%#x) = %v", addr, !want)
		}
	}
	if Within(nil, 0) || Within(m[:0], base) {
		t.Error("an empty mapping holds no address")
	}
}

// TestDisarmedFaultIsFatal runs itself in a process of its own: after the
// operation, a fault in the same memory ends the process as it always did.
func TestDisarmedFaultIsFatal(t *testing.T) {
	if os.Getenv("SHMGUARD_FATAL") == "1" {
		m := goneRegion(t)
		if guarded(m, func() { m[70000]++ }) == 0 {
			t.Fatal("no fault")
		}
		os.Stdout.WriteString("contained once\n")
		defer func() {
			if recover() != nil {
				os.Stdout.WriteString("recovered\n")
			}
		}()
		m[70000]++
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestDisarmedFaultIsFatal$")
	cmd.Env = append(os.Environ(), "SHMGUARD_FATAL=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "contained once") ||
		strings.Contains(string(out), "recovered\n") || !strings.Contains(string(out), "unexpected fault address") {
		t.Fatalf("err %v, output:\n%s", err, out)
	}
}

func TestGuardDoesNotAllocate(t *testing.T) {
	m, _ := region(t)
	if n := testing.AllocsPerRun(1000, func() { guardedLoad(m) }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

//go:noinline
func guardedLoad(m []byte) (addr uintptr) {
	defer contain(m, Arm(), &addr)
	return uintptr(m[4096])
}

func BenchmarkGuard(b *testing.B) {
	m := make([]byte, 8192)
	b.ReportAllocs()
	for b.Loop() {
		guardedLoad(m)
	}
}
