package vhostuser

import (
	"fmt"

	"github.com/atoonk/teraplane/internal/shmguard"
	"golang.org/x/sys/unix"
)

// A memRegion is one mapped slice of guest RAM, registered by SET_MEM_TABLE.
// QEMU gives us, per region: the guest physical address it starts at, its size,
// the address it lives at in QEMU's own address space (userspace/HVA), the
// offset within the passed fd to mmap, and the fd. We mmap the fd and keep the
// mapping keyed by BOTH gpa and hva, because descriptor buffers are addressed by
// guest-physical address while the vring rings (from SET_VRING_ADDR) are
// addressed by QEMU userspace address.
type memRegion struct {
	gpa  uint64 // guest physical address of the region start
	hva  uint64 // QEMU userspace address of the region start
	size uint64 // region length in bytes
	mem  []byte // our mmap of the region (len == size)
}

// memTable is the set of regions for one connection. Every guest-memory access
// in the vring engine goes through translateGPA / translateHVA below, which are
// the ONE bounds-checked choke point: an out-of-range or overflowing address
// from an untrusted frontend yields (nil,false), never an out-of-bounds slice.
type memTable struct {
	regions []memRegion
}

// The largest single region we will map. Guest RAM regions are legitimately
// large (GiBs), but we cap to reject an absurd/hostile size and to bound
// address-space use.
const maxRegionSize = uint64(1) << 40 // 1 TiB

// setMemTable parses a SET_MEM_TABLE payload plus its fds and mmaps every region.
// On any error it unmaps whatever it already mapped and closes all fds, so a
// malformed table never leaks. The caller must have validated len(fds).
//
// Payload layout (struct vhost_user_memory): u32 nregions, u32 pad, then
// nregions * {u64 gpa, u64 size, u64 hva, u64 mmap_offset}.
func newMemTable(payload []byte, fds []int) (*memTable, error) {
	defer closeAll(fds) // we dup into mmap; the fds themselves are ours to close
	if len(payload) < 8 {
		return nil, fmt.Errorf("mem table: short header")
	}
	n := int(le.Uint32(payload[0:4]))
	if n < 0 || n > maxRegions {
		return nil, fmt.Errorf("mem table: %d regions out of range (max %d)", n, maxRegions)
	}
	if len(fds) != n {
		return nil, fmt.Errorf("mem table: %d regions but %d fds", n, len(fds))
	}
	const recSize = 32
	if len(payload) < 8+n*recSize {
		return nil, fmt.Errorf("mem table: truncated (%d bytes, need %d)", len(payload), 8+n*recSize)
	}
	t := &memTable{}
	for i := 0; i < n; i++ {
		off := 8 + i*recSize
		gpa := le.Uint64(payload[off : off+8])
		size := le.Uint64(payload[off+8 : off+16])
		hva := le.Uint64(payload[off+16 : off+24])
		mmapOff := le.Uint64(payload[off+24 : off+32])
		if size == 0 || size > maxRegionSize {
			t.unmap()
			return nil, fmt.Errorf("mem region %d: size %d out of range", i, size)
		}
		// address ranges must not wrap uint64.
		if gpa+size < gpa || hva+size < hva || mmapOff+size < mmapOff {
			t.unmap()
			return nil, fmt.Errorf("mem region %d: address range overflows", i)
		}
		// mmapping past the fd's real length would fault (SIGBUS) on access:
		// cross-check against the fd size. A file that shrinks later is
		// Server.contain's.
		var st unix.Stat_t
		if err := unix.Fstat(fds[i], &st); err != nil {
			t.unmap()
			return nil, fmt.Errorf("mem region %d: fstat: %w", i, err)
		}
		if st.Size < 0 || mmapOff+size > uint64(st.Size) {
			t.unmap()
			return nil, fmt.Errorf("mem region %d: [%d,%d) exceeds fd size %d (would SIGBUS)", i, mmapOff, mmapOff+size, st.Size)
		}
		mem, err := unix.Mmap(fds[i], int64(mmapOff), int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			t.unmap()
			return nil, fmt.Errorf("mem region %d: mmap: %w", i, err)
		}
		t.regions = append(t.regions, memRegion{gpa: gpa, hva: hva, size: size, mem: mem})
	}
	return t, nil
}

// sameLayout reports whether a SET_MEM_TABLE payload describes the identical
// region layout (gpa/size/hva) already mapped. QEMU re-sends the (unchanged)
// memory table during multiqueue vhost_dev init; such a re-send must be accepted
// as a no-op, never remapped under a running worker. The fds differ each time and
// are irrelevant to the guest-visible layout, so they are not compared.
func (t *memTable) sameLayout(payload []byte) bool {
	if t == nil || len(payload) < 8 {
		return false
	}
	n := int(le.Uint32(payload[0:4]))
	const recSize = 32
	if n != len(t.regions) || len(payload) < 8+n*recSize {
		return false
	}
	for i := 0; i < n; i++ {
		off := 8 + i*recSize
		if t.regions[i].gpa != le.Uint64(payload[off:off+8]) ||
			t.regions[i].size != le.Uint64(payload[off+8:off+16]) ||
			t.regions[i].hva != le.Uint64(payload[off+16:off+24]) {
			return false
		}
	}
	return true
}

func (t *memTable) unmap() {
	if t == nil {
		return
	}
	for _, r := range t.regions {
		_ = unix.Munmap(r.mem)
	}
	t.regions = nil
}

// maps reports whether addr is in our mapping of one of the regions: the
// address a fault carries, not a guest's. It reads the mappings' bounds and
// none of their contents.
func (t *memTable) maps(addr uintptr) bool {
	if t == nil {
		return false
	}
	for i := range t.regions {
		if shmguard.Within(t.regions[i].mem, addr) {
			return true
		}
	}
	return false
}

// translateGPA maps a guest-physical address span [gpa, gpa+ln) to a host byte
// slice, or (nil,false) if it does not lie wholly within a single mapped region.
// This is the sole gateway for descriptor-buffer access — descriptor addresses
// are guest-controlled and hostile.
func (t *memTable) translateGPA(gpa uint64, ln uint64) ([]byte, bool) {
	if ln == 0 || gpa+ln < gpa { // zero-length or wrapping
		return nil, false
	}
	for i := range t.regions {
		r := &t.regions[i]
		if gpa >= r.gpa && gpa+ln <= r.gpa+r.size {
			off := gpa - r.gpa
			return r.mem[off : off+ln], true
		}
	}
	return nil, false
}

// translateHVA maps a QEMU-userspace address span to a host byte slice — used
// once per vring at setup to resolve the desc/avail/used ring addresses from
// SET_VRING_ADDR. Same bounds discipline as translateGPA.
func (t *memTable) translateHVA(hva uint64, ln uint64) ([]byte, bool) {
	if ln == 0 || hva+ln < hva {
		return nil, false
	}
	for i := range t.regions {
		r := &t.regions[i]
		if hva >= r.hva && hva+ln <= r.hva+r.size {
			off := hva - r.hva
			return r.mem[off : off+ln], true
		}
	}
	return nil, false
}
