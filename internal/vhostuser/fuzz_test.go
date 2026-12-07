package vhostuser

import (
	"testing"

	"golang.org/x/sys/unix"
)

// FuzzHandle drives arbitrary control messages through the handshake state
// machine (protocol codec, mem-table header parsing, all SET_VRING_* parsers).
// The device's reply socket is drained. The oracle: never panic on any input.
func FuzzHandle(f *testing.F) {
	f.Add(byte(reqGetFeatures), []byte(nil))
	f.Add(byte(reqSetFeatures), make([]byte, 8))
	f.Add(byte(reqSetVringNum), []byte{1, 0, 0, 0, 0, 1, 0, 0})
	f.Add(byte(reqSetVringAddr), make([]byte, 40))
	f.Add(byte(reqSetMemTable), make([]byte, 8+32))
	f.Add(byte(reqSetVringKick), []byte{0, 1, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, reqByte byte, payload []byte) {
		if len(payload) > maxPayload {
			return
		}
		a, b, err := socketpair()
		if err != nil {
			t.Skip()
		}
		defer unix.Close(b)
		go drainFd(b)
		d := newDevice(&msgConn{fd: a})
		defer d.close()
		h := header{req: request(reqByte), flags: flagVersion1, size: uint32(len(payload))}
		_ = d.handle(h, payload, nil) // must not panic
	})
}

// FuzzVringReceive fuzzes the split-vring engine directly: arbitrary bytes become
// the descriptor table, avail ring, and used ring of a small queue backed by one
// memory region, and receive() is run over them. Every descriptor addr/len is
// guest-controlled; the oracle is no panic and no out-of-bounds access (the
// translator + chain bounds must contain any input).
func FuzzVringReceive(f *testing.F) {
	f.Add(make([]byte, 4096))
	f.Fuzz(func(t *testing.T, mem []byte) {
		const num = 16
		region := make([]byte, 1<<16)
		copy(region, mem) // fuzzed content fills the ring/descriptor area
		mt := &memTable{regions: []memRegion{{gpa: 0, hva: 0, size: uint64(len(region)), mem: region}}}
		v := newVring()
		v.num, v.haveNum = num, true
		v.descHVA = 0
		v.availHVA = num * 16
		v.usedHVA = num*16 + (4 + num*2 + 2)
		v.haveAddr = true
		if !v.resolve(mt) {
			return
		}
		v.enabled = true
		v.active.Store(true) // worker-visible gate (ready() reads this)
		// Also exercise transmit against the fuzzed writable ring. csumRX+gsoRX true
		// so the fuzzed virtio-net header drives BOTH the checksum-completion path
		// (csum_start/csum_offset) and the GSO segmentation path (gso_type/gso_size/
		// hdr_len) — the OOB oracle covers all those untrusted fields.
		prevGate := SetGSOPassthrough(true) // fuzz the DIRECT RX path too
		v.receive(mt, netHdrLenMerge, true, true, nil, 64,
			func([]byte, gsoMeta) bool { return true },
			func(segs [][]byte, skip, total int, _ gsoMeta) bool { // consume the views
				n := -skip
				for _, sg := range segs {
					n += len(sg)
				}
				return n == total
			})
		SetGSOPassthrough(prevGate)
		i := 0
		v.transmit(mt, netHdrLenMerge, make([]byte, netHdrLenMerge), func() ([]byte, bool) {
			if i < 4 {
				i++
				return ethFrame(1, 100), true
			}
			return nil, false
		})
		// GSO passthrough egress: multi-buffer scatter TX over the fuzzed
		// (untrusted) writable descriptors. writableCapValidated/writeIntoSrcs must
		// contain any input; the oracle is no panic / no OOB write.
		v.transmitMergedSrcs(mt, [][]byte{make([]byte, netHdrLenMerge), make([]byte, 5000)})
	})
}

func socketpair() (int, int, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, -1, err
	}
	return fds[0], fds[1], nil
}

func drainFd(fd int) {
	buf := make([]byte, 4096)
	for {
		if _, err := unix.Read(fd, buf); err != nil {
			return
		}
	}
}
