package robustness

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// HugePool is a source of 2 MiB hugepages that holds size bytes and no more:
// a hugetlbfs of its own, mounted nowhere. It shows whether somebody gives
// pages back, without using up the machine's. open makes a new, empty file in
// it. An error means the machine has no hugepages for it, or does not let us.
func HugePool(size int64) (open func() (int, error), release func(), err error) {
	fs, err := unix.Fsopen("hugetlbfs", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return nil, nil, err
	}
	defer unix.Close(fs)
	for _, kv := range [][2]string{{"pagesize", "2M"}, {"size", strconv.FormatInt(size, 10)}} {
		if err := unix.FsconfigSetString(fs, kv[0], kv[1]); err != nil {
			return nil, nil, err
		}
	}
	if err := unix.FsconfigCreate(fs); err != nil {
		return nil, nil, err
	}
	mnt, err := unix.Fsmount(fs, unix.FSMOUNT_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	open = func() (int, error) {
		return unix.Openat(mnt, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	}
	fd, err := open()
	if err == nil {
		// The pages have to be there now, not only be allowed.
		var m []byte
		if err = unix.Ftruncate(fd, size); err == nil {
			if m, err = unix.Mmap(fd, 0, int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED); err == nil {
				err = unix.Munmap(m)
			}
		}
		unix.Close(fd)
	}
	if err != nil {
		unix.Close(mnt)
		return nil, nil, err
	}
	return open, func() { unix.Close(mnt) }, nil
}
