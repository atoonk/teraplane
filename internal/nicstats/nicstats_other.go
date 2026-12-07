//go:build !linux

package nicstats

// Drops is Linux-only (ethtool ioctl); elsewhere there is no such counter.
func Drops(ifname string) uint64 { return 0 }
