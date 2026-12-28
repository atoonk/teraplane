//go:build !amd64

package dataplane

// prefetchLines does nothing here: the packets wait for memory one by one.
func prefetchLines(p *uintptr, n int) {}
