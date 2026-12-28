//go:build amd64

package dataplane

// prefetchLines asks the CPU for the cache lines at n addresses, and does not wait
// for them (implemented in prefetch_amd64.s).
//
//go:noescape
func prefetchLines(p *uintptr, n int)
