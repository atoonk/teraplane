// Package shmtest is for tests that take shared memory away from a driver
// while it runs.
package shmtest

import "sync"

// Gate decides whether memory may go away in the middle of an operation on
// it. In an ordinary build it may, at any instruction. Under the race
// detector it may only between operations: there an atomic operation is a
// call into C, which tries the address first and then uses it, and a page
// lost between the two faults in C code, which no Go program survives.
//
// The operations of every goroutine that uses the memory go through Use, and
// the truncation through Take.
type Gate struct{ mu sync.RWMutex }

func (g *Gate) Use(f func()) {
	if raceEnabled {
		g.mu.RLock()
		defer g.mu.RUnlock()
	}
	f()
}

func (g *Gate) Take(f func()) {
	if raceEnabled {
		g.mu.Lock()
		defer g.mu.Unlock()
	}
	f()
}
