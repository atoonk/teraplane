package dataplane

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The FIB scale card: what the trie costs at a given table size, and what it
// keeps after the routes are gone. A measurement, so it runs only when asked:
//
//	TP_SCALE=10000,100000,1000000 go test ./internal/dataplane -run TestFibScaleCard -v
func TestFibScaleCard(t *testing.T) {
	sizes := fibScaleSizes(t)
	if sizes == nil {
		t.Skip("set TP_SCALE=10000,100000,... to run")
	}
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	fmt.Printf("%-4s %-9s %10s %9s %10s %10s %10s %10s %8s %12s %10s\n", "fam", "routes", "load",
		"B/route", "add /0", "del /0", "add /8", "del /8", "plies", "plies after", "B after")
	for _, n := range sizes {
		// IPv4: n /24s spread the way a transit table is (every /24 of a
		// contiguous block), a default and a /8 added and removed on top.
		{
			h0 := heap()
			f := newV4Fib(0)
			t0 := time.Now()
			for i := 0; i < n; i++ {
				f.Insert(fibScaleV4(i), 24, 2)
			}
			load := time.Since(t0)
			per := (heap() - h0) / int64(n)
			add0 := timeIt(func() { f.Insert(0, 0, 3) })
			del0 := timeIt(func() { f.Delete(0, 0) })
			add8 := timeIt(func() { f.Insert(uint32(60)<<24, 8, 4) })
			del8 := timeIt(func() { f.Delete(uint32(60)<<24, 8) })
			plies := len(f.plies)
			for i := 0; i < n; i++ {
				f.Delete(fibScaleV4(i), 24)
			}
			after := heap() - h0
			fmt.Printf("%-4s %-9d %10s %9d %10s %10s %10s %10s %8d %12d %10d\n", "v4", n, rdd(load), per,
				rdd(add0), rdd(del0), rdd(add8), rdd(del8), plies, f.livePlies(), after)
			runtime.KeepAlive(f)
		}
		{
			h0 := heap()
			f := newV6Fib(0)
			t0 := time.Now()
			for i := 0; i < n; i++ {
				f.Insert(fibScaleV6(i), 48, 2)
			}
			load := time.Since(t0)
			per := (heap() - h0) / int64(n)
			add0 := timeIt(func() { f.Insert(IP6{}, 0, 3) })
			del0 := timeIt(func() { f.Delete(IP6{}, 0) })
			add8 := timeIt(func() { f.Insert(ip6(0x2a), 8, 4) })
			del8 := timeIt(func() { f.Delete(ip6(0x2a), 8) })
			plies := len(f.plies)
			for i := 0; i < n; i++ {
				f.Delete(fibScaleV6(i), 48)
			}
			after := heap() - h0
			fmt.Printf("%-4s %-9d %10s %9d %10s %10s %10s %10s %8d %12d %10d\n", "v6", n, rdd(load), per,
				rdd(add0), rdd(del0), rdd(add8), rdd(del8), plies, f.livePlies(), after)
			runtime.KeepAlive(f)
		}
	}
}

// TestFibHostRouteChurnCard: host routes come and go (ARP/ND glean, /32s from
// a peer). The table never holds more than `live` of them, but each lands in
// a different /24 (or a different interface ID), so each needs plies of its
// own. The card shows what the trie holds after `rounds` of churn.
//
//	TP_SCALE=100000 go test ./internal/dataplane -run TestFibHostRouteChurnCard -v
func TestFibHostRouteChurnCard(t *testing.T) {
	sizes := fibScaleSizes(t)
	if sizes == nil {
		t.Skip("set TP_SCALE=<hosts churned> to run")
	}
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	const live = 1000
	fmt.Printf("%-4s %-10s %6s %10s %12s %12s\n", "fam", "churned", "live", "plies", "heap MB", "B/churned")
	for _, n := range sizes {
		{
			h0 := heap()
			f := newV4Fib(0)
			host := func(i int) uint32 { return uint32(100)<<24 | uint32(i)<<8 | 1 } // one host per /24
			for i := 0; i < n; i++ {
				f.Insert(host(i), 32, 2)
				if i >= live {
					f.Delete(host(i-live), 32)
				}
			}
			h := heap() - h0
			fmt.Printf("%-4s %-10d %6d %10d %12.1f %12d\n", "v4", n, f.Routes(), f.livePlies(), float64(h)/1e6, h/int64(n))
			runtime.KeepAlive(f)
		}
		{
			h0 := heap()
			f := newV6Fib(0)
			// One /64, interface IDs that differ in every byte (privacy
			// addresses): a multiplicative hash of the index.
			host := func(i int) IP6 {
				x := uint64(i+1) * 0x9E3779B97F4A7C15
				a := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 1)
				for b := 0; b < 8; b++ {
					a[8+b] = byte(x >> (8 * b))
				}
				return a
			}
			for i := 0; i < n; i++ {
				f.Insert(host(i), 128, 2)
				if i >= live {
					f.Delete(host(i-live), 128)
				}
			}
			h := heap() - h0
			fmt.Printf("%-4s %-10d %6d %10d %12.1f %12d\n", "v6", n, f.Routes(), f.livePlies(), float64(h)/1e6, h/int64(n))
			runtime.KeepAlive(f)
		}
	}
}

func timeIt(fn func()) time.Duration {
	t0 := time.Now()
	fn()
	return time.Since(t0)
}

func rdd(d time.Duration) string {
	switch {
	case d >= time.Second:
		return d.Round(10 * time.Millisecond).String()
	case d >= time.Millisecond:
		return d.Round(10 * time.Microsecond).String()
	}
	return d.Round(100 * time.Nanosecond).String()
}

func fibScaleSizes(t *testing.T) []int {
	v := os.Getenv("TP_SCALE")
	if v == "" {
		return nil
	}
	var out []int
	for _, f := range strings.Split(v, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n <= 0 {
			t.Fatalf("TP_SCALE: bad size %q", f)
		}
		out = append(out, n)
	}
	return out
}
