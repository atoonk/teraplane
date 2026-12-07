//go:build !amd64

package dataplane

import _ "unsafe" // for go:linkname

//go:linkname nanotime runtime.nanotime
func nanotime() int64

// cyclesNow returns runtime monotonic nanoseconds on non-amd64 (no portable
// TSC). The profiling accumulators are therefore in NANOSECONDS on these
// arches; the reporting layer names the unit via cyclesUnit. The real
// measurement box (EPYC amd64) uses the TSC path.
func cyclesNow() uint64 { return uint64(nanotime()) }

const cyclesUnit = "nanoseconds"
