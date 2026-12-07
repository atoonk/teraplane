//go:build amd64

package dataplane

// rdtsc reads the CPU timestamp counter (implemented in cycles_amd64.s).
func rdtsc() uint64

// cyclesNow returns a monotonic cycle count for per-node profiling. On amd64
// this is the TSC (true cycles); see cycles_fallback.go for other arches,
// where the unit is nanoseconds instead. The gated profiling path
// (RunPending under dp.profiling) is the only caller.
func cyclesNow() uint64 { return rdtsc() }

// cyclesUnit names the unit cyclesNow returns, for reporting.
const cyclesUnit = "tsc-cycles"
