//go:build race

package dataplane

// raceEnabled reports whether this test binary was built with -race. The race
// detector costs roughly 20x, which matters for the long single-goroutine
// model checks: at the full budget they run for tens of minutes and give the
// detector nothing to inspect, and the cost is what kept this package from
// ever completing a race run at all.
const raceEnabled = true
