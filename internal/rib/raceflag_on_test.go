//go:build race

package rib

// raceEnabled reports whether this test binary was built with -race, where the
// property tests run fewer seeds.
const raceEnabled = true
