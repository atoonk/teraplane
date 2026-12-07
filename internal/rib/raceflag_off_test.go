//go:build !race

package rib

// raceEnabled is false in an ordinary build; see the //go:build race twin.
const raceEnabled = false
