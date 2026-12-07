// Package envknob resolves the daemon's environment knobs under one rule:
// a knob called <name> is read from TERAPLANE_<name>. One implementation so
// the prefix cannot drift per call site.
package envknob

import "os"

// Get returns the knob's value, or "" when it is not set.
func Get(name string) string { return os.Getenv("TERAPLANE_" + name) }

// GetOr returns the knob's value, or def when it is not set.
func GetOr(name, def string) string {
	if v := Get(name); v != "" {
		return v
	}
	return def
}
