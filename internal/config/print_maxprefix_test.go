package config

import (
	"strings"
	"testing"
)

// A neighbor whose only setting was a prefix limit kept it in memory and lost
// it in the config file a commit writes.
func TestPrintKeepsLoneMaxPrefix(t *testing.T) {
	const line = "max-prefix 100 threshold 80 warn-only;"
	c, err := Parse("test", "routing { bgp { local-as 1; router-id 10.0.0.1; neighbor 10.0.0.4 { peer-as 2; "+line+" } } }")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(Print(c), line) {
		t.Fatal(Print(c))
	}
}
