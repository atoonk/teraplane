package config

import (
	"os"
	"testing"
)

// The README sends a new user to examples/teraplane.conf.example, so it has to
// be a config the daemon accepts.
func TestExampleConfigValidates(t *testing.T) {
	const path = "../../examples/teraplane.conf.example"
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(path, string(text))
	if err != nil {
		t.Fatalf("the example config does not parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("the example config does not validate: %v", err)
	}
}
