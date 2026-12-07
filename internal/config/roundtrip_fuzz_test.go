package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The config parser against arbitrary text.
//
//  1. Parse never panics, whatever the bytes.
//  2. For every input that parses AND validates, the printer's output reads
//     back (ReadsBack: parses, and prints to the same text again).
//  3. With CONFIG_FUZZ_DEEP=1: the config read back from the printed text is
//     reflect.DeepEqual to the config the parser produced after one
//     print/parse normalisation round (a statement the printer drops is
//     lost by the first commit).
//
// Run: go test ./internal/config -run '^$' -fuzz FuzzConfigRoundTrip -fuzztime 8m -parallel 8
func FuzzConfigRoundTrip(f *testing.F) {
	f.Add(writebackCorpus)
	f.Add(diffCorpus)
	for _, root := range []string{"../../examples", "../../synthetic-e2e-tests"} {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".conf") {
				if b, err := os.ReadFile(p); err == nil && len(b) < 6000 {
					f.Add(string(b))
				}
			}
			return nil
		})
	}
	deep := os.Getenv("CONFIG_FUZZ_DEEP") != ""
	f.Fuzz(func(t *testing.T, text string) {
		c, err := Parse("fuzz", text)
		if err != nil {
			return
		}
		if err := Validate(c); err != nil {
			return
		}
		printed := Print(c)
		if err := ReadsBack(printed); err != nil {
			t.Fatalf("parses and validates, but the printed form does not read back: %v\n--- input ---\n%s\n--- printed ---\n%s", err, text, printed)
		}
		back, err := Parse("fuzz", printed)
		if err != nil {
			t.Fatalf("printed form does not parse: %v", err)
		}
		if err := Validate(back); err != nil {
			t.Fatalf("valid config prints to an INVALID one: %v\n--- input ---\n%s\n--- printed ---\n%s", err, text, printed)
		}
		if deep {
			// One normalisation round, then the model must be a fixed point.
			back2, err := Parse("fuzz", Print(back))
			if err != nil {
				t.Fatalf("second round does not parse: %v", err)
			}
			if !reflect.DeepEqual(back, back2) {
				t.Fatalf("model is not a fixed point of print/parse\n--- printed ---\n%s", printed)
			}
		}
	})
}
