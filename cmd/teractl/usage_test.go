package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// casesOf returns the first word of every `case "..."` at the top level of
// the switch in the named function of main.go: the commands that function
// dispatches. Aliases after the first ("bonds", "bond") are spellings, not
// commands, and are not asked for.
func casesOf(t *testing.T, src, fn string) []string {
	t.Helper()
	start := strings.Index(src, "\nfunc "+fn+"(")
	if start < 0 {
		t.Fatalf("main.go has no func %s", fn)
	}
	body := src[start+1:]
	if end := strings.Index(body, "\n}\n"); end >= 0 {
		body = body[:end]
	}
	var out []string
	for _, m := range regexp.MustCompile(`(?m)^\tcase "([^"]+)"`).FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	if len(out) < 5 {
		t.Fatalf("found %d cases in func %s: the test no longer reads the dispatch", len(out), fn)
	}
	return out
}

// The usage text is the only list of commands the binary carries. Three
// commands worked and were in it nowhere (`show bonds`, `show kubernetes`,
// `traffic capture`), and looking for them turned up five more (`show flows`,
// `show dpi`, `show applications`, `clear flows`, `clear bgp neighbor`). This
// holds the text to the switch statements, so the next command added without
// a usage line fails here.
func TestUsageNamesEveryCommand(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)

	for _, w := range casesOf(t, src, "run") {
		// At the start of a usage line, alone or in a `set|delete|...` group.
		re := regexp.MustCompile(`(?m)^  (?:[a-z-]+\|)*` + regexp.QuoteMeta(w) + `(?:[| ]|$)`)
		if !re.MatchString(usageText) {
			t.Errorf("the command %q is dispatched and the usage text has no line for it", w)
		}
	}
	// The views a `show` line names: the words of its command part, which ends
	// at the two spaces before the description. A word in a description does
	// not count.
	views := map[string]bool{}
	for _, line := range strings.Split(usageText, "\n") {
		rest, ok := strings.CutPrefix(line, "  show ")
		if !ok {
			continue
		}
		if i := strings.Index(rest, "  "); i >= 0 {
			rest = rest[:i]
		}
		for _, w := range regexp.MustCompile(`[a-z][a-z0-9-]*`).FindAllString(rest, -1) {
			views[w] = true
		}
	}
	for _, w := range casesOf(t, src, "show") {
		if !views[w] {
			t.Errorf("`show %s` is dispatched and the usage text does not name it", w)
		}
	}
	for _, line := range []string{
		"traffic gen ", "traffic sink ", "traffic capture ",
		"clear nat sessions ", "clear nat pcp ", "clear flows ", "clear bgp neighbor ",
	} {
		if !strings.Contains(usageText, "\n  "+line) {
			t.Errorf("the usage text has no line starting %q", line)
		}
	}

	// The test must be able to fail: a word only a description uses is not a view.
	if views["invariants"] || views["no-such-view"] || len(views) < 20 {
		t.Errorf("control: the view set is wrong (%d views)", len(views))
	}
}
