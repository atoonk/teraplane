package runner

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// routeWriters is every place in the product, outside the dataplane package
// itself, that may write or delete a route in the forwarding table, by file
// and function, with what it writes. docs/DESIGN-RIB.md ("Who writes the
// forwarding table") is the same list in prose.
//
// The rule it guards: a route is the RIB's to install. Whatever configures or
// learns one hands it to the RIB as a source and the RIB's selection reaches
// the forwarding table through Runner.ApplyRoutes. The writers below are the
// exceptions, and each is one because the route is not a routing decision: it
// is the address an interface holds, which the RIB mirrors and never installs.
//
// Before November 2026 there were five more (discard statics, next-table
// leaks, GRE and WireGuard tunnel routes, the tailnet ranges). Each wrote the
// same slots as the RIB with no arbiter, and each was the cause of a route
// that vanished or a route that stayed. A new writer added here needs the same
// argument the existing ones have, and a mirror in the RIB.
var routeWriters = map[string]map[string]string{
	"internal/runner/runner.go": {
		"ApplyRoutes":  "the RIB's selection: the one writer of routes",
		"addAddr":      "an interface address: its connected route (the RIB holds a mirror)",
		"delConnected": "an interface address removed: its connected route",
	},
	"internal/runner/ephemeral_port.go": {
		"AttachPort": "a CNI pod port: the pod's /32 on its own interface, a connected route in all but name",
		"DetachPort": "the same /32, withdrawn with the port",
	},
}

// routeWriterTools are programs that build a dataplane of their own, with no
// engine and no RIB, to measure it. They are not the product. (The programs
// under examples/ are the same kind and are not read at all: the scan covers
// internal/ and cmd/.)
var routeWriterTools = []string{
	"cmd/fwdbench/",
	"cmd/stageprofile/",
}

var routeWriterName = regexp.MustCompile(`^(Add|Delete|Remove|Update|Restore)[A-Za-z0-9]*(Route|Connected)`)

// dataplaneRouteWriters is the set of *dataplane.Dataplane methods that write
// or delete a route, taken from the type so a new method is in the set the
// day it is added.
func dataplaneRouteWriters(t *testing.T) map[string]bool {
	t.Helper()
	set := map[string]bool{}
	typ := reflect.TypeOf((*dataplane.Dataplane)(nil))
	for i := 0; i < typ.NumMethod(); i++ {
		if n := typ.Method(i).Name; routeWriterName.MatchString(n) {
			set[n] = true
		}
	}
	// The scan below is only as good as this set: name the ones every path
	// depends on, so a rename that empties the set fails here and not never.
	for _, must := range []string{
		"AddRouteV4MultiLabelsIn", "AddRoute6MultiLabelsIn",
		"AddRouteV4Discard", "AddRouteV4NextTable", "AddRouteViaTunnelIn4",
		"DeleteRouteV4ByFib", "DeleteRoute6ByFib",
		"AddConnectedV4", "AddConnected6", "RemoveConnected4", "RemoveConnected6",
		"AddRouteV4", "DeleteHostRouteV4",
	} {
		if !set[must] {
			t.Fatalf("dataplane.Dataplane has no method %s: the route-writer set is stale", must)
		}
	}
	return set
}

// TestRoutesAreWrittenOnlyByTheListedWriters reads the product's source and
// fails when a function outside the list above names a dataplane route writer,
// and when a function on the list no longer does.
func TestRoutesAreWrittenOnlyByTheListedWriters(t *testing.T) {
	writers := dataplaneRouteWriters(t)
	root := filepath.Join("..", "..")

	type site struct{ file, fn string }
	found := map[site][]string{} // site -> "Method (line N)"
	files := 0
	for _, top := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if rel == "internal/dataplane" {
					return filepath.SkipDir // the forwarding table itself
				}
				return nil
			}
			if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
				return nil
			}
			for _, tool := range routeWriterTools {
				if strings.HasPrefix(rel, tool) {
					return nil
				}
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			files++
			for _, decl := range f.Decls {
				fn := "(package level)"
				if fd, ok := decl.(*ast.FuncDecl); ok {
					fn = fd.Name.Name
				}
				// Any mention of a writer counts, called or not: a method
				// value handed to a helper writes a route just the same.
				ast.Inspect(decl, func(n ast.Node) bool {
					sel, ok := n.(*ast.SelectorExpr)
					if !ok || !writers[sel.Sel.Name] {
						return true
					}
					s := site{rel, fn}
					found[s] = append(found[s], fmt.Sprintf("%s (line %d)", sel.Sel.Name, fset.Position(sel.Sel.Pos()).Line))
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 100 {
		t.Fatalf("read %d source files: the scan is looking in the wrong place", files)
	}
	if len(found[site{"internal/runner/runner.go", "ApplyRoutes"}]) == 0 {
		t.Fatal("the scan found no route write in Runner.ApplyRoutes: it cannot see calls at all")
	}

	var unlisted []string
	for s, calls := range found {
		if _, ok := routeWriters[s.file][s.fn]; !ok {
			unlisted = append(unlisted, fmt.Sprintf("%s: func %s uses %s", s.file, s.fn, strings.Join(calls, ", ")))
		}
	}
	sort.Strings(unlisted)
	for _, u := range unlisted {
		t.Errorf("a route is written outside the RIB and outside the list of writers:\n  %s\n"+
			"  Hand the route to the RIB as a source (internal/engine/routes.go), or add the function to\n"+
			"  routeWriters and to docs/DESIGN-RIB.md with the reason it is not a routing decision.", u)
	}
	for file, fns := range routeWriters {
		for fn := range fns {
			if len(found[site{file, fn}]) == 0 {
				t.Errorf("%s: func %s is on the list of route writers and writes no route: take it off the list", file, fn)
			}
		}
	}
}
