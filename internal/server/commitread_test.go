package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// TestNoHandlerReadsTheGenerationAfterCommitting.
//
// The generation a commit response carries is the number a client sends back
// as its next If-Match. Reading it from ActiveConfig() AFTER the commit
// returned takes it from outside the lock that produced it: another commit
// landing in between gives the response one commit's changes and another
// commit's generation, and the client then guards its next write with a
// generation it never based anything on.
//
// The race is narrow enough that I could not make it reproduce (32 concurrent
// commits, -race, twenty runs), which is exactly why this is a structural
// check rather than a behavioural one. The property is not "it rarely
// happens", it is "the response is built from what the engine returned".
func TestNoHandlerReadsTheGenerationAfterCommitting(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}

	commits := map[string]bool{"Commit": true, "CommitIsolated": true}
	checked := 0
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, d := range f.Decls {
				fn, ok := d.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				// Where in this function does a commit happen (earliest), and
				// where is ActiveConfig read (latest)?
				var firstCommit, lastRead token.Pos
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					switch {
					case commits[sel.Sel.Name] && isEngineRecv(sel.X):
						if !firstCommit.IsValid() || call.Pos() < firstCommit {
							firstCommit = call.Pos()
						}
					case sel.Sel.Name == "ActiveConfig":
						if call.Pos() > lastRead {
							lastRead = call.Pos()
						}
					}
					return true
				})
				if !firstCommit.IsValid() {
					continue
				}
				checked++
				if lastRead > firstCommit {
					t.Errorf("%s: %s reads ActiveConfig() at %s, after committing at %s. "+
						"Report what the commit returned instead; a commit landing in "+
						"between makes that read somebody else's generation.",
						fset.Position(lastRead), fn.Name.Name,
						fset.Position(lastRead), fset.Position(firstCommit))
				}
			}
		}
	}
	if checked < 4 {
		t.Fatalf("only %d committing handlers found; this check is no longer "+
			"reading the handlers it is meant to protect", checked)
	}
	t.Logf("%d committing handlers, none re-reading the generation afterwards", checked)
}

// isEngineRecv reports whether the receiver looks like the engine (s.engine).
func isEngineRecv(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "engine"
}
