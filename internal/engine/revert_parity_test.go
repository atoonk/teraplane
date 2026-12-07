package engine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
	"testing"
)

// kindCasesOf returns the config.KindX names named by the cases of the
// `switch c.Kind` inside the named function.
func kindCasesOf(t *testing.T, fn *ast.FuncDecl) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	ast.Inspect(fn, func(n ast.Node) bool {
		sw, ok := n.(*ast.SwitchStmt)
		if !ok || sw.Tag == nil {
			return true
		}
		if sel, ok := sw.Tag.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Kind" {
			return true
		}
		for _, stmt := range sw.Body.List {
			cc, ok := stmt.(*ast.CaseClause)
			if !ok {
				continue
			}
			for _, e := range cc.List {
				sel, ok := e.(*ast.SelectorExpr)
				if !ok {
					continue
				}
				if strings.HasPrefix(sel.Sel.Name, "Kind") {
					out[sel.Sel.Name] = true
				}
			}
		}
		return true
	})
	return out
}

// TestRevertCoversEveryAppliedKind is the guard for the drift that motivated
// it. applyOne and revert are two switches over the same Kind set, maintained
// by hand: applyOne ends in `default: return error` so a new kind fails loudly
// there, but revert had no default at all and skipped unknown kinds in
// silence. KindMTU, KindVXLAN, KindTunnel and KindTable were all added to
// applyOne over time with no inverse, and nothing noticed.
//
// Reading the source is the point: any test that drove the two switches
// through a live runner would need a dataplane, and would still only cover
// whichever kinds the test happened to exercise.
func TestRevertCoversEveryAppliedKind(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "engine.go", nil, 0)
	if err != nil {
		t.Fatalf("parse engine.go: %v", err)
	}
	var applyOne, revert *ast.FuncDecl
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		switch fn.Name.Name {
		case "applyOne":
			applyOne = fn
		case "revert":
			revert = fn
		}
	}
	if applyOne == nil || revert == nil {
		t.Fatal("could not find applyOne and revert in engine.go")
	}
	applied := kindCasesOf(t, applyOne)
	reverted := kindCasesOf(t, revert)
	if len(applied) == 0 || len(reverted) == 0 {
		t.Fatalf("found no Kind cases (applyOne=%d revert=%d): the switches moved "+
			"and this test is no longer looking at them", len(applied), len(reverted))
	}

	var missing []string
	for k := range applied {
		if !reverted[k] {
			missing = append(missing, k)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("applyOne handles these kinds but revert has no case for them: %v\n"+
			"Every applied change needs an inverse, even if the inverse is an "+
			"explicit \"no undo needed\" case with the reason (docs/DESIGN-MGMT.md "+
			"section 6: each completed op records its inverse).", missing)
	}
}

// TestRevertHasADefault: the silence is the bug, not just the missing cases.
// Without a default, the next kind added to applyOne gets no inverse and no
// complaint — exactly how the four missing ones got in.
func TestRevertHasADefault(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "engine.go", nil, 0)
	if err != nil {
		t.Fatalf("parse engine.go: %v", err)
	}
	found := false
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "revert" {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			sw, ok := n.(*ast.SwitchStmt)
			if !ok || sw.Tag == nil {
				return true
			}
			if sel, ok := sw.Tag.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Kind" {
				return true
			}
			for _, stmt := range sw.Body.List {
				if cc, ok := stmt.(*ast.CaseClause); ok && cc.List == nil {
					found = true
				}
			}
			return true
		})
	}
	if !found {
		t.Fatal("revert's switch on c.Kind has no default case: an unhandled kind " +
			"would be skipped silently instead of reported as degraded")
	}
}
