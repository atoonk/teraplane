package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// TestNoHandlerAsksContentLengthWhetherABodyExists.
//
// Content-Length is -1 for a streamed request, so gating a body read on
// `r.ContentLength > 0` silently discards the body of any client that does not
// buffer its request first. It cost a commit its confirmSeconds (an
// auto-rollback the operator believed they had armed), a RIB source its
// distance, a port its address, and an LB agent its lease TTL -- four handlers
// with the same two lines, found in two rounds because the first fix chased
// instances instead of the shape.
//
// Whether a body is present is decided by reading it: io.EOF means absent.
func TestNoHandlerAsksContentLengthWhetherABodyExists(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkgs {
		for _, f := range p.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "ContentLength" {
					return true
				}
				t.Errorf("%s: reads r.ContentLength. A streamed request reports -1, "+
					"so anything decided from it drops that client's body. Decide "+
					"whether a body is present by reading it and treating io.EOF as "+
					"absent (see configCommit).", fset.Position(sel.Pos()))
				return true
			})
		}
	}
}

// TestTextBodiesAreBoundedNotTruncated: a LimitReader cuts an oversized body
// off and hands the prefix on as though it were the whole thing. For the
// line-oriented set-line form that prefix is perfectly valid, so a large batch
// applied the part that fit and discarded the rest under a 200.
func TestTextBodiesAreBoundedNotTruncated(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkgs {
		for _, f := range p.Files {
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "LimitReader" || len(call.Args) == 0 {
					return true
				}
				// Only request bodies matter; a LimitReader over a response or
				// a file is a different question.
				if !strings.Contains(exprString(call.Args[0]), "r.Body") {
					return true
				}
				t.Errorf("%s: bounds a request body with io.LimitReader, which "+
					"TRUNCATES. Use http.MaxBytesReader so an oversized body is "+
					"refused (413) instead of silently becoming a shorter one.",
					fset.Position(call.Pos()))
				return true
			})
		}
	}
}

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		return exprString(v.X) + "." + v.Sel.Name
	case *ast.Ident:
		return v.Name
	}
	return ""
}
