package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// notGuarded lists the mutating endpoints that deliberately do not honour
// If-Match, each with the reason. They change runtime state -- sessions,
// counters, attached ports, RIB-source contents -- which the config generation
// does not describe, so there is no generation for a caller to match against
// and nothing an optimistic guard could protect.
//
// RFC 9110 lets a server ignore a precondition it does not implement for a
// resource, which is what these do. The docs say which endpoints honour it
// (docs-site/operations/rest-api.mdx) so a client is not left assuming.
var notGuarded = map[string]string{
	"configValidate":        "read-only: validates the candidate, changes nothing",
	"forwardingExplain":     "read-only: explains a lookup",
	"ping":                  "sends packets; touches no config",
	"traceArm":              "arms a per-request trace; runtime state",
	"natLoggingTest":        "emits a test log record",
	"flowExportTest":        "emits a test flow record",
	"natClearSessions":      "clears the NAT session table; runtime state",
	"natClearPCP":           "clears the PCP lease table; runtime state",
	"flowsClear":            "clears the flow table; runtime state",
	"bgpClear":              "resets a BGP session or re-runs its policy; session state, not config",
	"geoipDownload":         "fetches a database file",
	"ribSourcePut":          "RIB source registration; not part of the config generation",
	"ribSourceDelete":       "RIB source registration; not part of the config generation",
	"ribRoutes":             "learned routes from a routing daemon; its own source-scoped state",
	"ribRouteDelete":        "learned routes from a routing daemon; its own source-scoped state",
	"portAttach":            "attaches a port at runtime",
	"portDetach":            "detaches a port at runtime",
	"portPolicySet":         "runtime port policy",
	"portPolicyClear":       "runtime port policy",
	"prefixSetPut":          "runtime prefix-set contents",
	"prefixSetPatch":        "runtime prefix-set contents",
	"prefixSetDelete":       "runtime prefix-set contents",
	"lbAgentPut":            "load-balancer agent registration; runtime",
	"lbAgentDelete":         "load-balancer agent registration; runtime",
	"lbBackendsSync":        "backend set from an agent; runtime",
	"forwardingAdminPut":    "administrative member state; runtime",
	"forwardingAdminDelete": "administrative member state; runtime",
	"captureArm":            "arms a packet capture; runtime state",
}

// TestEveryMutatingEndpointDecidesAboutIfMatch reads the route table and each
// handler out of the source. An endpoint that changes the configuration must
// call s.ifMatch; one that does not must say why here.
//
// The point is that adding a mutating endpoint cannot quietly land on the
// unguarded side. A handler that accepts If-Match and ignores it is worse than
// one that never offered it: the client believes its write was guarded.
func TestEveryMutatingEndpointDecidesAboutIfMatch(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*ast.File{}
	for _, p := range pkgs {
		for name, f := range p.Files {
			files[filepath.Base(name)] = f
		}
	}

	// Which handlers call s.ifMatch, by function name.
	guards := map[string]bool{}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				return true
			}
			ast.Inspect(fn.Body, func(m ast.Node) bool {
				sel, ok := m.(*ast.SelectorExpr)
				if ok && sel.Sel.Name == "ifMatch" {
					guards[fn.Name.Name] = true
				}
				return true
			})
			return true
		})
	}

	// Every route registered for a mutating method.
	mutating := map[string]bool{"POST": true, "PUT": true, "PATCH": true, "DELETE": true}
	seen := 0
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "HandleFunc" {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			pattern, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			method, _, ok := strings.Cut(pattern, " ")
			if !ok || !mutating[method] {
				return true
			}
			handler := handlerName(call.Args[1])
			if handler == "" {
				t.Errorf("%s: could not work out which function handles this; "+
					"the check cannot see it, so it cannot protect it", pattern)
				return true
			}
			seen++
			reason, exempt := notGuarded[handler]
			switch {
			case guards[handler] && exempt:
				t.Errorf("%s (%s) both calls s.ifMatch and is listed as not guarded (%q); "+
					"one of the two is out of date", pattern, handler, reason)
			case !guards[handler] && !exempt:
				t.Errorf("%s (%s) changes something and does not call s.ifMatch. "+
					"Either guard it, or add it to notGuarded with the reason it has "+
					"no generation to match against.", pattern, handler)
			}
			return true
		})
	}
	if seen < 20 {
		t.Fatalf("only found %d mutating routes; the route table moved and this "+
			"check is no longer reading it", seen)
	}
	t.Logf("%d mutating routes: %d guarded, %d deliberately not", seen, len(guards), len(notGuarded))
}

// handlerName pulls the function name out of s.foo or s.foo(args).
func handlerName(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		return v.Sel.Name
	case *ast.CallExpr:
		return handlerName(v.Fun)
	}
	return ""
}
