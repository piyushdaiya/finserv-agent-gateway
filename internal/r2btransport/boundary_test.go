package r2btransport

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestR2BTransportBoundary(t *testing.T) {
	entries, e := os.ReadDir(".")
	if e != nil {
		t.Fatal(e)
	}
	sends, consumes, requests := 0, 0, 0
	set := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, e := parser.ParseFile(set, name, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		for _, decl := range f.Decls {
			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					if sel.Sel.Name == "send" || sel.Sel.Name == "Take" || sel.Sel.Name == "Do" {
						t.Fatal("transport selection outside function", name)
					}
					return true
				}
				switch sel.Sel.Name {
				case "send":
					sends++
					if name != "adapter.go" || fn.Name.Name != "Dispatch" {
						t.Fatal("unrestricted send", name)
					}
				case "Take":
					consumes++
					if name != "adapter.go" || fn.Name.Name != "Dispatch" {
						t.Fatal("unexpected capability consumer", name)
					}
				case "Do":
					requests++
					if name != "adapter.go" || fn.Name.Name != "send" {
						t.Fatal("unexpected network egress", name)
					}
				}
				return true
			})
		}
	}
	if sends != 1 || consumes != 1 || requests != 1 {
		t.Fatalf("transport boundary inventory %d/%d/%d", sends, consumes, requests)
	}
}
