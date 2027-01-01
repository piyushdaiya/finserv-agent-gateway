package kernel

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestR2BDispatchIntentSingleUse(t *testing.T) {
	if _, _, _, ok := (&R2DispatchIntent{}).Take(); ok {
		t.Fatal("zero capability accepted")
	}
	var nilIntent *R2DispatchIntent
	if _, _, _, ok := nilIntent.Take(); ok {
		t.Fatal("nil capability accepted")
	}
	original := R2DispatchIntent{state: &r2DispatchState{token: strings.Repeat("a", 64), kind: "conformance.write", increment: 1}}
	copyOfIntent := original
	result := make(chan bool, 16)
	var group sync.WaitGroup
	for n := 0; n < 16; n++ {
		group.Add(1)
		go func() {
			defer group.Done()
			tok, kind, inc, ok := copyOfIntent.Take()
			if ok && (tok != strings.Repeat("a", 64) || kind != "conformance.write" || inc != 1) {
				result <- false
				return
			}
			result <- ok
		}()
	}
	group.Wait()
	close(result)
	count := 0
	for ok := range result {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("capability consumed %d times", count)
	}
	if _, _, _, ok := original.Take(); ok {
		t.Fatal("copy allowed redispatch")
	}
}

func TestR2BDispatchBoundary(t *testing.T) {
	entries, e := os.ReadDir(".")
	if e != nil {
		t.Fatal(e)
	}
	sites, issuance, stateIssuance := 0, 0, 0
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
				inBroker := func() bool {
					fn, ok := decl.(*ast.FuncDecl)
					return ok && name == "r2b_broker.go" && fn.Name.Name == "submit" && fn.Recv != nil
				}
				switch v := n.(type) {
				case *ast.SelectorExpr:
					if v.Sel.Name == "Dispatch" {
						sites++
						if !inBroker() {
							t.Fatalf("R2 dispatch outside broker: %s", name)
						}
					}
				case *ast.CompositeLit:
					if id, ok := v.Type.(*ast.Ident); ok {
						if id.Name == "R2DispatchIntent" {
							issuance++
							if !inBroker() {
								t.Fatal("capability fabricated outside broker", name)
							}
						}
						if id.Name == "r2DispatchState" {
							stateIssuance++
							if !inBroker() {
								t.Fatal("capability state fabricated outside broker", name)
							}
						}
					}
				}
				return true
			})
		}
	}
	if sites != 1 || issuance != 1 || stateIssuance != 1 {
		t.Fatalf("dispatch boundary inventory %d/%d/%d", sites, issuance, stateIssuance)
	}
}
