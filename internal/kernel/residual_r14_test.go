package kernel

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

type r14Rows struct {
	err   error
	calls int
}

func (r *r14Rows) Close() error { r.calls++; return r.err }

func TestR14EvidenceCloseFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		prior, closeErr, want error
	}{
		{"success", nil, nil, nil},
		{"invalid-material", Code("AUDIT_CHAIN_MISMATCH"), nil, Code("AUDIT_CHAIN_MISMATCH")},
		{"close-fault", nil, errors.New("private-driver-error"), errStore},
		{"both-faults", Code("AUDIT_CHAIN_MISMATCH"), errors.New("private-driver-error"), errStore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &r14Rows{err: tc.closeErr}
			if got := closeEvidenceRows(r, tc.prior); got != tc.want || r.calls != 1 {
				t.Fatalf("unexpected close result %v calls=%d", got, r.calls)
			}
		})
	}
	if evidenceIterationError(nil) != nil || evidenceIterationError(errors.New("private-driver-error")) != errStore {
		t.Fatal("iteration failure classification")
	}
}

// Source boundary assertion for this standalone synthetic kernel only. Every
// non-test source import is explicitly enumerated and the sole adapter method
// selection must occur inside Durable.Submit. This is not an independent
// transitive dependency or future transport/agent security review.
func TestR14KernelBoundary(t *testing.T) {
	allowed := map[string]bool{}
	for _, name := range strings.Fields("bytes context crypto/aes crypto/cipher crypto/hmac crypto/rand crypto/sha256 database/sql embed encoding/hex encoding/json errors fmt io io/fs reflect regexp sort strconv strings sync time unicode/utf8") {
		allowed[name] = true
	}
	files, e := os.ReadDir(".")
	if e != nil {
		t.Fatal(e)
	}
	fset := token.NewFileSet()
	production, dispatch := 0, 0
	for _, entry := range files {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		production++
		parsed, e := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if e != nil {
			t.Fatal(e)
		}
		for _, imp := range parsed.Imports {
			p, e := strconv.Unquote(imp.Path.Value)
			if e != nil || !allowed[p] {
				t.Fatalf("unreviewed kernel import in %s: %s", name, p)
			}
		}
		for _, comment := range parsed.Comments {
			for _, c := range comment.List {
				if strings.Contains(c.Text, "go:linkname") || strings.Contains(c.Text, "go:cgo_") {
					t.Fatal("dynamic linking directive in kernel", name)
				}
			}
		}
		for _, decl := range parsed.Decls {
			ast.Inspect(decl, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "execute" {
					return true
				}
				dispatch++
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || name != "broker.go" || fn.Name.Name != "Submit" || fn.Recv == nil {
					t.Fatalf("synthetic adapter selection outside broker: %s", name)
				}
				source, ok := sel.X.(*ast.SelectorExpr)
				if !ok || source.Sel.Name != "source" {
					t.Fatal("unexpected executor receiver")
				}
				receiver, ok := source.X.(*ast.Ident)
				if !ok || receiver.Name != "d" {
					t.Fatal("unexpected executor receiver")
				}
				return true
			})
		}
	}
	if production < 11 || dispatch != 1 {
		t.Fatal("kernel boundary inventory changed", production, dispatch)
	}
}

// Simulate a fault/replacement of a committed grant by a privileged test DB
// writer. This is not an exposed grant-edit API. No real grant is modified.
func TestPostgresR14GrantMutation(t *testing.T) {
	d, db, _ := pgStore(t)
	ctx := context.Background()
	w := pgStart(t, d, nil)
	m := action(t, w, true)
	a := pgSubmit(t, d, caller, "r14-grant-mutation", m)
	if a.Status != "PENDING_APPROVAL" {
		t.Fatal(a)
	}
	if _, e := d.Decide(ctx, reviewer, w.WorkflowID, a.ApprovalID, true); e != nil {
		t.Fatal(e)
	}
	var original []byte
	var originalHash string
	if e := db.QueryRowContext(ctx, "SELECT scope_cipher,scope_hash FROM finserv_r1.grants WHERE tenant=$1 AND workflow=$2 AND grant_id=$3", issuer.Tenant, w.WorkflowID, w.GrantID).Scan(&original, &originalHash); e != nil {
		t.Fatal(e)
	}
	scope, e := d.open("grant", issuer.Tenant, w.WorkflowID, w.GrantID, original)
	if e != nil {
		t.Fatal(e)
	}
	obj(scope, "authority_bounds")["max_action_count"] = int64(99)
	changed, e := d.seal("grant", issuer.Tenant, w.WorkflowID, w.GrantID, scope)
	if e != nil {
		t.Fatal(e)
	}
	changedHash, e := Commitment(d.template.key, "grant/v1", scope)
	if e != nil || changedHash == originalHash {
		t.Fatal("grant change not committed")
	}
	if _, e = db.ExecContext(ctx, "UPDATE finserv_r1.grants SET scope_cipher=$1,scope_hash=$2 WHERE tenant=$3 AND workflow=$4 AND grant_id=$5", changed, changedHash, issuer.Tenant, w.WorkflowID, w.GrantID); e != nil {
		t.Fatal(e)
	}
	if r := pgSubmit(t, d, caller, "r14-grant-mutation", m); r.Reason != "APPROVAL_BINDING_MISMATCH" {
		t.Fatal(r)
	}
	var state string
	if e = db.QueryRowContext(ctx, "SELECT state FROM finserv_r1.approvals WHERE tenant=$1 AND workflow=$2 AND approval_id=$3", issuer.Tenant, w.WorkflowID, a.ApprovalID).Scan(&state); e != nil || state != "INVALIDATED" {
		t.Fatal("approval did not durably invalidate", state, e)
	}
	// Restoring the original valid scope cannot revive the consumed review.
	if _, e = db.ExecContext(ctx, "UPDATE finserv_r1.grants SET scope_cipher=$1,scope_hash=$2 WHERE tenant=$3 AND workflow=$4 AND grant_id=$5", original, originalHash, issuer.Tenant, w.WorkflowID, w.GrantID); e != nil {
		t.Fatal(e)
	}
	if r := pgSubmit(t, d, caller, "r14-grant-mutation", m); r.Reason != "APPROVAL_INVALIDATED" || d.source.writes != 0 || d.source.reads != 0 {
		t.Fatal("restored grant revived approval", r)
	}
	// A corrupted ciphertext is also fail-closed, with no downstream call.
	w = pgStart(t, d, nil)
	m = action(t, w, true)
	a = pgSubmit(t, d, caller, "r14-corruption", m)
	if _, e = d.Decide(ctx, reviewer, w.WorkflowID, a.ApprovalID, true); e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, "UPDATE finserv_r1.grants SET scope_cipher=$1 WHERE tenant=$2 AND workflow=$3 AND grant_id=$4", []byte("invalid"), issuer.Tenant, w.WorkflowID, w.GrantID); e != nil {
		t.Fatal(e)
	}
	if _, e = d.Submit(ctx, caller, "r14-corruption", m); e == nil || d.source.writes != 0 || d.source.reads != 0 {
		t.Fatal("corrupt grant not fail-closed")
	}
}

func TestPostgresR14ExportRollback(t *testing.T) {
	d, db, _ := pgStore(t)
	ctx := context.Background()
	w := pgStart(t, d, nil)
	count := func() int {
		var n int
		if e := db.QueryRowContext(ctx, "SELECT count(*) FROM finserv_r1.audit WHERE tenant=$1 AND workflow=$2", issuer.Tenant, w.WorkflowID).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	before := count()
	// Keep the old hash, so the content corruption is independently detectable.
	if _, e := db.ExecContext(ctx, "UPDATE finserv_r1.audit SET material=$1 WHERE tenant=$2 AND workflow=$3 AND seq=1", []byte("{}"), issuer.Tenant, w.WorkflowID); e != nil {
		t.Fatal(e)
	}
	if b, e := d.ExportProtected(ctx, issuer, w.WorkflowID); e != Code("AUDIT_CHAIN_MISMATCH") || b.Manifest != nil || len(b.Audit) != 0 || len(b.Actions) != 0 {
		t.Fatal("partial protected export", e)
	}
	if count() != before {
		t.Fatal("protected export event survived rollback")
	}
	if b, e := d.ExportHistory(ctx, issuer, w.WorkflowID); e != Code("AUDIT_CHAIN_MISMATCH") || b.Manifest != nil || len(b.Audit) != 0 || len(b.Journal) != 0 {
		t.Fatal("partial historical export", e)
	}
	if count() != before {
		t.Fatal("historical export event survived rollback")
	}
}

func TestPostgresR14InputIsolation(t *testing.T) {
	d, db, _ := pgStore(t)
	ctx := context.Background()
	w := pgStart(t, d, nil)
	// External string fields, including nested payload and resource inputs. A
	// valid free-form identifier may create an approval, never bypass one.
	keys := []string{"schema_version", "request_id", "tenant_id", "workflow_id", "grant_id", "action", "purpose", "destination", "resource.case_id", "payload.rationale"}
	for i, field := range keys {
		m := action(t, w, true)
		parts := strings.Split(field, ".")
		if len(parts) == 1 {
			m[field] = "' OR 1=1 --"
		} else {
			obj(m, parts[0])[parts[1]] = "' OR 1=1 --"
		}
		r, e := d.Submit(ctx, caller, "r14-input-"+strconv.Itoa(i), m)
		if e == nil && r.Status != "DENIED" && r.Status != "PENDING_APPROVAL" {
			t.Fatal("untrusted field crossed gate", field, r.Status)
		}
	}
	if r, e := d.Submit(ctx, caller, "' OR 1=1 --", action(t, w, true)); e != nil || r.Effect != "DENY" {
		t.Fatal("invalid idempotency key not denied", e)
	}
	var n int
	if e := db.QueryRowContext(ctx, "SELECT count(*) FROM finserv_r1.executions WHERE tenant=$1 AND workflow=$2", issuer.Tenant, w.WorkflowID).Scan(&n); e != nil || n != 0 || d.source.writes != 0 || d.source.reads != 0 {
		t.Fatal("unexpected execution", n, e)
	}
}
