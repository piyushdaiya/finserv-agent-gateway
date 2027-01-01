package kernel

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func cloneObject(t testing.TB, m Object) Object {
	t.Helper()
	b, e := Canonical(m)
	if e != nil {
		t.Fatal(e)
	}
	v, e := Decode(bytes.NewReader(b))
	if e != nil {
		t.Fatal(e)
	}
	return v.(Object)
}

func TestR11DelegationScopeDimensions(t *testing.T) {
	p := fixtureObject(t, "canonical-workflow-start.json")
	obj(p, "authority_bounds")["max_delegation_depth"] = int64(2)
	c := cloneObject(t, p)
	obj(obj(c, "authority_context"), "acting_actor")["actor_id"] = "child"
	obj(c, "authority_bounds")["max_action_count"] = int64(2)
	if e := appendDelegation(bytes.Repeat([]byte{1}, 32), p, c, time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)); e != nil {
		t.Fatal(e)
	}
	if len(arr(obj(c, "authority_context"), "delegation_chain")) != 1 {
		t.Fatal("chain")
	}
	for _, tc := range []struct {
		name string
		edit func(Object)
	}{
		{"tenant", func(m Object) { m["tenant_id"] = "other" }},
		{"type", func(m Object) { m["workflow_type"] = "other.test" }},
		{"policy", func(m Object) { m["policy_id"] = "other-policy" }},
		{"principal", func(m Object) { obj(obj(m, "authority_context"), "requesting_principal")["principal_id"] = "other" }},
		{"action", func(m Object) { m["allowed_actions"] = []any{"conformance.other"} }},
		{"resource", func(m Object) { obj(m, "resource_scope")["case_id"] = "other" }},
		{"missing resource", func(m Object) { delete(obj(m, "resource_scope"), "case_id") }},
		{"purpose", func(m Object) { m["allowed_purposes"] = []any{"other"} }},
		{"destination", func(m Object) { m["allowed_destinations"] = []any{"LOCAL_MODEL"} }},
		{"sensitivity", func(m Object) { obj(m, "data_scope")["maximum_sensitivity"] = "D3_RESTRICTED" }},
		{"field", func(m Object) { obj(m, "data_scope")["allowed_fields"] = []any{"new"} }},
		{"bulk", func(m Object) { obj(m, "data_scope")["bulk_access"] = true }},
		{"records", func(m Object) { obj(m, "data_scope")["max_records_per_action"] = int64(2) }},
		{"bytes", func(m Object) { obj(m, "data_scope")["max_bytes_per_action"] = int64(4097) }},
		{"depth", func(m Object) { obj(m, "authority_bounds")["max_delegation_depth"] = int64(3) }},
		{"fanout", func(m Object) { obj(m, "authority_bounds")["max_fan_out"] = int64(2) }},
		{"count", func(m Object) { obj(m, "authority_bounds")["max_action_count"] = int64(101) }},
		{"numeric", func(m Object) {
			obj(obj(m, "authority_bounds"), "numeric_limits")["conformance_increment"] = int64(100)
		}},
		{"expiry", func(m Object) { m["expires_at"] = "2026-08-26T12:16:00Z" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := cloneObject(t, p)
			tc.edit(x)
			if e := NarrowScope(p, x); e != Code("DELEGATION_SCOPE_WIDENING") {
				t.Fatal(e)
			}
		})
	}
}

func TestR11ProjectionAndBounds(t *testing.T) {
	k := testKernel(t, nil)
	w := start(t, k, nil)
	g := &durableGrant{grant: *k.grants[w.GrantID], numeric: Object{}}
	a := k.actions["conformance.read"]
	// Synthetic D3 read with explicit field-level profile and authorization.
	a.definition = cloneObject(t, a.definition)
	a.definition["data_sensitivity"] = "D3_RESTRICTED"
	a.profile = cloneObject(t, a.profile)
	a.profile["maximum_sensitivity"] = "D3_RESTRICTED"
	a.profile["field_rules"] = []any{Object{"field": "id", "category": "IDENTIFIER", "sensitivity": "D3_RESTRICTED", "disclosure": "MASK"}}
	obj(g.scope, "data_scope")["maximum_sensitivity"] = "D3_RESTRICTED"
	obj(g.scope, "data_scope")["allowed_fields"] = []any{"id"}
	m := action(t, w, false)
	obj(m, "requested_data")["fields"] = []any{"id"}
	p, e := prepareProjection(a, g, m)
	if e != nil || len(p.fields) != 1 || p.fields[0] != "id" {
		t.Fatal(e)
	}
	r, e := validateSource(k.key, p, sourceResult{rows: []Object{{"id": "synthetic-sensitive"}}})
	if e != nil || integer(r, "records") != 1 {
		t.Fatal(r, e)
	}
	b, e := Canonical(r)
	if e != nil || bytes.Contains(b, []byte("synthetic-sensitive")) {
		t.Fatal("leak")
	}
	if _, e = validateSource(k.key, p, sourceResult{rows: []Object{{"id": "synthetic", "surprise": "secret"}}}); e != Code("EXECUTION_RESULT_SCHEMA_INVALID") {
		t.Fatal(e)
	}
	if _, e = validateSource(k.key, p, sourceResult{rows: []Object{{"id": "a"}, {"id": "b"}}}); e != Code("DATA_DISCLOSURE_BOUND_EXCEEDED") {
		t.Fatal(e)
	}
	obj(g.scope, "data_scope")["denied_fields"] = []any{"id"}
	if _, e = prepareProjection(a, g, m); e != Code("DATA_FIELD_NOT_AUTHORIZED") {
		t.Fatal(e)
	}
	g.actions = 100
	if e = checkReserve([]*durableGrant{g}, p); e != Code("AUTHORITY_BOUND_EXCEEDED") {
		t.Fatal(e)
	}
	if within(9223372036854775807, 1, 9223372036854775807) {
		t.Fatal("overflow")
	}
}

func TestR11ProtectedManifestParser(t *testing.T) {
	for _, v := range [][]byte{[]byte(`{}`), []byte(`{"schema_version":"x"}`), []byte(`{"schema_version":"evidence-bundle-manifest/v1","schema_version":"x"}`)} {
		if _, e := DecodeProtectedManifest(v); e == nil {
			t.Fatal("bad manifest")
		}
	}
}
func FuzzR11EvidenceParser(f *testing.F) {
	f.Add([]byte(`{"schema_version":"evidence-bundle-manifest/v1"}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, e := DecodeProtectedManifest(b)
		if e == nil {
			if _, e = Canonical(m); e != nil {
				t.Fatal(e)
			}
		}
	})
}

func pgStore(t *testing.T) (*Durable, *sql.DB, *Kernel) {
	t.Helper()
	dsn := os.Getenv("FINSERV_R11_TEST_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL DSN not supplied")
	}
	db, e := sql.Open("pgx", dsn)
	if e != nil {
		t.Fatal("database initialization failed")
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(12)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if e = InitSynthetic(ctx, db); e != nil {
		t.Fatal("dedicated DB migration failed", e)
	}
	k := testKernel(t, nil)
	d, e := NewDurable(ctx, db, k, bytes.Repeat([]byte{0x24}, 32))
	if e != nil {
		t.Fatal(e)
	}
	return d, db, k
}
func pgStart(t *testing.T, d *Durable, edit func(Object)) Workflow {
	t.Helper()
	m := fixtureObject(t, "canonical-workflow-start.json")
	if edit != nil {
		edit(m)
	}
	w, e := d.Start(context.Background(), issuer, m)
	if e != nil {
		t.Fatal(e)
	}
	return w
}
func pgSubmit(t *testing.T, d *Durable, i Identity, key string, m Object) DurableResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	r, e := d.Submit(ctx, i, key, m)
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func TestPostgresR11ApprovalConcurrencyUnknown(t *testing.T) {
	d, db, k := pgStore(t)
	ctx := context.Background()
	w := pgStart(t, d, nil)
	m := action(t, w, true)
	a := pgSubmit(t, d, caller, "pending", m)
	if a.Status != "PENDING_APPROVAL" || a.ApprovalID == "" || d.source.writes != 0 {
		t.Fatal(a)
	}
	if _, e := d.Decide(ctx, Identity{caller.Tenant, caller.Actor, Reviewer}, w.WorkflowID, a.ApprovalID, true); e != Code("APPROVAL_REQUESTER_REVIEWER_CONFLICT") {
		t.Fatal(e)
	}
	if _, e := d.Decide(ctx, reviewer, w.WorkflowID, a.ApprovalID, true); e != nil {
		t.Fatal(e)
	}
	d2, e := NewDurable(ctx, db, k, bytes.Repeat([]byte{0x24}, 32))
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	out := make(chan DurableResult, 12)
	errc := make(chan error, 12)
	for n := 0; n < 12; n++ {
		store := d
		if n%2 == 0 {
			store = d2
		}
		wg.Add(1)
		go func(s *Durable) { defer wg.Done(); r, e := s.Submit(ctx, caller, "pending", m); out <- r; errc <- e }(store)
	}
	wg.Wait()
	close(out)
	close(errc)
	for e := range errc {
		if e != nil {
			t.Fatal(e)
		}
	}
	for r := range out {
		if r.ActionID != a.ActionID || (r.Status != "COMPLETED" && r.Status != "OUTCOME_UNKNOWN") {
			t.Fatal(r)
		}
	}
	if d.source.writes+d2.source.writes != 1 {
		t.Fatal("not at most one write")
	}
	var count int
	if e = db.QueryRow("SELECT count(*) FROM finserv_r1.executions WHERE tenant=$1 AND workflow=$2", caller.Tenant, w.WorkflowID).Scan(&count); e != nil || count != 1 {
		t.Fatal("dispatch guard", e, count)
	}
	if r := pgSubmit(t, d2, caller, "pending", m); r.Status != "COMPLETED" {
		t.Fatal(r)
	}
	changed := cloneObject(t, m)
	obj(changed, "payload")["increment"] = int64(2)
	if r := pgSubmit(t, d, caller, "pending", changed); r.Reason != "IDEMPOTENCY_KEY_REUSE" {
		t.Fatal(r)
	}
	// Simulate observed timeout after a synthetic mutation; repeat never dispatches.
	d.source.fault = "unknown"
	u := pgSubmit(t, d, caller, "unknown", m)
	if _, e = d.Decide(ctx, reviewer, w.WorkflowID, u.ApprovalID, true); e != nil {
		t.Fatal(e)
	}
	if r := pgSubmit(t, d, caller, "unknown", m); r.Status != "OUTCOME_UNKNOWN" {
		t.Fatal(r)
	}
	n := d.source.writes
	if r := pgSubmit(t, d, caller, "unknown", m); r.Status != "OUTCOME_UNKNOWN" || d.source.writes != n {
		t.Fatal(r)
	}
}

func TestPostgresR11DelegatedCumulativeAndRevoke(t *testing.T) {
	d, _, _ := pgStore(t)
	ctx := context.Background()
	root := pgStart(t, d, func(m Object) {
		obj(m, "authority_bounds")["max_delegation_depth"] = int64(2)
		obj(m, "authority_bounds")["max_action_count"] = int64(2)
	})
	child := fixtureObject(t, "canonical-workflow-start.json")
	obj(child, "authority_bounds")["max_delegation_depth"] = int64(2)
	obj(child, "authority_bounds")["max_action_count"] = int64(1)
	obj(obj(child, "authority_context"), "acting_actor")["actor_id"] = "child-agent"
	w, e := d.Delegate(ctx, issuer, root.WorkflowID, root.GrantID, child)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = d.Delegate(ctx, issuer, root.WorkflowID, root.GrantID, child); e != Code("AUTHORITY_BOUND_EXCEEDED") {
		t.Fatal(e)
	}
	ci := Identity{issuer.Tenant, "child-agent", Caller}
	if r := pgSubmit(t, d, ci, "child", action(t, w, false)); r.Status != "COMPLETED" {
		t.Fatal(r)
	}
	if r := pgSubmit(t, d, ci, "child2", action(t, w, false)); r.Reason != "AUTHORITY_BOUND_EXCEEDED" {
		t.Fatal(r)
	}
	if r := pgSubmit(t, d, caller, "root", action(t, root, false)); r.Status != "COMPLETED" {
		t.Fatal(r)
	}
	if r := pgSubmit(t, d, caller, "root2", action(t, root, false)); r.Reason != "AUTHORITY_BOUND_EXCEEDED" {
		t.Fatal(r)
	}
	if e = d.Revoke(ctx, issuer, root.WorkflowID, root.GrantID); e != nil {
		t.Fatal(e)
	}
	if r := pgSubmit(t, d, ci, "child3", action(t, w, false)); r.Reason != "GRANT_REVOKED" {
		t.Fatal(r)
	}
}

func TestPostgresR11ReviewMutationAndReplay(t *testing.T) {
	d, _, k := pgStore(t)
	ctx := context.Background()
	w := pgStart(t, d, nil)
	m := action(t, w, true)
	a := pgSubmit(t, d, caller, "mutation", m)
	if _, e := d.Decide(ctx, reviewer, w.WorkflowID, a.ApprovalID, true); e != nil {
		t.Fatal(e)
	}
	changed := cloneObject(t, m)
	changed["purpose"] = "invalid-purpose"
	if r := pgSubmit(t, d, caller, "mutation", changed); r.Reason != "IDEMPOTENCY_KEY_REUSE" {
		t.Fatal(r)
	}
	if d.source.writes != 0 {
		t.Fatal("mutated approval dispatched")
	}
	if r := pgSubmit(t, d, caller, "read", action(t, w, false)); r.Status != "COMPLETED" {
		t.Fatal(r)
	}
	b, e := d.ExportProtected(ctx, issuer, w.WorkflowID)
	if e != nil {
		t.Fatal(e)
	}
	h := str(b.Manifest, "manifest_sha256")
	report := ReplayProtected(k, bytes.Repeat([]byte{0x24}, 32), b, h)
	if report.Status != "INCOMPLETE" || report.PolicyChecks != 2 {
		t.Fatal(report)
	}
	b.Audit = append(b.Audit, ' ')
	if r := ReplayProtected(k, bytes.Repeat([]byte{0x24}, 32), b, h); r.Status != "MISMATCH" {
		t.Fatal(r)
	}
}

func TestPostgresR11ProjectedD3Disclosure(t *testing.T) {
	d, db, k := pgStore(t)
	a := k.actions["conformance.read"]
	a.definition = cloneObject(t, a.definition)
	a.definition["data_sensitivity"] = "D3_RESTRICTED"
	a.profile = cloneObject(t, a.profile)
	a.profile["maximum_sensitivity"] = "D3_RESTRICTED"
	a.profile["field_rules"] = []any{Object{"field": "identifier", "category": "IDENTIFIER", "sensitivity": "D3_RESTRICTED", "disclosure": "MASK"}}
	var e error
	a.digest, e = Digest(Object{"definition": a.definition, "profile": a.profile})
	if e != nil {
		t.Fatal(e)
	}
	k.actions["conformance.read"] = a
	policy := fixtureObject(t, "conformance-policy.json")
	for _, v := range arr(policy, "rules") {
		r := v.(Object)
		if str(r, "rule_id") == "allow-read" {
			r["effect"] = "REQUIRE_APPROVAL"
			r["reason_code"] = "POLICY_REQUIRES_APPROVAL"
		}
	}
	k.policy, e = k.contracts.LoadPolicy(reader(t, policy))
	if e != nil {
		t.Fatal(e)
	}
	w := pgStart(t, d, func(m Object) {
		s := obj(m, "data_scope")
		s["maximum_sensitivity"] = "D3_RESTRICTED"
		s["allowed_fields"] = []any{"identifier"}
	})
	m := action(t, w, false)
	obj(m, "requested_data")["fields"] = []any{"identifier"}
	r := pgSubmit(t, d, caller, "d3", m)
	if r.Status != "PENDING_APPROVAL" || d.source.reads != 0 {
		t.Fatal(r)
	}
	if _, e = d.Decide(context.Background(), reviewer, w.WorkflowID, r.ApprovalID, true); e != nil {
		t.Fatal(e)
	}
	r = pgSubmit(t, d, caller, "d3", m)
	if r.Status != "COMPLETED" || len(r.Data) != 1 || str(r.Data[0], "identifier") != "[REDACTED]" || d.source.reads != 1 {
		t.Fatal("projected read not masked", r.Status)
	}
	p := pgSubmit(t, d, caller, "d3", m)
	if p.Status != "COMPLETED" || len(p.Data) != 1 || str(p.Data[0], "identifier") != "[REDACTED]" || d.source.reads != 1 {
		t.Fatal("idempotent projected result")
	}
	var cipher, summary []byte
	if e = db.QueryRow("SELECT result_cipher,result_summary FROM finserv_r1.actions WHERE tenant=$1 AND workflow=$2 AND action_id=$3", issuer.Tenant, w.WorkflowID, r.ActionID).Scan(&cipher, &summary); e != nil {
		t.Fatal(e)
	}
	if len(cipher) == 0 || bytes.Contains(cipher, []byte("synthetic-value")) || bytes.Contains(summary, []byte("synthetic-value")) {
		t.Fatal("unsafe result persistence")
	}
	d.source.overfetch = true
	r = pgSubmit(t, d, caller, "overfetch", m)
	if _, e = d.Decide(context.Background(), reviewer, w.WorkflowID, r.ApprovalID, true); e != nil {
		t.Fatal(e)
	}
	r = pgSubmit(t, d, caller, "overfetch", m)
	if r.Status != "FAILED" || len(r.Data) != 0 || r.Reason != "EXECUTION_RESULT_SCHEMA_INVALID" {
		t.Fatal("overfetch not rejected", r.Status, r.Reason)
	}
	b, e := d.ExportProtected(context.Background(), issuer, w.WorkflowID)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(b.Audit, []byte("synthetic-value")) || bytes.Contains(b.Actions, []byte("synthetic-value")) {
		t.Fatal("raw value exported")
	}
}
