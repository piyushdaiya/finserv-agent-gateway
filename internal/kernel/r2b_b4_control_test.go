package kernel

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func r2B4FaultDB(t *testing.T, dsn, op, query string, nth int) (*sql.DB, *r2B3Fault) {
	t.Helper()
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid synthetic runtime config")
	}
	f := &r2B3Fault{op: op, match: query, nth: nth}
	db := sql.OpenDB(r2B3Connector{base: stdlib.GetConnector(*cfg), fault: f})
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db, f
}
func r2B4FaultHit(t *testing.T, f *r2B3Fault) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen < f.nth {
		t.Fatal("fault operation did not execute")
	}
}

func TestR2B4PostgresControlFaults(t *testing.T) {
	ctx, p, db, dsn := r2B3Database(t)
	caller, reviewer, issuer := r2B3Identity(Caller), r2B3Identity(Reviewer), r2B3Identity(Issuer)
	// Actor/principal cannot be allowed to review its own proposed effect.
	for _, id := range []r2Identity{
		{tenant: reviewer.tenant, actor: "agent-demo", principal: reviewer.principal, role: Reviewer, expires: reviewer.expires},
		{tenant: reviewer.tenant, actor: reviewer.actor, principal: "human-demo", role: Reviewer, expires: reviewer.expires},
	} {
		_, e := (&R2Store{}).decide(ctx, id, "unused", Object{"decision": "APPROVE"})
		r2B3Code(t, e, Code("ROLE_NOT_AUTHORIZED"))
	}
	for _, tc := range []struct {
		name, operation, op, query string
		nth                        int
	}{
		{"status-begin", "status", "begin", "", 1},
		{"status-lookup", "status", "query", "SELECT workflow FROM finserv_r2b.actions", 1},
		{"status-lock", "status", "query", "SELECT grant_id,expires,revoked", 1},
		{"status-action", "status", "query", "SELECT action_id,idem_digest,request_commitment", 1},
		{"status-commit", "status", "commit", "", 1},
		{"review-begin", "review", "begin", "", 1},
		{"review-lookup", "review", "query", "SELECT workflow FROM finserv_r2b.actions", 1},
		{"review-update", "review", "exec", "UPDATE finserv_r2b.actions SET approval_state=$1", 1},
		{"review-audit", "review", "exec", "INSERT INTO finserv_r2b.events", 1},
		{"review-commit", "review", "commit", "", 1},
		{"invalidate-update", "invalidate", "exec", "UPDATE finserv_r2b.actions SET approval_state='INVALIDATED'", 1},
		{"invalidate-audit", "invalidate", "exec", "INSERT INTO finserv_r2b.events", 1},
		{"invalidate-commit", "invalidate", "commit", "", 1},
		{"consume-update", "consume", "exec", "UPDATE finserv_r2b.actions SET state='DISPATCHED',approval_state='CONSUMED'", 1},
		{"revoke-begin", "revoke", "begin", "", 1},
		{"revoke-workflow", "revoke", "exec", "UPDATE finserv_r2b.workflows SET revoked=true", 1},
		{"revoke-approval", "revoke", "exec", "UPDATE finserv_r2b.actions SET approval_state='INVALIDATED'", 1},
		{"revoke-audit", "revoke", "exec", "INSERT INTO finserv_r2b.events", 1},
		{"revoke-commit", "revoke", "commit", "", 1},
		{"export-begin", "export", "begin", "", 1},
		{"export-events", "export", "query", "SELECT material,digest FROM finserv_r2b.events", 1},
		{"export-commit", "export", "commit", "", 1},
		{"start-begin", "start", "begin", "", 1},
		{"start-insert", "start", "exec", "INSERT INTO finserv_r2b.workflows", 1},
		{"start-audit", "start", "exec", "INSERT INTO finserv_r2b.events", 1},
		{"start-commit", "start", "commit", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &r2B3Adapter{ok: true}
			good, e := NewR2Store(ctx, db, p, adapter)
			if e != nil {
				t.Fatal("store initialization")
			}
			w := r2B3Workflow(t, ctx, good)
			q := r2B3Request(t, w, "conformance.write", 2)
			key := r2TestKey(t)
			a, e := good.submit(ctx, caller, key, q)
			r2B3Result(t, a, e, "PENDING_APPROVAL")
			wantApproval := "PENDING"
			if tc.operation == "consume" {
				if _, e = good.decide(ctx, reviewer, a.ApprovalID, Object{"decision": "APPROVE"}); e != nil {
					t.Fatal("approval setup")
				}
				wantApproval = "APPROVED"
			}
			count := func() int64 {
				var n int64
				if e := db.QueryRowContext(ctx, "SELECT count(*) FROM finserv_r2b.events WHERE tenant=$1 AND workflow=$2", caller.tenant, w.WorkflowID).Scan(&n); e != nil {
					t.Fatal("event count")
				}
				return n
			}
			before := count()
			faultyDB, f := r2B4FaultDB(t, dsn, tc.op, tc.query, tc.nth)
			bad := &R2Store{db: faultyDB, profile: p, adapter: adapter}
			switch tc.operation {
			case "status":
				_, e = bad.status(ctx, caller, a.ActionID)
			case "review":
				_, e = bad.decide(ctx, reviewer, a.ApprovalID, Object{"decision": "APPROVE"})
			case "invalidate":
				changed := cloneObject(t, q)
				obj(changed, "payload")["increment"] = int64(3)
				_, e = bad.submit(ctx, caller, key, changed)
			case "consume":
				_, e = bad.submit(ctx, caller, key, q)
			case "revoke":
				e = bad.revoke(ctx, issuer, w.WorkflowID)
			case "export":
				var b *R2Bundle
				b, e = bad.export(ctx, reviewer, w.WorkflowID)
				if b != nil {
					t.Fatal("evidence escaped failed transaction")
				}
			case "start":
				var started Workflow
				started, e = bad.start(ctx, issuer, p.scopeFor(issuer.tenant, time.Now().Add(30*time.Minute)))
				if started.WorkflowID != "" {
					t.Fatal("uncommitted workflow returned")
				}
			}
			r2B4FaultHit(t, f)
			r2B3Code(t, e, errStore)
			if adapter.calls != 0 || count() != before {
				t.Fatal("failed transaction changed committed evidence or executed action")
			}
			var approval string
			var revoked bool
			var reserved int64
			if e = db.QueryRowContext(ctx, "SELECT approval_state FROM finserv_r2b.actions WHERE tenant=$1 AND workflow=$2 AND action_id=$3", caller.tenant, w.WorkflowID, a.ActionID).Scan(&approval); e != nil {
				t.Fatal("approval lookup")
			}
			if e = db.QueryRowContext(ctx, "SELECT revoked,used_actions FROM finserv_r2b.workflows WHERE tenant=$1 AND workflow=$2", caller.tenant, w.WorkflowID).Scan(&revoked, &reserved); e != nil {
				t.Fatal("workflow lookup")
			}
			if approval != wantApproval || revoked || reserved != 0 {
				t.Fatal("failed operation changed authority")
			}
			status, e := good.status(ctx, caller, a.ActionID)
			r2B3Result(t, status, e, "PENDING_APPROVAL")
		})
	}
	// Deliberate tampering of the test's own newly created approved record.
	adapter := &r2B3Adapter{ok: true}
	good, e := NewR2Store(ctx, db, p, adapter)
	if e != nil {
		t.Fatal("store")
	}
	w := r2B3Workflow(t, ctx, good)
	q := r2B3Request(t, w, "conformance.write", 2)
	key := r2TestKey(t)
	a, e := good.submit(ctx, caller, key, q)
	r2B3Result(t, a, e, "PENDING_APPROVAL")
	if _, e = good.decide(ctx, reviewer, a.ApprovalID, Object{"decision": "APPROVE"}); e != nil {
		t.Fatal("approve")
	}
	var binding string
	if e = db.QueryRowContext(ctx, "SELECT binding FROM finserv_r2b.actions WHERE tenant=$1 AND workflow=$2 AND action_id=$3", caller.tenant, w.WorkflowID, a.ActionID).Scan(&binding); e != nil {
		t.Fatal("binding lookup")
	}
	if _, e = db.ExecContext(ctx, "UPDATE finserv_r2b.actions SET binding=$1 WHERE tenant=$2 AND workflow=$3 AND action_id=$4", strings.Repeat("0", 64), caller.tenant, w.WorkflowID, a.ActionID); e != nil {
		t.Fatal("synthetic binding tamper")
	}
	_, e = good.submit(ctx, caller, key, q)
	r2B3Code(t, e, Code("APPROVAL_BINDING_MISMATCH"))
	if _, e = db.ExecContext(ctx, "UPDATE finserv_r2b.actions SET binding=$1 WHERE tenant=$2 AND workflow=$3 AND action_id=$4", binding, caller.tenant, w.WorkflowID, a.ActionID); e != nil {
		t.Fatal("restore binding")
	}
	if _, e = db.ExecContext(ctx, "UPDATE finserv_r2b.workflows SET used_actions=100 WHERE tenant=$1 AND workflow=$2", caller.tenant, w.WorkflowID); e != nil {
		t.Fatal("bound setup")
	}
	_, e = good.submit(ctx, caller, key, q)
	r2B3Code(t, e, Code("AUTHORITY_BOUND_EXCEEDED"))
	if adapter.calls != 0 {
		t.Fatal("changed binding or exhausted approval dispatched")
	}
	if e = good.revoke(ctx, caller, w.WorkflowID); e != Code("ROLE_NOT_AUTHORIZED") {
		t.Fatal("caller revoked grant")
	}
	if e = good.revoke(ctx, issuer, w.WorkflowID); e != nil {
		t.Fatal("issuer revoke")
	}
	if _, e = good.export(ctx, reviewer, w.WorkflowID); e != Code("WORKFLOW_NOT_FOUND") {
		t.Fatal("revoked evidence export")
	}
}

func TestPostgresR2B4HistoricalFaultRegression(t *testing.T) {
	healthy, db, _ := pgStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dsn := os.Getenv("FINSERV_R11_TEST_DSN")
	for _, tc := range []struct {
		name, operation, op, query string
		nth                        int
	}{
		{"start-begin", "start", "begin", "", 1},
		{"start-workflow", "start", "exec", "INSERT INTO finserv_r1.workflows", 1},
		{"start-grant", "start", "exec", "INSERT INTO finserv_r1.grants", 1},
		{"start-audit", "start", "exec", "INSERT INTO finserv_r1.audit", 1},
		{"start-commit", "start", "commit", "", 1},
		{"delegate-begin", "delegate", "begin", "", 1},
		{"delegate-count", "delegate", "query", "SELECT count(*) FROM finserv_r1.grants", 1},
		{"delegate-grant", "delegate", "exec", "INSERT INTO finserv_r1.grants", 1},
		{"delegate-audit", "delegate", "exec", "INSERT INTO finserv_r1.audit", 1},
		{"delegate-commit", "delegate", "commit", "", 1},
		{"review-begin", "review", "begin", "", 1},
		{"review-lookup", "review", "query", "SELECT p.action_id,p.requester,p.state", 1},
		{"review-update", "review", "exec", "UPDATE finserv_r1.approvals SET state=$1", 1},
		{"review-audit", "review", "exec", "INSERT INTO finserv_r1.audit", 1},
		{"review-commit", "review", "commit", "", 1},
		{"revoke-begin", "revoke", "begin", "", 1},
		{"revoke-grant", "revoke", "exec", "UPDATE finserv_r1.grants SET revoked=true", 1},
		{"revoke-descendants", "revoke", "exec", "WITH RECURSIVE descendants", 1},
		{"revoke-audit", "revoke", "exec", "INSERT INTO finserv_r1.audit", 1},
		{"revoke-commit", "revoke", "commit", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := pgStart(t, healthy, func(m Object) { obj(m, "authority_bounds")["max_delegation_depth"] = int64(2) })
			a := pgSubmit(t, healthy, caller, r2TestKey(t), action(t, w, true))
			if a.Status != "PENDING_APPROVAL" {
				t.Fatal("pending fixture")
			}
			count := func(table string) int64 {
				var n int64
				var e error
				switch table {
				case "audit":
					e = db.QueryRowContext(ctx, "SELECT count(*) FROM finserv_r1.audit WHERE tenant=$1 AND workflow=$2", issuer.Tenant, w.WorkflowID).Scan(&n)
				case "grants":
					e = db.QueryRowContext(ctx, "SELECT count(*) FROM finserv_r1.grants WHERE tenant=$1 AND workflow=$2", issuer.Tenant, w.WorkflowID).Scan(&n)
				default:
					t.Fatal("unknown test count")
				}
				if e != nil {
					t.Fatal("count failed")
				}
				return n
			}
			auditBefore := count("audit")
			faultDB, f := r2B4FaultDB(t, dsn, tc.op, tc.query, tc.nth)
			bad := &Durable{db: faultDB, template: healthy.template, box: healthy.box, source: healthy.source}
			var e error
			switch tc.operation {
			case "start":
				_, e = bad.Start(ctx, issuer, fixtureObject(t, "canonical-workflow-start.json"))
			case "delegate":
				child := fixtureObject(t, "canonical-workflow-start.json")
				obj(child, "authority_bounds")["max_delegation_depth"] = int64(2)
				obj(obj(child, "authority_context"), "acting_actor")["actor_id"] = "child-agent"
				_, e = bad.Delegate(ctx, issuer, w.WorkflowID, w.GrantID, child)
			case "review":
				_, e = bad.Decide(ctx, reviewer, w.WorkflowID, a.ApprovalID, true)
			case "revoke":
				e = bad.Revoke(ctx, issuer, w.WorkflowID, w.GrantID)
			}
			r2B4FaultHit(t, f)
			r2B3Code(t, e, errStore)
			if count("audit") != auditBefore || count("grants") != 1 {
				t.Fatal("historical failure changed durable authority/evidence")
			}
			var state string
			var revoked bool
			if e = db.QueryRowContext(ctx, "SELECT state FROM finserv_r1.approvals WHERE tenant=$1 AND workflow=$2 AND approval_id=$3", issuer.Tenant, w.WorkflowID, a.ApprovalID).Scan(&state); e != nil {
				t.Fatal("approval lookup")
			}
			if e = db.QueryRowContext(ctx, "SELECT revoked FROM finserv_r1.grants WHERE tenant=$1 AND workflow=$2 AND grant_id=$3", issuer.Tenant, w.WorkflowID, w.GrantID).Scan(&revoked); e != nil {
				t.Fatal("grant lookup")
			}
			if state != "PENDING" || revoked {
				t.Fatal("historical approval or grant changed")
			}
		})
	}
	for _, tc := range []struct {
		name, op, query string
		nth             int
	}{
		{"finish-begin", "begin", "", 2},
		{"finish-lock", "query", "SELECT workflow FROM finserv_r1.workflows", 2},
		{"finish-execution", "exec", "UPDATE finserv_r1.executions SET outcome=$1", 1},
		{"finish-action", "exec", "UPDATE finserv_r1.actions SET status=$1", 1},
		{"finish-audit", "exec", "INSERT INTO finserv_r1.audit", 4},
		{"finish-commit", "commit", "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := pgStart(t, healthy, nil)
			q := action(t, w, false)
			key := r2TestKey(t)
			faultDB, f := r2B4FaultDB(t, dsn, tc.op, tc.query, tc.nth)
			bad := &Durable{db: faultDB, template: healthy.template, box: healthy.box, source: healthy.source}
			before := healthy.source.reads
			r, e := bad.Submit(ctx, caller, key, q)
			r2B4FaultHit(t, f)
			if e != nil || r.Status != "OUTCOME_UNKNOWN" || healthy.source.reads != before+1 {
				t.Fatal("historical ambiguous outcome not retained", r.Status, e)
			}
			again, e := healthy.Submit(ctx, caller, key, q)
			if e != nil || again.Status != "OUTCOME_UNKNOWN" || again.ActionID != r.ActionID || healthy.source.reads != before+1 {
				t.Fatal("historical intent retried", again.Status, e)
			}
		})
	}
}
