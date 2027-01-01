package kernel

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

func r2ActionResult(a r2Action) DurableResult {
	state := a.state
	if state == "DISPATCHED" {
		state = "OUTCOME_UNKNOWN"
	}
	reason := a.reason
	if state == "OUTCOME_UNKNOWN" {
		reason = "EXECUTION_OUTCOME_UNKNOWN"
	}
	return DurableResult{ActionID: a.id, ApprovalID: a.approval.String, Status: state, Effect: a.effect, Reason: reason}
}
func r2Fields(req Object) (string, int64, int64, error) {
	kind := str(req, "action")
	if str(req, "purpose") != "conformance_test" || str(req, "destination") != "INTERNAL_SERVICE" || len(obj(req, "resource")) != 1 || str(obj(req, "resource"), "case_id") != "case-demo-001" {
		return "", 0, 0, Code("GRANT_SCOPE_MISMATCH")
	}
	payload := obj(req, "payload")
	if kind == "conformance.read" {
		v, ok := payload["value"].(string)
		if !ok || len(v) > 4096 || len(payload) != 1 {
			return "", 0, 0, Code("ACTION_SCHEMA_INVALID")
		}
		d := obj(req, "requested_data")
		if d == nil || len(arr(d, "fields")) != 0 || len(arr(d, "categories")) != 0 || integer(d, "max_records") > 1 {
			return "", 0, 0, Code("DATA_SCOPE_MISMATCH")
		}
		return kind, 0, integer(d, "max_records"), nil
	}
	if kind == "conformance.write" {
		n, ok := payload["increment"].(int64)
		if !ok || n < 0 || n > 1000000 || len(payload) != 1 || obj(req, "requested_data") != nil {
			return "", 0, 0, Code("ACTION_SCHEMA_INVALID")
		}
		return kind, n, 0, nil
	}
	return "", 0, 0, Code("ACTION_NOT_REGISTERED")
}
func (s *R2Store) submit(ctx context.Context, i r2Identity, key string, req Object) (DurableResult, error) {
	if i.role != Caller {
		return DurableResult{}, Code("ROLE_NOT_AUTHORIZED")
	}
	if !keyRE.MatchString(key) {
		return DurableResult{}, Code("IDEMPOTENCY_KEY_REQUIRED")
	}
	wf := str(req, "workflow_id")
	if str(req, "tenant_id") != i.tenant || !r2ID.MatchString(wf) {
		return DurableResult{}, Code("WORKFLOW_NOT_FOUND")
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return DurableResult{}, errStore
	}
	defer tx.Rollback()
	w, e := r2Lock(ctx, tx, i, wf)
	if e != nil {
		return DurableResult{}, e
	}
	now := time.Now()
	if str(req, "grant_id") != w.grant || !r2Live(i, w, now) {
		return DurableResult{}, Code("WORKFLOW_NOT_FOUND")
	}
	idem, e := Commitment(s.profile.idem, "r2b-idem/v1", Object{"tenant": i.tenant, "actor": i.actor, "workflow": wf, "key": key})
	if e != nil {
		return DurableResult{}, e
	}
	commit, e := Commitment(s.profile.key, "r2b-request/v1", Object{"tenant": i.tenant, "actor": i.actor, "workflow": wf, "request": req})
	if e != nil {
		return DurableResult{}, e
	}
	var oldID string
	e = tx.QueryRowContext(ctx, "SELECT action_id FROM finserv_r2b.actions WHERE tenant=$1 AND workflow=$2 AND idem_digest=$3", i.tenant, wf, idem).Scan(&oldID)
	existing := e == nil
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return DurableResult{}, errStore
	}
	a := r2Action{idem: idem, commitment: commit}
	if existing {
		a, e = r2Select(ctx, tx, i, "action", oldID)
		if e != nil {
			return DurableResult{}, e
		}
		if a.commitment != commit {
			if a.approvalState.String == "PENDING" || a.approvalState.String == "APPROVED" {
				if _, e = tx.ExecContext(ctx, "UPDATE finserv_r2b.actions SET approval_state='INVALIDATED' WHERE tenant=$1 AND action_id=$2", i.tenant, a.id); e != nil {
					return DurableResult{}, errStore
				}
				a.approvalState = sql.NullString{String: "INVALIDATED", Valid: true}
				if e = s.appendEvent(ctx, tx, i, w, "INVALIDATE", a); e != nil {
					return DurableResult{}, e
				}
			}
			if e = safeCommit(tx); e != nil {
				return DurableResult{}, e
			}
			return DurableResult{}, Code("IDEMPOTENCY_KEY_REUSE")
		}
	}
	kind, inc, records, e := r2Fields(req)
	if e != nil {
		return DurableResult{}, e
	}
	schema := "conformance-read/v1"
	if kind == "conformance.write" {
		schema = "conformance-write/v1"
	}
	if e = s.profile.template.contracts.Validate(schema, obj(req, "payload")); e != nil {
		return DurableResult{}, Code("ACTION_SCHEMA_INVALID")
	}
	assessment, e := s.assess(i, w, req, now)
	if e != nil {
		return DurableResult{}, e
	}
	// Bind the normalized original and common kernel decision, including the
	// approved scope and exact policy/catalog. The original is never persisted.
	bind, e := Commitment(s.profile.key, "r2b-binding/v1", Object{"request": commit, "kernel_binding": assessment.BindingCommitment, "profile": s.profile.binding})
	if e != nil {
		return DurableResult{}, e
	}
	if existing {
		if a.binding != bind {
			return DurableResult{}, Code("APPROVAL_BINDING_MISMATCH")
		}
		if a.state != "PENDING_APPROVAL" {
			if e = safeCommit(tx); e != nil {
				return DurableResult{}, e
			}
			return r2ActionResult(a), nil
		}
		if !a.approvalExpiry.Valid || !now.Before(a.approvalExpiry.Time) {
			return DurableResult{}, Code("APPROVAL_EXPIRED")
		}
		switch a.approvalState.String {
		case "PENDING":
			if e = safeCommit(tx); e != nil {
				return DurableResult{}, e
			}
			return r2ActionResult(a), nil
		case "APPROVED":
		default:
			return DurableResult{}, Code("APPROVAL_INVALIDATED")
		}
	} else {
		var total int64
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM finserv_r2b.actions WHERE tenant=$1 AND workflow=$2", i.tenant, wf).Scan(&total); e != nil || total >= 256 {
			return DurableResult{}, Code("AUTHORITY_BOUND_EXCEEDED")
		}
		a.id, e = randomID("act_")
		if e != nil {
			return DurableResult{}, e
		}
		a.binding, a.kind, a.inc, a.records = bind, kind, inc, records
		a.effect, a.reason = assessment.Effect, assessment.Reason
		switch a.effect {
		case "DENY":
			a.state = "DENIED"
		case "REQUIRE_APPROVAL":
			a.state = "PENDING_APPROVAL"
			a.approval = sql.NullString{String: assessment.ApprovalID, Valid: true}
			a.approvalState = sql.NullString{String: "PENDING", Valid: true}
			expiry := now.Add(5 * time.Minute)
			if w.expiry.Before(expiry) {
				expiry = w.expiry
			}
			a.approvalExpiry = sql.NullTime{Time: expiry, Valid: true}
		case "ALLOW":
			a.state = "DISPATCHED"
		default:
			return DurableResult{}, errStore
		}
		if a.state == "DISPATCHED" && !r2Within(w, inc, records) {
			a.state, a.effect, a.reason = "DENIED", "DENY", "AUTHORITY_BOUND_EXCEEDED"
		}
		if _, e = tx.ExecContext(ctx, `INSERT INTO finserv_r2b.actions(tenant,workflow,action_id,idem_digest,request_commitment,binding,kind,inc,records,state,effect,reason,approval_id,approval_state,approval_expiry) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, i.tenant, wf, a.id, idem, commit, bind, kind, inc, records, a.state, a.effect, a.reason, a.approval, a.approvalState, a.approvalExpiry); e != nil {
			return DurableResult{}, errStore
		}
		if e = s.appendEvent(ctx, tx, i, w, "ASSESS", a); e != nil {
			return DurableResult{}, e
		}
		if a.state != "DISPATCHED" {
			if e = safeCommit(tx); e != nil {
				return DurableResult{}, e
			}
			return r2ActionResult(a), nil
		}
	}
	// The one transactional dispatch path. Pending approvals are consumed only
	// here by the original caller. Any uncertain commit forbids sending.
	if !r2Within(w, inc, records) || !r2Live(i, w, time.Now()) {
		return DurableResult{}, Code("AUTHORITY_BOUND_EXCEEDED")
	}
	if existing {
		if _, e = tx.ExecContext(ctx, "UPDATE finserv_r2b.actions SET state='DISPATCHED',approval_state='CONSUMED' WHERE tenant=$1 AND action_id=$2 AND state='PENDING_APPROVAL' AND approval_state='APPROVED'", i.tenant, a.id); e != nil {
			return DurableResult{}, errStore
		}
		a.state = "DISPATCHED"
		a.approvalState = sql.NullString{String: "CONSUMED", Valid: true}
	}
	if _, e = tx.ExecContext(ctx, "UPDATE finserv_r2b.workflows SET used_actions=used_actions+1,used_records=used_records+$1,used_bytes=used_bytes+$2,used_increment=used_increment+$3 WHERE tenant=$4 AND workflow=$5", records, records*4096, inc, i.tenant, wf); e != nil {
		return DurableResult{}, errStore
	}
	if e = s.appendEvent(ctx, tx, i, w, "INTENT", a); e != nil {
		return DurableResult{}, e
	}
	if e = safeCommit(tx); e != nil {
		return DurableResult{}, e
	}
	// Only one attempt per committed intent. No retry on cancellation/timeout.
	token, e := Commitment(s.profile.idem, "r2b-dispatch/v1", Object{"tenant": i.tenant, "workflow": wf, "action": a.id, "binding": bind})
	if e != nil {
		return r2ActionResult(a), e
	}
	ok := false
	if time.Now().Before(i.expires) {
		intent := &R2DispatchIntent{state: &r2DispatchState{token: token, kind: kind, increment: inc}}
		ok = s.adapter.Dispatch(ctx, intent)
	}
	a.state = "OUTCOME_UNKNOWN"
	a.reason = "EXECUTION_OUTCOME_UNKNOWN"
	if ok {
		a.state = "COMPLETED"
		a.reason = assessment.Reason
	}
	// Persist outcome even if the HTTP request was cancelled. No data disclosure.
	finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	finish, e := s.db.BeginTx(finishCtx, nil)
	if e != nil {
		a.state = "OUTCOME_UNKNOWN"
		return r2ActionResult(a), nil
	}
	defer finish.Rollback()
	current, e := r2Lock(finishCtx, finish, i, wf)
	if e != nil {
		a.state = "OUTCOME_UNKNOWN"
		return r2ActionResult(a), nil
	}
	if _, e = finish.ExecContext(finishCtx, "UPDATE finserv_r2b.actions SET state=$1,reason=$2 WHERE tenant=$3 AND action_id=$4 AND state='DISPATCHED'", a.state, a.reason, i.tenant, a.id); e != nil {
		a.state = "OUTCOME_UNKNOWN"
		return r2ActionResult(a), nil
	}
	if e = s.appendEvent(finishCtx, finish, i, current, "OUTCOME", a); e != nil {
		a.state = "OUTCOME_UNKNOWN"
		return r2ActionResult(a), nil
	}
	if e = safeCommit(finish); e != nil {
		a.state = "OUTCOME_UNKNOWN"
		return r2ActionResult(a), nil
	}
	if !r2Live(i, current, time.Now()) {
		return DurableResult{}, Code("WORKFLOW_NOT_FOUND")
	}
	return r2ActionResult(a), nil
}

// Only the fixed, server-owned canonical fixture limits are supported, and
// reuse the shared cumulative bounds helper from R1.
func r2Within(w r2Workflow, increment, records int64) bool {
	return within(w.actions, 1, 100) && within(w.records, records, 100) && within(w.bytes, records*4096, 1048576) && within(w.increment, increment, 99)
}
func (s *R2Store) scopedAction(ctx context.Context, tx *sql.Tx, i r2Identity, field, id string) (r2Workflow, r2Action, error) {
	if field != "action" && field != "approval" {
		return r2Workflow{}, r2Action{}, errStore
	}
	var workflow string
	e := tx.QueryRowContext(ctx, `SELECT workflow FROM finserv_r2b.actions WHERE tenant=$1 AND (($3='action' AND action_id=$2) OR ($3='approval' AND approval_id=$2))`, i.tenant, id, field).Scan(&workflow)
	if errors.Is(e, sql.ErrNoRows) {
		return r2Workflow{}, r2Action{}, Code("ACTION_NOT_FOUND")
	}
	if e != nil {
		return r2Workflow{}, r2Action{}, errStore
	}
	w, e := r2Lock(ctx, tx, i, workflow)
	if e != nil {
		return w, r2Action{}, e
	}
	a, e := r2Select(ctx, tx, i, field, id)
	return w, a, e
}
func (s *R2Store) status(ctx context.Context, i r2Identity, id string) (DurableResult, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return DurableResult{}, errStore
	}
	defer tx.Rollback()
	w, a, e := s.scopedAction(ctx, tx, i, "action", id)
	if e != nil {
		return DurableResult{}, e
	}
	if !r2Live(i, w, time.Now()) {
		return DurableResult{}, Code("ACTION_NOT_FOUND")
	}
	if e = safeCommit(tx); e != nil {
		return DurableResult{}, e
	}
	return r2ActionResult(a), nil
}
func (s *R2Store) decide(ctx context.Context, i r2Identity, id string, req Object) (string, error) {
	if i.role != Reviewer || i.actor == "agent-demo" || i.principal == "human-demo" {
		return "", Code("ROLE_NOT_AUTHORIZED")
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return "", errStore
	}
	defer tx.Rollback()
	w, a, e := s.scopedAction(ctx, tx, i, "approval", id)
	if e != nil {
		if e == Code("ACTION_NOT_FOUND") {
			return "", Code("APPROVAL_NOT_FOUND")
		}
		return "", e
	}
	if !r2Live(i, w, time.Now()) {
		return "", Code("APPROVAL_NOT_FOUND")
	}
	if a.state != "PENDING_APPROVAL" || a.approvalState.String != "PENDING" {
		return "", Code("APPROVAL_INVALIDATED")
	}
	if !a.approvalExpiry.Valid || !time.Now().Before(a.approvalExpiry.Time) {
		return "", Code("APPROVAL_EXPIRED")
	}
	state := "REJECTED"
	if str(req, "decision") == "APPROVE" {
		state = "APPROVED"
	}
	if _, e = tx.ExecContext(ctx, "UPDATE finserv_r2b.actions SET approval_state=$1 WHERE tenant=$2 AND action_id=$3", state, i.tenant, a.id); e != nil {
		return "", errStore
	}
	a.approvalState = sql.NullString{String: state, Valid: true}
	if e = s.appendEvent(ctx, tx, i, w, "REVIEW", a); e != nil {
		return "", e
	}
	if e = safeCommit(tx); e != nil {
		return "", e
	}
	return state, nil
}
