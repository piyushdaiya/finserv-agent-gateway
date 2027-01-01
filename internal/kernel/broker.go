package kernel

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"sort"
	"sync"
	"time"
)

type projection struct {
	fields               []string
	maxRecords, maxBytes int64
	numeric              Object
	rules                map[string]Object
}

func minimum(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// prepareProjection is source-side, before dispatch. Empty field entitlement is
// not a broad query. The synthetic adapter receives only the resulting fields.
func prepareProjection(a catalogEntry, g *durableGrant, m Object) (projection, error) {
	p := projection{rules: map[string]Object{}, numeric: Object{}}
	if str(a.definition, "adapter") != "conformance" {
		return p, Code("EXECUTOR_NOT_REGISTERED")
	}
	f, e := factsFor(a, m)
	if e != nil {
		return p, e
	}
	if n, ok := f["increment"].(int64); ok {
		p.numeric["conformance_increment"] = n
	}
	if flag(a.definition, "mutating") {
		if rd := obj(m, "requested_data"); rd != nil && (len(arr(rd, "fields")) > 0 || len(arr(rd, "categories")) > 0 || integer(rd, "max_records") > 0) {
			return p, Code("DATA_SCOPE_MISMATCH")
		}
		return p, nil
	}
	d, pr, rd := obj(g.scope, "data_scope"), a.profile, obj(m, "requested_data")
	if rd == nil {
		return p, Code("DATA_SCOPE_MISMATCH")
	}
	p.maxRecords = integer(rd, "max_records")
	p.maxBytes = minimum(integer(d, "max_bytes_per_action"), integer(pr, "default_max_bytes"))
	if p.maxRecords > 0 && p.maxBytes == 0 {
		return p, Code("DATA_DISCLOSURE_BOUND_EXCEEDED")
	}
	wanted := arr(rd, "fields")
	cats := arr(rd, "categories")
	knownCats := map[string]bool{}
	for _, v := range arr(pr, "field_rules") {
		rule := v.(Object)
		field, category := str(rule, "field"), str(rule, "category")
		knownCats[category] = true
		if !has(wanted, field) && !has(cats, category) {
			continue
		}
		if has(arr(d, "denied_fields"), field) || str(rule, "disclosure") == "DENY" ||
			sensitivity(str(rule, "sensitivity")) > sensitivity(str(d, "maximum_sensitivity")) ||
			(!has(arr(d, "allowed_fields"), field) && !has(arr(d, "allowed_categories"), category)) {
			return p, Code("DATA_FIELD_NOT_AUTHORIZED")
		}
		p.rules[field] = rule
		p.fields = append(p.fields, field)
	}
	for _, f := range wanted {
		if p.rules[f.(string)] == nil {
			return p, Code("DATA_FIELD_NOT_AUTHORIZED")
		}
	}
	for _, c := range cats {
		if !knownCats[c.(string)] {
			return p, Code("DATA_FIELD_NOT_AUTHORIZED")
		}
	}
	if len(p.fields) > 0 && p.maxRecords == 0 {
		return p, Code("DATA_DISCLOSURE_BOUND_EXCEEDED")
	}
	if sensitivity(str(a.definition, "data_sensitivity")) >= 2 && (len(p.fields) == 0 ||
		(str(pr, "source_projection") != "REQUIRED" && str(pr, "source_projection") != "PREFERRED")) {
		return p, Code("DATA_SCOPE_MISMATCH")
	}
	sort.Strings(p.fields)
	return p, nil
}

func within(used, delta, cap int64) bool {
	return used >= 0 && delta >= 0 && cap >= 0 && used <= cap && delta <= cap-used
}

func checkReserve(chain []*durableGrant, p projection) error {
	for _, g := range chain {
		b := obj(g.scope, "authority_bounds")
		if !within(g.actions, 1, integer(b, "max_action_count")) ||
			!within(g.records, p.maxRecords, integer(b, "max_total_records")) ||
			!within(g.bytes, p.maxBytes, integer(b, "max_total_bytes")) {
			return Code("AUTHORITY_BOUND_EXCEEDED")
		}
		for n, delta := range p.numeric {
			cap, ok := obj(b, "numeric_limits")[n].(int64)
			if !ok || !within(integer(g.numeric, n), delta.(int64), cap) {
				return Code("AUTHORITY_BOUND_EXCEEDED")
			}
		}
	}
	return nil
}

func reserve(ctx context.Context, tx *sql.Tx, tenant, workflow string, chain []*durableGrant, p projection) error {
	if e := checkReserve(chain, p); e != nil {
		return e
	}
	for _, g := range chain {
		for n, v := range p.numeric {
			g.numeric[n] = integer(g.numeric, n) + v.(int64)
		}
		b, e := Canonical(g.numeric)
		if e != nil {
			return e
		}
		res, e := tx.ExecContext(ctx, `UPDATE finserv_r1.grants SET used_actions=used_actions+1,used_records=used_records+$1,used_bytes=used_bytes+$2,used_numeric=$3::jsonb WHERE tenant=$4 AND workflow=$5 AND grant_id=$6`, p.maxRecords, p.maxBytes, string(b), tenant, workflow, g.id)
		if e != nil {
			return errStore
		}
		n, e := res.RowsAffected()
		if e != nil || n != 1 {
			return errStore
		}
	}
	return nil
}

// Synthetic adapter only. Unexported, no URL, network or credentials. Faults
// exist exclusively for tests. An ambiguous mutation is never retried.
type syntheticAdapter struct {
	mu                   sync.Mutex
	writes, reads, total int64
	fault                string
	overfetch            bool
	projection           []string
}
type sourceResult struct {
	rows            []Object
	unknown, failed bool
}

func (a *syntheticAdapter) execute(name string, p projection) sourceResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch name {
	case "conformance.write":
		if a.fault == "safe" {
			return sourceResult{failed: true}
		}
		a.writes++
		a.total += integer(p.numeric, "conformance_increment")
		if a.fault == "unknown" {
			return sourceResult{unknown: true}
		}
		return sourceResult{}
	case "conformance.read":
		a.reads++
		a.projection = append([]string(nil), p.fields...)
		if len(p.fields) == 0 {
			return sourceResult{}
		}
		row := Object{}
		for _, f := range p.fields {
			row[f] = "synthetic-value"
		}
		if a.overfetch {
			row["undeclared_field"] = "synthetic-unexpected"
		}
		return sourceResult{rows: []Object{row}}
	default:
		return sourceResult{failed: true}
	}
}

// Validate projected output before disclosure. Reject overfetch, missing fields,
// unclassified data and raw/transformed byte overflow. The source is synthetic;
// encrypted transformed rows support idempotent result retrieval.
func validateSourceRows(key []byte, p projection, r sourceResult) (Object, []Object, error) {
	if int64(len(r.rows)) > p.maxRecords {
		return nil, nil, Code("DATA_DISCLOSURE_BOUND_EXCEEDED")
	}
	rawRows := []any{}
	for _, row := range r.rows {
		rawRows = append(rawRows, row)
	}
	if len(rawRows) > 0 {
		b, e := Canonical(rawRows)
		if e != nil || int64(len(b)) > p.maxBytes {
			return nil, nil, Code("DATA_DISCLOSURE_BOUND_EXCEEDED")
		}
	}
	rows := []any{}
	cleanRows := []Object{}
	cats := map[string]bool{}
	for _, row := range r.rows {
		if len(row) != len(p.fields) {
			return nil, nil, Code("EXECUTION_RESULT_SCHEMA_INVALID")
		}
		clean := Object{}
		for field, v := range row {
			rule, ok := p.rules[field]
			if !ok || str(rule, "disclosure") == "DENY" {
				return nil, nil, Code("EXECUTION_RESULT_SCHEMA_INVALID")
			}
			if _, ok := v.(string); !ok {
				return nil, nil, Code("EXECUTION_RESULT_SCHEMA_INVALID")
			}
			cats[str(rule, "category")] = true
			switch str(rule, "disclosure") {
			case "ALLOW":
				clean[field] = v
			case "MASK":
				clean[field] = "[REDACTED]"
			case "TOKENIZE":
				h, e := Commitment(key, "data-token/v1", v)
				if e != nil {
					return nil, nil, e
				}
				clean[field] = h
			default:
				return nil, nil, Code("EXECUTION_RESULT_SCHEMA_INVALID")
			}
		}
		rows = append(rows, clean)
		cleanRows = append(cleanRows, clean)
	}
	var bytesCount int64
	if len(rows) > 0 {
		b, e := Canonical(rows)
		if e != nil {
			return nil, nil, e
		}
		bytesCount = int64(len(b))
		if bytesCount > p.maxBytes {
			return nil, nil, Code("DATA_DISCLOSURE_BOUND_EXCEEDED")
		}
	}
	catList := []any{}
	names := []string{}
	for c := range cats {
		names = append(names, c)
	}
	sort.Strings(names)
	for _, c := range names {
		catList = append(catList, c)
	}
	return Object{"records": int64(len(rows)), "bytes": bytesCount, "categories": catList}, cleanRows, nil
}
func validateSource(key []byte, p projection, r sourceResult) (Object, error) {
	s, _, e := validateSourceRows(key, p, r)
	return s, e
}

type storedAction struct {
	id, grant, hash, binding, effect, reason, status, approval, state string
	expiry                                                            time.Time
	summary, resultCipher                                             []byte
}

func findAction(ctx context.Context, tx *sql.Tx, tenant, workflow, actor, key string) (storedAction, bool, error) {
	var x storedAction
	var approval, state sql.NullString
	var exp sql.NullTime
	e := tx.QueryRowContext(ctx, `SELECT a.action_id,a.grant_id,a.request_hash,a.binding,a.decision,COALESCE(a.outcome_reason,a.reason),a.status,a.result_summary,a.result_cipher,p.approval_id,p.state,p.expires_at FROM finserv_r1.actions a LEFT JOIN finserv_r1.approvals p ON p.tenant=a.tenant AND p.workflow=a.workflow AND p.action_id=a.action_id WHERE a.tenant=$1 AND a.workflow=$2 AND a.actor=$3 AND a.idem=$4`, tenant, workflow, actor, key).Scan(&x.id, &x.grant, &x.hash, &x.binding, &x.effect, &x.reason, &x.status, &x.summary, &x.resultCipher, &approval, &state, &exp)
	if errors.Is(e, sql.ErrNoRows) {
		return x, false, nil
	}
	if e != nil {
		return x, false, errStore
	}
	x.approval = approval.String
	x.state = state.String
	x.expiry = exp.Time
	return x, true, nil
}
func storedResult(x storedAction) DurableResult {
	out := DurableResult{ActionID: x.id, ApprovalID: x.approval, Status: x.status, Effect: x.effect, Reason: x.reason}
	if x.status == "DISPATCHED" {
		out.Status = "OUTCOME_UNKNOWN"
		out.Reason = "EXECUTION_OUTCOME_UNKNOWN"
	}
	if len(x.summary) > 0 {
		if v, e := Decode(bytes.NewReader(x.summary)); e == nil {
			if m, ok := v.(Object); ok {
				out.Records = integer(m, "records")
				out.Bytes = integer(m, "bytes")
			}
		}
	}
	return out
}
func durableDeny(reason string) DurableResult {
	return DurableResult{Effect: "DENY", Status: "DENIED", Reason: reason}
}

func snapshotLineage(chain []*durableGrant, p projection) Object {
	rows := []any{}
	for _, g := range chain {
		num := Object{}
		for k, v := range g.numeric {
			num[k] = v
		}
		rows = append(rows, Object{"grant_id": g.id, "parent_id": g.parent, "scope": g.scope, "grant_hash": g.hash, "authority_hash": g.authorityHash, "used_actions": g.actions, "used_records": g.records, "used_bytes": g.bytes, "used_numeric": num})
	}
	fields := []any{}
	for _, f := range p.fields {
		fields = append(fields, f)
	}
	return Object{"lineage": rows, "reservation": Object{"records": p.maxRecords, "bytes": p.maxBytes, "numeric": p.numeric, "fields": fields}}
}

func (d *Durable) insertAction(ctx context.Context, tx *sql.Tx, i Identity, workflow, key string, x storedAction, m, snapshot Object, a catalogEntry, now time.Time) error {
	r, e := d.seal("request", i.Tenant, workflow, x.id, m)
	if e != nil {
		return e
	}
	s, e := d.seal("snapshot", i.Tenant, workflow, x.id, snapshot)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO finserv_r1.actions(tenant,workflow,actor,idem,action_id,grant_id,request_hash,binding,decision,reason,policy_hash,definition_hash,status,request_cipher,snapshot_cipher,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, i.Tenant, workflow, i.Actor, key, x.id, x.grant, x.hash, x.binding, x.effect, x.reason, d.template.policy.digest, a.digest, x.status, r, s, now)
	if e != nil {
		return errStore
	}
	return nil
}

// Submit is the only synthetic execution path. A durable transaction commits
// the policy decision, cumulative reservation, approval consumption and unique
// intent before dispatch. Any commit uncertainty means NO adapter call.
func (d *Durable) Submit(ctx context.Context, i Identity, key string, m Object) (DurableResult, error) {
	if !allowedIdentity(i, Caller) {
		return durableDeny("ROLE_NOT_AUTHORIZED"), nil
	}
	if !keyRE.MatchString(key) {
		return durableDeny("IDEMPOTENCY_KEY_REQUIRED"), nil
	}
	b, e := Canonical(m)
	if e != nil {
		return DurableResult{}, e
	}
	m, e = d.template.contracts.Decode("action-request/v1", bytes.NewReader(b))
	if e != nil {
		return DurableResult{}, e
	}
	if str(m, "tenant_id") != i.Tenant {
		return durableDeny("GRANT_SCOPE_MISMATCH"), nil
	}
	workflow, gid := str(m, "workflow_id"), str(m, "grant_id")
	tx, e := d.db.BeginTx(ctx, nil)
	if e != nil {
		return DurableResult{}, errStore
	}
	defer tx.Rollback()
	if e = lockWorkflow(ctx, tx, i.Tenant, workflow); e != nil {
		return DurableResult{}, e
	}
	now := d.template.now().UTC().Truncate(time.Microsecond)
	g, e := d.loadGrant(ctx, tx, i.Tenant, workflow, gid)
	if e != nil {
		return DurableResult{}, e
	}
	if str(obj(obj(g.scope, "authority_context"), "acting_actor"), "actor_id") != i.Actor {
		return durableDeny("GRANT_SCOPE_MISMATCH"), nil
	}
	h, e := Commitment(d.template.key, "request/v1", m)
	if e != nil {
		return DurableResult{}, e
	}
	x, exists, e := findAction(ctx, tx, i.Tenant, workflow, i.Actor, key)
	if e != nil {
		return DurableResult{}, e
	}
	if exists && x.hash != h {
		if x.state == "PENDING" || x.state == "APPROVED" {
			if _, e = tx.ExecContext(ctx, "UPDATE finserv_r1.approvals SET state='INVALIDATED' WHERE tenant=$1 AND workflow=$2 AND action_id=$3 AND state IN ('PENDING','APPROVED')", i.Tenant, workflow, x.id); e != nil {
				return DurableResult{}, errStore
			}
			if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, "APPROVAL_INVALIDATED", x.hash, "", "DENY", "IDEMPOTENCY_KEY_REUSE", now, Object{"attempt": m, "actor": i.Actor, "key": key}); e != nil {
				return DurableResult{}, e
			}
		}
		if e = safeCommit(tx); e != nil {
			return DurableResult{}, e
		}
		return durableDeny("IDEMPOTENCY_KEY_REUSE"), nil
	}
	chain, e := d.lineage(ctx, tx, i.Tenant, workflow, gid, now)
	if e != nil {
		if e == errStore {
			return DurableResult{}, e
		}
		return durableDeny(e.Error()), nil
	}
	k := d.assessmentKernel(now)
	k.grants[gid] = &chain[0].grant
	as, e := k.Assess(i, key, bytes.NewReader(b))
	if e != nil {
		return DurableResult{}, e
	}
	a := k.actions[str(m, "action")]
	if a.definition == nil {
		return durableDeny("ACTION_NOT_REGISTERED"), nil
	}
	p, pe := prepareProjection(a, chain[0], m)
	if pe != nil && as.Effect != "DENY" {
		as = deny(pe.Error())
	}
	// Existing completed/unknown action is never dispatched again; re-check
	// current grant before returning the stored redacted control status.
	if exists && x.status != "PENDING_APPROVAL" {
		if as.Effect == "DENY" {
			return durableDeny(as.Reason), nil
		}
		if x.binding != as.BindingCommitment {
			return durableDeny("APPROVAL_BINDING_MISMATCH"), nil
		}
		out := storedResult(x)
		if x.status == "COMPLETED" && len(x.resultCipher) > 0 {
			s, e := d.open("result", i.Tenant, workflow, x.id, x.resultCipher)
			if e != nil {
				return DurableResult{}, e
			}
			for _, v := range arr(s, "rows") {
				row, ok := v.(Object)
				if !ok {
					return DurableResult{}, errStore
				}
				out.Data = append(out.Data, row)
			}
		}
		return out, nil
	}
	if exists {
		if x.state != "PENDING" && x.state != "APPROVED" {
			return durableDeny("APPROVAL_" + x.state), nil
		}
		if x.binding != as.BindingCommitment || as.Effect != "REQUIRE_APPROVAL" || !now.Before(x.expiry) {
			state := "INVALIDATED"
			reason := "APPROVAL_BINDING_MISMATCH"
			if !now.Before(x.expiry) {
				state = "EXPIRED"
				reason = "APPROVAL_EXPIRED"
			}
			if _, e = tx.ExecContext(ctx, "UPDATE finserv_r1.approvals SET state=$1 WHERE tenant=$2 AND workflow=$3 AND action_id=$4 AND state IN ('PENDING','APPROVED')", state, i.Tenant, workflow, x.id); e != nil {
				return DurableResult{}, errStore
			}
			if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, "APPROVAL_"+state, x.hash, "", "DENY", reason, now, Object{"attempt": m, "actor": i.Actor, "key": key, "proof": historyActionProof(i.Actor, key, m, snapshotLineage(chain, p), a, as, d.template.policy)}); e != nil {
				return DurableResult{}, e
			}
			if e = safeCommit(tx); e != nil {
				return DurableResult{}, e
			}
			return durableDeny(reason), nil
		}
		if x.state == "PENDING" {
			return storedResult(x), nil
		}
		if x.state != "APPROVED" {
			return durableDeny("APPROVAL_" + x.state), nil
		}
	}
	// Reservation is checked again under the workflow lock immediately before
	// dispatch; it covers every ancestor, and remains charged on unknown outcomes.
	if as.Effect != "DENY" {
		if e = checkReserve(chain, p); e != nil {
			as = deny(e.Error())
		}
	}
	if exists && as.Effect == "DENY" {
		if _, e = tx.ExecContext(ctx, "UPDATE finserv_r1.approvals SET state='INVALIDATED' WHERE tenant=$1 AND workflow=$2 AND action_id=$3 AND state='APPROVED'", i.Tenant, workflow, x.id); e != nil {
			return DurableResult{}, errStore
		}
		if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, "APPROVAL_INVALIDATED", x.hash, "", "DENY", as.Reason, now, Object{"attempt": m, "actor": i.Actor, "key": key, "proof": historyActionProof(i.Actor, key, m, snapshotLineage(chain, p), a, as, d.template.policy)}); e != nil {
			return DurableResult{}, e
		}
		if e = safeCommit(tx); e != nil {
			return DurableResult{}, e
		}
		return durableDeny(as.Reason), nil
	}
	snap := snapshotLineage(chain, p)
	if !exists {
		id, e := randomID("act_")
		if e != nil {
			return DurableResult{}, e
		}
		x = storedAction{id: id, grant: gid, hash: h, binding: as.BindingCommitment, effect: as.Effect, reason: as.Reason, status: "DENIED"}
		if as.Effect == "REQUIRE_APPROVAL" {
			x.status = "PENDING_APPROVAL"
		} else if as.Effect == "ALLOW" {
			x.status = "DISPATCHED"
		}
		if e = d.insertAction(ctx, tx, i, workflow, key, x, m, snap, a, now); e != nil {
			return DurableResult{}, e
		}
		if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, "ACTION_RECEIVED", h, "", "", "", now); e != nil {
			return DurableResult{}, e
		}
		if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, "POLICY_DECIDED", h, "", as.Effect, as.Reason, now, historyActionProof(i.Actor, key, m, snap, a, as, d.template.policy)); e != nil {
			return DurableResult{}, e
		}
		if as.Effect == "DENY" {
			if e = safeCommit(tx); e != nil {
				return DurableResult{}, e
			}
			return storedResult(x), nil
		}
		if as.Effect == "REQUIRE_APPROVAL" {
			id, e := randomID("approval_")
			if e != nil {
				return DurableResult{}, e
			}
			x.approval = id
			exp := now.Add(5 * time.Minute)
			if g.expiry.Before(exp) {
				exp = g.expiry
			}
			_, e = tx.ExecContext(ctx, `INSERT INTO finserv_r1.approvals(tenant,workflow,approval_id,action_id,requester,binding,state,expires_at) VALUES($1,$2,$3,$4,$5,$6,'PENDING',$7)`, i.Tenant, workflow, id, x.id, i.Actor, x.binding, exp)
			if e != nil {
				return DurableResult{}, errStore
			}
			if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, "APPROVAL_REQUESTED", h, "", as.Effect, as.Reason, now, Object{"approval_id": id, "expires_at": exp.UTC().Format(time.RFC3339Nano), "binding": x.binding}); e != nil {
				return DurableResult{}, e
			}
			if e = safeCommit(tx); e != nil {
				return DurableResult{}, e
			}
			return storedResult(x), nil
		}
	}
	if e = reserve(ctx, tx, i.Tenant, workflow, chain, p); e != nil {
		return DurableResult{}, e
	}
	if exists {
		res, e := tx.ExecContext(ctx, "UPDATE finserv_r1.approvals SET state='CONSUMED',consumed_at=$1 WHERE tenant=$2 AND workflow=$3 AND action_id=$4 AND state='APPROVED' AND binding=$5", now, i.Tenant, workflow, x.id, x.binding)
		if e != nil {
			return DurableResult{}, errStore
		}
		n, e := res.RowsAffected()
		if e != nil || n != 1 {
			return DurableResult{}, errStore
		}
		if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, "APPROVAL_CONSUMED", h, "", as.Effect, as.Reason, now, Object{"approval_id": x.approval, "binding": x.binding}); e != nil {
			return DurableResult{}, e
		}
		enc, e := d.seal("snapshot", i.Tenant, workflow, x.id, snap)
		if e != nil {
			return DurableResult{}, e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE finserv_r1.actions SET status='DISPATCHED',snapshot_cipher=$1 WHERE tenant=$2 AND workflow=$3 AND action_id=$4", enc, i.Tenant, workflow, x.id); e != nil {
			return DurableResult{}, errStore
		}
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO finserv_r1.executions(tenant,workflow,action_id,dispatch_at,outcome) VALUES($1,$2,$3,$4,'DISPATCHED')", i.Tenant, workflow, x.id, now); e != nil {
		return DurableResult{}, errStore
	}
	if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, "EXECUTION_DISPATCHED", h, "", as.Effect, as.Reason, now, historyActionProof(i.Actor, key, m, snap, a, as, d.template.policy)); e != nil {
		return DurableResult{}, e
	}
	if e = safeCommit(tx); e != nil {
		return DurableResult{}, e
	}
	// Only one path reaches the adapter, after durable unique dispatch intent.
	result := d.source.execute(str(m, "action"), p)
	x.status = "COMPLETED"
	var cleanRows []Object
	summary := Object{"records": int64(0), "bytes": int64(0), "categories": []any{}}
	if result.unknown {
		x.status = "OUTCOME_UNKNOWN"
		x.reason = "EXECUTION_OUTCOME_UNKNOWN"
	} else if result.failed {
		x.status = "FAILED"
		x.reason = "EXECUTION_FAILED_SAFE"
	} else {
		s, rows, re := validateSourceRows(d.template.key, p, result)
		if re != nil {
			x.status = "FAILED"
			x.reason = re.Error()
		} else {
			summary = s
			cleanRows = rows
		}
	}
	out, e := d.finish(ctx, i, workflow, x, summary, cleanRows, result)
	if e != nil {
		return DurableResult{ActionID: x.id, Status: "OUTCOME_UNKNOWN", Effect: x.effect, Reason: "EXECUTION_OUTCOME_UNKNOWN"}, nil
	}
	return out, nil
}

func (d *Durable) finish(ctx context.Context, i Identity, workflow string, x storedAction, summary Object, cleanRows []Object, source sourceResult) (DurableResult, error) {
	tx, e := d.db.BeginTx(ctx, nil)
	if e != nil {
		return DurableResult{}, errStore
	}
	defer tx.Rollback()
	if e = lockWorkflow(ctx, tx, i.Tenant, workflow); e != nil {
		return DurableResult{}, e
	}
	now := d.template.now().UTC().Truncate(time.Microsecond)
	// A grant revoked while a read was in flight may not release its rows.
	if len(cleanRows) > 0 {
		if _, e = d.lineage(ctx, tx, i.Tenant, workflow, x.grant, now); e != nil {
			if e == errStore {
				return DurableResult{}, e
			}
			x.status = "FAILED"
			x.reason = e.Error()
			cleanRows = nil
			summary = Object{"records": int64(0), "bytes": int64(0), "categories": []any{}}
		}
	}
	b, e := Canonical(summary)
	if e != nil {
		return DurableResult{}, e
	}
	rows := []any{}
	for _, row := range cleanRows {
		rows = append(rows, row)
	}
	h, e := Commitment(d.template.key, "result/v1", Object{"summary": summary, "rows": rows})
	if e != nil {
		return DurableResult{}, e
	}
	var enc []byte
	if len(cleanRows) > 0 {
		enc, e = d.seal("result", i.Tenant, workflow, x.id, Object{"rows": rows})
		if e != nil {
			return DurableResult{}, e
		}
	}
	res, e := tx.ExecContext(ctx, "UPDATE finserv_r1.executions SET outcome=$1,finish_at=$2,result_commitment=$3 WHERE tenant=$4 AND workflow=$5 AND action_id=$6 AND outcome='DISPATCHED'", x.status, now, h, i.Tenant, workflow, x.id)
	if e != nil {
		return DurableResult{}, errStore
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return DurableResult{}, errStore
	}
	if _, e = tx.ExecContext(ctx, "UPDATE finserv_r1.actions SET status=$1,outcome_reason=$2,result_summary=$3,result_cipher=$4 WHERE tenant=$5 AND workflow=$6 AND action_id=$7", x.status, x.reason, b, enc, i.Tenant, workflow, x.id); e != nil {
		return DurableResult{}, errStore
	}
	event := "EXECUTION_" + x.status
	if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, event, x.hash, h, x.effect, x.reason, now, historyResultProof(source, summary, rows)); e != nil {
		return DurableResult{}, e
	}
	if integer(summary, "records") > 0 && x.status == "COMPLETED" {
		if e = d.audit(ctx, tx, i.Tenant, workflow, x.id, "DATA_DISCLOSED", x.hash, h, x.effect, x.reason, now, Object{"summary": summary}); e != nil {
			return DurableResult{}, e
		}
	}
	if e = safeCommit(tx); e != nil {
		return DurableResult{}, e
	}
	x.summary = b
	out := storedResult(x)
	out.Data = cleanRows
	return out, nil
}

func (d *Durable) Decide(ctx context.Context, i Identity, workflow, approvalID string, approve bool) (ApprovalStatus, error) {
	if !allowedIdentity(i, Reviewer) {
		return ApprovalStatus{}, Code("ROLE_NOT_AUTHORIZED")
	}
	tx, e := d.db.BeginTx(ctx, nil)
	if e != nil {
		return ApprovalStatus{}, errStore
	}
	defer tx.Rollback()
	if e = lockWorkflow(ctx, tx, i.Tenant, workflow); e != nil {
		return ApprovalStatus{}, e
	}
	var action, requester, state, gid, h string
	var exp time.Time
	e = tx.QueryRowContext(ctx, `SELECT p.action_id,p.requester,p.state,p.expires_at,a.grant_id,a.request_hash FROM finserv_r1.approvals p JOIN finserv_r1.actions a ON a.tenant=p.tenant AND a.workflow=p.workflow AND a.action_id=p.action_id WHERE p.tenant=$1 AND p.workflow=$2 AND p.approval_id=$3`, i.Tenant, workflow, approvalID).Scan(&action, &requester, &state, &exp, &gid, &h)
	if errors.Is(e, sql.ErrNoRows) {
		return ApprovalStatus{}, Code("APPROVAL_NOT_FOUND")
	}
	if e != nil {
		return ApprovalStatus{}, errStore
	}
	if requester == i.Actor {
		return ApprovalStatus{}, Code("APPROVAL_REQUESTER_REVIEWER_CONFLICT")
	}
	if state != "PENDING" {
		return ApprovalStatus{}, Code("APPROVAL_INVALIDATED")
	}
	now := d.template.now().UTC()
	reason := ""
	if !now.Before(exp) {
		state = "EXPIRED"
		reason = "APPROVAL_EXPIRED"
	} else if _, e = d.lineage(ctx, tx, i.Tenant, workflow, gid, now); e != nil {
		if e == errStore {
			return ApprovalStatus{}, e
		}
		state = "INVALIDATED"
		reason = "APPROVAL_INVALIDATED"
	} else if approve {
		state = "APPROVED"
	} else {
		state = "REJECTED"
	}
	if _, e = tx.ExecContext(ctx, "UPDATE finserv_r1.approvals SET state=$1,reviewer=$2,decided_at=$3 WHERE tenant=$4 AND workflow=$5 AND approval_id=$6 AND state='PENDING'", state, i.Actor, now, i.Tenant, workflow, approvalID); e != nil {
		return ApprovalStatus{}, errStore
	}
	if e = d.audit(ctx, tx, i.Tenant, workflow, action, "APPROVAL_"+state, h, "", "", reason, now, Object{"approval_id": approvalID, "reviewer": i.Actor, "approve": approve}); e != nil {
		return ApprovalStatus{}, e
	}
	if e = safeCommit(tx); e != nil {
		return ApprovalStatus{}, e
	}
	if reason != "" {
		return ApprovalStatus{approvalID, state}, Code(reason)
	}
	return ApprovalStatus{approvalID, state}, nil
}
