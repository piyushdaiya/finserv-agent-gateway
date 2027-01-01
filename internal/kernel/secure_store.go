package kernel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"errors"
	"strings"
	"time"
)

//go:embed durable_schema.sql
var durableDDL string

type Durable struct {
	db       *sql.DB
	template *Kernel
	box      cipher.AEAD
	source   *syntheticAdapter
}

type durableGrant struct {
	grant
	parent                  string
	actions, records, bytes int64
	numeric                 Object
}

type DurableResult struct {
	ActionID, ApprovalID, Status, Effect, Reason string
	// Only validated synthetic rows can be returned; protected at rest and excluded from exports.
	Records, Bytes int64
	Data           []Object
}

var errStore = Code("AUDIT_PERSISTENCE_FAILED")

// InitSynthetic deliberately refuses a normal database. It is for a newly
// provisioned isolated test DB, not a production migration or live data.
func InitSynthetic(ctx context.Context, db *sql.DB) error {
	var name string
	if e := db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name); e != nil || !strings.HasPrefix(name, "finserv_r1_test_") {
		return errStore
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return errStore
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(67410601)"); e != nil {
		return errStore
	}
	// Execute individual static statements for drivers that use extended protocol.
	for _, s := range strings.Split(durableDDL, ";") {
		if strings.TrimSpace(s) == "" {
			continue
		}
		if _, e = tx.ExecContext(ctx, s); e != nil {
			return errStore
		}
	}
	if e = tx.Commit(); e != nil {
		return errStore
	}
	return nil
}

func NewDurable(ctx context.Context, db *sql.DB, template *Kernel, encryptionKey []byte) (*Durable, error) {
	if db == nil || template == nil || len(encryptionKey) != 32 || bytes.Equal(encryptionKey, template.key) {
		return nil, invalid
	}
	for name, a := range template.actions {
		if (name != "conformance.read" && name != "conformance.write") || str(a.definition, "adapter") != "conformance" {
			return nil, Code("EXECUTOR_NOT_REGISTERED")
		}
	}
	b, e := aes.NewCipher(encryptionKey)
	if e != nil {
		return nil, invalid
	}
	a, e := cipher.NewGCM(b)
	if e != nil {
		return nil, invalid
	}
	var name string
	var version int
	if e = db.QueryRowContext(ctx, "SELECT current_database()").Scan(&name); e != nil || !strings.HasPrefix(name, "finserv_r1_test_") {
		return nil, errStore
	}
	if e = db.QueryRowContext(ctx, "SELECT version FROM finserv_r1.version WHERE id=true").Scan(&version); e != nil || version != 1 {
		return nil, errStore
	}
	return &Durable{db: db, template: template, box: a, source: &syntheticAdapter{}}, nil
}

func (d *Durable) seal(domain, tenant, workflow, id string, v Object) ([]byte, error) {
	b, e := Canonical(v)
	if e != nil {
		return nil, e
	}
	aad, e := Canonical([]any{domain, tenant, workflow, id})
	if e != nil {
		return nil, e
	}
	n := make([]byte, d.box.NonceSize())
	if _, e = rand.Read(n); e != nil {
		return nil, errStore
	}
	return d.box.Seal(n, n, b, aad), nil
}
func (d *Durable) open(domain, tenant, workflow, id string, b []byte) (Object, error) {
	n := d.box.NonceSize()
	if len(b) < n+d.box.Overhead() || len(b) > MaxJSON+n+d.box.Overhead() {
		return nil, errStore
	}
	aad, e := Canonical([]any{domain, tenant, workflow, id})
	if e != nil {
		return nil, e
	}
	raw, e := d.box.Open(nil, b[:n], b[n:], aad)
	if e != nil {
		return nil, errStore
	}
	v, e := Decode(bytes.NewReader(raw))
	m, ok := v.(Object)
	if e != nil || !ok {
		return nil, errStore
	}
	return m, nil
}

func lockWorkflow(ctx context.Context, tx *sql.Tx, tenant, workflow string) error {
	var w string
	e := tx.QueryRowContext(ctx, "SELECT workflow FROM finserv_r1.workflows WHERE tenant=$1 AND workflow=$2 FOR UPDATE", tenant, workflow).Scan(&w)
	if errors.Is(e, sql.ErrNoRows) {
		return Code("WORKFLOW_NOT_FOUND")
	}
	if e != nil {
		return errStore
	}
	return nil
}

func (d *Durable) loadGrant(ctx context.Context, tx *sql.Tx, tenant, workflow, id string) (*durableGrant, error) {
	g := &durableGrant{}
	var raw, num []byte
	var parent sql.NullString
	e := tx.QueryRowContext(ctx, `SELECT parent_id,scope_cipher,scope_hash,authority_hash,expires_at,revoked,used_actions,used_records,used_bytes,used_numeric FROM finserv_r1.grants WHERE tenant=$1 AND workflow=$2 AND grant_id=$3`, tenant, workflow, id).Scan(&parent, &raw, &g.hash, &g.authorityHash, &g.expiry, &g.revoked, &g.actions, &g.records, &g.bytes, &num)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, Code("GRANT_NOT_FOUND")
	}
	if e != nil {
		return nil, errStore
	}
	g.parent = parent.String
	g.id = id
	g.workflow = workflow
	g.scope, e = d.open("grant", tenant, workflow, id, raw)
	if e != nil {
		return nil, e
	}
	if d.template.contracts.Validate("workflow-start/v1", g.scope) != nil || str(g.scope, "tenant_id") != tenant {
		return nil, errStore
	}
	h, e := Commitment(d.template.key, "grant/v1", g.scope)
	if e != nil || h != g.hash {
		return nil, errStore
	}
	h, e = Commitment(d.template.key, "authority/v1", obj(g.scope, "authority_context"))
	if e != nil || h != g.authorityHash {
		return nil, errStore
	}
	exp, e := time.Parse(time.RFC3339Nano, str(g.scope, "expires_at"))
	if e != nil || !exp.Equal(g.expiry) {
		return nil, errStore
	}
	v, e := Decode(bytes.NewReader(num))
	var ok bool
	g.numeric, ok = v.(Object)
	if e != nil || !ok {
		return nil, errStore
	}
	for _, v := range g.numeric {
		n, ok := v.(int64)
		if !ok || n < 0 {
			return nil, errStore
		}
	}
	return g, nil
}

func (d *Durable) lineage(ctx context.Context, tx *sql.Tx, tenant, workflow, id string, now time.Time) ([]*durableGrant, error) {
	out := []*durableGrant{}
	seen := map[string]bool{}
	for id != "" {
		if seen[id] || len(out) > 8 {
			return nil, errStore
		}
		seen[id] = true
		g, e := d.loadGrant(ctx, tx, tenant, workflow, id)
		if e != nil {
			return nil, e
		}
		if g.revoked {
			return nil, Code("GRANT_REVOKED")
		}
		if !now.Before(g.expiry) {
			return nil, Code("GRANT_EXPIRED")
		}
		out = append(out, g)
		id = g.parent
	}
	if len(out) == 0 {
		return nil, Code("GRANT_NOT_FOUND")
	}
	// Verify actual parent chain and scope at use time. The issuer's claimed
	// chain alone is never enough.
	for i, g := range out {
		c := arr(obj(g.scope, "authority_context"), "delegation_chain")
		if len(c) != len(out)-1-i {
			return nil, errStore
		}
		if i+1 < len(out) {
			p := out[i+1]
			if e := NarrowScope(p.scope, g.scope); e != nil {
				return nil, e
			}
			pc := arr(obj(p.scope, "authority_context"), "delegation_chain")
			for j := range pc {
				a, _ := Digest(pc[j])
				b, _ := Digest(c[j])
				if a != b {
					return nil, errStore
				}
			}
			hop := c[len(c)-1].(Object)
			if str(hop, "delegator_id") != str(obj(obj(p.scope, "authority_context"), "acting_actor"), "actor_id") ||
				str(hop, "delegate_id") != str(obj(obj(g.scope, "authority_context"), "acting_actor"), "actor_id") ||
				str(hop, "expires_at") != str(g.scope, "expires_at") {
				return nil, errStore
			}
			// Reconstruct pre-hop snapshot to verify the server-issued scope commitment.
			b, e := Canonical(g.scope)
			if e != nil {
				return nil, e
			}
			v, e := Decode(bytes.NewReader(b))
			if e != nil {
				return nil, e
			}
			copyScope := v.(Object)
			obj(copyScope, "authority_context")["delegation_chain"] = []any{}
			h, e := Commitment(d.template.key, "delegation-scope/v1", copyScope)
			if e != nil || h != str(hop, "scope_sha256") {
				return nil, errStore
			}
		}
	}
	return out, nil
}

func (d *Durable) insertGrant(ctx context.Context, tx *sql.Tx, tenant string, g *grant, parent any) error {
	enc, e := d.seal("grant", tenant, g.workflow, g.id, g.scope)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO finserv_r1.grants(tenant,workflow,grant_id,parent_id,scope_cipher,scope_hash,authority_hash,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, tenant, g.workflow, g.id, parent, enc, g.hash, g.authorityHash, g.expiry)
	if e != nil {
		return errStore
	}
	return nil
}

// A new volatile instance is used exclusively as the deterministic assessor;
// no volatile review or grant survives a durable transaction.
func (d *Durable) assessmentKernel(now time.Time) *Kernel {
	t := d.template
	return &Kernel{contracts: t.contracts, policy: t.policy, actions: t.actions, grants: map[string]*grant{}, approvals: map[string]*approval{}, records: map[intKey]actionRecord{}, key: t.key, now: func() time.Time { return now }}
}

func (d *Durable) Start(ctx context.Context, i Identity, r Object) (Workflow, error) {
	if !allowedIdentity(i, Issuer) {
		return Workflow{}, Code("ROLE_NOT_AUTHORIZED")
	}
	b, e := Canonical(r)
	if e != nil {
		return Workflow{}, e
	}
	now := d.template.now().UTC().Truncate(time.Microsecond)
	k := d.assessmentKernel(now)
	w, e := k.StartWorkflow(i, bytes.NewReader(b))
	if e != nil {
		return Workflow{}, e
	}
	g := k.grants[w.GrantID]
	// PostgreSQL timestamp precision is microseconds: refuse a scope whose expiry
	// cannot round-trip rather than changing its commitment.
	if !g.expiry.Equal(g.expiry.Truncate(time.Microsecond)) {
		return Workflow{}, invalid
	}
	tx, e := d.db.BeginTx(ctx, nil)
	if e != nil {
		return Workflow{}, errStore
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "INSERT INTO finserv_r1.workflows(tenant,workflow,created_at) VALUES($1,$2,$3)", i.Tenant, w.WorkflowID, now); e != nil {
		return Workflow{}, errStore
	}
	if e = d.insertGrant(ctx, tx, i.Tenant, g, nil); e != nil {
		return Workflow{}, e
	}
	if e = d.audit(ctx, tx, i.Tenant, w.WorkflowID, "", "WORKFLOW_STARTED", "", "", "", "", now, Object{"issuer": i.Actor}); e != nil {
		return Workflow{}, e
	}
	if e = d.audit(ctx, tx, i.Tenant, w.WorkflowID, "", "GRANT_ISSUED", "", g.hash, "", "", now, historyGrantProof(i.Actor, g, "")); e != nil {
		return Workflow{}, e
	}
	if e = tx.Commit(); e != nil {
		return Workflow{}, errStore
	}
	return w, nil
}

func (d *Durable) Delegate(ctx context.Context, i Identity, workflow, parentID string, child Object) (Workflow, error) {
	if !allowedIdentity(i, Issuer) {
		return Workflow{}, Code("ROLE_NOT_AUTHORIZED")
	}
	b, e := Canonical(child)
	if e != nil {
		return Workflow{}, e
	}
	m, e := d.template.contracts.Decode("workflow-start/v1", bytes.NewReader(b))
	if e != nil {
		return Workflow{}, e
	}
	if str(m, "tenant_id") != i.Tenant {
		return Workflow{}, Code("GRANT_SCOPE_MISMATCH")
	}
	now := d.template.now().UTC().Truncate(time.Microsecond)
	exp, e := time.Parse(time.RFC3339Nano, str(m, "expires_at"))
	if e != nil || !now.Before(exp) || !exp.Equal(exp.Truncate(time.Microsecond)) {
		return Workflow{}, invalid
	}
	m["expires_at"] = exp.UTC().Format(time.RFC3339Nano)
	tx, e := d.db.BeginTx(ctx, nil)
	if e != nil {
		return Workflow{}, errStore
	}
	defer tx.Rollback()
	if e = lockWorkflow(ctx, tx, i.Tenant, workflow); e != nil {
		return Workflow{}, e
	}
	now = d.template.now().UTC().Truncate(time.Microsecond)
	if !now.Before(exp) {
		return Workflow{}, Code("GRANT_EXPIRED")
	}
	if str(m, "policy_id") != d.template.policy.id {
		return Workflow{}, Code("POLICY_NOT_FOUND")
	}
	parents, e := d.lineage(ctx, tx, i.Tenant, workflow, parentID, now)
	if e != nil {
		return Workflow{}, e
	}
	parent := parents[0]
	var count int64
	if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM finserv_r1.grants WHERE tenant=$1 AND workflow=$2 AND parent_id=$3", i.Tenant, workflow, parentID).Scan(&count); e != nil {
		return Workflow{}, errStore
	}
	if count >= integer(obj(parent.scope, "authority_bounds"), "max_fan_out") {
		return Workflow{}, Code("AUTHORITY_BOUND_EXCEEDED")
	}
	if e = appendDelegation(d.template.key, parent.scope, m, now); e != nil {
		return Workflow{}, e
	}
	id, e := randomID("grant_")
	if e != nil {
		return Workflow{}, e
	}
	h, e := Commitment(d.template.key, "grant/v1", m)
	if e != nil {
		return Workflow{}, e
	}
	ah, e := Commitment(d.template.key, "authority/v1", obj(m, "authority_context"))
	if e != nil {
		return Workflow{}, e
	}
	g := &grant{scope: m, hash: h, authorityHash: ah, workflow: workflow, id: id, expiry: exp}
	if e = d.insertGrant(ctx, tx, i.Tenant, g, parentID); e != nil {
		return Workflow{}, e
	}
	if e = d.audit(ctx, tx, i.Tenant, workflow, "", "GRANT_ISSUED", "", h, "", "", now, historyGrantProof(i.Actor, g, parentID)); e != nil {
		return Workflow{}, e
	}
	if e = tx.Commit(); e != nil {
		return Workflow{}, errStore
	}
	return Workflow{workflow, id, ah}, nil
}

func (d *Durable) Revoke(ctx context.Context, i Identity, workflow, grantID string) error {
	if !allowedIdentity(i, Issuer) {
		return Code("ROLE_NOT_AUTHORIZED")
	}
	tx, e := d.db.BeginTx(ctx, nil)
	if e != nil {
		return errStore
	}
	defer tx.Rollback()
	if e = lockWorkflow(ctx, tx, i.Tenant, workflow); e != nil {
		return e
	}
	res, e := tx.ExecContext(ctx, "UPDATE finserv_r1.grants SET revoked=true WHERE tenant=$1 AND workflow=$2 AND grant_id=$3", i.Tenant, workflow, grantID)
	if e != nil {
		return errStore
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return Code("GRANT_NOT_FOUND")
	}
	// Invalidate all still-live descendant reviews under the same workflow lock.
	_, e = tx.ExecContext(ctx, `WITH RECURSIVE descendants(grant_id) AS (SELECT grant_id FROM finserv_r1.grants WHERE tenant=$1 AND workflow=$2 AND grant_id=$3 UNION SELECT g.grant_id FROM finserv_r1.grants g JOIN descendants d ON g.parent_id=d.grant_id WHERE g.tenant=$1 AND g.workflow=$2) UPDATE finserv_r1.approvals p SET state='INVALIDATED' FROM finserv_r1.actions a WHERE p.tenant=$1 AND p.workflow=$2 AND p.tenant=a.tenant AND p.workflow=a.workflow AND p.action_id=a.action_id AND a.grant_id IN (SELECT grant_id FROM descendants) AND p.state IN ('PENDING','APPROVED')`, i.Tenant, workflow, grantID)
	if e != nil {
		return errStore
	}
	if e = d.audit(ctx, tx, i.Tenant, workflow, "", "GRANT_REVOKED", "", "", "", "", d.template.now(), Object{"issuer": i.Actor, "grant_id": grantID}); e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return errStore
	}
	return nil
}

func (d *Durable) audit(ctx context.Context, tx *sql.Tx, tenant, workflow, action, event, request, response, decision, reason string, now time.Time, details ...Object) error {
	var prev string
	var seq int64
	e := tx.QueryRowContext(ctx, "SELECT seq,event_hash FROM finserv_r1.audit WHERE tenant=$1 AND workflow=$2 ORDER BY seq DESC LIMIT 1", tenant, workflow).Scan(&seq, &prev)
	if errors.Is(e, sql.ErrNoRows) {
		prev = strings.Repeat("0", 64)
		seq = 0
	} else if e != nil {
		return errStore
	}
	if seq == int64(^uint64(0)>>1) {
		return errStore
	}
	id, e := randomID("evt_")
	if e != nil {
		return e
	}
	m := Object{"schema_version": "audit-hash-material/v1", "sequence": seq + 1, "event_id": id, "workflow_id": workflow, "tenant_id": tenant, "action_id": action, "event_type": event, "occurred_at": now.UTC().Format(time.RFC3339Nano), "request_sha256": request, "response_sha256": response, "policy_sha256": d.template.policy.digest, "approval_id": "", "decision": decision, "reason_code": reason, "previous_event_sha256": prev}
	b, e := Canonical(m)
	if e != nil {
		return e
	}
	h, e := Digest(m)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO finserv_r1.audit(tenant,workflow,seq,event_id,material,event_hash) VALUES($1,$2,$3,$4,$5,$6)", tenant, workflow, seq+1, id, b, h)
	if e != nil {
		return errStore
	}
	return d.appendHistory(ctx, tx, tenant, workflow, id, seq+1, h, details)
}

func safeCommit(tx *sql.Tx) error {
	if e := tx.Commit(); e != nil {
		return errStore
	}
	return nil
}
