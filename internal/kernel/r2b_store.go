package kernel

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"time"
)

//go:embed r2b_store.sql
var r2DDL string
var r2DBName = regexp.MustCompile(`^finserv_r2b_test_[0-9a-f]{16}$`)
var r2ID = regexp.MustCompile(`^(wf_|grant_|act_|approval_)[0-9a-f]{32}$`)

type r2Workflow struct {
	id, grant                          string
	expiry                             time.Time
	revoked                            bool
	actions, records, bytes, increment int64
}
type r2Action struct {
	id, idem, commitment, binding, kind, state, effect, reason string
	inc, records                                               int64
	approval, approvalState                                    sql.NullString
	approvalExpiry                                             sql.NullTime
}
type R2Store struct {
	db      *sql.DB
	profile *R2Profile
	adapter R2Dispatcher
}

func r2Guard(ctx context.Context, db *sql.DB, role string) error {
	if db == nil {
		return errStore
	}
	var name, user string
	var super, createDB, createRole, repl, bypass, create bool
	var raw bool
	e := db.QueryRowContext(ctx, `SELECT current_database(),current_user,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls,has_database_privilege(current_user,current_database(),'CREATE'),to_regnamespace('finserv_r1') IS NOT NULL FROM pg_roles WHERE rolname=current_user`).Scan(&name, &user, &super, &createDB, &createRole, &repl, &bypass, &create, &raw)
	if e != nil || !r2DBName.MatchString(name) || user != role || super || createDB || createRole || repl || bypass || raw || create != (role == "finserv_r2b_migrator") {
		return errStore
	}
	return nil
}

// MigrateR2 is never called by the HTTP handler; only the explicitly authorized
// migration role can initialize a dedicated synthetic R2 database.
func MigrateR2(ctx context.Context, db *sql.DB, p *R2Profile) error {
	if p == nil || r2Guard(ctx, db, "finserv_r2b_migrator") != nil {
		return errStore
	}
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return errStore
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(67410602)"); e != nil {
		return errStore
	}
	for _, s := range strings.Split(r2DDL, ";") {
		if strings.TrimSpace(s) != "" {
			if _, e = tx.ExecContext(ctx, s); e != nil {
				return errStore
			}
		}
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO finserv_r2b.profile(singleton,version,binding) VALUES(true,1,$1) ON CONFLICT DO NOTHING", p.binding); e != nil {
		return errStore
	}
	var version int
	var binding string
	if e = tx.QueryRowContext(ctx, "SELECT version,binding FROM finserv_r2b.profile WHERE singleton").Scan(&version, &binding); e != nil || version != 1 || binding != p.binding {
		return errStore
	}
	return safeCommit(tx)
}
func NewR2Store(ctx context.Context, db *sql.DB, p *R2Profile, a R2Dispatcher) (*R2Store, error) {
	if p == nil || a == nil || r2Guard(ctx, db, "finserv_r2b_runtime") != nil {
		return nil, errStore
	}
	s := &R2Store{db, p, a}
	if e := s.ready(ctx); e != nil {
		return nil, e
	}
	return s, nil
}
func (s *R2Store) ready(ctx context.Context) error {
	if r2Guard(ctx, s.db, "finserv_r2b_runtime") != nil {
		return errStore
	}
	roles := map[string]bool{}
	for _, entry := range s.profile.registry.entries {
		if !entry.revoked && time.Now().Before(entry.identity.expires) && entry.identity.tenant == "tenant-demo" {
			roles[entry.identity.role] = true
		}
	}
	if !roles[Issuer] || !roles[Caller] || !roles[Reviewer] {
		return errStore
	}
	var version int
	var binding string
	var create, evUpdate, evDelete bool
	e := s.db.QueryRowContext(ctx, `SELECT version,binding,has_schema_privilege(current_user,'finserv_r2b','CREATE'),has_table_privilege(current_user,'finserv_r2b.events','UPDATE'),has_table_privilege(current_user,'finserv_r2b.events','DELETE') FROM finserv_r2b.profile WHERE singleton`).Scan(&version, &binding, &create, &evUpdate, &evDelete)
	if e != nil || version != 1 || binding != s.profile.binding || create || evUpdate || evDelete {
		return errStore
	}
	return nil
}
func r2Lock(ctx context.Context, tx *sql.Tx, i r2Identity, id string) (r2Workflow, error) {
	var w r2Workflow
	w.id = id
	e := tx.QueryRowContext(ctx, `SELECT grant_id,expires,revoked,used_actions,used_records,used_bytes,used_increment FROM finserv_r2b.workflows WHERE tenant=$1 AND workflow=$2 FOR UPDATE`, i.tenant, id).Scan(&w.grant, &w.expiry, &w.revoked, &w.actions, &w.records, &w.bytes, &w.increment)
	if errors.Is(e, sql.ErrNoRows) {
		return w, Code("WORKFLOW_NOT_FOUND")
	}
	if e != nil {
		return w, errStore
	}
	return w, nil
}
func r2Live(i r2Identity, w r2Workflow, now time.Time) bool {
	return now.Before(i.expires) && now.Before(w.expiry) && !w.revoked
}
func r2Select(ctx context.Context, tx *sql.Tx, i r2Identity, where, value string) (r2Action, error) {
	var a r2Action
	// Column selector is a closed internal enum, never an input string.
	if where != "action" && where != "approval" {
		return a, errStore
	}
	e := tx.QueryRowContext(ctx, `SELECT action_id,idem_digest,request_commitment,binding,kind,inc,records,state,effect,reason,approval_id,approval_state,approval_expiry FROM finserv_r2b.actions WHERE tenant=$1 AND (($3='action' AND action_id=$2) OR ($3='approval' AND approval_id=$2))`, i.tenant, value, where).Scan(&a.id, &a.idem, &a.commitment, &a.binding, &a.kind, &a.inc, &a.records, &a.state, &a.effect, &a.reason, &a.approval, &a.approvalState, &a.approvalExpiry)
	if errors.Is(e, sql.ErrNoRows) {
		return a, Code("ACTION_NOT_FOUND")
	}
	if e != nil {
		return a, errStore
	}
	return a, nil
}
func (s *R2Store) appendEvent(ctx context.Context, tx *sql.Tx, i r2Identity, w r2Workflow, kind string, a r2Action) error {
	var ordinal int64
	prev := strings.Repeat("0", 64)
	e := tx.QueryRowContext(ctx, "SELECT ordinal,digest FROM finserv_r2b.events WHERE tenant=$1 AND workflow=$2 ORDER BY ordinal DESC LIMIT 1", i.tenant, w.id).Scan(&ordinal, &prev)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return errStore
	}
	m := Object{"version": "r2b-event/v1", "ordinal": ordinal + 1, "previous": prev, "tenant": i.tenant, "workflow": w.id, "grant": w.grant, "expiry": w.expiry.UTC().Format(time.RFC3339Nano), "event": kind, "actor": i.actor, "time": time.Now().UTC().Format(time.RFC3339Nano), "profile": s.profile.binding, "action_id": a.id, "kind": a.kind, "increment": a.inc, "records": a.records, "state": a.state, "effect": a.effect, "reason": a.reason, "request_commitment": a.commitment, "binding": a.binding, "approval_state": a.approvalState.String}
	if !r2SafeEvent(m) {
		return errStore
	}
	b, e := Canonical(m)
	if e != nil {
		return e
	}
	digest, e := Digest(m)
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO finserv_r2b.events(tenant,workflow,ordinal,material,digest) VALUES($1,$2,$3,$4,$5)", i.tenant, w.id, ordinal+1, b, digest); e != nil {
		return errStore
	}
	return nil
}
func (s *R2Store) start(ctx context.Context, i r2Identity, req Object) (Workflow, error) {
	if i.role != Issuer {
		return Workflow{}, Code("ROLE_NOT_AUTHORIZED")
	}
	expiry, e := time.Parse(time.RFC3339Nano, str(req, "expires_at"))
	now := time.Now()
	if e != nil || !expiry.After(now) || expiry.After(now.Add(time.Hour)) || expiry.After(i.expires) {
		return Workflow{}, Code("GRANT_EXPIRED")
	}
	expiry = expiry.UTC().Truncate(time.Microsecond)
	req["expires_at"] = expiry.Format(time.RFC3339Nano)
	scope := s.profile.scopeFor(i.tenant, expiry)
	if !reflect.DeepEqual(req, scope) {
		return Workflow{}, Code("GRANT_SCOPE_MISMATCH")
	}
	w := r2Workflow{expiry: expiry}
	w.id, e = randomID("wf_")
	if e != nil {
		return Workflow{}, e
	}
	w.grant, e = randomID("grant_")
	if e != nil {
		return Workflow{}, e
	}
	// Existing kernel validates the same trusted scope; its volatile identifiers are not used.
	k := s.fresh(w, i.tenant)
	raw, e := Canonical(scope)
	if e != nil {
		return Workflow{}, e
	}
	if _, e = k.StartWorkflow(Identity{i.tenant, i.actor, Issuer}, bytes.NewReader(raw)); e != nil {
		return Workflow{}, e
	}
	ah, e := Commitment(s.profile.key, "authority/v1", obj(scope, "authority_context"))
	if e != nil {
		return Workflow{}, e
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return Workflow{}, errStore
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, "INSERT INTO finserv_r2b.workflows(tenant,workflow,grant_id,expires) VALUES($1,$2,$3,$4)", i.tenant, w.id, w.grant, w.expiry); e != nil {
		return Workflow{}, errStore
	}
	if e = s.appendEvent(ctx, tx, i, w, "START", r2Action{}); e != nil {
		return Workflow{}, e
	}
	if e = safeCommit(tx); e != nil {
		return Workflow{}, e
	}
	return Workflow{w.id, w.grant, ah}, nil
}
func (s *R2Store) fresh(w r2Workflow, tenant string) *Kernel {
	t := s.profile.template
	return &Kernel{contracts: t.contracts, policy: t.policy, actions: t.actions, grants: map[string]*grant{}, approvals: map[string]*approval{}, records: map[intKey]actionRecord{}, key: t.key, now: time.Now}
}
func (s *R2Store) assess(i r2Identity, w r2Workflow, req Object, now time.Time) (Assessment, error) {
	scope := s.profile.scopeFor(i.tenant, w.expiry)
	gh, e := Commitment(s.profile.key, "grant/v1", scope)
	if e != nil {
		return Assessment{}, e
	}
	ah, e := Commitment(s.profile.key, "authority/v1", obj(scope, "authority_context"))
	if e != nil {
		return Assessment{}, e
	}
	k := s.fresh(w, i.tenant)
	k.now = func() time.Time { return now }
	k.grants[w.grant] = &grant{scope: scope, hash: gh, authorityHash: ah, workflow: w.id, id: w.grant, expiry: w.expiry, revoked: w.revoked}
	b, e := Canonical(req)
	if e != nil {
		return Assessment{}, e
	}
	return k.Assess(Identity{i.tenant, "agent-demo", Caller}, "r2-transient", bytes.NewReader(b))
}
func (s *R2Store) revoke(ctx context.Context, i r2Identity, id string) error {
	if i.role != Issuer && i.role != "ADMIN" {
		return Code("ROLE_NOT_AUTHORIZED")
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return errStore
	}
	defer tx.Rollback()
	w, e := r2Lock(ctx, tx, i, id)
	if e != nil {
		return e
	}
	if !w.revoked {
		if _, e = tx.ExecContext(ctx, "UPDATE finserv_r2b.workflows SET revoked=true WHERE tenant=$1 AND workflow=$2", i.tenant, id); e != nil {
			return errStore
		}
		if _, e = tx.ExecContext(ctx, "UPDATE finserv_r2b.actions SET approval_state='INVALIDATED' WHERE tenant=$1 AND workflow=$2 AND approval_state IN ('PENDING','APPROVED')", i.tenant, id); e != nil {
			return errStore
		}
		if e = s.appendEvent(ctx, tx, i, w, "REVOKE", r2Action{}); e != nil {
			return e
		}
	}
	return safeCommit(tx)
}
