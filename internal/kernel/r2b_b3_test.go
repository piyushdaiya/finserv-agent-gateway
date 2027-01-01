package kernel

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io/fs"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func r2B3Code(t *testing.T, got error, want Code) {
	t.Helper()
	if got != want {
		t.Fatalf("error=%v want=%v", got, want)
	}
}

type r2B3FixtureFS struct {
	fs.FS
	name    string
	missing bool
}

func (f r2B3FixtureFS) Open(name string) (fs.File, error) {
	if name != f.name {
		return f.FS.Open(name)
	}
	if f.missing {
		return nil, fs.ErrNotExist
	}
	return fstest.MapFS{name: {Data: []byte("{}")}}.Open(name)
}

func TestR2B3ValidationBoundaries(t *testing.T) {
	now := time.Now()
	token := strings.Repeat("ab", 32)
	credential := R2Credential{Token: token, Tenant: "tenant-demo", Role: Caller, Expires: now.Add(time.Hour)}
	key := func(n byte) []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = n
		}
		return b
	}
	for _, tc := range []struct {
		name   string
		mutate func(*R2Credential)
	}{
		{"invalid-hex", func(c *R2Credential) { c.Token = strings.Repeat("z", 64) }},
		{"uppercase", func(c *R2Credential) { c.Token = strings.ToUpper(c.Token) }},
		{"short-token", func(c *R2Credential) { c.Token = "ff" }},
		{"tenant", func(c *R2Credential) { c.Tenant = "unrecognized" }},
		{"role", func(c *R2Credential) { c.Role = "unrecognized" }},
		{"zero-expiry", func(c *R2Credential) { c.Expires = time.Time{} }},
		{"distant-expiry", func(c *R2Credential) { c.Expires = now.Add(48 * time.Hour) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := credential
			tc.mutate(&c)
			if _, e := newR2Registry(key(3), []R2Credential{c}); e == nil {
				t.Fatal("invalid credential accepted")
			}
		})
	}
	for _, cs := range [][]R2Credential{nil, {credential, credential}, make([]R2Credential, 17)} {
		if _, e := newR2Registry(key(3), cs); e == nil {
			t.Fatal("invalid registry accepted")
		}
	}
	if _, e := newR2Registry(key(3)[:31], []R2Credential{credential}); e == nil {
		t.Fatal("short verifier key")
	}
	reg, e := newR2Registry(key(3), []R2Credential{credential})
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := reg.verify("short", now); ok {
		t.Fatal("short token")
	}
	if _, ok := reg.verify(token, credential.Expires); ok {
		t.Fatal("expiry inclusive")
	}
	for _, ks := range [][3][]byte{{key(1)[:31], key(2), key(3)}, {key(1), key(2)[:31], key(3)}, {key(1), key(1), key(3)}, {key(1), key(2), key(1)}, {key(1), key(2), key(2)}, {key(1), key(2), key(3)[:31]}} {
		if _, e := NewR2Profile(os.DirFS("../.."), ks[0], ks[1], ks[2], []R2Credential{credential}); e == nil {
			t.Fatal("invalid key separation")
		}
	}
	if _, e := NewR2Profile(fstest.MapFS{}, key(1), key(2), key(3), []R2Credential{credential}); e == nil {
		t.Fatal("missing contract catalog")
	}
	for _, name := range []string{"conformance-policy", "conformance-action-catalog", "conformance-data-access-profile-read", "conformance-data-access-profile-write", "canonical-workflow-start"} {
		for _, missing := range []bool{true, false} {
			f := r2B3FixtureFS{FS: os.DirFS("../.."), name: "test/fixtures/" + name + ".json", missing: missing}
			if _, e := NewR2Profile(f, key(1), key(2), key(3), []R2Credential{credential}); e == nil {
				t.Fatal("missing or modified pinned fixture accepted", name)
			}
		}
	}
	for _, tc := range []struct {
		name, kind string
		n          int64
		token      string
	}{
		{"bad-token", "conformance.write", 1, "bad"},
		{"negative", "conformance.write", -1, token},
		{"over-limit", "conformance.write", 100, token},
		{"unknown-kind", "other", 0, token},
		{"read-mutation", "conformance.read", 1, token},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := &R2DispatchIntent{state: &r2DispatchState{token: tc.token, kind: tc.kind, increment: tc.n}}
			for n := 0; n < 2; n++ {
				if _, _, _, ok := i.Take(); ok {
					t.Fatal("invalid dispatch capability accepted")
				}
			}
		})
	}
	w := Workflow{WorkflowID: "wf_" + strings.Repeat("a", 32), GrantID: "grant_" + strings.Repeat("b", 32)}
	for _, tc := range []struct {
		name, kind string
		change     func(Object)
		want       Code
	}{
		{"purpose", "conformance.read", func(o Object) { o["purpose"] = "incorrect" }, Code("GRANT_SCOPE_MISMATCH")},
		{"destination", "conformance.read", func(o Object) { o["destination"] = "EXTERNAL" }, Code("GRANT_SCOPE_MISMATCH")},
		{"resource", "conformance.read", func(o Object) { o["resource"] = Object{"case_id": "foreign"} }, Code("GRANT_SCOPE_MISMATCH")},
		{"read-type", "conformance.read", func(o Object) { o["payload"] = Object{"value": int64(1)} }, Code("ACTION_SCHEMA_INVALID")},
		{"read-size", "conformance.read", func(o Object) { o["payload"] = Object{"value": strings.Repeat("x", 4097)} }, Code("ACTION_SCHEMA_INVALID")},
		{"read-missing-data", "conformance.read", func(o Object) { delete(o, "requested_data") }, Code("DATA_SCOPE_MISMATCH")},
		{"read-fields", "conformance.read", func(o Object) { obj(o, "requested_data")["fields"] = []any{"invalid"} }, Code("DATA_SCOPE_MISMATCH")},
		{"read-categories", "conformance.read", func(o Object) { obj(o, "requested_data")["categories"] = []any{"invalid"} }, Code("DATA_SCOPE_MISMATCH")},
		{"read-bound", "conformance.read", func(o Object) { obj(o, "requested_data")["max_records"] = int64(2) }, Code("DATA_SCOPE_MISMATCH")},
		{"write-type", "conformance.write", func(o Object) { o["payload"] = Object{"increment": "1"} }, Code("ACTION_SCHEMA_INVALID")},
		{"write-negative", "conformance.write", func(o Object) { o["payload"] = Object{"increment": int64(-1)} }, Code("ACTION_SCHEMA_INVALID")},
		{"write-overflow", "conformance.write", func(o Object) { o["payload"] = Object{"increment": int64(1000001)} }, Code("ACTION_SCHEMA_INVALID")},
		{"write-data", "conformance.write", func(o Object) { o["requested_data"] = Object{} }, Code("ACTION_SCHEMA_INVALID")},
		{"other", "conformance.read", func(o Object) { o["action"] = "other" }, Code("ACTION_NOT_REGISTERED")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := r2B3Request(t, w, tc.kind, 1)
			tc.change(q)
			_, _, _, e := r2Fields(q)
			r2B3Code(t, e, tc.want)
		})
	}
	// No database access should occur for these rejected boundary operations.
	p, tokens := r2TestProfile(t, make([]byte, 32))
	s := &R2Store{profile: p}
	for _, tc := range []struct {
		name, method, path, role, corr, idem string
		body                                 bool
		want                                 int
	}{
		{"bad-correlation", "GET", "/healthz", Caller, "bad space", "", false, 400},
		{"health-method", "POST", "/healthz", Caller, "corr", "", false, 405},
		{"health-body", "GET", "/healthz", Caller, "corr", "", true, 400},
		{"health", "GET", "/healthz", Caller, "corr", "", false, 200},
		{"ready-no-db", "GET", "/readyz", Caller, "corr", "", false, 503},
		{"no-auth", "POST", "/v1/actions", "", "corr", "", false, 401},
		{"unknown-route", "GET", "/v1/unknown", Caller, "corr", "", false, 404},
		{"wrong-method", "GET", "/v1/actions", Caller, "corr", "", false, 405},
		{"bad-id", "GET", "/v1/actions/nope", Caller, "corr", "", false, 404},
		{"unexpected-key", "POST", "/v1/workflows", Issuer, "corr", "idem", false, 400},
		{"start-role", "POST", "/v1/workflows", Caller, "corr", "", false, 403},
		{"submit-role", "POST", "/v1/actions", Reviewer, "corr", "", false, 403},
		{"export-role", "POST", "/v1/evidence/exports", Caller, "corr", "", false, 403},
		{"start-content", "POST", "/v1/workflows", Issuer, "corr", "", false, 415},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := R2Call{Method: tc.method, Path: tc.path, CorrelationID: tc.corr, IdempotencyKey: tc.idem, HasBody: tc.body}
			if tc.role != "" {
				r.Authorization = "Bearer " + tokens[tc.role]
			}
			if v := s.Handle(context.Background(), r); v.Status != tc.want {
				t.Fatalf("status=%d want=%d", v.Status, tc.want)
			}
		})
	}
}

type r2B3Adapter struct {
	calls int
	ok    bool
}

func (a *r2B3Adapter) Dispatch(_ context.Context, i *R2DispatchIntent) bool {
	_, _, _, valid := i.Take()
	if !valid {
		return false
	}
	a.calls++
	return a.ok
}
func r2B3Database(t *testing.T) (context.Context, *R2Profile, *sql.DB, string) {
	t.Helper()
	migDSN, rtDSN := os.Getenv("FINSERV_R2B_MIGRATOR_DSN"), os.Getenv("FINSERV_R2B_RUNTIME_DSN")
	if migDSN == "" || rtDSN == "" {
		t.Skip("isolated R2-B database required")
	}
	key, e := os.ReadFile(os.Getenv("R2B_QUAL_KEY_FILE"))
	if e != nil {
		t.Fatal("key unavailable")
	}
	p, _ := r2TestProfile(t, key)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	mig, e := sql.Open("pgx", migDSN)
	if e != nil {
		t.Fatal("migration connection")
	}
	t.Cleanup(func() { _ = mig.Close() })
	if e = MigrateR2(ctx, mig, p); e != nil {
		t.Fatal("migration")
	}
	db, e := sql.Open("pgx", rtDSN)
	if e != nil {
		t.Fatal("runtime connection")
	}
	t.Cleanup(func() { _ = db.Close() })
	return ctx, p, db, rtDSN
}
func r2B3Identity(role string) r2Identity {
	i, _ := r2Role("tenant-demo", role, time.Now().Add(time.Hour))
	return i
}
func r2B3Workflow(t *testing.T, ctx context.Context, s *R2Store) Workflow {
	t.Helper()
	w, e := s.start(ctx, r2B3Identity(Issuer), s.profile.scopeFor("tenant-demo", time.Now().Add(30*time.Minute)))
	if e != nil {
		t.Fatal("start workflow", e)
	}
	return w
}
func r2B3Request(t *testing.T, w Workflow, kind string, n int64) Object {
	t.Helper()
	m := Object{"schema_version": "action-request/v1", "request_id": "r2b3_" + r2TestKey(t), "tenant_id": "tenant-demo", "workflow_id": w.WorkflowID, "grant_id": w.GrantID, "action": kind, "resource": Object{"case_id": "case-demo-001"}, "purpose": "conformance_test", "destination": "INTERNAL_SERVICE"}
	if kind == "conformance.read" {
		m["payload"] = Object{"value": "synthetic"}
		m["requested_data"] = Object{"fields": []any{}, "categories": []any{}, "max_records": int64(1)}
	} else {
		m["payload"] = Object{"increment": n}
	}
	return m
}
func r2B3Result(t *testing.T, r DurableResult, e error, want string) DurableResult {
	t.Helper()
	if e != nil || r.Status != want || r.ActionID == "" {
		t.Fatalf("action status=%s want=%s err=%v", r.Status, want, e)
	}
	return r
}
func TestR2B3PostgresBrokerControls(t *testing.T) {
	ctx, p, db, _ := r2B3Database(t)
	adapter := &r2B3Adapter{ok: true}
	s, e := NewR2Store(ctx, db, p, adapter)
	if e != nil {
		t.Fatal("store")
	}
	caller, reviewer, issuer := r2B3Identity(Caller), r2B3Identity(Reviewer), r2B3Identity(Issuer)
	foreign, _ := r2Role("tenant-other", Caller, time.Now().Add(time.Hour))
	w := r2B3Workflow(t, ctx, s)
	q := r2B3Request(t, w, "conformance.read", 0)
	_, e = s.submit(ctx, reviewer, "valid", q)
	r2B3Code(t, e, Code("ROLE_NOT_AUTHORIZED"))
	_, e = s.submit(ctx, caller, "", q)
	r2B3Code(t, e, Code("IDEMPOTENCY_KEY_REQUIRED"))
	_, e = s.submit(ctx, foreign, "valid", q)
	r2B3Code(t, e, Code("WORKFLOW_NOT_FOUND"))
	q["grant_id"] = "grant_" + strings.Repeat("a", 32)
	_, e = s.submit(ctx, caller, "valid", q)
	r2B3Code(t, e, Code("WORKFLOW_NOT_FOUND"))
	q["grant_id"] = w.GrantID
	_, e = s.status(ctx, caller, "act_"+strings.Repeat("a", 32))
	r2B3Code(t, e, Code("ACTION_NOT_FOUND"))
	_, e = s.decide(ctx, reviewer, "approval_"+strings.Repeat("a", 32), Object{"decision": "APPROVE"})
	r2B3Code(t, e, Code("APPROVAL_NOT_FOUND"))
	_, e = s.decide(ctx, caller, "approval_"+strings.Repeat("a", 32), Object{"decision": "APPROVE"})
	r2B3Code(t, e, Code("ROLE_NOT_AUTHORIZED"))
	submit := func(q Object, key, want string) DurableResult {
		r, e := s.submit(ctx, caller, key, q)
		return r2B3Result(t, r, e, want)
	}
	pending := func() (Object, string, DurableResult) {
		q := r2B3Request(t, w, "conformance.write", 2)
		key := r2TestKey(t)
		return q, key, submit(q, key, "PENDING_APPROVAL")
	}
	rejectQ, rejectKey, reject := pending()
	if submit(rejectQ, rejectKey, "PENDING_APPROVAL").ActionID != reject.ActionID {
		t.Fatal("pending identity changed")
	}
	if state, e := s.decide(ctx, reviewer, reject.ApprovalID, Object{"decision": "REJECT"}); e != nil || state != "REJECTED" {
		t.Fatal("reject", state, e)
	}
	_, e = s.submit(ctx, caller, rejectKey, rejectQ)
	r2B3Code(t, e, Code("APPROVAL_INVALIDATED"))
	_, e = s.decide(ctx, reviewer, reject.ApprovalID, Object{"decision": "APPROVE"})
	r2B3Code(t, e, Code("APPROVAL_INVALIDATED"))
	mutationQ, mutationKey, mutation := pending()
	if state, e := s.decide(ctx, reviewer, mutation.ApprovalID, Object{"decision": "APPROVE"}); e != nil || state != "APPROVED" {
		t.Fatal("approve", state, e)
	}
	mutationQ["payload"] = Object{"increment": int64(3)}
	_, e = s.submit(ctx, caller, mutationKey, mutationQ)
	r2B3Code(t, e, Code("IDEMPOTENCY_KEY_REUSE"))
	mutationQ["payload"] = Object{"increment": int64(2)}
	_, e = s.submit(ctx, caller, mutationKey, mutationQ)
	r2B3Code(t, e, Code("APPROVAL_INVALIDATED"))
	approvalQ, approvalKey, approval := pending()
	if _, e = s.decide(ctx, reviewer, approval.ApprovalID, Object{"decision": "APPROVE"}); e != nil {
		t.Fatal("approve")
	}
	done := submit(approvalQ, approvalKey, "COMPLETED")
	if done.ActionID != approval.ActionID || submit(approvalQ, approvalKey, "COMPLETED").ActionID != done.ActionID || adapter.calls != 1 {
		t.Fatal("approval consumed more than once")
	}
	// A deliberate expiry on this test's own freshly generated action only.
	expiryQ, expiryKey, expiry := pending()
	if _, e = db.ExecContext(ctx, "UPDATE finserv_r2b.actions SET approval_expiry=now()-interval '1 second' WHERE tenant=$1 AND workflow=$2 AND action_id=$3", caller.tenant, w.WorkflowID, expiry.ActionID); e != nil {
		t.Fatal("expiry setup")
	}
	_, e = s.decide(ctx, reviewer, expiry.ApprovalID, Object{"decision": "APPROVE"})
	r2B3Code(t, e, Code("APPROVAL_EXPIRED"))
	_, e = s.submit(ctx, caller, expiryKey, expiryQ)
	r2B3Code(t, e, Code("APPROVAL_EXPIRED"))
	denied := submit(r2B3Request(t, w, "conformance.write", 100), r2TestKey(t), "DENIED")
	if denied.Effect != "DENY" || adapter.calls != 1 {
		t.Fatal("denied action dispatched")
	}
	// Exercise a cumulative authority bound without creating 100 fixture actions.
	if _, e = db.ExecContext(ctx, "UPDATE finserv_r2b.workflows SET used_actions=100 WHERE tenant=$1 AND workflow=$2", caller.tenant, w.WorkflowID); e != nil {
		t.Fatal("bound setup")
	}
	limit := submit(r2B3Request(t, w, "conformance.read", 0), r2TestKey(t), "DENIED")
	if limit.Reason != "AUTHORITY_BOUND_EXCEEDED" || adapter.calls != 1 {
		t.Fatal("authority not enforced")
	}
	if e = s.revoke(ctx, issuer, w.WorkflowID); e != nil {
		t.Fatal("revoke", e)
	}
	if e = s.revoke(ctx, issuer, w.WorkflowID); e != nil {
		t.Fatal("repeat revoke", e)
	}
	_, e = s.status(ctx, caller, done.ActionID)
	r2B3Code(t, e, Code("ACTION_NOT_FOUND"))
	_, e = s.submit(ctx, caller, r2TestKey(t), q)
	r2B3Code(t, e, Code("WORKFLOW_NOT_FOUND"))
	_, e = s.decide(ctx, reviewer, expiry.ApprovalID, Object{"decision": "APPROVE"})
	r2B3Code(t, e, Code("APPROVAL_NOT_FOUND"))
}

// A test-only driver decorator injects one failure at a selected operation.
// All other operations use the actual dedicated PostgreSQL database.
type r2B3Fault struct {
	mu        sync.Mutex
	op, match string
	nth, seen int
	after     bool
}

func (f *r2B3Fault) hit(op, q string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.op != op || !strings.Contains(q, f.match) {
		return false
	}
	f.seen++
	return f.seen == f.nth
}

var errR2B3Failure = errors.New("synthetic transaction fault")

type r2B3Connector struct {
	base  driver.Connector
	fault *r2B3Fault
}

func (c r2B3Connector) Driver() driver.Driver { return c.base.Driver() }
func (c r2B3Connector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, e := c.base.Connect(ctx)
	if e != nil {
		return nil, e
	}
	return &r2B3Conn{Conn: conn, fault: c.fault}, nil
}

type r2B3Conn struct {
	driver.Conn
	fault *r2B3Fault
}

func (c *r2B3Conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if c.fault.hit("begin", "") {
		return nil, errR2B3Failure
	}
	tx, e := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if e != nil {
		return nil, e
	}
	return r2B3Tx{Tx: tx, fault: c.fault}, nil
}
func (c *r2B3Conn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if c.fault.hit("exec", q) {
		return nil, errR2B3Failure
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}
func (c *r2B3Conn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if c.fault.hit("query", q) {
		return nil, errR2B3Failure
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}
func (c *r2B3Conn) CheckNamedValue(v *driver.NamedValue) error {
	if ck, ok := c.Conn.(driver.NamedValueChecker); ok {
		return ck.CheckNamedValue(v)
	}
	return driver.ErrSkip
}

type r2B3Tx struct {
	driver.Tx
	fault *r2B3Fault
}

func (tx r2B3Tx) Commit() error {
	if !tx.fault.hit("commit", "") {
		return tx.Tx.Commit()
	}
	if tx.fault.after {
		if e := tx.Tx.Commit(); e != nil {
			return e
		}
	} else {
		if e := tx.Tx.Rollback(); e != nil {
			return e
		}
	}
	return errR2B3Failure
}
func TestR2B3PostgresTransactionFaults(t *testing.T) {
	ctx, p, db, dsn := r2B3Database(t)
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil {
		t.Fatal("runtime config")
	}
	for _, tc := range []struct {
		name, op, match string
		nth             int
		after, post     bool
	}{
		{"begin-before-intent", "begin", "", 1, false, false},
		{"lock-before-intent", "query", "SELECT grant_id,expires,revoked", 1, false, false},
		{"idempotency-read", "query", "SELECT action_id FROM finserv_r2b.actions", 1, false, false},
		{"assessment-insert", "exec", "INSERT INTO finserv_r2b.actions", 1, false, false},
		{"assessment-chain-read", "query", "SELECT ordinal,digest FROM", 1, false, false},
		{"assessment-event", "exec", "INSERT INTO finserv_r2b.events", 1, false, false},
		{"reservation", "exec", "UPDATE finserv_r2b.workflows SET used_actions", 1, false, false},
		{"intent-event", "exec", "INSERT INTO finserv_r2b.events", 2, false, false},
		{"intent-commit-rollback", "commit", "", 1, false, false},
		{"intent-ack-lost", "commit", "", 1, true, false},
		{"finish-begin", "begin", "", 2, false, true},
		{"finish-lock", "query", "SELECT grant_id,expires,revoked", 2, false, true},
		{"finish-update", "exec", "UPDATE finserv_r2b.actions SET state=$1,reason=$2", 1, false, true},
		{"finish-event", "exec", "INSERT INTO finserv_r2b.events", 3, false, true},
		{"finish-commit-rollback", "commit", "", 2, false, true},
		{"finish-ack-lost", "commit", "", 2, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &r2B3Adapter{ok: true}
			healthy, e := NewR2Store(ctx, db, p, adapter)
			if e != nil {
				t.Fatal("healthy store")
			}
			w := r2B3Workflow(t, ctx, healthy)
			caller := r2B3Identity(Caller)
			q := r2B3Request(t, w, "conformance.read", 0)
			key := r2TestKey(t)
			f := &r2B3Fault{op: tc.op, match: tc.match, nth: tc.nth, after: tc.after}
			faultyDB := sql.OpenDB(r2B3Connector{base: stdlib.GetConnector(*cfg), fault: f})
			defer faultyDB.Close()
			faultyDB.SetMaxOpenConns(1)
			// Guard checked against the same exact synthetic runtime database above.
			faulty := &R2Store{db: faultyDB, profile: p, adapter: adapter}
			r, e := faulty.submit(ctx, caller, key, q)
			f.mu.Lock()
			seen := f.seen
			f.mu.Unlock()
			if seen < tc.nth {
				t.Fatal("requested failure was not exercised")
			}
			if tc.post {
				r2B3Result(t, r, e, "OUTCOME_UNKNOWN")
				if adapter.calls != 1 {
					t.Fatal("unexpected dispatch count")
				}
			} else {
				if e == nil || adapter.calls != 0 {
					t.Fatal("pre-intent fault permitted dispatch")
				}
			}
			var actions, reserved int64
			if e = db.QueryRowContext(ctx, "SELECT count(*) FROM finserv_r2b.actions WHERE tenant=$1 AND workflow=$2", caller.tenant, w.WorkflowID).Scan(&actions); e != nil {
				t.Fatal("action count")
			}
			if e = db.QueryRowContext(ctx, "SELECT used_actions FROM finserv_r2b.workflows WHERE tenant=$1 AND workflow=$2", caller.tenant, w.WorkflowID).Scan(&reserved); e != nil {
				t.Fatal("reservation count")
			}
			if !tc.post && !tc.after {
				if actions != 0 || reserved != 0 {
					t.Fatal("pre-intent rollback left durable action")
				}
				return
			}
			if actions != 1 || reserved != 1 {
				t.Fatalf("durable action/reservation %d/%d", actions, reserved)
			}
			state := "OUTCOME_UNKNOWN"
			if tc.post && tc.after {
				state = "COMPLETED"
			}
			before := adapter.calls
			again, e := healthy.submit(ctx, caller, key, q)
			r2B3Result(t, again, e, state)
			if adapter.calls != before {
				t.Fatal("committed intent was dispatched again")
			}
		})
	}
}
