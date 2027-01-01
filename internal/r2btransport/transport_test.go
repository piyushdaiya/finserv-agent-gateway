package r2btransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/piyushdaiya/finserv-agent-gateway/internal/kernel"
)

type Object = kernel.Object

func str(m Object, k string) string { v, _ := m[k].(string); return v }
func r2TestKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		t.Fatal("entropy")
	}
	return hex.EncodeToString(b)
}
func r2TestProfile(t *testing.T, master []byte) (*kernel.R2Profile, map[string]string) {
	t.Helper()
	if len(master) != 32 {
		t.Fatal("qualification key length")
	}
	keys := func(label string) []byte {
		b := sha256.Sum256(append(append([]byte(nil), master...), []byte(label)...))
		return b[:]
	}
	tokens := map[string]string{}
	creds := []kernel.R2Credential{}
	for _, role := range []string{kernel.Issuer, kernel.Caller, kernel.Reviewer, "ADMIN", "FOREIGN", "EXPIRED", "REVOKED"} {
		token := r2TestKey(t)
		tokens[role] = token
		actual, tenant := role, "tenant-demo"
		expiry := time.Now().Add(time.Hour)
		revoked := false
		switch role {
		case "FOREIGN":
			actual, tenant = kernel.Caller, "tenant-other"
		case "EXPIRED":
			actual, expiry = kernel.Caller, time.Now().Add(-time.Hour)
		case "REVOKED":
			actual, revoked = kernel.Caller, true
		}
		creds = append(creds, kernel.R2Credential{Token: token, Tenant: tenant, Role: actual, Expires: expiry, Revoked: revoked})
	}
	p, e := kernel.NewR2Profile(os.DirFS("../.."), keys("request"), keys("idem"), keys("verifier"), creds)
	if e != nil {
		t.Fatal("profile")
	}
	return p, tokens
}

type r2Fake struct {
	mu               sync.Mutex
	calls, mutations int
	counter          int64
	seen             map[string]string
	credential       string
	fail             bool
}

func (f *r2Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method != "POST" || r.URL.Path != "/conformance" || r.Header.Get("Authorization") != "Bearer "+f.credential {
		w.WriteHeader(403)
		return
	}
	v, e := kernel.Decode(r.Body)
	m, ok := v.(Object)
	if e != nil || !ok || len(m) != 3 || !tokenRE.MatchString(str(m, "token")) {
		w.WriteHeader(400)
		return
	}
	kind := str(m, "action")
	if kind != "conformance.read" && kind != "conformance.write" {
		w.WriteHeader(400)
		return
	}
	inc, ok := m["increment"].(int64)
	if !ok || inc < 0 || inc > 99 || (kind == "conformance.read" && inc != 0) {
		w.WriteHeader(400)
		return
	}
	f.calls++
	binding, e := kernel.Digest(m)
	if e != nil {
		w.WriteHeader(400)
		return
	}
	token := str(m, "token")
	if prior, ok := f.seen[token]; ok && prior != binding {
		w.WriteHeader(409)
		return
	}
	if _, ok := f.seen[token]; !ok {
		f.seen[token] = binding
		if kind == "conformance.write" {
			f.mutations++
			f.counter += inc
		}
	}
	if f.fail {
		w.WriteHeader(500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"status":"COMPLETED"}`)
}
func r2TestAdapter(t *testing.T) (AdapterConfig, *r2Fake) {
	t.Helper()
	f := &r2Fake{seen: map[string]string{}, credential: r2TestKey(t)}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return AdapterConfig{srv.URL + "/conformance", ca, f.credential}, f
}
func TestR2BVerifiedTLS(t *testing.T) {
	c, f := r2TestAdapter(t)
	a, e := NewAdapter(c)
	if e != nil {
		t.Fatal("adapter config")
	}
	if !a.send(context.Background(), strings.Repeat("a", 64), "conformance.read", 0) {
		t.Fatal("verified TLS request failed")
	}
	f.mu.Lock()
	calls := f.calls
	f.mu.Unlock()
	if calls != 1 {
		t.Fatal("unexpected calls")
	}
	if a.Dispatch(context.Background(), &kernel.R2DispatchIntent{}) {
		t.Fatal("fabricated intent accepted")
	}
	f.mu.Lock()
	calls = f.calls
	f.mu.Unlock()
	if calls != 1 {
		t.Fatal("fabricated intent dispatched")
	}
	bad := c
	bad.URL = strings.Replace(c.URL, "https:", "http:", 1)
	if _, e = NewAdapter(bad); e == nil {
		t.Fatal("HTTP accepted")
	}
	bad = c
	bad.URL = strings.Replace(c.URL, "127.0.0.1", "localhost", 1)
	if _, e = NewAdapter(bad); e == nil {
		t.Fatal("unpinned host")
	}
	bad = c
	bad.CAPEM = []byte("invalid")
	if _, e = NewAdapter(bad); e == nil {
		t.Fatal("untrusted CA accepted")
	}
}
func TestR2BPostgres(t *testing.T) {
	migDSN, runDSN := os.Getenv("FINSERV_R2B_MIGRATOR_DSN"), os.Getenv("FINSERV_R2B_RUNTIME_DSN")
	if migDSN == "" || runDSN == "" {
		t.Skip("dedicated R2-B PostgreSQL DSNs required")
	}
	master, e := os.ReadFile(os.Getenv("R2B_QUAL_KEY_FILE"))
	if e != nil {
		t.Fatal("qualification key unavailable")
	}
	p, tokens := r2TestProfile(t, master)
	mig, e := sql.Open("pgx", migDSN)
	if e != nil {
		t.Fatal("migration connect")
	}
	defer mig.Close()
	db, e := sql.Open("pgx", runDSN)
	if e != nil {
		t.Fatal("runtime connect")
	}
	defer db.Close()
	ctx := context.Background()
	if e = kernel.MigrateR2(ctx, mig, p); e != nil {
		t.Fatal("migration failed")
	}
	c, f := r2TestAdapter(t)
	adapter, e := NewAdapter(c)
	if e != nil {
		t.Fatal("adapter config")
	}
	s, e := kernel.NewR2Store(ctx, db, p, adapter)
	if e != nil {
		t.Fatal("runtime initialization failed")
	}
	exports := t.TempDir()
	if e = os.Chmod(exports, 0700); e != nil {
		t.Fatal("export permission")
	}
	h, e := NewHandler(s, exports)
	if e != nil {
		t.Fatal("HTTP handler")
	}
	tls := httptest.NewTLSServer(h)
	defer tls.Close()
	contracts, e := kernel.LoadContracts(os.DirFS("../.."))
	if e != nil {
		t.Fatal("contract loader")
	}
	call := func(role, method, path, key string, m Object) (int, Object) {
		t.Helper()
		var b []byte
		var e error
		if m != nil {
			b, e = kernel.Canonical(m)
			if e != nil {
				t.Fatal("test marshal")
			}
		}
		req, e := http.NewRequest(method, tls.URL+path, bytes.NewReader(b))
		if e != nil {
			t.Fatal("request")
		}
		req.Header.Set("Authorization", "Bearer "+tokens[role])
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		resp, e := tls.Client().Do(req)
		if e != nil {
			t.Fatal("HTTP request")
		}
		defer resp.Body.Close()
		v, e := kernel.Decode(resp.Body)
		out, ok := v.(Object)
		if e != nil || !ok {
			t.Fatal("response")
		}
		schema := str(out, "schema_version")
		if schema == "" && path == "/readyz" {
			schema = "ready-result/v1"
		}
		if schema == "" || contracts.Validate(schema, out) != nil {
			t.Fatal("response schema")
		}
		return resp.StatusCode, out
	}
	assertCode := func(got, want int) {
		t.Helper()
		if got != want {
			t.Fatalf("status=%d expected=%d", got, want)
		}
	}
	status, _ := call("", "GET", "/readyz", "", nil)
	assertCode(status, 200)
	fixture, e := os.ReadFile("../../test/fixtures/canonical-workflow-start.json")
	if e != nil {
		t.Fatal("workflow fixture")
	}
	parsed, e := kernel.Decode(bytes.NewReader(fixture))
	scope, ok := parsed.(Object)
	if e != nil || !ok {
		t.Fatal("workflow fixture parse")
	}
	scope["tenant_id"] = "tenant-demo"
	scope["expires_at"] = time.Now().Add(30 * time.Minute).UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	status, _ = call(kernel.Caller, "POST", "/v1/workflows", "", scope)
	assertCode(status, 403)
	status, _ = call("REVOKED", "POST", "/v1/workflows", "", scope)
	assertCode(status, 401)
	status, start := call(kernel.Issuer, "POST", "/v1/workflows", "", scope)
	assertCode(status, 201)
	wf, grant := str(start, "workflow_id"), str(start, "grant_id")
	canary := "R2B_CANARY_" + r2TestKey(t)
	idem := "idem_" + r2TestKey(t)
	q := func(kind string) Object {
		m := Object{"schema_version": "action-request/v1", "request_id": canary, "tenant_id": "tenant-demo", "workflow_id": wf, "grant_id": grant, "action": kind, "resource": Object{"case_id": "case-demo-001"}, "purpose": "conformance_test", "destination": "INTERNAL_SERVICE"}
		if kind == "conformance.read" {
			m["payload"] = Object{"value": canary}
			m["requested_data"] = Object{"fields": []any{}, "categories": []any{}, "max_records": int64(1)}
		} else {
			m["payload"] = Object{"increment": int64(1)}
		}
		return m
	}
	read := q("conformance.read")
	status, result := call(kernel.Caller, "POST", "/v1/actions", idem, read)
	assertCode(status, 200)
	if str(result, "status") != "COMPLETED" {
		t.Fatal("read not completed")
	}
	id := str(result, "action_id")
	status, dup := call(kernel.Caller, "POST", "/v1/actions", idem, read)
	assertCode(status, 200)
	if str(dup, "action_id") != id {
		t.Fatal("idempotency")
	}
	status, _ = call("FOREIGN", "GET", "/v1/actions/"+id, "", nil)
	assertCode(status, 404)
	status, _ = call(kernel.Caller, "GET", "/v1/actions/"+id, "", nil)
	assertCode(status, 200)
	read["payload"] = Object{"value": "different"}
	status, _ = call(kernel.Caller, "POST", "/v1/actions", idem, read)
	assertCode(status, 409)
	write := q("conformance.write")
	wkey := "write_" + r2TestKey(t)
	status, res := call(kernel.Caller, "POST", "/v1/actions", wkey, write)
	assertCode(status, 202)
	approval := str(res, "approval_id")
	decision := Object{"schema_version": "approval-decision/v1", "decision": "APPROVE", "comment": canary}
	status, _ = call(kernel.Caller, "POST", "/v1/approvals/"+approval+"/decisions", "", decision)
	assertCode(status, 403)
	status, _ = call(kernel.Reviewer, "POST", "/v1/approvals/"+approval+"/decisions", "", decision)
	assertCode(status, 200)
	f.mu.Lock()
	calls, mutations := f.calls, f.mutations
	f.mu.Unlock()
	if calls != 1 || mutations != 0 {
		t.Fatal("reviewer dispatched")
	}
	status, res = call(kernel.Caller, "POST", "/v1/actions", wkey, write)
	assertCode(status, 200)
	if str(res, "status") != "COMPLETED" {
		t.Fatal("write")
	}
	status, _ = call(kernel.Caller, "POST", "/v1/actions", wkey, write)
	assertCode(status, 200)
	f.mu.Lock()
	calls, mutations = f.calls, f.mutations
	f.mu.Unlock()
	if calls != 2 || mutations != 1 {
		t.Fatal("redispatch")
	}
	// Ambiguous downstream completion: one send, durable status, no retry.
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()
	unknownKey := "unknown_" + r2TestKey(t)
	status, res = call(kernel.Caller, "POST", "/v1/actions", unknownKey, q("conformance.read"))
	assertCode(status, 503)
	unknownID := str(res, "action_id")
	if unknownID == "" {
		t.Fatal("unknown link")
	}
	status, _ = call(kernel.Caller, "POST", "/v1/actions", unknownKey, q("conformance.read"))
	assertCode(status, 503)
	f.mu.Lock()
	calls = f.calls
	f.fail = false
	f.mu.Unlock()
	if calls != 3 {
		t.Fatal("unknown retried")
	}
	status, _ = call(kernel.Caller, "GET", "/v1/actions/"+unknownID, "", nil)
	assertCode(status, 200)
	// Inspect durable rows as well as the direct default export.
	var all string
	if e = db.QueryRow("SELECT coalesce(string_agg(row_to_json(a)::text,''),'') FROM finserv_r2b.actions a WHERE workflow=$1", wf).Scan(&all); e != nil {
		t.Fatal("row inspection")
	}
	if strings.Contains(all, canary) || strings.Contains(all, idem) || strings.Contains(all, hex.EncodeToString([]byte(canary))) {
		t.Fatal("raw action retained")
	}
	var ev string
	if e = db.QueryRow("SELECT coalesce(string_agg(convert_from(material,'UTF8'),''),'') FROM finserv_r2b.events WHERE workflow=$1", wf).Scan(&ev); e != nil {
		t.Fatal("event inspection")
	}
	if strings.Contains(ev, canary) || strings.Contains(ev, idem) {
		t.Fatal("raw event retained")
	}
	status, _ = call(kernel.Caller, "POST", "/v1/evidence/exports", "", Object{"workflow_id": wf})
	assertCode(status, 403)
	status, manifest := call(kernel.Reviewer, "POST", "/v1/evidence/exports", "", Object{"workflow_id": wf})
	assertCode(status, 200)
	dir := filepath.Join(exports, str(manifest, "bundle_id"))
	events, e := os.ReadFile(filepath.Join(dir, "events.json"))
	if e != nil {
		t.Fatal("events")
	}
	mb, e := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if e != nil {
		t.Fatal("manifest")
	}
	if bytes.Contains(events, []byte(canary)) || bytes.Contains(mb, []byte(canary)) {
		t.Fatal("export leak")
	}
	var anchor string
	if e = db.QueryRow("SELECT digest FROM finserv_r2b.events WHERE workflow=$1 ORDER BY ordinal DESC LIMIT 1", wf).Scan(&anchor); e != nil {
		t.Fatal("anchor")
	}
	if result, count := kernel.R2ReplayDecisions(p, events, mb, anchor); result != "INCOMPLETE" || count != 3 {
		t.Fatalf("safe decision replay result=%s count=%d", result, count)
	}
	if kernel.R2VerifyEvidence(events, mb, strings.Repeat("0", 64)) != "MISMATCH" {
		t.Fatal("tamper")
	}
	// Concurrent repeats must never create a second intent or adapter call.
	concurrentKey := "parallel_" + r2TestKey(t)
	concurrentBytes, e := kernel.Canonical(q("conformance.read"))
	if e != nil {
		t.Fatal("concurrent marshal")
	}
	outcome := make(chan int, 8)
	var group sync.WaitGroup
	for n := 0; n < 8; n++ {
		group.Add(1)
		go func() {
			defer group.Done()
			req, err := http.NewRequest("POST", tls.URL+"/v1/actions", bytes.NewReader(concurrentBytes))
			if err != nil {
				outcome <- 0
				return
			}
			req.Header.Set("Authorization", "Bearer "+tokens[kernel.Caller])
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", concurrentKey)
			resp, err := tls.Client().Do(req)
			if err != nil {
				outcome <- 0
				return
			}
			defer resp.Body.Close()
			v, err := kernel.Decode(resp.Body)
			m, ok := v.(Object)
			if err != nil || !ok {
				outcome <- 0
				return
			}
			if resp.StatusCode == 503 && str(m, "code") != "EXECUTION_OUTCOME_UNKNOWN" {
				outcome <- 0
				return
			}
			if resp.StatusCode == 200 && str(m, "status") != "COMPLETED" {
				outcome <- 0
				return
			}
			outcome <- resp.StatusCode
		}()
	}
	group.Wait()
	close(outcome)
	for got := range outcome {
		if got != 200 && got != 503 {
			t.Fatalf("concurrent submission status=%d", got)
		}
	}
	status, final := call(kernel.Caller, "POST", "/v1/actions", concurrentKey, q("conformance.read"))
	assertCode(status, 200)
	if str(final, "status") != "COMPLETED" {
		t.Fatal("concurrent final state")
	}
	f.mu.Lock()
	calls = f.calls
	f.mu.Unlock()
	if calls != 4 {
		t.Fatal("concurrent redispatch")
	}
	status, _ = call(kernel.Issuer, "POST", "/v1/workflows/"+wf+"/revoke", "", nil)
	assertCode(status, 200)
	status, _ = call(kernel.Issuer, "POST", "/v1/workflows/"+wf+"/revoke", "", nil)
	assertCode(status, 200)
	status, _ = call(kernel.Caller, "POST", "/v1/actions", r2TestKey(t), q("conformance.read"))
	assertCode(status, 404)
}
