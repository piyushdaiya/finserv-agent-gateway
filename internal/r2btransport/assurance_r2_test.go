package r2btransport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/piyushdaiya/finserv-agent-gateway/internal/kernel"
)

// Real TLS server certs, including deliberately invalid time/host variants.
func r2B2Cert(t *testing.T, host string, expired bool) (tls.Certificate, []byte) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	end := now.Add(time.Hour)
	start := now.Add(-2 * time.Hour)
	if expired {
		end = now.Add(-time.Hour)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: start, NotAfter: end, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true, IPAddresses: []net.IP{net.ParseIP(host)}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestR2B2TLSAdversarial(t *testing.T) {
	token := r2TestKey(t)
	for _, tc := range []struct {
		name, host, mode string
		expired, wrongCA bool
		wantCalls        int32
	}{
		{"wrong-host", "127.0.0.2", "ok", false, false, 0},
		{"expired", "127.0.0.1", "ok", true, false, 0},
		{"untrusted-ca", "127.0.0.1", "ok", false, true, 0},
		{"redirect", "127.0.0.1", "redirect", false, false, 1},
		{"bad-content", "127.0.0.1", "bad-content", false, false, 1},
		{"duplicate-json", "127.0.0.1", "duplicate", false, false, 1},
		{"oversized", "127.0.0.1", "oversized", false, false, 1},
		{"ambiguous", "127.0.0.1", "error", false, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, ca := r2B2Cert(t, tc.host, tc.expired)
			if tc.wrongCA {
				_, ca = r2B2Cert(t, "127.0.0.1", false)
			}
			var calls atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				switch tc.mode {
				case "redirect":
					w.Header().Set("Location", "/unexpected")
					w.WriteHeader(307)
				case "bad-content":
					w.Header().Set("Content-Type", "text/plain")
					_, _ = io.WriteString(w, `{"status":"COMPLETED"}`)
				case "duplicate":
					_, _ = io.WriteString(w, `{"status":"COMPLETED","status":"COMPLETED"}`)
				case "oversized":
					_, _ = io.WriteString(w, strings.Repeat("x", kernel.MaxJSON+1))
				case "error":
					w.WriteHeader(500)
				default:
					_, _ = io.WriteString(w, `{"status":"COMPLETED"}`)
				}
			}))
			srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
			srv.StartTLS()
			defer srv.Close()
			a, e := NewAdapter(AdapterConfig{URL: srv.URL + "/conformance", CAPEM: ca, Credential: token})
			if e != nil {
				t.Fatal("adapter configuration")
			}
			if a.send(context.Background(), strings.Repeat("a", 64), "conformance.read", 0) {
				t.Fatal("invalid downstream accepted")
			}
			if calls.Load() != tc.wantCalls {
				t.Fatalf("unexpected sends=%d", calls.Load())
			}
		})
	}
}

func TestR2B2IngressBoundary(t *testing.T) {
	h := &handler{limit: make(chan struct{}, 1)}
	for _, tc := range []struct {
		name, remote, target string
		tls                  bool
		duplicate            bool
		want                 int
	}{
		{"nonloopback", "192.0.2.1:443", "/healthz", true, false, 403},
		{"cleartext", "127.0.0.1:1234", "/healthz", false, false, 403},
		{"duplicate-header", "127.0.0.1:1234", "/healthz", true, true, 400},
		{"query", "127.0.0.1:1234", "/healthz?x=1", true, false, 400},
		{"encoded-path", "127.0.0.1:1234", "/%68ealthz", true, false, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.target, nil)
			r.RemoteAddr = tc.remote
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if tc.duplicate {
				r.Header.Add("Authorization", "one")
				r.Header.Add("Authorization", "two")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status=%d", w.Code)
			}
		})
	}
	// Capacity exhaustion must fail before reaching the service.
	h.limit <- struct{}{}
	r := httptest.NewRequest("GET", "/healthz", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 429 {
		t.Fatal("rate limit not enforced")
	}
	<-h.limit
}

func TestR2B2PostgresAssurance(t *testing.T) {
	migDSN, runDSN := os.Getenv("FINSERV_R2B_MIGRATOR_DSN"), os.Getenv("FINSERV_R2B_RUNTIME_DSN")
	if migDSN == "" || runDSN == "" {
		t.Skip("isolated R2-B database required")
	}
	key, e := os.ReadFile(os.Getenv("R2B_QUAL_KEY_FILE"))
	if e != nil {
		t.Fatal("key unavailable")
	}
	p, tokens := r2TestProfile(t, key)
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
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if e = kernel.MigrateR2(ctx, mig, p); e != nil {
		t.Fatal("migration")
	}
	if kernel.MigrateR2(ctx, db, p) == nil {
		t.Fatal("runtime accepted as migrator")
	}
	c, f := r2TestAdapter(t)
	a, e := NewAdapter(c)
	if e != nil {
		t.Fatal("adapter")
	}
	if _, e = kernel.NewR2Store(ctx, mig, p, a); e == nil {
		t.Fatal("migrator accepted as runtime")
	}
	s, e := kernel.NewR2Store(ctx, db, p, a)
	if e != nil {
		t.Fatal("store")
	}
	exports := t.TempDir()
	if e = os.Chmod(exports, 0700); e != nil {
		t.Fatal(e)
	}
	h, e := NewHandler(s, exports)
	if e != nil {
		t.Fatal("handler")
	}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	// Probe actual grants, not merely the role's advertised name.
	var ok bool
	e = db.QueryRowContext(ctx, `SELECT NOT has_schema_privilege(current_user,'finserv_r2b','CREATE') AND NOT has_table_privilege(current_user,'finserv_r2b.profile','UPDATE') AND NOT has_table_privilege(current_user,'finserv_r2b.actions','DELETE') AND NOT has_table_privilege(current_user,'finserv_r2b.workflows','DELETE') AND NOT has_table_privilege(current_user,'finserv_r2b.events','UPDATE') AND NOT has_table_privilege(current_user,'finserv_r2b.events','DELETE') AND to_regnamespace('finserv_r1') IS NULL`).Scan(&ok)
	if e != nil || !ok {
		t.Fatal("least privilege matrix")
	}
	for _, stmt := range []string{"DELETE FROM finserv_r2b.actions WHERE false", "UPDATE finserv_r2b.events SET digest=digest WHERE false", "UPDATE finserv_r2b.profile SET binding=binding WHERE false"} {
		tx, e := db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal("transaction")
		}
		_, denied := tx.ExecContext(ctx, stmt)
		if e = tx.Rollback(); e != nil {
			t.Fatal("rollback")
		}
		if denied == nil {
			t.Fatal("forbidden runtime DML accepted")
		}
	}
	canary := "R2B2_" + r2TestKey(t)
	idem := "idem_" + r2TestKey(t)
	corr := "corr_" + r2TestKey(t)
	var responses bytes.Buffer
	call := func(role, method, path, key, content string, b []byte) (int, Object) {
		t.Helper()
		r, e := http.NewRequestWithContext(ctx, method, srv.URL+path, bytes.NewReader(b))
		if e != nil {
			t.Fatal("request")
		}
		r.Header.Set("Authorization", "Bearer "+tokens[role])
		r.Header.Set("Content-Type", content)
		r.Header.Set("X-Correlation-ID", corr)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		res, e := srv.Client().Do(r)
		if e != nil {
			t.Fatal("request failed")
		}
		defer res.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(res.Body, kernel.MaxJSON+1))
		if e != nil {
			t.Fatal("response body")
		}
		responses.Write(raw)
		v, e := kernel.Decode(bytes.NewReader(raw))
		obj, ok := v.(Object)
		if e != nil || !ok {
			t.Fatal("response body invalid")
		}
		return res.StatusCode, obj
	}
	encode := func(o Object) []byte {
		b, e := kernel.Canonical(o)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	check := func(got, want int) {
		t.Helper()
		if got != want {
			t.Fatalf("status=%d want=%d", got, want)
		}
	}
	b, e := os.ReadFile("../../test/fixtures/canonical-workflow-start.json")
	if e != nil {
		t.Fatal("fixture")
	}
	v, e := kernel.Decode(bytes.NewReader(b))
	if e != nil {
		t.Fatal(e)
	}
	scope := v.(Object)
	scope["tenant_id"] = "tenant-demo"
	scope["expires_at"] = time.Now().Add(30 * time.Minute).UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	status, start := call(kernel.Issuer, "POST", "/v1/workflows", "", "application/json", encode(scope))
	check(status, 201)
	wf, grant := str(start, "workflow_id"), str(start, "grant_id")
	req := Object{"schema_version": "action-request/v1", "request_id": canary, "tenant_id": "tenant-demo", "workflow_id": wf, "grant_id": grant, "action": "conformance.read", "resource": Object{"case_id": "case-demo-001"}, "purpose": "conformance_test", "destination": "INTERNAL_SERVICE", "payload": Object{"value": canary}, "requested_data": Object{"fields": []any{}, "categories": []any{}, "max_records": int64(1)}}
	raw := encode(req)
	status, _ = call("EXPIRED", "POST", "/v1/actions", idem, "application/json", raw)
	check(status, 401)
	status, _ = call(kernel.Reviewer, "POST", "/v1/actions", idem, "application/json", raw)
	check(status, 403)
	status, _ = call(kernel.Caller, "POST", "/v1/actions", idem, "text/plain", raw)
	check(status, 415)
	status, _ = call(kernel.Caller, "POST", "/v1/actions", idem, "application/json", []byte(`{"x":1,"x":2}`))
	check(status, 400)
	status, _ = call(kernel.Caller, "POST", "/v1/actions", idem, "application/json", bytes.Repeat([]byte("x"), kernel.MaxJSON+1))
	check(status, 413)
	status, _ = call(kernel.Caller, "POST", "/v1/actions", idem, "application/json", raw)
	check(status, 200)
	status, _ = call(kernel.Caller, "POST", "/v1/actions", idem, "application/json", raw)
	check(status, 200)
	req["payload"] = Object{"value": canary + "changed"}
	status, _ = call(kernel.Caller, "POST", "/v1/actions", idem, "application/json", encode(req))
	check(status, 409)
	f.mu.Lock()
	calls := f.calls
	f.mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected single dispatch, got %d", calls)
	}
	status, manifest := call(kernel.Reviewer, "POST", "/v1/evidence/exports", "", "application/json", encode(Object{"workflow_id": wf}))
	check(status, 200)
	var durable bytes.Buffer
	for _, query := range []string{
		"SELECT coalesce(string_agg(row_to_json(p)::text,''),'') FROM finserv_r2b.profile p",
		"SELECT coalesce(string_agg(row_to_json(w)::text,''),'') FROM finserv_r2b.workflows w",
		"SELECT coalesce(string_agg(row_to_json(a)::text,''),'') FROM finserv_r2b.actions a",
		"SELECT coalesce(string_agg(row_to_json(e)::text,''),'') FROM finserv_r2b.events e",
		"SELECT coalesce(string_agg(convert_from(material,'UTF8'),''),'') FROM finserv_r2b.events",
	} {
		var text string
		if e = db.QueryRowContext(ctx, query).Scan(&text); e != nil {
			t.Fatal("row inspection")
		}
		durable.WriteString(text)
	}
	dir := filepath.Join(exports, str(manifest, "bundle_id"))
	for _, name := range []string{"events.json", "manifest.json"} {
		b, e = os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal("export read")
		}
		durable.Write(b)
	}
	// Correlation is deliberately echoed in the authorized response, not stored.
	for _, secret := range []string{canary, canary + "changed", idem, corr, tokens[kernel.Caller], c.Credential} {
		for _, representation := range []string{secret, hex.EncodeToString([]byte(secret)), base64.StdEncoding.EncodeToString([]byte(secret)), base64.RawStdEncoding.EncodeToString([]byte(secret)), base64.RawURLEncoding.EncodeToString([]byte(secret))} {
			if bytes.Contains(durable.Bytes(), []byte(representation)) {
				t.Fatal("durable or export canary retained")
			}
			if secret != corr && bytes.Contains(responses.Bytes(), []byte(representation)) {
				t.Fatal("unexpected response disclosure")
			}
		}
	}
}

// Measures loopback TLS and database-backed readiness; not workflow latency.
func BenchmarkR2B2HTTPSReadiness(b *testing.B) {
	dsn := os.Getenv("FINSERV_R2B_RUNTIME_DSN")
	if dsn == "" {
		b.Skip("isolated DB required")
	}
	master, e := os.ReadFile(os.Getenv("R2B_QUAL_KEY_FILE"))
	if e != nil {
		b.Fatal("key")
	}
	// Use the same key derivation as the integration profile.
	p, _, e := r2B2BenchmarkProfile(master)
	if e != nil {
		b.Fatal("profile")
	}
	db, e := sql.Open("pgx", dsn)
	if e != nil {
		b.Fatal("connect")
	}
	defer db.Close()
	// Readiness does not dispatch; zero adapter config deliberately not used.
	a := &Adapter{}
	s, e := kernel.NewR2Store(context.Background(), db, p, a)
	if e != nil {
		b.Fatal("store")
	}
	dir := b.TempDir()
	if e = os.Chmod(dir, 0700); e != nil {
		b.Fatal(e)
	}
	h, e := NewHandler(s, dir)
	if e != nil {
		b.Fatal(e)
	}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	client := srv.Client()
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		res, e := client.Get(srv.URL + "/readyz")
		if e != nil {
			b.Fatal("request")
		}
		_, e = io.Copy(io.Discard, res.Body)
		closeErr := res.Body.Close()
		if e != nil || closeErr != nil || res.StatusCode != 200 {
			b.Fatal("readiness")
		}
	}
}

func r2B2BenchmarkProfile(master []byte) (*kernel.R2Profile, map[string]string, error) {
	if len(master) != 32 {
		return nil, nil, kernel.Code("INVALID_REQUEST")
	}
	keys := func(label string) []byte {
		v := sha256.Sum256(append(append([]byte(nil), master...), []byte(label)...))
		return v[:]
	}
	creds := []kernel.R2Credential{}
	tokens := map[string]string{}
	for _, role := range []string{kernel.Issuer, kernel.Caller, kernel.Reviewer} {
		raw := make([]byte, 32)
		if _, e := rand.Read(raw); e != nil {
			return nil, nil, e
		}
		tokens[role] = hex.EncodeToString(raw)
		creds = append(creds, kernel.R2Credential{Token: tokens[role], Tenant: "tenant-demo", Role: role, Expires: time.Now().Add(time.Hour)})
	}
	p, e := kernel.NewR2Profile(os.DirFS("../.."), keys("request"), keys("idem"), keys("verifier"), creds)
	return p, tokens, e
}

// Authenticated TLS status lookup across HTTP, identity, broker and PostgreSQL.
// One synthetic read is created outside the timer; repeated status queries have
// no additional side effects. Not a throughput or new-action benchmark.
func BenchmarkR2B2HTTPSActionStatus(b *testing.B) {
	dsn := os.Getenv("FINSERV_R2B_RUNTIME_DSN")
	if dsn == "" {
		b.Skip("isolated DB required")
	}
	master, e := os.ReadFile(os.Getenv("R2B_QUAL_KEY_FILE"))
	if e != nil {
		b.Fatal("key")
	}
	p, tokens, e := r2B2BenchmarkProfile(master)
	if e != nil {
		b.Fatal("profile")
	}
	db, e := sql.Open("pgx", dsn)
	if e != nil {
		b.Fatal("connection")
	}
	defer db.Close()
	secret := func() string {
		raw := make([]byte, 32)
		if _, e := rand.Read(raw); e != nil {
			b.Fatal("entropy")
		}
		return hex.EncodeToString(raw)
	}
	f := &r2Fake{seen: map[string]string{}, credential: secret()}
	fixture := httptest.NewTLSServer(f)
	defer fixture.Close()
	a, e := NewAdapter(AdapterConfig{URL: fixture.URL + "/conformance", CAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw}), Credential: f.credential})
	if e != nil {
		b.Fatal("adapter")
	}
	s, e := kernel.NewR2Store(context.Background(), db, p, a)
	if e != nil {
		b.Fatal("store")
	}
	dir := b.TempDir()
	if e = os.Chmod(dir, 0700); e != nil {
		b.Fatal(e)
	}
	h, e := NewHandler(s, dir)
	if e != nil {
		b.Fatal(e)
	}
	srv := httptest.NewTLSServer(h)
	defer srv.Close()
	client := srv.Client()
	call := func(role, method, path, key string, body []byte) Object {
		r, e := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		if e != nil {
			b.Fatal("request")
		}
		r.Header.Set("Authorization", "Bearer "+tokens[role])
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		response, e := client.Do(r)
		if e != nil {
			b.Fatal("response")
		}
		v, e := kernel.Decode(response.Body)
		closeErr := response.Body.Close()
		m, ok := v.(Object)
		if e != nil || closeErr != nil || !ok || (response.StatusCode != 200 && response.StatusCode != 201) {
			b.Fatal("status response")
		}
		return m
	}
	raw, e := os.ReadFile("../../test/fixtures/canonical-workflow-start.json")
	if e != nil {
		b.Fatal("fixture")
	}
	v, e := kernel.Decode(bytes.NewReader(raw))
	if e != nil {
		b.Fatal("fixture decode")
	}
	scope := v.(Object)
	scope["tenant_id"] = "tenant-demo"
	scope["expires_at"] = time.Now().Add(30 * time.Minute).UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	raw, e = kernel.Canonical(scope)
	if e != nil {
		b.Fatal(e)
	}
	start := call(kernel.Issuer, "POST", "/v1/workflows", "", raw)
	req := Object{"schema_version": "action-request/v1", "request_id": "benchmark_" + secret(), "tenant_id": "tenant-demo", "workflow_id": start["workflow_id"], "grant_id": start["grant_id"], "action": "conformance.read", "resource": Object{"case_id": "case-demo-001"}, "purpose": "conformance_test", "destination": "INTERNAL_SERVICE", "payload": Object{"value": "synthetic"}, "requested_data": Object{"fields": []any{}, "categories": []any{}, "max_records": int64(1)}}
	raw, e = kernel.Canonical(req)
	if e != nil {
		b.Fatal(e)
	}
	result := call(kernel.Caller, "POST", "/v1/actions", "idem_"+secret(), raw)
	if str(result, "status") != "COMPLETED" {
		b.Fatal("setup read")
	}
	path := "/v1/actions/" + str(result, "action_id")
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if str(call(kernel.Caller, "GET", path, "", nil), "status") != "COMPLETED" {
			b.Fatal("status lookup")
		}
	}
}
