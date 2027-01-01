package r2btransport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/piyushdaiya/finserv-agent-gateway/internal/kernel"
)

// Explicitly launched only by the private operational qualification harness.
// The downstream test fixture stays alive across gateway restarts. This is
// not a power-loss, network-partition, database-restore or production test.
func TestR2CProcessRestart(t *testing.T) {
	binary := os.Getenv("FINSERV_R2C_BINARY")
	if binary == "" {
		t.Skip("private operational harness required")
	}
	mig, rt := os.Getenv("FINSERV_R2B_MIGRATOR_DSN"), os.Getenv("FINSERV_R2B_RUNTIME_DSN")
	if mig == "" || rt == "" || !filepath.IsAbs(binary) {
		t.Fatal("operational harness missing")
	}
	master, err := os.ReadFile(os.Getenv("R2B_QUAL_KEY_FILE"))
	if err != nil || len(master) != 32 {
		t.Fatal("stable qualification key unavailable")
	}
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal("private directory")
	}
	put := func(name string, data []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal("private file")
		}
		return p
	}
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal("repository")
	}
	keys := func(label string) string {
		v := sha256.Sum256(append(append([]byte(nil), master...), []byte(label)...))
		return hex.EncodeToString(v[:])
	}
	tokens := map[string]string{}
	creds := []kernel.R2Credential{}
	for _, role := range []string{kernel.Issuer, kernel.Caller, kernel.Reviewer, "FOREIGN"} {
		token := r2TestKey(t)
		tokens[role] = token
		actual, tenant := role, "tenant-demo"
		if role == "FOREIGN" {
			actual, tenant = kernel.Caller, "tenant-other"
		}
		creds = append(creds, kernel.R2Credential{Token: token, Tenant: tenant, Role: actual, Expires: time.Now().Add(time.Hour)})
	}
	fixture, fake := r2TestAdapter(t)
	cert, ca := r2B2Cert(t, "127.0.0.1", false)
	pk, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal("ephemeral TLS key")
	}
	certPath := put("server.pem", ca)
	keyPath := put("server-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	fixtureCA := put("fixture.pem", fixture.CAPEM)
	exports := filepath.Join(dir, "exports")
	if err = os.Mkdir(exports, 0700); err != nil {
		t.Fatal("export directory")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("loopback port")
	}
	address := listener.Addr().String()
	if err = listener.Close(); err != nil {
		t.Fatal("loopback release")
	}
	config := func(dsn string) []byte {
		b, e := json.Marshal(map[string]any{
			"RequestKey": keys("request"), "IdemKey": keys("idem"), "VerifierKey": keys("verifier"),
			"Credentials": creds, "DatabaseDSN": dsn, "FixtureURL": fixture.URL,
			"FixtureCA": fixtureCA, "FixtureCredential": fixture.Credential, "Listen": address,
			"TLSCert": certPath, "TLSKey": keyPath, "ExportDir": exports, "Repository": repo,
		})
		if e != nil {
			t.Fatal("config encoding")
		}
		return b
	}
	migConfig := put("migration.json", config(mig))
	runConfig := put("runtime.json", config(rt))
	// A bounded, private process log; only aggregate measurements leave this test.
	logPath := filepath.Join(dir, "process.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("private process log")
	}
	defer logFile.Close()
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, binary, "-config", migConfig, "-mode", "migrate")
		cmd.Env, cmd.Stdout, cmd.Stderr = env, logFile, logFile
		e := cmd.Run()
		cancel()
		if e != nil {
			t.Fatal("repeat migration failed")
		}
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("TLS trust")
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var proc *exec.Cmd
	var done chan error
	stop := func() {
		if proc == nil {
			return
		}
		_ = proc.Process.Kill()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("process did not exit")
		}
		proc = nil
	}
	defer stop()
	start := func() int64 {
		t.Helper()
		begin := time.Now()
		proc = exec.Command(binary, "-config", runConfig, "-mode", "serve")
		proc.Env, proc.Stdout, proc.Stderr = env, logFile, logFile
		if e := proc.Start(); e != nil {
			t.Fatal("service process start")
		}
		done = make(chan error, 1)
		go func(c *exec.Cmd, finished chan error) { finished <- c.Wait() }(proc, done)
		deadline := time.Now().Add(35 * time.Second)
		probe := &http.Client{Transport: transport, Timeout: 2 * time.Second}
		for time.Now().Before(deadline) {
			select {
			case <-done:
				proc = nil
				t.Fatal("service exited before readiness")
			default:
			}
			response, e := probe.Get("https://" + address + "/readyz")
			if e == nil {
				code := response.StatusCode
				_ = response.Body.Close()
				if code == 200 {
					return time.Since(begin).Milliseconds()
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("service readiness deadline")
		return 0
	}
	requests, denies, unavailable := 0, 0, 0
	var maxMS int64
	call := func(role, method, path, idem string, m Object, want int) Object {
		t.Helper()
		var payload []byte
		if m != nil {
			var e error
			payload, e = kernel.Canonical(m)
			if e != nil {
				t.Fatal("fixture encoding")
			}
		}
		request, e := http.NewRequest(method, "https://"+address+path, bytes.NewReader(payload))
		if e != nil {
			t.Fatal("request construction")
		}
		if role != "" {
			request.Header.Set("Authorization", "Bearer "+tokens[role])
		}
		request.Header.Set("Content-Type", "application/json")
		if idem != "" {
			request.Header.Set("Idempotency-Key", idem)
		}
		before := time.Now()
		response, e := client.Do(request)
		if e != nil {
			t.Fatal("HTTPS request failed")
		}
		defer response.Body.Close()
		elapsed := time.Since(before).Milliseconds()
		if elapsed > maxMS {
			maxMS = elapsed
		}
		requests++
		if response.StatusCode == 401 || response.StatusCode == 403 || response.StatusCode == 404 {
			denies++
		}
		if response.StatusCode == 503 {
			unavailable++
		}
		if response.StatusCode != want {
			t.Fatalf("unexpected response status=%d expected=%d", response.StatusCode, want)
		}
		value, e := kernel.Decode(response.Body)
		out, ok := value.(Object)
		if e != nil || !ok {
			t.Fatal("response schema parse")
		}
		return out
	}
	initialMS := start()
	raw, err := os.ReadFile(filepath.Join(repo, "test/fixtures/canonical-workflow-start.json"))
	if err != nil {
		t.Fatal("fixture")
	}
	parsed, err := kernel.Decode(bytes.NewReader(raw))
	scope, ok := parsed.(Object)
	if err != nil || !ok {
		t.Fatal("fixture format")
	}
	scope["tenant_id"] = "tenant-demo"
	scope["expires_at"] = time.Now().Add(30 * time.Minute).UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	call("", "POST", "/v1/workflows", "", scope, 401)
	created := call(kernel.Issuer, "POST", "/v1/workflows", "", scope, 201)
	wf, grant := str(created, "workflow_id"), str(created, "grant_id")
	if wf == "" || grant == "" {
		t.Fatal("workflow identity")
	}
	canary := "R2C_CANARY_" + r2TestKey(t)
	read := Object{"schema_version": "action-request/v1", "request_id": canary, "tenant_id": "tenant-demo", "workflow_id": wf, "grant_id": grant, "action": "conformance.read", "resource": Object{"case_id": "case-demo-001"}, "purpose": "conformance_test", "destination": "INTERNAL_SERVICE", "payload": Object{"value": canary}, "requested_data": Object{"fields": []any{}, "categories": []any{}, "max_records": int64(1)}}
	write := Object{"schema_version": "action-request/v1", "request_id": canary, "tenant_id": "tenant-demo", "workflow_id": wf, "grant_id": grant, "action": "conformance.write", "resource": Object{"case_id": "case-demo-001"}, "purpose": "conformance_test", "destination": "INTERNAL_SERVICE", "payload": Object{"increment": int64(1)}}
	completedKey, unknownKey := "done_"+r2TestKey(t), "unknown_"+r2TestKey(t)
	result := call(kernel.Caller, "POST", "/v1/actions", completedKey, read, 200)
	id := str(result, "action_id")
	if id == "" || str(result, "status") != "COMPLETED" {
		t.Fatal("read completion")
	}
	pending := call(kernel.Caller, "POST", "/v1/actions", unknownKey, write, 202)
	approval := str(pending, "approval_id")
	if approval == "" {
		t.Fatal("missing approval")
	}
	decision := Object{"schema_version": "approval-decision/v1", "decision": "APPROVE", "comment": canary}
	call(kernel.Caller, "POST", "/v1/approvals/"+approval+"/decisions", "", decision, 403)
	call(kernel.Reviewer, "POST", "/v1/approvals/"+approval+"/decisions", "", decision, 200)
	fake.mu.Lock()
	fake.fail = true
	fake.mu.Unlock()
	unknown := call(kernel.Caller, "POST", "/v1/actions", unknownKey, write, 503)
	unknownID := str(unknown, "action_id")
	if unknownID == "" {
		t.Fatal("unknown action identity")
	}
	fake.mu.Lock()
	n, m := fake.calls, fake.mutations
	fake.fail = false
	fake.mu.Unlock()
	if n != 2 || m != 1 {
		t.Fatal("unexpected downstream attempts")
	}
	stop()
	restartMS := start()
	if str(call(kernel.Caller, "POST", "/v1/actions", completedKey, read, 200), "action_id") != id {
		t.Fatal("completed idempotency lost")
	}
	if str(call(kernel.Caller, "POST", "/v1/actions", unknownKey, write, 503), "action_id") != unknownID {
		t.Fatal("ambiguous result lost")
	}
	call("FOREIGN", "GET", "/v1/actions/"+id, "", nil, 404)
	call(kernel.Caller, "GET", "/v1/actions/"+unknownID, "", nil, 200)
	call(kernel.Issuer, "POST", "/v1/workflows/"+wf+"/revoke", "", nil, 200)
	call(kernel.Caller, "POST", "/v1/actions", r2TestKey(t), read, 404)
	fake.mu.Lock()
	n, m = fake.calls, fake.mutations
	fake.mu.Unlock()
	if n != 2 || m != 1 {
		t.Fatal("redispatch after restart or revocation")
	}
	stop()
	if err = logFile.Sync(); err != nil {
		t.Fatal("process log sync")
	}
	logs, err := os.ReadFile(logPath)
	if err != nil || len(logs) > 64*1024 {
		t.Fatal("process log bound")
	}
	for _, secret := range []string{canary, completedKey, unknownKey, mig, rt, fixture.Credential, tokens[kernel.Caller], tokens[kernel.Issuer], tokens[kernel.Reviewer], tokens["FOREIGN"], keys("request"), keys("idem"), keys("verifier")} {
		if strings.Contains(string(logs), secret) {
			t.Fatal("process log synthetic canary disclosure")
		}
	}
	t.Logf("R2C_METRICS requests=%d denied=%d unknown=%d adapter_calls=%d adapter_mutations=%d initial_ready_ms=%d restart_ready_ms=%d max_request_ms=%d", requests, denies, unavailable, n, m, initialMS, restartMS, maxMS)
}
