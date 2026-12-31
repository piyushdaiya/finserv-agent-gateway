package kernel

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, e := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", name))
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func testContracts(t testing.TB) *Contracts {
	t.Helper()
	c, e := LoadContracts(os.DirFS("../.."))
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func fixtureObject(t testing.TB, name string) Object {
	t.Helper()
	v, e := Decode(bytes.NewReader(fixture(t, name)))
	if e != nil {
		t.Fatal(e)
	}
	return v.(Object)
}
func reader(t testing.TB, m Object) *bytes.Reader {
	t.Helper()
	b, e := Canonical(m)
	if e != nil {
		t.Fatal(e)
	}
	return bytes.NewReader(b)
}
func testKernel(t testing.TB, policy []byte) *Kernel {
	t.Helper()
	if policy == nil {
		policy = fixture(t, "conformance-policy.json")
	}
	k, e := New(testContracts(t), bytes.NewReader(policy), bytes.NewReader(fixture(t, "conformance-action-catalog.json")),
		[]io.Reader{bytes.NewReader(fixture(t, "conformance-data-access-profile-read.json")), bytes.NewReader(fixture(t, "conformance-data-access-profile-write.json"))}, bytes.Repeat([]byte{0x42}, 32))
	if e != nil {
		t.Fatal(e)
	}
	k.now = func() time.Time { return time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC) }
	return k
}

var issuer = Identity{"tenant-demo", "trusted-issuer", "ISSUER"}
var caller = Identity{"tenant-demo", "agent-demo", "CALLER"}
var reviewer = Identity{"tenant-demo", "human-reviewer", "REVIEWER"}

func start(t testing.TB, k *Kernel, change func(Object)) Workflow {
	t.Helper()
	m := fixtureObject(t, "canonical-workflow-start.json")
	if change != nil {
		change(m)
	}
	w, e := k.StartWorkflow(issuer, reader(t, m))
	if e != nil {
		t.Fatal(e)
	}
	return w
}
func action(t testing.TB, w Workflow, write bool) Object {
	t.Helper()
	file := "canonical-read-action.json"
	if write {
		file = "canonical-write-action.json"
	}
	m := fixtureObject(t, file)
	m["workflow_id"] = w.WorkflowID
	m["grant_id"] = w.GrantID
	return m
}
func assess(t testing.TB, k *Kernel, i Identity, key string, m Object) Assessment {
	t.Helper()
	a, e := k.Assess(i, key, reader(t, m))
	if e != nil {
		t.Fatal(e)
	}
	return a
}
func expect(t testing.TB, a Assessment, effect, reason string) {
	t.Helper()
	if a.Effect != effect || a.Reason != reason {
		t.Fatalf("decision=%s/%s wanted=%s/%s", a.Effect, a.Reason, effect, reason)
	}
}

func TestStrictDecode(t *testing.T) {
	for _, s := range []string{`{"a":1,"a":2}`, `{"a":{"x":1,"x":2}}`, `{"a":1} {}`, `{"a":1.2}`, `{"a":1e1}`, `{"a":9223372036854775808}`, `{"a":"\ud800"}`, `{"a":"\udc00"}`, `{"a":}`} {
		if _, e := Decode(strings.NewReader(s)); e == nil {
			t.Fatal("accepted malformed input")
		}
	}
	if _, e := Decode(strings.NewReader(strings.Repeat(" ", MaxJSON+1))); e != Code("REQUEST_BODY_TOO_LARGE") {
		t.Fatal(e)
	}
	if _, e := Decode(strings.NewReader(strings.Repeat("[", maxDepth+2) + strings.Repeat("]", maxDepth+2))); e == nil {
		t.Fatal("depth")
	}
	v, e := Decode(strings.NewReader(`{"z":"<>&","a":"\ud83d\ude00","b":-0}`))
	if e != nil {
		t.Fatal(e)
	}
	b, e := Canonical(v)
	if e != nil || string(b) != `{"a":"😀","b":0,"z":"<>&"}` {
		t.Fatalf("canonical=%q %v", b, e)
	}
}

func TestUnknownRequestField(t *testing.T) {
	c := testContracts(t)
	m := fixtureObject(t, "canonical-read-action.json")
	m["acting_actor"] = "attacker"
	if _, e := c.Decode("action-request/v1", reader(t, m)); e != Code("UNKNOWN_JSON_FIELD") {
		t.Fatal(e)
	}
}

func TestGrantScopeAndIdentity(t *testing.T) {
	k := testKernel(t, nil)
	w := start(t, k, nil)
	m := action(t, w, false)
	expect(t, assess(t, k, caller, "ok", m), "ALLOW", "POLICY_ALLOW")
	table := []struct {
		name, reason string
		edit         func(Object)
	}{
		{"unknown", "ACTION_NOT_REGISTERED", func(m Object) { m["action"] = "x.unknown" }},
		{"tenant", "GRANT_SCOPE_MISMATCH", func(m Object) { m["tenant_id"] = "other" }},
		{"workflow", "GRANT_SCOPE_MISMATCH", func(m Object) { m["workflow_id"] = "wf_other000" }},
		{"resource", "RESOURCE_SCOPE_MISMATCH", func(m Object) { obj(m, "resource")["case_id"] = "other" }},
		{"purpose", "PURPOSE_NOT_AUTHORIZED", func(m Object) { m["purpose"] = "other_purpose" }},
		{"destination", "DESTINATION_NOT_AUTHORIZED", func(m Object) { m["destination"] = "LOCAL_MODEL" }},
		{"field", "DATA_FIELD_NOT_AUTHORIZED", func(m Object) { obj(m, "requested_data")["fields"] = []any{"unknown"} }},
		{"records", "DATA_DISCLOSURE_BOUND_EXCEEDED", func(m Object) { obj(m, "requested_data")["max_records"] = int64(2) }},
	}
	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			m := action(t, w, false)
			tc.edit(m)
			expect(t, assess(t, k, caller, tc.name, m), "DENY", tc.reason)
		})
	}
	expect(t, assess(t, k, Identity{"tenant-demo", "other", "CALLER"}, "actor", m), "DENY", "GRANT_SCOPE_MISMATCH")
	empty := start(t, k, func(m Object) { m["allowed_actions"] = []any{} })
	expect(t, assess(t, k, caller, "empty", action(t, empty, false)), "DENY", "ACTION_NOT_IN_GRANT")
	write := start(t, k, func(m Object) { m["allowed_actions"] = []any{"conformance.write"} })
	expect(t, assess(t, k, caller, "not-in", action(t, write, false)), "DENY", "ACTION_NOT_IN_GRANT")
	if e := k.Revoke(issuer, w.GrantID); e != nil {
		t.Fatal(e)
	}
	expect(t, assess(t, k, caller, "ok", m), "DENY", "GRANT_REVOKED")
	k.now = func() time.Time { return time.Date(2026, 8, 26, 12, 15, 0, 0, time.UTC) }
	expect(t, assess(t, k, caller, "expired", action(t, empty, false)), "DENY", "GRANT_EXPIRED")
}
func TestTrustedIssuerOnly(t *testing.T) {
	k := testKernel(t, nil)
	m := fixtureObject(t, "canonical-workflow-start.json")
	if _, e := k.StartWorkflow(caller, reader(t, m)); e != Code("ROLE_NOT_AUTHORIZED") {
		t.Fatal(e)
	}
	ctx := obj(m, "authority_context")
	ctx["delegation_chain"] = []any{Object{"delegator_id": "a", "delegate_id": "b", "scope_sha256": strings.Repeat("0", 64), "issued_at": "2026-08-26T12:00:00Z", "expires_at": "2026-08-26T12:15:00Z"}}
	if _, e := k.StartWorkflow(issuer, reader(t, m)); e != Code("AUTHORITY_CONTEXT_INVALID") {
		t.Fatal(e)
	}
}

func TestApprovalAndIdempotency(t *testing.T) {
	k := testKernel(t, nil)
	w := start(t, k, nil)
	m := action(t, w, true)
	a := assess(t, k, caller, "write", m)
	expect(t, a, "REQUIRE_APPROVAL", "POLICY_REQUIRES_APPROVAL")
	if a.ApprovalID == "" {
		t.Fatal("no review")
	}
	if _, e := k.Review(caller, a.ApprovalID, true); e != Code("ROLE_NOT_AUTHORIZED") {
		t.Fatal(e)
	}
	if _, e := k.Review(Identity{"tenant-demo", caller.Actor, "REVIEWER"}, a.ApprovalID, true); e != Code("APPROVAL_REQUESTER_REVIEWER_CONFLICT") {
		t.Fatal(e)
	}
	if _, e := k.Review(Identity{"other", reviewer.Actor, "REVIEWER"}, a.ApprovalID, true); e != Code("APPROVAL_NOT_FOUND") {
		t.Fatal(e)
	}
	s, e := k.Review(reviewer, a.ApprovalID, true)
	if e != nil || s.State != "APPROVED" {
		t.Fatal(s, e)
	}
	if got := assess(t, k, caller, "write", m); got != a {
		t.Fatal("non-repeatable assessment")
	}
	obj(m, "payload")["increment"] = int64(2)
	expect(t, assess(t, k, caller, "write", m), "DENY", "IDEMPOTENCY_KEY_REUSE")
	if k.approvals[a.ApprovalID].state != "INVALIDATED" {
		t.Fatal("not invalidated")
	}
	obj(m, "payload")["increment"] = int64(100)
	expect(t, assess(t, k, caller, "over-bound", m), "DENY", "AUTHORITY_BOUND_EXCEEDED")
}

func TestApprovalExpiryAndConcurrentAssessment(t *testing.T) {
	k := testKernel(t, nil)
	w := start(t, k, nil)
	m := action(t, w, true)
	// Canonicalize outside goroutines; each call decodes its own byte reader.
	b, e := Canonical(m)
	if e != nil {
		t.Fatal(e)
	}
	const count = 32
	results := make(chan Assessment, count)
	var wg sync.WaitGroup
	for j := 0; j < count; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, e := k.Assess(caller, "same", bytes.NewReader(b))
			if e != nil {
				t.Error(e)
			}
			results <- a
		}()
	}
	wg.Wait()
	close(results)
	id := ""
	for a := range results {
		if id == "" {
			id = a.ApprovalID
		}
		if a.ApprovalID != id || id == "" {
			t.Fatal("multiple approvals")
		}
	}
	if len(k.approvals) != 1 {
		t.Fatal("duplicate approval")
	}
	k.now = func() time.Time { return time.Date(2026, 8, 26, 12, 5, 0, 0, time.UTC) }
	if _, e := k.Review(reviewer, id, true); e != Code("APPROVAL_EXPIRED") {
		t.Fatal(e)
	}
}

func TestPolicyPredicatesAndOrdering(t *testing.T) {
	inputs := map[string]Object{"facts": {"n": int64(3), "s": "a", "b": true, "a": []any{"x"}}}
	for _, tc := range []struct {
		k, op string
		v     any
		want  bool
	}{
		{"n", "EQ", int64(3), true}, {"n", "NEQ", "3", false}, {"n", "INT_GTE", int64(2), true}, {"n", "INT_LTE", int64(2), false},
		{"s", "IN", []any{"a"}, true}, {"s", "NOT_IN", []any{"b"}, true}, {"a", "CONTAINS", "x", true},
		{"b", "PRESENT", nil, true}, {"missing", "ABSENT", nil, true}, {"missing", "NEQ", "x", false}, {"missing", "NOT_IN", []any{"x"}, false},
	} {
		if got := predicate(Object{"source": "facts", "key": tc.k, "operator": tc.op, "value": tc.v}, inputs); got != tc.want {
			t.Fatalf("%s %s got %v", tc.k, tc.op, got)
		}
	}
	c := testContracts(t)
	p, e := c.LoadPolicy(strings.NewReader(`{"schema_version":"policy/v1","policy_id":"test-policy","version":"1","rules":[{"rule_id":"zzz","priority":1,"effect":"ALLOW","reason_code":"POLICY_ALLOW","data_sensitivities":["D3_RESTRICTED"]},{"rule_id":"aaa","priority":1,"effect":"DENY","reason_code":"POLICY_DENY","data_sensitivities":["D3_RESTRICTED"]}]}`))
	if e != nil {
		t.Fatal(e)
	}
	d := p.evaluate("x.read", "I1_READ", "D3_RESTRICTED", nil)
	if d.Effect != "DENY" || d.RuleID != "aaa" {
		t.Fatal(d)
	}
	if d := p.evaluate("x.read", "I1_READ", "D0_PUBLIC", nil); d.Reason != "POLICY_DEFAULT_DENY" {
		t.Fatal(d)
	}
	for i := 0; i < 10; i++ {
		if got := p.evaluate("x.read", "I1_READ", "D3_RESTRICTED", nil); got != d {
			t.Fatal("nondeterministic")
		}
	}
	bad := bytes.Replace(fixture(t, "conformance-policy.json"), []byte("INT_GTE"), []byte("REGEX"), 1)
	if _, e := c.LoadPolicy(bytes.NewReader(bad)); e != Code("POLICY_INVALID") {
		t.Fatal(e)
	}
}

func TestAuditFixtureAndCommitment(t *testing.T) {
	m := fixtureObject(t, "audit-hash-fixture.json")
	var mats []Object
	var final string
	for _, v := range arr(m, "cases") {
		c := v.(Object)
		material := obj(c, "material")
		mats = append(mats, material)
		b, e := Canonical(material)
		if e != nil || string(b) != str(c, "canonical_json_utf8") {
			t.Fatal("bytes", e)
		}
		d, e := Digest(material)
		if e != nil || d != str(c, "expected_sha256") {
			t.Fatal("digest", e)
		}
		final = d
	}
	if e := VerifyAuditMaterials(mats, len(mats), final); e != nil {
		t.Fatal(e)
	}
	if e := VerifyAuditMaterials(mats[:1], len(mats), final); e == nil {
		t.Fatal("truncation")
	}
	mats[0]["reason_code"] = "POLICY_DENY"
	if e := VerifyAuditMaterials(mats, len(mats), final); e == nil {
		t.Fatal("tamper")
	}
	a, e := Commitment(bytes.Repeat([]byte{1}, 32), "test", "01234")
	if e != nil {
		t.Fatal(e)
	}
	b, e := Commitment(bytes.Repeat([]byte{2}, 32), "test", "01234")
	if e != nil || a == b {
		t.Fatal("not keyed")
	}
	d, e := Digest("01234")
	if e != nil || a == d {
		t.Fatal("plain digest")
	}
}

func TestAllFixtureContracts(t *testing.T) {
	c := testContracts(t)
	for _, name := range []string{"canonical-read-action.json", "canonical-write-action.json", "canonical-workflow-start.json", "conformance-policy.json", "conformance-action-catalog.json", "conformance-data-access-profile-read.json", "conformance-data-access-profile-write.json"} {
		m := fixtureObject(t, name)
		if e := c.Validate(str(m, "schema_version"), m); e != nil {
			t.Fatalf("%s: %v", name, e)
		}
	}
}

func FuzzStrictDecode(f *testing.F) {
	f.Add([]byte(`{"ok":1}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, e := Decode(bytes.NewReader(b))
		if e != nil {
			return
		}
		out, e := Canonical(v)
		if e != nil {
			t.Fatal(e)
		}
		if !json.Valid(out) {
			t.Fatal("invalid canonical JSON")
		}
		again, e := Decode(bytes.NewReader(out))
		if e != nil {
			t.Fatal(e)
		}
		d, e := Canonical(again)
		if e != nil || !bytes.Equal(out, d) {
			t.Fatal("unstable canonical")
		}
	})
}
func FuzzPolicyLoad(f *testing.F) {
	c := testContracts(f)
	f.Add(fixture(f, "conformance-policy.json"))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, e := c.LoadPolicy(bytes.NewReader(b))
		if e == nil {
			d := p.evaluate("conformance.read", "I1_READ", "D0_PUBLIC", nil)
			if d.Effect != "DENY" && d.Effect != "ALLOW" && d.Effect != "REQUIRE_APPROVAL" {
				t.Fatal("invalid effect")
			}
		}
	})
}
func BenchmarkAssessment(b *testing.B) {
	k := testKernel(b, nil)
	w := start(b, k, nil)
	m := action(b, w, false)
	data, e := Canonical(m)
	if e != nil {
		b.Fatal(e)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a, e := k.Assess(caller, "benchmark", bytes.NewReader(data))
		if e != nil || a.Effect != "ALLOW" {
			b.Fatal(a, e)
		}
	}
}
