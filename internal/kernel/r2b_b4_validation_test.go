package kernel

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// Validate both the rejection of noncanonical values and round-trip
// stability of valid scalar and nested values used in evidence commitments.
func TestR2B4CanonicalAndTrustedConfig(t *testing.T) {
	s := "\"\\\b\f\n\r\t\x01é"
	b, e := Canonical(s)
	if e != nil || string(b) != `"\"\\\b\f\n\r\t\u0001é"` {
		t.Fatalf("escaped scalar: %q %v", b, e)
	}
	v, e := Decode(bytes.NewReader(b))
	if e != nil || v != s {
		t.Fatal("scalar did not round-trip")
	}
	for _, bad := range []any{string([]byte{255}), Object{string([]byte{255}): "bad"}, Object{"x": float64(1)}, []any{float64(1)}, strings.Repeat("a", MaxJSON)} {
		if _, e := Canonical(bad); e == nil {
			t.Fatal("invalid or oversized canonical value accepted")
		}
		if _, e := Digest(bad); e == nil {
			t.Fatal("digest of invalid canonical value")
		}
		if _, e := Commitment(make([]byte, 32), "synthetic-domain", bad); e == nil {
			t.Fatal("commitment of invalid canonical value")
		}
	}
	var deeply any = int64(1)
	for i := 0; i < maxDepth+2; i++ {
		deeply = []any{deeply}
	}
	if _, e := Canonical(deeply); e == nil {
		t.Fatal("canonical depth accepted")
	}
	for _, raw := range []string{`"\u0z00"`, `"\ud800\u0000"`, `"\u000"`, `{"a":[1,}`, `[1`, `"\x"`, string([]byte{255})} {
		if _, e := Decode(strings.NewReader(raw)); e == nil {
			t.Fatal("malformed input accepted")
		}
	}
	if _, e := Decode(r2B4BrokenReader{}); e == nil {
		t.Fatal("reader error accepted")
	}
	if _, e := Commitment(make([]byte, 31), "synthetic", nil); e == nil {
		t.Fatal("short key accepted")
	}
	if _, e := Commitment(make([]byte, 32), "", nil); e == nil {
		t.Fatal("empty domain accepted")
	}

	c := testContracts(t)
	for _, tc := range []struct {
		name string
		edit func(Object)
	}{
		{"duplicate-rule", func(m Object) { a := arr(m, "rules"); a[1].(Object)["rule_id"] = a[0].(Object)["rule_id"] }},
		{"embedded-wildcard", func(m Object) { arr(m, "rules")[0].(Object)["action"] = "conformance.*.write" }},
		{"invalid-exact-action", func(m Object) { arr(m, "rules")[0].(Object)["action"] = ".." }},
		{"present-value", func(m Object) { arr(arr(m, "rules")[0].(Object), "predicates")[0].(Object)["operator"] = "PRESENT" }},
		{"integer-wrong-type", func(m Object) { arr(arr(m, "rules")[0].(Object), "predicates")[0].(Object)["value"] = "100" }},
		{"in-wrong-type", func(m Object) { arr(arr(m, "rules")[0].(Object), "predicates")[0].(Object)["operator"] = "IN" }},
		{"contains-wrong-type", func(m Object) { arr(arr(m, "rules")[0].(Object), "predicates")[0].(Object)["operator"] = "CONTAINS" }},
		{"eq-missing-value", func(m Object) {
			p := arr(arr(m, "rules")[0].(Object), "predicates")[0].(Object)
			p["operator"] = "EQ"
			delete(p, "value")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := fixtureObject(t, "conformance-policy.json")
			tc.edit(m)
			if _, e := c.LoadPolicy(reader(t, m)); e != Code("POLICY_INVALID") {
				t.Fatal("invalid configuration accepted", e)
			}
		})
	}
	if !actionMatches("conformance.*", "conformance.read") || actionMatches("conformance.*", "conformance.") || actionMatches("conformance.*", "other.read") {
		t.Fatal("wildcard scope broadened")
	}
	if resourceAllowed(Object{"case_id": []any{}}, Object{"case_id": []any{"x"}}, []any{"case_id"}) {
		t.Fatal("empty resource scope accepted")
	}
	if !resourceAllowed(Object{"case_id": []any{"x"}}, Object{"case_id": []any{"x", "y"}}, []any{"case_id"}) {
		t.Fatal("array narrowing rejected")
	}
	if resourceAllowed(Object{"case_id": int64(1)}, Object{"case_id": "x"}, []any{"case_id"}) {
		t.Fatal("invalid resource type accepted")
	}
	for _, tc := range []struct {
		name string
		edit func(Object, *[]Object)
	}{
		{"missing-profile", func(a Object, p *[]Object) {
			arr(a, "actions")[0].(Object)["data_access_profile_id"] = "unknown.profile"
		}},
		{"duplicate-action", func(a Object, p *[]Object) {
			arr(a, "actions")[1].(Object)["name"] = arr(a, "actions")[0].(Object)["name"]
		}},
		{"mutating-read", func(a Object, p *[]Object) { arr(a, "actions")[0].(Object)["mutating"] = true }},
		{"sensitivity-escalation", func(a Object, p *[]Object) { arr(a, "actions")[0].(Object)["data_sensitivity"] = "D3_RESTRICTED" }},
		{"duplicate-profile", func(a Object, p *[]Object) { *p = append(*p, (*p)[0]) }},
		{"duplicate-field", func(a Object, p *[]Object) {
			f := Object{"field": "synthetic", "category": "IDENTIFIER", "sensitivity": "D0_PUBLIC", "disclosure": "MASK"}
			(*p)[0]["field_rules"] = []any{f, f}
		}},
		{"field-sensitivity-escalation", func(a Object, p *[]Object) {
			(*p)[0]["field_rules"] = []any{Object{"field": "synthetic", "category": "IDENTIFIER", "sensitivity": "D3_RESTRICTED", "disclosure": "MASK"}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fixtureObject(t, "conformance-action-catalog.json")
			ps := []Object{fixtureObject(t, "conformance-data-access-profile-read.json"), fixtureObject(t, "conformance-data-access-profile-write.json")}
			tc.edit(a, &ps)
			rs := []io.Reader{}
			for _, p := range ps {
				rs = append(rs, reader(t, p))
			}
			if _, e := New(c, bytes.NewReader(fixture(t, "conformance-policy.json")), reader(t, a), rs, make([]byte, 32)); e == nil {
				t.Fatal("invalid trusted configuration accepted")
			}
		})
	}
	// Unknown schema vocabularies must be rejected rather than silently ignored.
	for _, m := range []Object{{"pattern": "["}, {"pattern": int64(1)}, {"format": "uri"}, {"properties": int64(1)}, {"properties": Object{"x": Object{"unknown": true}}}, {"oneOf": "invalid"}, {"oneOf": []any{int64(1)}}, {"items": int64(1)}, {"unknown": true}} {
		if schemaVocabulary(m) {
			t.Fatal("unimplemented validation accepted")
		}
	}
	// Verify authenticated encryption cannot be rebound to another tenant, workflow or record.
	block, e := aes.NewCipher(bytes.Repeat([]byte{0x42}, 32))
	if e != nil {
		t.Fatal(e)
	}
	box, e := cipher.NewGCM(block)
	if e != nil {
		t.Fatal(e)
	}
	store := &Durable{box: box}
	secret := Object{"value": "synthetic-only"}
	enc, e := store.seal("grant", "tenant-a", "workflow-a", "record-a", secret)
	if e != nil {
		t.Fatal(e)
	}
	plain, e := store.open("grant", "tenant-a", "workflow-a", "record-a", enc)
	if e != nil || str(plain, "value") != "synthetic-only" {
		t.Fatal("round trip failed")
	}
	for _, scope := range [][4]string{{"result", "tenant-a", "workflow-a", "record-a"}, {"grant", "tenant-b", "workflow-a", "record-a"}, {"grant", "tenant-a", "workflow-b", "record-a"}, {"grant", "tenant-a", "workflow-a", "record-b"}} {
		if _, e = store.open(scope[0], scope[1], scope[2], scope[3], enc); e != errStore {
			t.Fatal("sealed record rebound")
		}
	}
	if _, e = store.open("grant", "tenant-a", "workflow-a", "record-a", nil); e != errStore {
		t.Fatal("short ciphertext accepted")
	}
	if _, e = store.seal("grant", "tenant-a", "workflow-a", "record-a", Object{"x": float64(1)}); e == nil {
		t.Fatal("invalid protected record")
	}
	if _, e = store.seal(string([]byte{255}), "tenant-a", "workflow-a", "record-a", secret); e == nil {
		t.Fatal("invalid associated data")
	}
	if got, err := store.open(string([]byte{255}), "tenant-a", "workflow-a", "record-a", enc); got != nil || err != invalid {
		t.Fatalf("malformed associated data must return no plaintext and INVALID_REQUEST; err=%v", err)
	}
	aad, e := Canonical([]any{"grant", "tenant-a", "workflow-a", "record-a"})
	if e != nil {
		t.Fatal(e)
	}
	// The authenticated envelope must still decode to a valid object.
	for _, raw := range [][]byte{[]byte(`[]`), []byte(`{"x":`)} {
		nonce := make([]byte, box.NonceSize())
		if _, e = io.ReadFull(rand.Reader, nonce); e != nil {
			t.Fatal(e)
		}
		malformed := box.Seal(append([]byte(nil), nonce...), nonce, raw, aad)
		if _, e = store.open("grant", "tenant-a", "workflow-a", "record-a", malformed); e != errStore {
			t.Fatal("authenticated non-object accepted")
		}
	}
}

type r2B4BrokenReader struct{}

func (r2B4BrokenReader) Read([]byte) (int, error) { return 0, errors.New("synthetic reader fault") }

func TestR2B4EvidenceSafetyAndReplay(t *testing.T) {
	p, _ := r2TestProfile(t, make([]byte, 32))
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"extra", "sensitive-placeholder"}, {"actor", int64(1)}, {"ordinal", "1"}, {"profile", "bad"}, {"previous", "bad"},
		{"workflow", "grant_" + strings.Repeat("a", 32)}, {"grant", "wf_" + strings.Repeat("a", 32)}, {"tenant", "unknown"},
		{"expiry", "not-a-date"}, {"time", "not-a-date"}, {"ordinal", int64(0)}, {"increment", int64(-1)}, {"records", int64(2)},
		{"actor", "unknown"}, {"event", "unknown"}, {"action_id", "wf_" + strings.Repeat("a", 32)}, {"kind", "unknown"},
		{"state", "unknown"}, {"effect", "unknown"}, {"reason", "unknown"}, {"request_commitment", "bad"}, {"binding", "bad"}, {"approval_state", "unknown"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			m := r2ReplayFixture(t, p)[1].(Object)
			m["ordinal"] = int64(2)
			if !r2SafeEvent(m) {
				t.Fatal("valid control event rejected")
			}
			m[tc.key] = tc.value
			if r2SafeEvent(m) {
				t.Fatal("unsafe event accepted", tc.key)
			}
		})
	}
	for _, field := range []string{"action_id", "kind", "state", "effect", "reason", "request_commitment", "binding", "approval_state"} {
		m := r2ReplayFixture(t, p)[0].(Object)
		m["ordinal"] = int64(1)
		m[field] = "unexpected"
		if r2SafeEvent(m) {
			t.Fatal("start event accepted action material", field)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(Object)
	}{
		{"manifest-id", func(m Object) { m["bundle_id"] = "invalid" }},
		{"manifest-time", func(m Object) { m["generated_at"] = "invalid" }},
		{"manifest-files", func(m Object) { m["files"] = []any{} }},
		{"manifest-file-type", func(m Object) { m["files"] = []any{"wrong"} }},
		{"manifest-path", func(m Object) { arr(m, "files")[0].(Object)["path"] = "other.json" }},
		{"manifest-hash", func(m Object) { arr(m, "files")[0].(Object)["sha256"] = strings.Repeat("0", 64) }},
		{"manifest-count", func(m Object) { m["audit_event_sha256s"] = []any{} }},
		{"manifest-event-hash", func(m Object) { arr(m, "audit_event_sha256s")[0] = strings.Repeat("0", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, h := r2ReplayBundle(t, r2ReplayFixture(t, p), tc.edit)
			if got := R2VerifyEvidence(a, b, h); got != "MISMATCH" {
				t.Fatal("altered manifest accepted", got)
			}
		})
	}
	data, mb, anchor := r2ReplayBundle(t, r2ReplayFixture(t, p), nil)
	if R2VerifyEvidence(data, mb, anchor) != "INCOMPLETE" {
		t.Fatal("valid evidence not verified")
	}
	for _, bad := range [][]byte{[]byte(`{}`), []byte(`[`), []byte(`[]`)} {
		if R2VerifyEvidence(bad, mb, anchor) != "MISMATCH" || R2VerifyEvidence(data, bad, anchor) != "MISMATCH" {
			t.Fatal("invalid bundle accepted")
		}
	}
	if R2VerifyEvidence(data, mb, "wrong") != "MISMATCH" {
		t.Fatal("wrong independent anchor")
	}
	// Rehashing a bundle cannot make illegal governance transitions valid.
	makeWrite := func() []any {
		ev := r2ReplayFixture(t, p)
		proposal := ev[1].(Object)
		proposal["kind"] = "conformance.write"
		proposal["increment"] = int64(2)
		proposal["records"] = int64(0)
		proposal["state"] = "PENDING_APPROVAL"
		proposal["effect"] = "REQUIRE_APPROVAL"
		proposal["reason"] = "POLICY_REQUIRES_APPROVAL"
		proposal["approval_state"] = "PENDING"
		review := cloneObject(t, proposal)
		review["event"] = "REVIEW"
		review["actor"] = "reviewer-demo"
		review["approval_state"] = "APPROVED"
		intent := cloneObject(t, proposal)
		intent["event"] = "INTENT"
		intent["state"] = "DISPATCHED"
		intent["approval_state"] = "CONSUMED"
		outcome := cloneObject(t, intent)
		outcome["event"] = "OUTCOME"
		outcome["state"] = "OUTCOME_UNKNOWN"
		outcome["reason"] = "EXECUTION_OUTCOME_UNKNOWN"
		return []any{ev[0], proposal, review, intent, outcome}
	}
	a, b, h := r2ReplayBundle(t, makeWrite(), nil)
	if got, n := R2ReplayDecisions(p, a, b, h); got != "INCOMPLETE" || n != 1 {
		t.Fatal("valid approval history", got, n)
	}
	for _, tc := range []struct {
		name string
		edit func([]any) []any
	}{
		{"approval-missing", func(v []any) []any { return append(v[:2], v[3:]...) }},
		{"rejected-dispatch", func(v []any) []any { v[2].(Object)["approval_state"] = "REJECTED"; return v }},
		{"reviewer-conflict", func(v []any) []any { v[2].(Object)["actor"] = "agent-demo"; return v }},
		{"review-state", func(v []any) []any { v[2].(Object)["approval_state"] = "PENDING"; return v }},
		{"invalidation", func(v []any) []any {
			m := cloneObject(t, v[1].(Object))
			m["event"] = "INVALIDATE"
			m["approval_state"] = "INVALIDATED"
			return append(append(v[:2:2], m), v[3:]...)
		}},
		{"revoked-dispatch", func(v []any) []any {
			m := cloneObject(t, v[0].(Object))
			m["event"] = "REVOKE"
			return append(append(v[:3:3], m), v[3:]...)
		}},
		{"unconsumed-approval", func(v []any) []any { v[3].(Object)["approval_state"] = "APPROVED"; return v }},
		{"duplicate-start", func(v []any) []any { return append([]any{v[0], cloneObject(t, v[0].(Object))}, v[1:]...) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, h := r2ReplayBundle(t, tc.edit(makeWrite()), nil)
			if got, _ := R2ReplayDecisions(p, a, b, h); got != "MISMATCH" {
				t.Fatal("illegal transition accepted", got)
			}
		})
	}
	// Positive revocation and invalidation histories still remain incomplete
	// because the original payload and independent historic entitlement are absent.
	for _, kind := range []string{"REVOKE", "INVALIDATE"} {
		ev := makeWrite()
		var m Object
		if kind == "REVOKE" {
			m = cloneObject(t, ev[0].(Object))
			m["event"] = "REVOKE"
		} else {
			m = cloneObject(t, ev[1].(Object))
			m["event"] = "INVALIDATE"
			m["approval_state"] = "INVALIDATED"
		}
		a, b, h := r2ReplayBundle(t, append(ev[:2:2], m), nil)
		if got, n := R2ReplayDecisions(p, a, b, h); got != "INCOMPLETE" || n != 1 {
			t.Fatal("valid terminal control", got, n)
		}
	}
	// Audit events can be reordered/rehashed, but cannot move a workflow across tenants.
	ev := r2ReplayFixture(t, p)
	ev[2].(Object)["tenant"] = "tenant-other"
	a, b, h = r2ReplayBundle(t, ev, nil)
	if R2VerifyEvidence(a, b, h) != "MISMATCH" {
		t.Fatal("cross-tenant replay")
	}
	// Valid timestamps are deliberately generated relative to fixture time, not the real clock at replay.
	expired := makeWrite()
	expired[2].(Object)["time"] = time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339Nano)
	a, b, h = r2ReplayBundle(t, expired, nil)
	if got, _ := R2ReplayDecisions(p, a, b, h); got != "MISMATCH" {
		t.Fatal("expired review accepted")
	}
}
