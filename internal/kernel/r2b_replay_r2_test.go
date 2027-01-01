package kernel

import (
	"strings"
	"testing"
	"time"
)

func r2ReplayFixture(t *testing.T, p *R2Profile) []any {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	base := Object{"version": "r2b-event/v1", "ordinal": int64(0), "previous": strings.Repeat("0", 64), "tenant": "tenant-demo", "workflow": "wf_" + strings.Repeat("a", 32), "grant": "grant_" + strings.Repeat("b", 32), "expiry": now.Add(time.Hour).Format(time.RFC3339Nano), "event": "START", "actor": "issuer-demo", "time": now.Format(time.RFC3339Nano), "profile": p.binding, "action_id": "", "kind": "", "increment": int64(0), "records": int64(0), "state": "", "effect": "", "reason": "", "request_commitment": "", "binding": "", "approval_state": ""}
	clone := func(m Object) Object {
		out := Object{}
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	assess := clone(base)
	assess["event"] = "ASSESS"
	assess["actor"] = "agent-demo"
	assess["action_id"] = "act_" + strings.Repeat("c", 32)
	assess["kind"] = "conformance.read"
	assess["records"] = int64(1)
	assess["state"] = "DISPATCHED"
	assess["effect"] = "ALLOW"
	assess["reason"] = "POLICY_ALLOW"
	assess["request_commitment"] = strings.Repeat("d", 64)
	assess["binding"] = strings.Repeat("e", 64)
	intent := clone(assess)
	intent["event"] = "INTENT"
	outcome := clone(intent)
	outcome["event"] = "OUTCOME"
	outcome["state"] = "COMPLETED"
	return []any{base, assess, intent, outcome}
}

func r2ReplayBundle(t *testing.T, events []any, mutate func(Object)) ([]byte, []byte, string) {
	t.Helper()
	hashes := []any{}
	anchor := strings.Repeat("0", 64)
	for n, v := range events {
		m := v.(Object)
		m["ordinal"] = int64(n + 1)
		m["previous"] = anchor
		var e error
		anchor, e = Digest(m)
		if e != nil {
			t.Fatal(e)
		}
		hashes = append(hashes, anchor)
	}
	data, e := Canonical(events)
	if e != nil {
		t.Fatal(e)
	}
	digest, e := Digest(events)
	if e != nil {
		t.Fatal(e)
	}
	first := events[0].(Object)
	manifest := Object{"schema_version": "evidence-bundle-manifest/v1", "bundle_id": "bundle_" + strings.Repeat("f", 32), "workflow_id": first["workflow"], "tenant_id": first["tenant"], "generated_at": time.Now().UTC().Format(time.RFC3339Nano), "redaction_profile": "minimized-control/v1", "files": []any{Object{"path": "events.json", "sha256": digest}}, "audit_event_sha256s": hashes}
	if mutate != nil {
		mutate(manifest)
	}
	digest, e = Digest(manifest)
	if e != nil {
		t.Fatal(e)
	}
	manifest["manifest_sha256"] = digest
	mb, e := Canonical(manifest)
	if e != nil {
		t.Fatal(e)
	}
	return data, mb, anchor
}

func TestR2B2ReplaySemantic(t *testing.T) {
	p, _ := r2TestProfile(t, make([]byte, 32))
	events := r2ReplayFixture(t, p)
	data, mb, anchor := r2ReplayBundle(t, events, nil)
	if status, count := R2ReplayDecisions(p, data, mb, anchor); status != "INCOMPLETE" || count != 1 {
		t.Fatalf("valid bounded replay %s/%d", status, count)
	}
	for _, tc := range []struct {
		name  string
		index int
		key   string
		value any
	}{
		{"wrong-actor", 2, "actor", "reviewer-demo"},
		{"binding-mutation", 2, "binding", strings.Repeat("0", 64)},
		{"fact-mutation", 2, "records", int64(0)},
		{"grant-mutation", 2, "grant", "grant_" + strings.Repeat("0", 32)},
		{"illegal-state", 1, "state", "COMPLETED"},
		{"wrong-outcome", 3, "reason", "EXECUTION_OUTCOME_UNKNOWN"},
		{"wrong-policy", 1, "reason", "POLICY_DENY"},
		{"invalid-time", 2, "time", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
		{"duplicate-intent", 3, "event", "INTENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := r2ReplayFixture(t, p)
			e[tc.index].(Object)[tc.key] = tc.value
			a, b, h := r2ReplayBundle(t, e, nil)
			if got, _ := R2ReplayDecisions(p, a, b, h); got != "MISMATCH" {
				t.Fatalf("semantic mutation accepted: %s", got)
			}
		})
	}
	for _, k := range []string{"tenant_id", "workflow_id", "redaction_profile", "schema_version", "bundle_id"} {
		t.Run("manifest-"+k, func(t *testing.T) {
			a, b, h := r2ReplayBundle(t, r2ReplayFixture(t, p), func(m Object) { m[k] = "wrong" })
			if R2VerifyEvidence(a, b, h) != "MISMATCH" {
				t.Fatal("manifest metadata mismatch accepted")
			}
		})
	}
}
