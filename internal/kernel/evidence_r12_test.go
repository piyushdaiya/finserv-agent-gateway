package kernel

import (
	"bytes"
	"context"
	"testing"
)

func TestPostgresR12EvidencePair(t *testing.T) {
	d, _, k := pgStore(t)
	ctx := context.Background()
	w := pgStart(t, d, nil)
	m := action(t, w, true)
	a := pgSubmit(t, d, caller, "r12-write", m)
	if a.Status != "PENDING_APPROVAL" {
		t.Fatal(a)
	}
	if _, e := d.Decide(ctx, reviewer, w.WorkflowID, a.ApprovalID, true); e != nil {
		t.Fatal(e)
	}
	if a = pgSubmit(t, d, caller, "r12-write", m); a.Status != "COMPLETED" {
		t.Fatal(a)
	}
	m = action(t, w, false)
	obj(m, "payload")["value"] = "R12-SENSITIVE-CANARY"
	if a = pgSubmit(t, d, caller, "r12-read", m); a.Status != "COMPLETED" {
		t.Fatal(a)
	}
	if _, e := d.ExportDefault(ctx, caller, w.WorkflowID); e != Code("ROLE_NOT_AUTHORIZED") {
		t.Fatal(e)
	}
	r, p, e := d.ExportEvidencePair(ctx, issuer, w.WorkflowID)
	if e != nil {
		t.Fatal(e)
	}
	ra, pa := str(r.Manifest, "manifest_sha256"), str(p.Manifest, "manifest_sha256")
	for _, b := range [][]byte{r.Audit, r.Controls} {
		for _, s := range []string{"R12-SENSITIVE-CANARY", "synthetic-value", "request_cipher", "result_cipher", "snapshot_cipher", "metadata_cipher", "r12-write", "r12-read"} {
			if bytes.Contains(b, []byte(s)) {
				t.Fatal("redaction leak", s)
			}
		}
	}
	key := bytes.Repeat([]byte{0x24}, 32)
	report := VerifyDefault(k.contracts, r, ra)
	if report.Status != "INCOMPLETE" || report.Integrity != "VERIFIED" || report.Actions != 2 {
		t.Fatal(report)
	}
	beforeWrites, beforeReads := d.source.writes, d.source.reads
	report = ReplayEvidence(k, key, r, ra, p, pa)
	if report.Status != "INCOMPLETE" || report.Policy != "RECOMPUTED_PROTECTED_INPUTS" {
		t.Fatal(report)
	}
	if d.source.writes != beforeWrites || d.source.reads != beforeReads {
		t.Fatal("offline replay dispatched")
	}
	for _, tc := range []struct {
		name string
		edit func(*DefaultEvidence)
	}{
		{"audit-byte", func(x *DefaultEvidence) { x.Audit = append(append([]byte(nil), x.Audit...), ' ') }},
		{"audit-deletion", func(x *DefaultEvidence) {
			a, e := evidenceList(x.Audit)
			if e != nil {
				t.Fatal(e)
			}
			x.Audit, e = Canonical(append(a[:1:1], a[2:]...))
			if e != nil {
				t.Fatal(e)
			}
		}},
		{"controls-byte", func(x *DefaultEvidence) { x.Controls = append(append([]byte(nil), x.Controls...), ' ') }},
		{"anchor", func(x *DefaultEvidence) { x.Manifest = cloneObject(t, x.Manifest); x.Manifest["manifest_sha256"] = pa }},
		{"file-inventory", func(x *DefaultEvidence) { x.Manifest = cloneObject(t, x.Manifest); x.Manifest["files"] = []any{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := r
			tc.edit(&x)
			if VerifyDefault(k.contracts, x, ra).Status != "MISMATCH" {
				t.Fatal("accepted tamper")
			}
		})
	}
	if ReplayEvidence(k, bytes.Repeat([]byte{1}, 32), r, ra, p, pa).Status != "MISMATCH" {
		t.Fatal("wrong key accepted")
	}
	// Recompute every file/manifest hash after deleting an action. Even a fresh
	// anchor supplied by an authorized test verifier must not make an orphan valid.
	x := r
	x.Manifest = cloneObject(t, r.Manifest)
	controls, e := evidenceList(x.Controls)
	if e != nil {
		t.Fatal(e)
	}
	x.Controls, e = Canonical(controls[:1])
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range arr(x.Manifest, "files") {
		f := v.(Object)
		if str(f, "path") == "controls.json" {
			f["sha256"] = hashBytes(x.Controls)
		}
	}
	forged, e := evidenceHash(x.Manifest)
	if e != nil {
		t.Fatal(e)
	}
	x.Manifest["manifest_sha256"] = forged
	if VerifyDefault(k.contracts, x, forged).Status != "MISMATCH" {
		t.Fatal("orphan accepted")
	}
}

func TestR12EvidenceMalformed(t *testing.T) {
	c := testContracts(t)
	for _, b := range [][]byte{[]byte(`[]`), []byte(`{"a":1,"a":2}`), []byte(`[null] `), bytes.Repeat([]byte("x"), MaxJSON+1)} {
		if len(b) == 2 {
			continue
		}
		if _, e := evidenceList(b); e == nil {
			t.Fatal("accepted malformed or noncanonical file")
		}
	}
	if r := VerifyDefault(c, DefaultEvidence{Manifest: Object{"schema_version": "future"}}, ""); r.Status != "UNSUPPORTED_VERSION" {
		t.Fatal(r)
	}
	if r := VerifyDefault(c, DefaultEvidence{Manifest: Object{"schema_version": "evidence-bundle-manifest/v1"}}, ""); r.Status != "MISMATCH" {
		t.Fatal(r)
	}
}
func FuzzR12Evidence(f *testing.F) {
	c := testContracts(f)
	f.Add([]byte(`{"schema_version":"evidence-bundle-manifest/v1"}`), []byte(`[]`), []byte(`[]`))
	f.Add([]byte(`{"schema_version":"future"}`), []byte(`null`), []byte(`{}`))
	f.Fuzz(func(t *testing.T, m, a, x []byte) {
		v, e := Decode(bytes.NewReader(m))
		if e != nil {
			return
		}
		o, ok := v.(Object)
		if !ok {
			return
		}
		r := VerifyDefault(c, DefaultEvidence{o, a, x}, str(o, "manifest_sha256"))
		if r.Status == "VERIFIED" {
			t.Fatal("redacted-only replay overclaim")
		}
	})
}

func TestPostgresR12D3Default(t *testing.T) {
	d, _, k := pgStore(t)
	ctx := context.Background()
	a := k.actions["conformance.read"]
	a.definition = cloneObject(t, a.definition)
	a.definition["data_sensitivity"] = "D3_RESTRICTED"
	a.profile = cloneObject(t, a.profile)
	a.profile["maximum_sensitivity"] = "D3_RESTRICTED"
	a.profile["field_rules"] = []any{Object{"field": "identifier", "category": "IDENTIFIER", "sensitivity": "D3_RESTRICTED", "disclosure": "MASK"}}
	var e error
	a.digest, e = Digest(Object{"definition": a.definition, "profile": a.profile})
	if e != nil {
		t.Fatal(e)
	}
	k.actions["conformance.read"] = a
	policy := fixtureObject(t, "conformance-policy.json")
	for _, v := range arr(policy, "rules") {
		r := v.(Object)
		if str(r, "rule_id") == "allow-read" {
			r["effect"] = "REQUIRE_APPROVAL"
			r["reason_code"] = "POLICY_REQUIRES_APPROVAL"
		}
	}
	k.policy, e = k.contracts.LoadPolicy(reader(t, policy))
	if e != nil {
		t.Fatal(e)
	}
	w := pgStart(t, d, func(m Object) {
		s := obj(m, "data_scope")
		s["maximum_sensitivity"] = "D3_RESTRICTED"
		s["allowed_fields"] = []any{"identifier"}
	})
	m := action(t, w, false)
	obj(m, "requested_data")["fields"] = []any{"identifier"}
	obj(m, "payload")["value"] = "R12-D3-PRIVATE-CANARY"
	r := pgSubmit(t, d, caller, "r12-d3", m)
	if r.Status != "PENDING_APPROVAL" || d.source.reads != 0 {
		t.Fatal(r)
	}
	if _, e := d.Decide(ctx, reviewer, w.WorkflowID, r.ApprovalID, true); e != nil {
		t.Fatal(e)
	}
	r = pgSubmit(t, d, caller, "r12-d3", m)
	if r.Status != "COMPLETED" || r.Records != 1 || len(r.Data) != 1 || str(r.Data[0], "identifier") != "[REDACTED]" {
		t.Fatal("D3 disclosure", r.Status)
	}
	de, pr, e := d.ExportEvidencePair(ctx, issuer, w.WorkflowID)
	if e != nil {
		t.Fatal(e)
	}
	for _, b := range [][]byte{de.Audit, de.Controls} {
		for _, s := range []string{"R12-D3-PRIVATE-CANARY", "synthetic-value", "[REDACTED]", "identifier", "request_cipher", "r12-d3"} {
			if bytes.Contains(b, []byte(s)) {
				t.Fatal("leaked raw field or value", s)
			}
		}
	}
	controls, e := evidenceList(de.Controls)
	if e != nil || len(controls) != 1 {
		t.Fatal(e)
	}
	c := controls[0].(Object)
	s := obj(c, "summary")
	if integer(s, "records") != 1 || !has(arr(s, "categories"), "IDENTIFIER") || !evidenceHex(c["data_context_commitment"]) {
		t.Fatal("missing disclosure control")
	}
	report := ReplayEvidence(k, bytes.Repeat([]byte{0x24}, 32), de, str(de.Manifest, "manifest_sha256"), pr, str(pr.Manifest, "manifest_sha256"))
	if report.Policy != "RECOMPUTED_PROTECTED_INPUTS" || report.Status != "INCOMPLETE" {
		t.Fatal(report)
	}
}

func TestPostgresR12BrokerDenialAndRoles(t *testing.T) {
	d, _, _ := pgStore(t)
	ctx := context.Background()
	w := pgStart(t, d, nil)
	for _, tc := range []struct {
		name   string
		edit   func(Object)
		reason string
	}{
		{"unknown", func(m Object) { m["action"] = "conformance.unknown" }, "ACTION_NOT_REGISTERED"},
		{"purpose", func(m Object) { m["purpose"] = "unapproved" }, "PURPOSE_NOT_AUTHORIZED"},
		{"destination", func(m Object) { m["destination"] = "LOCAL_MODEL" }, "DESTINATION_NOT_AUTHORIZED"},
		{"resource", func(m Object) { obj(m, "resource")["case_id"] = "outside" }, "RESOURCE_SCOPE_MISMATCH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := action(t, w, true)
			tc.edit(m)
			r := pgSubmit(t, d, caller, tc.name, m)
			if r.Effect != "DENY" || r.Reason != tc.reason || d.source.writes != 0 || d.source.reads != 0 {
				t.Fatal(r)
			}
		})
	}
	if _, e := d.Start(ctx, caller, fixtureObject(t, "canonical-workflow-start.json")); e != Code("ROLE_NOT_AUTHORIZED") {
		t.Fatal(e)
	}
	a := pgSubmit(t, d, caller, "role-review", action(t, w, true))
	if a.Status != "PENDING_APPROVAL" {
		t.Fatal(a)
	}
	if _, e := d.Decide(ctx, caller, w.WorkflowID, a.ApprovalID, true); e != Code("ROLE_NOT_AUTHORIZED") {
		t.Fatal(e)
	}
	if e := d.Revoke(ctx, caller, w.WorkflowID, w.GrantID); e != Code("ROLE_NOT_AUTHORIZED") {
		t.Fatal(e)
	}
}

func TestR12ControlTransitions(t *testing.T) {
	h := hashBytes([]byte("synthetic-hash"))
	base := Object{"decision": "REQUIRE_APPROVAL", "reason": "POLICY_REQUIRES_APPROVAL", "status": "COMPLETED", "review_state": "CONSUMED", "review_binding": h, "binding": h, "request_hash": h, "policy_hash": h, "result_commitment": h, "actor_commitment": h, "reviewer_commitment": hashBytes([]byte("reviewer")), "execution_outcome": "COMPLETED", "summary": Object{"records": int64(0), "bytes": int64(0), "categories": []any{}}}
	types := []string{"ACTION_RECEIVED", "POLICY_DECIDED", "APPROVAL_REQUESTED", "APPROVAL_APPROVED", "APPROVAL_CONSUMED", "EXECUTION_DISPATCHED", "EXECUTION_COMPLETED"}
	events := []Object{}
	for _, typ := range types {
		ev := Object{"event_type": typ, "occurred_at": "2026-08-26T12:00:00Z", "request_sha256": h, "policy_sha256": h, "decision": "REQUIRE_APPROVAL", "reason_code": "POLICY_REQUIRES_APPROVAL", "response_sha256": ""}
		if typ == "EXECUTION_COMPLETED" {
			ev["response_sha256"] = h
		}
		events = append(events, ev)
	}
	if !checkEvidenceAction(base, events) {
		t.Fatal("valid state rejected")
	}
	for _, tc := range []struct {
		name string
		edit func(Object, []Object) []Object
	}{
		{"self-review", func(x Object, e []Object) []Object { x["reviewer_commitment"] = h; return e }},
		{"wrong-binding", func(x Object, e []Object) []Object { x["review_binding"] = ""; return e }},
		{"wrong-result", func(x Object, e []Object) []Object { x["result_commitment"] = hashBytes([]byte("wrong")); return e }},
		{"missing-consume", func(x Object, e []Object) []Object { return append(e[:4:4], e[5:]...) }},
		{"dispatch-before-approval", func(x Object, e []Object) []Object { e[3], e[5] = e[5], e[3]; return e }},
		{"duplicate-dispatch", func(x Object, e []Object) []Object { return append(e, e[5]) }},
		{"negative-count", func(x Object, e []Object) []Object { obj(x, "summary")["records"] = int64(-1); return e }},
		{"wrong-policy", func(x Object, e []Object) []Object { e[1]["policy_sha256"] = hashBytes([]byte("wrong")); return e }},
		{"unknown-event", func(x Object, e []Object) []Object { e[3]["event_type"] = "UNKNOWN"; return e }},
		{"nonmonotonic-time", func(x Object, e []Object) []Object { e[3]["occurred_at"] = "2026-08-25T12:00:00Z"; return e }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := cloneObject(t, base)
			es := []Object{}
			for _, ev := range events {
				es = append(es, cloneObject(t, ev))
			}
			es = tc.edit(x, es)
			if checkEvidenceAction(x, es) {
				t.Fatal("invalid transition accepted")
			}
		})
	}
}
