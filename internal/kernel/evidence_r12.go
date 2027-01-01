package kernel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"time"
)

// DefaultEvidence is an allowlisted control-only export. No encrypted payloads,
// raw request facts, scope values, source rows or keys leave this profile.
// Manifest anchor must be retained separately by a trusted verifier.
type DefaultEvidence struct {
	Manifest        Object
	Audit, Controls []byte
}

type EvidenceReport struct {
	Status, Integrity, Policy string
	Actions, Events           int
}

const defaultEvidenceProfile = "synthetic-redacted-controls-v1"

func evidenceHex(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) != 64 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && hex.EncodeToString(b) == s
}
func evidenceKeys(m Object, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}
func evidenceEnum(v string, choices ...string) bool {
	for _, s := range choices {
		if v == s {
			return true
		}
	}
	return false
}
func evidenceList(b []byte) ([]any, error) {
	v, e := Decode(bytes.NewReader(b))
	if e != nil {
		return nil, e
	}
	a, ok := v.([]any)
	if !ok {
		return nil, invalid
	}
	c, e := Canonical(a)
	if e != nil || !bytes.Equal(c, b) {
		return nil, invalid
	}
	return a, nil
}
func evidenceHash(m Object) (string, error) {
	x := Object{}
	for k, v := range m {
		if k != "manifest_sha256" {
			x[k] = v
		}
	}
	return Digest(x)
}

// ExportDefault reads the same transactionally consistent action/audit snapshot
// as the protected exporter, but returns only a redacted view. No adapter call.
func (d *Durable) ExportDefault(ctx context.Context, i Identity, workflow string) (DefaultEvidence, error) {
	b, e := d.ExportProtected(ctx, i, workflow)
	if e != nil {
		return DefaultEvidence{}, e
	}
	return defaultFromProtected(d.template, d.box, b)
}

func defaultFromProtected(k *Kernel, box cipher.AEAD, b ProtectedBundle) (DefaultEvidence, error) {
	if k == nil || box == nil {
		return DefaultEvidence{}, invalid
	}
	tenant, w := str(b.Manifest, "tenant_id"), str(b.Manifest, "workflow_id")
	actions, e := evidenceList(b.Actions)
	if e != nil {
		return DefaultEvidence{}, e
	}
	controls := []any{}
	d := &Durable{template: k, box: box}
	for _, v := range actions {
		x, ok := v.(Object)
		if !ok {
			return DefaultEvidence{}, invalid
		}
		id := str(x, "action_id")
		open := func(domain, field string) (Object, error) {
			raw, e := hex.DecodeString(str(x, field))
			if e != nil {
				return nil, invalid
			}
			return d.open(domain, tenant, w, id, raw)
		}
		req, e := open("request", "request_cipher")
		if e != nil {
			return DefaultEvidence{}, e
		}
		snap, e := open("snapshot", "snapshot_cipher")
		if e != nil {
			return DefaultEvidence{}, e
		}
		meta, e := open("metadata", "metadata_cipher")
		if e != nil {
			return DefaultEvidence{}, e
		}
		lineage := []any{}
		for _, rv := range arr(snap, "lineage") {
			r, ok := rv.(Object)
			if !ok {
				return DefaultEvidence{}, invalid
			}
			lineage = append(lineage, Object{"grant_id": str(r, "grant_id"), "parent_id": str(r, "parent_id"), "grant_hash": str(r, "grant_hash"), "authority_hash": str(r, "authority_hash")})
		}
		// Purpose/destination are keyed even when low entropy. The verifier with the
		// independent protected profile can reconstruct the exact normalized inputs.
		scope, e := Commitment(k.key, "evidence-data-context/v1", Object{"purpose": req["purpose"], "destination": req["destination"], "requested_data": req["requested_data"]})
		if e != nil {
			return DefaultEvidence{}, e
		}
		actor, e := Commitment(k.key, "evidence-actor/v1", str(meta, "actor"))
		if e != nil {
			return DefaultEvidence{}, e
		}
		reviewerHash := ""
		if str(meta, "reviewer") != "" {
			reviewerHash, e = Commitment(k.key, "evidence-actor/v1", str(meta, "reviewer"))
			if e != nil {
				return DefaultEvidence{}, e
			}
		}
		var summary any
		if s, ok := x["result_summary"].(Object); ok {
			// Categories are controlled by trusted catalog. No arbitrary result fields.
			if !evidenceKeys(s, "records", "bytes", "categories") {
				return DefaultEvidence{}, invalid
			}
			summary = Object{"records": s["records"], "bytes": s["bytes"], "categories": s["categories"]}
		}
		controls = append(controls, Object{"action_id": id, "request_hash": str(x, "request_hash"), "binding": str(x, "binding"), "decision": str(x, "decision"), "reason": str(x, "reason"), "policy_hash": str(x, "policy_hash"), "definition_hash": str(x, "definition_hash"), "status": str(x, "status"), "review_state": str(x, "review_state"), "review_binding": str(x, "review_binding"), "execution_outcome": str(x, "execution_outcome"), "result_commitment": str(x, "result_commitment"), "summary": summary, "lineage": lineage, "data_context_commitment": scope, "actor_commitment": actor, "reviewer_commitment": reviewerHash})
	}
	cb, e := Canonical(controls)
	if e != nil {
		return DefaultEvidence{}, e
	}
	if len(cb) > MaxJSON {
		return DefaultEvidence{}, invalid
	}
	m := Object{}
	for _, key := range []string{"schema_version", "bundle_id", "workflow_id", "tenant_id", "generated_at", "audit_event_sha256s"} {
		m[key] = b.Manifest[key]
	}
	m["redaction_profile"] = defaultEvidenceProfile
	m["files"] = []any{Object{"path": "audit.json", "sha256": hashBytes(b.Audit)}, Object{"path": "controls.json", "sha256": hashBytes(cb)}}
	h, e := evidenceHash(m)
	if e != nil {
		return DefaultEvidence{}, e
	}
	m["manifest_sha256"] = h
	out := DefaultEvidence{m, append([]byte(nil), b.Audit...), cb}
	if VerifyDefault(k.contracts, out, h).Integrity != "VERIFIED" {
		return DefaultEvidence{}, Code("AUDIT_CHAIN_MISMATCH")
	}
	return out, nil
}

// VerifyDefault requires an independent manifest anchor. A redacted profile
// cannot independently re-evaluate hidden policy facts; INCOMPLETE is expected.
// There is no DB, network, clock, adapter or mutation dependency.
func VerifyDefault(c *Contracts, b DefaultEvidence, anchor string) EvidenceReport {
	bad := EvidenceReport{Status: "MISMATCH", Integrity: "MISMATCH", Policy: "NOT_RUN"}
	if str(b.Manifest, "schema_version") != "evidence-bundle-manifest/v1" {
		bad.Status = "UNSUPPORTED_VERSION"
		return bad
	}
	if len(b.Audit) > MaxJSON || len(b.Controls) > MaxJSON || c == nil || !evidenceHex(anchor) || str(b.Manifest, "manifest_sha256") != anchor || str(b.Manifest, "redaction_profile") != defaultEvidenceProfile || c.Validate("evidence-bundle-manifest/v1", b.Manifest) != nil {
		return bad
	}
	h, e := evidenceHash(b.Manifest)
	if e != nil || h != anchor {
		return bad
	}
	expected := map[string]string{"audit.json": hashBytes(b.Audit), "controls.json": hashBytes(b.Controls)}
	for _, v := range arr(b.Manifest, "files") {
		f, ok := v.(Object)
		if !ok {
			return bad
		}
		p := str(f, "path")
		h, ok := expected[p]
		if !ok || h != str(f, "sha256") {
			return bad
		}
		delete(expected, p)
	}
	if len(expected) != 0 {
		return bad
	}
	events, e := evidenceList(b.Audit)
	if e != nil || len(events) == 0 {
		return bad
	}
	hashes := arr(b.Manifest, "audit_event_sha256s")
	if len(hashes) != len(events) {
		return bad
	}
	mats := []Object{}
	byAction := map[string][]Object{}
	for n, v := range events {
		x, ok := v.(Object)
		if !ok || !evidenceHex(hashes[n]) || !evidenceKeys(x, "schema_version", "sequence", "event_id", "workflow_id", "tenant_id", "action_id", "event_type", "occurred_at", "request_sha256", "response_sha256", "policy_sha256", "approval_id", "decision", "reason_code", "previous_event_sha256") {
			return bad
		}
		if str(x, "workflow_id") != str(b.Manifest, "workflow_id") || str(x, "tenant_id") != str(b.Manifest, "tenant_id") || !evidenceHex(x["policy_sha256"]) {
			return bad
		}
		for _, key := range []string{"request_sha256", "response_sha256"} {
			if str(x, key) != "" && !evidenceHex(x[key]) {
				return bad
			}
		}
		h, e := Digest(x)
		if e != nil || h != hashes[n] {
			return bad
		}
		mats = append(mats, x)
		id := str(x, "action_id")
		event := str(x, "event_type")
		if id == "" {
			if !evidenceEnum(event, "WORKFLOW_STARTED", "GRANT_ISSUED", "GRANT_REVOKED", "EVIDENCE_EXPORTED") {
				return bad
			}
		} else {
			byAction[id] = append(byAction[id], x)
		}
	}
	if str(mats[0], "event_type") != "WORKFLOW_STARTED" || str(mats[len(mats)-1], "event_type") != "EVIDENCE_EXPORTED" || VerifyAuditMaterials(mats, len(mats), hashes[len(hashes)-1].(string)) != nil {
		return bad
	}
	controls, e := evidenceList(b.Controls)
	if e != nil {
		return bad
	}
	seen := map[string]bool{}
	for _, v := range controls {
		x, ok := v.(Object)
		if !ok || !evidenceKeys(x, "action_id", "request_hash", "binding", "decision", "reason", "policy_hash", "definition_hash", "status", "review_state", "review_binding", "execution_outcome", "result_commitment", "summary", "lineage", "data_context_commitment", "actor_commitment", "reviewer_commitment") {
			return bad
		}
		id := str(x, "action_id")
		if id == "" || seen[id] {
			return bad
		}
		seen[id] = true
		for _, key := range []string{"request_hash", "policy_hash", "definition_hash", "data_context_commitment", "actor_commitment"} {
			if !evidenceHex(x[key]) {
				return bad
			}
		}
		for _, key := range []string{"binding", "review_binding", "result_commitment", "reviewer_commitment"} {
			if str(x, key) != "" && !evidenceHex(x[key]) {
				return bad
			}
		}
		chain := arr(x, "lineage")
		if len(chain) == 0 || len(chain) > 9 {
			return bad
		}
		gids := map[string]bool{}
		for j, rv := range chain {
			r, ok := rv.(Object)
			if !ok || !evidenceKeys(r, "grant_id", "parent_id", "grant_hash", "authority_hash") || !evidenceHex(r["grant_hash"]) || !evidenceHex(r["authority_hash"]) {
				return bad
			}
			g := str(r, "grant_id")
			if g == "" || gids[g] {
				return bad
			}
			gids[g] = true
			if j+1 < len(chain) {
				p, ok := chain[j+1].(Object)
				if !ok || str(r, "parent_id") != str(p, "grant_id") {
					return bad
				}
			} else if str(r, "parent_id") != "" {
				return bad
			}
		}
		if !checkEvidenceAction(x, byAction[id]) {
			return bad
		}
		delete(byAction, id)
	}
	if len(byAction) != 0 {
		return bad
	}
	return EvidenceReport{Status: "INCOMPLETE", Integrity: "VERIFIED", Policy: "PROTECTED_INPUTS_REQUIRED", Actions: len(controls), Events: len(events)}
}

func checkEvidenceAction(x Object, events []Object) bool {
	if len(events) < 2 || str(events[0], "event_type") != "ACTION_RECEIVED" || str(events[1], "event_type") != "POLICY_DECIDED" {
		return false
	}
	decision := str(x, "decision")
	status := str(x, "status")
	review := str(x, "review_state")
	outcome := str(x, "execution_outcome")
	if !evidenceEnum(decision, "DENY", "ALLOW", "REQUIRE_APPROVAL") || !evidenceEnum(status, "DENIED", "PENDING_APPROVAL", "DISPATCHED", "COMPLETED", "FAILED", "OUTCOME_UNKNOWN") {
		return false
	}
	if str(events[1], "decision") != decision || str(events[1], "reason_code") != str(x, "reason") {
		return false
	}
	pos := map[string]int{}
	var last time.Time
	for n, ev := range events {
		t, e := time.Parse(time.RFC3339Nano, str(ev, "occurred_at"))
		if e != nil || (!last.IsZero() && t.Before(last)) {
			return false
		}
		last = t
		typ := str(ev, "event_type")
		if !evidenceEnum(typ, "ACTION_RECEIVED", "POLICY_DECIDED", "APPROVAL_REQUESTED", "APPROVAL_APPROVED", "APPROVAL_REJECTED", "APPROVAL_EXPIRED", "APPROVAL_INVALIDATED", "APPROVAL_CONSUMED", "EXECUTION_DISPATCHED", "EXECUTION_COMPLETED", "EXECUTION_FAILED", "EXECUTION_OUTCOME_UNKNOWN", "DATA_DISCLOSED") || pos[typ] != 0 || str(ev, "request_sha256") != str(x, "request_hash") || str(ev, "policy_sha256") != str(x, "policy_hash") {
			return false
		}
		pos[typ] = n + 1
		if evidenceEnum(typ, "EXECUTION_COMPLETED", "EXECUTION_FAILED", "EXECUTION_OUTCOME_UNKNOWN", "DATA_DISCLOSED") && str(ev, "response_sha256") != str(x, "result_commitment") {
			return false
		}
	}
	if decision == "DENY" {
		return status == "DENIED" && review == "" && outcome == "" && len(events) == 2 && x["summary"] == nil
	}
	if decision == "REQUIRE_APPROVAL" {
		if pos["APPROVAL_REQUESTED"] <= 2 || str(x, "binding") == "" || str(x, "review_binding") != str(x, "binding") || !evidenceEnum(review, "PENDING", "APPROVED", "REJECTED", "EXPIRED", "INVALIDATED", "CONSUMED") {
			return false
		}
		if review == "CONSUMED" {
			if pos["APPROVAL_APPROVED"] <= pos["APPROVAL_REQUESTED"] || pos["APPROVAL_CONSUMED"] <= pos["APPROVAL_APPROVED"] || pos["EXECUTION_DISPATCHED"] <= pos["APPROVAL_CONSUMED"] || str(x, "reviewer_commitment") == "" || str(x, "reviewer_commitment") == str(x, "actor_commitment") {
				return false
			}
		} else {
			if status != "PENDING_APPROVAL" || outcome != "" || pos["EXECUTION_DISPATCHED"] != 0 || pos["APPROVAL_CONSUMED"] != 0 || x["summary"] != nil || str(x, "result_commitment") != "" {
				return false
			}
			for _, typ := range []string{"EXECUTION_COMPLETED", "EXECUTION_FAILED", "EXECUTION_OUTCOME_UNKNOWN", "DATA_DISCLOSED"} {
				if pos[typ] != 0 {
					return false
				}
			}
			if review == "APPROVED" || review == "REJECTED" || review == "EXPIRED" {
				if pos["APPROVAL_"+review] <= pos["APPROVAL_REQUESTED"] {
					return false
				}
			}
			if review == "PENDING" && (pos["APPROVAL_APPROVED"] != 0 || pos["APPROVAL_REJECTED"] != 0 || pos["APPROVAL_EXPIRED"] != 0 || pos["APPROVAL_INVALIDATED"] != 0) {
				return false
			}
			// R1.1 ancestor revocation can invalidate a review without an action event.
			return true
		}
	} else {
		if review != "" || str(x, "review_binding") != "" {
			return false
		}
		for _, typ := range []string{"APPROVAL_REQUESTED", "APPROVAL_APPROVED", "APPROVAL_REJECTED", "APPROVAL_EXPIRED", "APPROVAL_INVALIDATED", "APPROVAL_CONSUMED"} {
			if pos[typ] != 0 {
				return false
			}
		}
	}
	dispatch := pos["EXECUTION_DISPATCHED"]
	if dispatch <= 2 || outcome != status {
		return false
	}
	if status == "DISPATCHED" {
		return len(events) == dispatch && x["summary"] == nil && str(x, "result_commitment") == ""
	}
	if !evidenceEnum(status, "COMPLETED", "FAILED", "OUTCOME_UNKNOWN") || pos["EXECUTION_"+status] <= dispatch || !evidenceHex(x["result_commitment"]) {
		return false
	}
	for _, s := range []string{"COMPLETED", "FAILED", "OUTCOME_UNKNOWN"} {
		if s != status && pos["EXECUTION_"+s] != 0 {
			return false
		}
	}
	summary, ok := x["summary"].(Object)
	if !ok || !evidenceKeys(summary, "records", "bytes", "categories") {
		return false
	}
	r, rok := summary["records"].(int64)
	b, bok := summary["bytes"].(int64)
	cats, cok := summary["categories"].([]any)
	if !rok || !bok || !cok || r < 0 || b < 0 {
		return false
	}
	for _, v := range cats {
		if s, ok := v.(string); !ok || s == "" {
			return false
		}
	}
	if r > 0 {
		return status == "COMPLETED" && b > 0 && len(cats) > 0 && pos["DATA_DISCLOSED"] > pos["EXECUTION_"+status]
	}
	return b == 0 && len(cats) == 0 && pos["DATA_DISCLOSED"] == 0
}

// ReplayEvidence compares two independently anchored profiles. Never claim full
// historical verification where R1.1 lacks revocation targets, approval-history
// bindings and raw source observation. No external calls are possible here.
func ReplayEvidence(k *Kernel, key []byte, redacted DefaultEvidence, redactedAnchor string, protected ProtectedBundle, protectedAnchor string) EvidenceReport {
	bad := EvidenceReport{Status: "MISMATCH", Integrity: "MISMATCH", Policy: "NOT_RUN"}
	if k == nil || len(key) != 32 {
		return bad
	}
	report := VerifyDefault(k.contracts, redacted, redactedAnchor)
	if report.Integrity != "VERIFIED" {
		return report
	}
	p := ReplayProtected(k, key, protected, protectedAnchor)
	if p.Status != "INCOMPLETE" || p.PolicyChecks != p.Actions {
		return bad
	}
	block, e := aes.NewCipher(key)
	if e != nil {
		return bad
	}
	box, e := cipher.NewGCM(block)
	if e != nil {
		return bad
	}
	derived, e := defaultFromProtected(k, box, protected)
	if e != nil || !bytes.Equal(derived.Audit, redacted.Audit) || !bytes.Equal(derived.Controls, redacted.Controls) || str(derived.Manifest, "manifest_sha256") != redactedAnchor {
		return bad
	}
	report.Policy = "RECOMPUTED_PROTECTED_INPUTS"
	return report
}

// ExportEvidencePair explicitly requests restricted ciphertext alongside the
// default artifact. Both profiles share exactly one committed export snapshot.
// Retain anchors separately; never publish the protected bundle or its keys.
func (d *Durable) ExportEvidencePair(ctx context.Context, i Identity, workflow string) (DefaultEvidence, ProtectedBundle, error) {
	b, e := d.ExportProtected(ctx, i, workflow)
	if e != nil {
		return DefaultEvidence{}, ProtectedBundle{}, e
	}
	r, e := defaultFromProtected(d.template, d.box, b)
	if e != nil {
		return DefaultEvidence{}, ProtectedBundle{}, e
	}
	return r, b, nil
}
