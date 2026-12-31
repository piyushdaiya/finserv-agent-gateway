package kernel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// ProtectedBundle is an explicit synthetic-only offline verification profile.
// No key is exported, no plaintext request or grant scope is exported, and a
// separately retained manifest digest is required. It is not the default
// public evidence export promised by the baseline.
type ProtectedBundle struct {
	Manifest Object
	Audit    []byte
	Actions  []byte
}
type ReplayReport struct {
	Status                             string
	AuditEvents, Actions, PolicyChecks int
}

func hashBytes(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func (d *Durable) ExportProtected(ctx context.Context, i Identity, workflow string) (ProtectedBundle, error) {
	if !allowedIdentity(i, Issuer) {
		return ProtectedBundle{}, Code("ROLE_NOT_AUTHORIZED")
	}
	tx, e := d.db.BeginTx(ctx, nil)
	if e != nil {
		return ProtectedBundle{}, errStore
	}
	defer tx.Rollback()
	if e = lockWorkflow(ctx, tx, i.Tenant, workflow); e != nil {
		return ProtectedBundle{}, e
	}
	now := d.template.now()
	if e = d.audit(ctx, tx, i.Tenant, workflow, "", "EVIDENCE_EXPORTED", "", "", "", "", now); e != nil {
		return ProtectedBundle{}, e
	}
	events := []any{}
	hashes := []any{}
	rows, e := tx.QueryContext(ctx, "SELECT material,event_hash FROM finserv_r1.audit WHERE tenant=$1 AND workflow=$2 ORDER BY seq", i.Tenant, workflow)
	if e != nil {
		return ProtectedBundle{}, errStore
	}
	for rows.Next() {
		var raw []byte
		var h string
		if e = rows.Scan(&raw, &h); e != nil {
			return ProtectedBundle{}, closeEvidenceRows(rows, errStore)
		}
		v, e := Decode(bytes.NewReader(raw))
		if e != nil || hashBytes(raw) != h {
			return ProtectedBundle{}, closeEvidenceRows(rows, Code("AUDIT_CHAIN_MISMATCH"))
		}
		events = append(events, v)
		hashes = append(hashes, h)
	}
	if e = closeEvidenceRows(rows, evidenceIterationError(rows.Err())); e != nil {
		return ProtectedBundle{}, e
	}
	actions := []any{}
	ar, e := tx.QueryContext(ctx, `SELECT a.action_id,a.grant_id,a.actor,a.idem,a.request_hash,a.binding,a.decision,a.reason,a.policy_hash,a.definition_hash,a.status,a.request_cipher,a.snapshot_cipher,a.created_at,COALESCE(p.state,''),COALESCE(p.reviewer,''),COALESCE(p.binding,''),COALESCE(e.outcome,''),COALESCE(e.result_commitment,''),a.result_summary,a.result_cipher FROM finserv_r1.actions a LEFT JOIN finserv_r1.approvals p ON p.tenant=a.tenant AND p.workflow=a.workflow AND p.action_id=a.action_id LEFT JOIN finserv_r1.executions e ON e.tenant=a.tenant AND e.workflow=a.workflow AND e.action_id=a.action_id WHERE a.tenant=$1 AND a.workflow=$2 ORDER BY a.action_id`, i.Tenant, workflow)
	if e != nil {
		return ProtectedBundle{}, errStore
	}
	for ar.Next() {
		var id, g, actor, key, h, binding, decision, reason, policy, def, status, review, reviewer, rb, outcome, resultHash string
		var req, snap, summary, resultCipher []byte
		var created time.Time
		if e = ar.Scan(&id, &g, &actor, &key, &h, &binding, &decision, &reason, &policy, &def, &status, &req, &snap, &created, &review, &reviewer, &rb, &outcome, &resultHash, &summary, &resultCipher); e != nil {
			return ProtectedBundle{}, closeEvidenceRows(ar, errStore)
		}
		// Idempotency key and identity are encrypted too; export only commitments and
		// the minimal control fields needed by offline verifier.
		meta, e := d.seal("metadata", i.Tenant, workflow, id, Object{"actor": actor, "key": key, "grant_id": g, "reviewer": reviewer})
		if e != nil {
			return ProtectedBundle{}, closeEvidenceRows(ar, e)
		}
		var resultSummary any
		if len(summary) > 0 {
			resultSummary, e = Decode(bytes.NewReader(summary))
			if e != nil {
				return ProtectedBundle{}, closeEvidenceRows(ar, errStore)
			}
		}
		actions = append(actions, Object{"action_id": id, "request_hash": h, "binding": binding, "decision": decision, "reason": reason, "policy_hash": policy, "definition_hash": def, "status": status, "request_cipher": hex.EncodeToString(req), "snapshot_cipher": hex.EncodeToString(snap), "metadata_cipher": hex.EncodeToString(meta), "created_at": created.UTC().Format(time.RFC3339Nano), "review_state": review, "review_binding": rb, "execution_outcome": outcome, "result_commitment": resultHash, "result_summary": resultSummary, "result_cipher": hex.EncodeToString(resultCipher)})
	}
	if e = closeEvidenceRows(ar, evidenceIterationError(ar.Err())); e != nil {
		return ProtectedBundle{}, e
	}
	ab, e := Canonical(events)
	if e != nil {
		return ProtectedBundle{}, e
	}
	xb, e := Canonical(actions)
	if e != nil {
		return ProtectedBundle{}, e
	}
	id, e := randomID("bundle_")
	if e != nil {
		return ProtectedBundle{}, e
	}
	m := Object{"schema_version": "evidence-bundle-manifest/v1", "bundle_id": id, "workflow_id": workflow, "tenant_id": i.Tenant, "generated_at": now.UTC().Format(time.RFC3339Nano), "redaction_profile": "synthetic-protected-replay-v1", "files": []any{Object{"path": "audit.json", "sha256": hashBytes(ab)}, Object{"path": "actions.protected.json", "sha256": hashBytes(xb)}}, "audit_event_sha256s": hashes}
	h, e := Digest(m)
	if e != nil {
		return ProtectedBundle{}, e
	}
	m["manifest_sha256"] = h
	if e = d.template.contracts.Validate("evidence-bundle-manifest/v1", m); e != nil {
		return ProtectedBundle{}, e
	}
	if e = safeCommit(tx); e != nil {
		return ProtectedBundle{}, e
	}
	return ProtectedBundle{Manifest: m, Audit: ab, Actions: xb}, nil
}

// ReplayProtected has no database/adapter argument and performs no I/O. It
// checks the protected synthetic decision path; because R1.1 does not yet
// disclose source records or implement the complete default evidence profile,
// its strongest verdict is INCOMPLETE with verified control assertions.
func ReplayProtected(template *Kernel, encryptionKey []byte, b ProtectedBundle, expectedManifestHash string) ReplayReport {
	bad := ReplayReport{Status: "MISMATCH"}
	if template == nil || len(encryptionKey) != 32 || len(expectedManifestHash) != 64 {
		return bad
	}
	if str(b.Manifest, "schema_version") != "evidence-bundle-manifest/v1" {
		return ReplayReport{Status: "UNSUPPORTED_VERSION"}
	}
	if template.contracts.Validate("evidence-bundle-manifest/v1", b.Manifest) != nil || str(b.Manifest, "manifest_sha256") != expectedManifestHash || str(b.Manifest, "redaction_profile") != "synthetic-protected-replay-v1" {
		return bad
	}
	m := Object{}
	for k, v := range b.Manifest {
		if k != "manifest_sha256" {
			m[k] = v
		}
	}
	h, e := Digest(m)
	if e != nil || h != expectedManifestHash {
		return bad
	}
	files := arr(m, "files")
	if len(files) != 2 {
		return bad
	}
	expected := map[string]string{"audit.json": hashBytes(b.Audit), "actions.protected.json": hashBytes(b.Actions)}
	for _, raw := range files {
		f := raw.(Object)
		name := str(f, "path")
		v, ok := expected[name]
		if !ok || v != str(f, "sha256") {
			return bad
		}
		delete(expected, name)
	}
	av, e := Decode(bytes.NewReader(b.Audit))
	if e != nil {
		return bad
	}
	ev, ok := av.([]any)
	if !ok || len(ev) == 0 {
		return bad
	}
	hashes := arr(m, "audit_event_sha256s")
	if len(hashes) != len(ev) {
		return bad
	}
	materials := []Object{}
	eventsByAction := map[string]map[string]int{}
	for j, v := range ev {
		x, ok := v.(Object)
		if !ok {
			return bad
		}
		h, e := Digest(x)
		if e != nil || h != hashes[j] {
			return bad
		}
		if str(x, "tenant_id") != str(m, "tenant_id") || str(x, "workflow_id") != str(m, "workflow_id") {
			return bad
		}
		materials = append(materials, x)
		id := str(x, "action_id")
		if eventsByAction[id] == nil {
			eventsByAction[id] = map[string]int{}
		}
		eventsByAction[id][str(x, "event_type")]++
	}
	if VerifyAuditMaterials(materials, len(materials), hashes[len(hashes)-1].(string)) != nil {
		return bad
	}
	v, e := Decode(bytes.NewReader(b.Actions))
	if e != nil {
		return bad
	}
	actions, ok := v.([]any)
	if !ok {
		return bad
	}
	block, e := aes.NewCipher(encryptionKey)
	if e != nil {
		return bad
	}
	box, e := cipher.NewGCM(block)
	if e != nil {
		return bad
	}
	d := &Durable{template: template, box: box}
	report := ReplayReport{Status: "INCOMPLETE", AuditEvents: len(ev), Actions: len(actions)}
	seen := map[string]bool{}
	for _, raw := range actions {
		x, ok := raw.(Object)
		if !ok {
			return bad
		}
		id := str(x, "action_id")
		tenant, workflow := str(m, "tenant_id"), str(m, "workflow_id")
		if id == "" || seen[id] || str(x, "policy_hash") != template.policy.digest {
			return bad
		}
		seen[id] = true
		unseal := func(domain, k string) (Object, error) {
			enc, e := hex.DecodeString(str(x, k))
			if e != nil {
				return nil, e
			}
			return d.open(domain, tenant, workflow, id, enc)
		}
		req, e := unseal("request", "request_cipher")
		if e != nil {
			return bad
		}
		snap, e := unseal("snapshot", "snapshot_cipher")
		if e != nil {
			return bad
		}
		meta, e := unseal("metadata", "metadata_cipher")
		if e != nil {
			return bad
		}
		if template.contracts.Validate("action-request/v1", req) != nil {
			return bad
		}
		now, e := time.Parse(time.RFC3339Nano, str(x, "created_at"))
		if e != nil {
			return bad
		}
		chain := []*durableGrant{}
		for _, rv := range arr(snap, "lineage") {
			r, ok := rv.(Object)
			if !ok {
				return bad
			}
			scope := obj(r, "scope")
			if template.contracts.Validate("workflow-start/v1", scope) != nil {
				return bad
			}
			exp, e := time.Parse(time.RFC3339Nano, str(scope, "expires_at"))
			if e != nil || !now.Before(exp) {
				return bad
			}
			gh, e := Commitment(template.key, "grant/v1", scope)
			if e != nil || gh != str(r, "grant_hash") {
				return bad
			}
			ah, e := Commitment(template.key, "authority/v1", obj(scope, "authority_context"))
			if e != nil || ah != str(r, "authority_hash") {
				return bad
			}
			chain = append(chain, &durableGrant{grant: grant{scope: scope, hash: gh, authorityHash: ah, workflow: workflow, id: str(r, "grant_id"), expiry: exp}, parent: str(r, "parent_id"), actions: integer(r, "used_actions"), records: integer(r, "used_records"), bytes: integer(r, "used_bytes"), numeric: obj(r, "used_numeric")})
		}
		if len(chain) == 0 || len(chain) > 9 || chain[0].id != str(meta, "grant_id") || chain[0].id != str(req, "grant_id") {
			return bad
		}
		for j, g := range chain {
			if str(g.scope, "tenant_id") != tenant || len(arr(obj(g.scope, "authority_context"), "delegation_chain")) != len(chain)-1-j {
				return bad
			}
			if j+1 < len(chain) {
				if g.parent != chain[j+1].id || NarrowScope(chain[j+1].scope, g.scope) != nil {
					return bad
				}
			} else if g.parent != "" {
				return bad
			}
		}
		k := d.assessmentKernel(now)
		k.grants[chain[0].id] = &chain[0].grant
		rb, e := Canonical(req)
		if e != nil {
			return bad
		}
		assessment, e := k.Assess(Identity{tenant, str(meta, "actor"), Caller}, str(meta, "key"), bytes.NewReader(rb))
		if e != nil {
			return bad
		}
		a := k.actions[str(req, "action")]
		if a.definition == nil || a.digest != str(x, "definition_hash") {
			return bad
		}
		p, pe := prepareProjection(a, chain[0], req)
		if pe != nil && assessment.Effect != "DENY" {
			assessment = deny(pe.Error())
		}
		if assessment.Effect != "DENY" {
			if e = checkReserve(chain, p); e != nil {
				assessment = deny(e.Error())
			}
		}
		h, e := Commitment(template.key, "request/v1", req)
		if e != nil || h != str(x, "request_hash") || assessment.Effect != str(x, "decision") || assessment.Reason != str(x, "reason") || assessment.BindingCommitment != str(x, "binding") {
			return bad
		}
		event := eventsByAction[id]
		if event["ACTION_RECEIVED"] != 1 || event["POLICY_DECIDED"] != 1 || event["EXECUTION_DISPATCHED"] > 1 {
			return bad
		}
		if str(x, "execution_outcome") != "" {
			if event["EXECUTION_DISPATCHED"] != 1 {
				return bad
			}
			if str(x, "execution_outcome") != "DISPATCHED" {
				if event["EXECUTION_"+str(x, "execution_outcome")] != 1 {
					return bad
				}
				summary, ok := x["result_summary"].(Object)
				if !ok {
					return bad
				}
				rows := []any{}
				if str(x, "result_cipher") != "" {
					res, e := unseal("result", "result_cipher")
					if e != nil {
						return bad
					}
					rows = arr(res, "rows")
				}
				if int64(len(rows)) != integer(summary, "records") {
					return bad
				}
				h, e := Commitment(template.key, "result/v1", Object{"summary": summary, "rows": rows})
				if e != nil || h != str(x, "result_commitment") {
					return bad
				}
				if integer(summary, "records") > 0 && event["DATA_DISCLOSED"] != 1 {
					return bad
				}
			}
			if str(x, "decision") == "REQUIRE_APPROVAL" && (str(x, "review_state") != "CONSUMED" || str(x, "review_binding") != str(x, "binding") || str(meta, "reviewer") == str(meta, "actor") || str(meta, "reviewer") == "" || event["APPROVAL_CONSUMED"] != 1) {
				return bad
			}
		}
		report.PolicyChecks++
	}
	return report
}

// A malformed bundle must not panic. The public wrapper accepts only bounded,
// strict decoded maps and byte arrays; fuzz the protected parser with arbitrary JSON.
func DecodeProtectedManifest(raw []byte) (Object, error) {
	v, e := Decode(bytes.NewReader(raw))
	if e != nil {
		return nil, e
	}
	m, ok := v.(Object)
	if !ok || !strings.HasPrefix(str(m, "schema_version"), "evidence-bundle-manifest/") {
		return nil, invalid
	}
	return m, nil
}
