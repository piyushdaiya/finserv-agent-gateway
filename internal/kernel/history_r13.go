package kernel

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"database/sql"
	"encoding/hex"
	"time"
)

const historyProfile = "synthetic-protected-history-v1"

type HistoryBundle struct {
	Manifest       Object
	Audit, Journal []byte
}
type HistoryReport struct {
	Status, Reason                                                              string
	Events, Decisions, Dispatches, Disclosures, UnknownOutcomes, OpenDispatches int
	DisclosureSummaries                                                         []Object
}

func historyGrantProof(issuer string, g *grant, parent string) Object {
	return Object{"issuer": issuer, "grant_id": g.id, "parent_id": parent, "scope": g.scope, "grant_hash": g.hash, "authority_hash": g.authorityHash}
}
func historyActionProof(actor, key string, req, snapshot Object, a catalogEntry, as Assessment, policy *Policy) Object {
	return Object{"actor": actor, "key": key, "request": req, "snapshot": snapshot, "definition_hash": a.digest, "definition": a.definition, "profile": a.profile, "binding": as.BindingCommitment, "rule_id": as.RuleID, "policy_source": policy.source}
}
func historyResultProof(source sourceResult, summary Object, rows []any) Object {
	raw := []any{}
	for _, r := range source.rows {
		raw = append(raw, r)
	}
	return Object{"raw_rows": raw, "unknown": source.unknown, "failed": source.failed, "summary": summary, "rows": rows}
}

// Every new proof is committed with its exact event. Earlier workflows are not
// backfilled. The hash is bound inside authenticated encrypted proof material.
func (d *Durable) appendHistory(ctx context.Context, tx *sql.Tx, tenant, workflow, eventID string, seq int64, eventHash string, details []Object) error {
	if len(details) > 1 {
		return errStore
	}
	detail := Object{}
	if len(details) == 1 {
		detail = details[0]
	}
	proof := Object{"event_hash": eventHash, "sequence": seq, "details": detail}
	enc, e := d.seal("history/v1", tenant, workflow, eventID, proof)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO finserv_r1.history(tenant,workflow,seq,event_hash,proof_cipher) VALUES($1,$2,$3,$4,$5)", tenant, workflow, seq, eventHash, enc)
	if e != nil {
		return errStore
	}
	return nil
}

// The final snapshot is a narrow, non-payload view of durable state for
// reconciliation, protected by the export event's encrypted journal record.
func historyFinal(ctx context.Context, tx *sql.Tx, tenant, workflow string) (Object, error) {
	out := Object{}
	queries := []struct{ name, query string }{
		{"grants", `SELECT COALESCE(jsonb_object_agg(grant_id,jsonb_build_object('parent',COALESCE(parent_id,''),'hash',scope_hash,'authority',authority_hash,'revoked',revoked,'actions',used_actions,'records',used_records,'bytes',used_bytes,'numeric',used_numeric)),'{}'::jsonb) FROM finserv_r1.grants WHERE tenant=$1 AND workflow=$2`},
		{"actions", `SELECT COALESCE(jsonb_object_agg(action_id,jsonb_build_object('status',status,'request',request_hash,'binding',binding,'effect',decision,'reason',reason,'grant',grant_id,'policy',policy_hash,'definition',definition_hash)),'{}'::jsonb) FROM finserv_r1.actions WHERE tenant=$1 AND workflow=$2`},
		{"approvals", `SELECT COALESCE(jsonb_object_agg(action_id,jsonb_build_object('id',approval_id,'state',state,'binding',binding,'reviewer',COALESCE(reviewer,''))),'{}'::jsonb) FROM finserv_r1.approvals WHERE tenant=$1 AND workflow=$2`},
		{"executions", `SELECT COALESCE(jsonb_object_agg(action_id,jsonb_build_object('outcome',outcome,'result',COALESCE(result_commitment,''))),'{}'::jsonb) FROM finserv_r1.executions WHERE tenant=$1 AND workflow=$2`},
	}
	for _, q := range queries {
		var raw []byte
		if e := tx.QueryRowContext(ctx, q.query, tenant, workflow).Scan(&raw); e != nil {
			return nil, errStore
		}
		v, e := Decode(bytes.NewReader(raw))
		if e != nil {
			return nil, e
		}
		m, ok := v.(Object)
		if !ok {
			return nil, errStore
		}
		out[q.name] = m
	}
	return out, nil
}

// Protected history is explicitly opt-in, for synthetic data only. It shares
// no ciphertext or keys with the default redacted export. Independent anchor
// custody is the verifier's responsibility, not an assertion about the DB.
func (d *Durable) ExportHistory(ctx context.Context, i Identity, workflow string) (HistoryBundle, error) {
	if !allowedIdentity(i, Issuer) {
		return HistoryBundle{}, Code("ROLE_NOT_AUTHORIZED")
	}
	tx, e := d.db.BeginTx(ctx, nil)
	if e != nil {
		return HistoryBundle{}, errStore
	}
	defer tx.Rollback()
	if e = lockWorkflow(ctx, tx, i.Tenant, workflow); e != nil {
		return HistoryBundle{}, e
	}
	final, e := historyFinal(ctx, tx, i.Tenant, workflow)
	if e != nil {
		return HistoryBundle{}, e
	}
	now := d.template.now()
	if e = d.audit(ctx, tx, i.Tenant, workflow, "", "EVIDENCE_EXPORTED", "", "", "", "", now, Object{"final": final}); e != nil {
		return HistoryBundle{}, e
	}
	rs, e := tx.QueryContext(ctx, `SELECT a.material,a.event_hash,COALESCE(j.event_hash,''),j.proof_cipher FROM finserv_r1.audit a LEFT JOIN finserv_r1.history j ON j.tenant=a.tenant AND j.workflow=a.workflow AND j.seq=a.seq WHERE a.tenant=$1 AND a.workflow=$2 ORDER BY a.seq`, i.Tenant, workflow)
	if e != nil {
		return HistoryBundle{}, errStore
	}
	events, proofs, hashes := []any{}, []any{}, []any{}
	size := 0
	for rs.Next() {
		var material, enc []byte
		var h, jh string
		if e = rs.Scan(&material, &h, &jh, &enc); e != nil {
			return HistoryBundle{}, closeEvidenceRows(rs, errStore)
		}
		size += len(material) + 2*len(enc)
		if size > MaxJSON {
			return HistoryBundle{}, closeEvidenceRows(rs, Code("REQUEST_BODY_TOO_LARGE"))
		}
		if hashBytes(material) != h || (jh != "" && jh != h) {
			return HistoryBundle{}, closeEvidenceRows(rs, Code("AUDIT_CHAIN_MISMATCH"))
		}
		v, e := Decode(bytes.NewReader(material))
		if e != nil {
			return HistoryBundle{}, closeEvidenceRows(rs, e)
		}
		events = append(events, v)
		hashes = append(hashes, h)
		proofs = append(proofs, Object{"event_hash": h, "proof": hex.EncodeToString(enc)})
	}
	if e = closeEvidenceRows(rs, evidenceIterationError(rs.Err())); e != nil {
		return HistoryBundle{}, e
	}
	ab, e := Canonical(events)
	if e != nil {
		return HistoryBundle{}, e
	}
	jb, e := Canonical(proofs)
	if e != nil {
		return HistoryBundle{}, e
	}
	id, e := randomID("bundle_")
	if e != nil {
		return HistoryBundle{}, e
	}
	m := Object{"schema_version": "evidence-bundle-manifest/v1", "bundle_id": id, "workflow_id": workflow, "tenant_id": i.Tenant, "generated_at": now.UTC().Format(time.RFC3339Nano), "redaction_profile": historyProfile, "files": []any{Object{"path": "audit.json", "sha256": hashBytes(ab)}, Object{"path": "history.protected.json", "sha256": hashBytes(jb)}}, "audit_event_sha256s": hashes}
	h, e := Digest(m)
	if e != nil {
		return HistoryBundle{}, e
	}
	m["manifest_sha256"] = h
	if d.template.contracts.Validate("evidence-bundle-manifest/v1", m) != nil {
		return HistoryBundle{}, invalid
	}
	if e = safeCommit(tx); e != nil {
		return HistoryBundle{}, e
	}
	return HistoryBundle{m, ab, jb}, nil
}

type historyAction struct {
	proof                                                               Object
	policy, definition, request, binding, effect, reason, grant, status string
	approval, review, reviewer                                          string
	expires, decided, consumed                                          time.Time
	dispatch                                                            bool
	outcome, result                                                     string
	disclosureExpected, disclosed                                       bool
	projection                                                          projection
}
type historyState struct {
	grants   map[string]*durableGrant
	actions  map[string]*historyAction
	received map[string]string
	root     string
}

func (s *historyState) final() Object {
	grants, actions, approvals, executions := Object{}, Object{}, Object{}, Object{}
	for id, g := range s.grants {
		grants[id] = Object{"parent": g.parent, "hash": g.hash, "authority": g.authorityHash, "revoked": g.revoked, "actions": g.actions, "records": g.records, "bytes": g.bytes, "numeric": g.numeric}
	}
	for id, a := range s.actions {
		actions[id] = Object{"status": a.status, "request": a.request, "binding": a.binding, "effect": a.effect, "reason": a.reason, "grant": a.grant, "policy": a.policy, "definition": a.definition}
		if a.approval != "" {
			approvals[id] = Object{"id": a.approval, "state": a.review, "binding": a.binding, "reviewer": a.reviewer}
		}
		if a.dispatch {
			executions[id] = Object{"outcome": a.outcome, "result": a.result}
		}
	}
	return Object{"grants": grants, "actions": actions, "approvals": approvals, "executions": executions}
}
func historyEqual(a, b any) bool {
	x, e := Canonical(a)
	if e != nil {
		return false
	}
	y, e := Canonical(b)
	return e == nil && bytes.Equal(x, y)
}
func (s *historyState) chain(id string, now time.Time) ([]*durableGrant, error) {
	out := []*durableGrant{}
	seen := map[string]bool{}
	for id != "" {
		g := s.grants[id]
		if g == nil || seen[id] || len(out) > 8 {
			return nil, Code("GRANT_NOT_FOUND")
		}
		if g.revoked {
			return nil, Code("GRANT_REVOKED")
		}
		if !now.Before(g.expiry) {
			return nil, Code("GRANT_EXPIRED")
		}
		seen[id] = true
		out = append(out, g)
		id = g.parent
	}
	if len(out) == 0 {
		return nil, Code("GRANT_NOT_FOUND")
	}
	return out, nil
}
func (s *historyState) descendant(id, root string) bool {
	for n := 0; n < 9 && id != ""; n++ {
		if id == root {
			return true
		}
		g := s.grants[id]
		if g == nil {
			return false
		}
		id = g.parent
	}
	return false
}

// A reviewer supplies trusted, versioned policy/catalog configurations; no
// configuration is activated from arbitrary journal bytes. A missing version
// is INCOMPLETE. A provided version must match the recorded definition/profile.
func historyTrust(trusted []*Kernel, policy, action, def string) *Kernel {
	for _, k := range trusted {
		if k != nil && k.policy != nil && k.policy.digest == policy {
			if action == "" {
				return k
			}
			a := k.actions[action]
			if a.definition != nil && a.digest == def {
				return k
			}
		}
	}
	return nil
}
func historyAssess(k *Kernel, s *historyState, tenant, workflow string, at time.Time, pf Object, checkBudget bool) (Assessment, projection, []*durableGrant, error) {
	req := obj(pf, "request")
	if k == nil || req == nil || k.contracts.Validate("action-request/v1", req) != nil || str(req, "tenant_id") != tenant || str(req, "workflow_id") != workflow {
		return Assessment{}, projection{}, nil, invalid
	}
	chain, e := s.chain(str(req, "grant_id"), at)
	if e != nil {
		return Assessment{}, projection{}, nil, e
	}
	ph, e := Digest(pf["policy_source"])
	if e != nil || ph != k.policy.digest || !historyEqual(pf["policy_source"], k.policy.source) {
		return Assessment{}, projection{}, nil, invalid
	}
	name := str(req, "action")
	a := k.actions[name]
	if a.definition == nil || a.digest != str(pf, "definition_hash") || !historyEqual(a.definition, pf["definition"]) || !historyEqual(a.profile, pf["profile"]) {
		return Assessment{}, projection{}, nil, invalid
	}
	d := &Durable{template: k}
	v := d.assessmentKernel(at)
	v.grants[chain[0].id] = &chain[0].grant
	b, e := Canonical(req)
	if e != nil {
		return Assessment{}, projection{}, nil, e
	}
	as, e := v.Assess(Identity{tenant, str(pf, "actor"), Caller}, str(pf, "key"), bytes.NewReader(b))
	if e != nil {
		return Assessment{}, projection{}, nil, e
	}
	p, pe := prepareProjection(a, chain[0], req)
	if pe != nil && as.Effect != "DENY" {
		as = deny(pe.Error())
	}
	if checkBudget && as.Effect != "DENY" {
		if e = checkReserve(chain, p); e != nil {
			as = deny(e.Error())
		}
	}
	if !historyEqual(snapshotLineage(chain, p), pf["snapshot"]) || as.BindingCommitment != str(pf, "binding") || as.RuleID != str(pf, "rule_id") {
		return Assessment{}, projection{}, nil, invalid
	}
	return as, p, chain, nil
}

// Offline verification never calls an adapter, database, network or current
// clock. VERIFIED is scoped to complete recorded synthetic history and the
// independently pinned configuration/manifest, not to external source truth.
func ReplayHistory(trusted []*Kernel, key []byte, b HistoryBundle, anchor string) HistoryReport {
	bad := HistoryReport{Status: "MISMATCH", Reason: "INTEGRITY_OR_TRANSITION"}
	incomplete := HistoryReport{Status: "INCOMPLETE", Reason: "MISSING_PRE_R13_PROOF_OR_TRUSTED_CONFIGURATION"}
	if str(b.Manifest, "schema_version") != "evidence-bundle-manifest/v1" {
		return HistoryReport{Status: "UNSUPPORTED_VERSION", Reason: "MANIFEST_VERSION"}
	}
	if len(trusted) == 0 || trusted[0] == nil || len(key) != 32 || !evidenceHex(anchor) || str(b.Manifest, "manifest_sha256") != anchor || str(b.Manifest, "redaction_profile") != historyProfile || trusted[0].contracts.Validate("evidence-bundle-manifest/v1", b.Manifest) != nil {
		return bad
	}
	h, e := evidenceHash(b.Manifest)
	if e != nil || h != anchor || len(b.Audit) > MaxJSON || len(b.Journal) > MaxJSON {
		return bad
	}
	paths := map[string]string{"audit.json": hashBytes(b.Audit), "history.protected.json": hashBytes(b.Journal)}
	for _, raw := range arr(b.Manifest, "files") {
		f, ok := raw.(Object)
		if !ok {
			return bad
		}
		p := str(f, "path")
		h, ok := paths[p]
		if !ok || h != str(f, "sha256") {
			return bad
		}
		delete(paths, p)
	}
	if len(paths) != 0 {
		return bad
	}
	ev, e := evidenceList(b.Audit)
	if e != nil || len(ev) == 0 {
		return bad
	}
	jr, e := evidenceList(b.Journal)
	if e != nil || len(jr) != len(ev) {
		return bad
	}
	hashes := arr(b.Manifest, "audit_event_sha256s")
	if len(hashes) != len(ev) {
		return bad
	}
	tenant, w := str(b.Manifest, "tenant_id"), str(b.Manifest, "workflow_id")
	mats := []Object{}
	proofs := []Object{}
	missing := false
	present := false
	block, e := aes.NewCipher(key)
	if e != nil {
		return bad
	}
	box, e := cipher.NewGCM(block)
	if e != nil {
		return bad
	}
	d := &Durable{box: box}
	for j, v := range ev {
		x, ok := v.(Object)
		if !ok || !evidenceHex(hashes[j]) || str(x, "tenant_id") != tenant || str(x, "workflow_id") != w {
			return bad
		}
		h, e := Digest(x)
		if e != nil || h != hashes[j] {
			return bad
		}
		mats = append(mats, x)
		r, ok := jr[j].(Object)
		if !ok || !evidenceKeys(r, "event_hash", "proof") || str(r, "event_hash") != h {
			return bad
		}
		raw, e := hex.DecodeString(str(r, "proof"))
		if e != nil {
			return bad
		}
		if len(raw) == 0 {
			if present {
				return bad
			}
			missing = true
			proofs = append(proofs, nil)
			continue
		}
		present = true
		q, e := d.open("history/v1", tenant, w, str(x, "event_id"), raw)
		if e != nil || !evidenceKeys(q, "event_hash", "sequence", "details") || str(q, "event_hash") != h || integer(q, "sequence") != int64(j+1) || obj(q, "details") == nil {
			return bad
		}
		proofs = append(proofs, obj(q, "details"))
	}
	if VerifyAuditMaterials(mats, len(mats), hashes[len(hashes)-1].(string)) != nil || str(mats[0], "event_type") != "WORKFLOW_STARTED" || str(mats[len(mats)-1], "event_type") != "EVIDENCE_EXPORTED" {
		return bad
	}
	if missing {
		return incomplete
	}
	s := &historyState{grants: map[string]*durableGrant{}, actions: map[string]*historyAction{}, received: map[string]string{}}
	report := HistoryReport{Status: "VERIFIED", Reason: "RECORDED_SYNTHETIC_HISTORY", Events: len(mats)}
	var last time.Time
	for j, m := range mats {
		at, e := time.Parse(time.RFC3339Nano, str(m, "occurred_at"))
		if e != nil || (!last.IsZero() && at.Before(last)) {
			return bad
		}
		last = at
		pf := proofs[j]
		typ, id := str(m, "event_type"), str(m, "action_id")
		pol := str(m, "policy_sha256")
		k := historyTrust(trusted, pol, "", "")
		if k == nil {
			return incomplete
		}
		switch typ {
		case "WORKFLOW_STARTED":
			if j != 0 || id != "" || str(pf, "issuer") == "" {
				return bad
			}
		case "GRANT_ISSUED":
			if id != "" || str(pf, "issuer") == "" {
				return bad
			}
			gid, parent, scope := str(pf, "grant_id"), str(pf, "parent_id"), obj(pf, "scope")
			if gid == "" || s.grants[gid] != nil || scope == nil || k.contracts.Validate("workflow-start/v1", scope) != nil || str(scope, "tenant_id") != tenant || str(scope, "policy_id") != k.policy.id {
				return bad
			}
			ex, e := time.Parse(time.RFC3339Nano, str(scope, "expires_at"))
			if e != nil || !at.Before(ex) {
				return bad
			}
			gh, e := Commitment(k.key, "grant/v1", scope)
			if e != nil || gh != str(pf, "grant_hash") || gh != str(m, "response_sha256") {
				return bad
			}
			ah, e := Commitment(k.key, "authority/v1", obj(scope, "authority_context"))
			if e != nil || ah != str(pf, "authority_hash") {
				return bad
			}
			for _, v := range arr(scope, "allowed_actions") {
				name, ok := v.(string)
				if !ok || k.actions[name].definition == nil {
					return bad
				}
			}
			if parent == "" {
				if s.root != "" || j != 1 || len(arr(obj(scope, "authority_context"), "delegation_chain")) != 0 {
					return bad
				}
				s.root = gid
			} else {
				chain, e := s.chain(parent, at)
				if e != nil {
					return bad
				}
				count := int64(0)
				for _, g := range s.grants {
					if g.parent == parent {
						count++
					}
				}
				if count >= integer(obj(chain[0].scope, "authority_bounds"), "max_fan_out") {
					return bad
				}
				raw, e := Canonical(scope)
				if e != nil {
					return bad
				}
				v, e := Decode(bytes.NewReader(raw))
				if e != nil {
					return bad
				}
				copyScope := v.(Object)
				obj(copyScope, "authority_context")["delegation_chain"] = []any{}
				if appendDelegation(k.key, chain[0].scope, copyScope, at) != nil || !historyEqual(copyScope, scope) {
					return bad
				}
			}
			s.grants[gid] = &durableGrant{grant: grant{scope: scope, hash: gh, authorityHash: ah, workflow: w, id: gid, expiry: ex}, parent: parent, numeric: Object{}}
		case "GRANT_REVOKED":
			gid := str(pf, "grant_id")
			g := s.grants[gid]
			if id != "" || str(pf, "issuer") == "" || g == nil {
				return bad
			}
			g.revoked = true
			for _, a := range s.actions {
				if s.descendant(a.grant, gid) && (a.review == "PENDING" || a.review == "APPROVED") {
					a.review = "INVALIDATED"
				}
			}
		case "ACTION_RECEIVED":
			if id == "" || s.received[id] != "" || !evidenceHex(m["request_sha256"]) {
				return bad
			}
			s.received[id] = str(m, "request_sha256")
		case "POLICY_DECIDED", "EXECUTION_DISPATCHED":
			req := obj(pf, "request")
			if req == nil {
				return bad
			}
			k = historyTrust(trusted, pol, str(req, "action"), str(pf, "definition_hash"))
			if k == nil {
				return incomplete
			}
			as, p, chain, e := historyAssess(k, s, tenant, w, at, pf, true)
			if e != nil {
				return bad
			}
			rh, e := Commitment(k.key, "request/v1", req)
			if e != nil || rh != str(m, "request_sha256") || rh != s.received[id] || as.Effect != str(m, "decision") || as.Reason != str(m, "reason_code") {
				return bad
			}
			if typ == "POLICY_DECIDED" {
				if s.actions[id] != nil {
					return bad
				}
				a := &historyAction{proof: pf, policy: pol, definition: str(pf, "definition_hash"), request: rh, binding: as.BindingCommitment, effect: as.Effect, reason: as.Reason, grant: str(req, "grant_id"), status: "DENIED"}
				if as.Effect == "ALLOW" {
					a.status = "DISPATCHED"
				} else if as.Effect == "REQUIRE_APPROVAL" {
					a.status = "PENDING_APPROVAL"
				} else if as.Effect != "DENY" {
					return bad
				}
				s.actions[id] = a
				report.Decisions++
				continue
			}
			a := s.actions[id]
			if a == nil || a.dispatch || a.binding != as.BindingCommitment || a.policy != pol || a.definition != str(pf, "definition_hash") || a.effect != as.Effect || str(a.proof, "actor") != str(pf, "actor") || str(a.proof, "key") != str(pf, "key") || !historyEqual(obj(a.proof, "request"), req) {
				return bad
			}
			if a.effect == "REQUIRE_APPROVAL" {
				if a.review != "CONSUMED" || !a.consumed.Equal(at) || !at.Before(a.expires) {
					return bad
				}
			} else if a.effect != "ALLOW" {
				return bad
			}
			for _, g := range chain {
				g.actions++
				g.records += p.maxRecords
				g.bytes += p.maxBytes
				for n, v := range p.numeric {
					g.numeric[n] = integer(g.numeric, n) + v.(int64)
				}
			}
			a.dispatch = true
			a.projection = p
			a.status = "DISPATCHED"
			a.outcome = "DISPATCHED"
			report.Dispatches++
		case "APPROVAL_REQUESTED":
			a := s.actions[id]
			if a == nil || a.effect != "REQUIRE_APPROVAL" || a.approval != "" || str(pf, "approval_id") == "" || str(pf, "binding") != a.binding || str(m, "request_sha256") != a.request {
				return bad
			}
			ex, e := time.Parse(time.RFC3339Nano, str(pf, "expires_at"))
			g := s.grants[a.grant]
			want := at.Add(5 * time.Minute)
			if g.expiry.Before(want) {
				want = g.expiry
			}
			if e != nil || !ex.Equal(want) {
				return bad
			}
			a.approval = str(pf, "approval_id")
			a.review = "PENDING"
			a.expires = ex
		case "APPROVAL_APPROVED", "APPROVAL_REJECTED", "APPROVAL_EXPIRED", "APPROVAL_INVALIDATED":
			a := s.actions[id]
			if a == nil || a.approval == "" || (a.review != "PENDING" && a.review != "APPROVED") || str(m, "request_sha256") != a.request {
				return bad
			}
			state := typ[len("APPROVAL_"):]
			if reviewer := str(pf, "reviewer"); reviewer != "" {
				if a.review != "PENDING" || reviewer == str(a.proof, "actor") || str(pf, "approval_id") != a.approval {
					return bad
				}
				want := "REJECTED"
				if flag(pf, "approve") {
					want = "APPROVED"
				}
				if !at.Before(a.expires) {
					want = "EXPIRED"
				} else if _, e := s.chain(a.grant, at); e != nil {
					want = "INVALIDATED"
				}
				if want != state {
					return bad
				}
				a.reviewer = reviewer
				a.decided = at
			} else {
				// Submit-time invalidations require the exact attempt and, for policy
				// or budget changes, the corresponding re-assessment snapshot.
				attempt := obj(pf, "attempt")
				if attempt == nil || str(pf, "actor") != str(a.proof, "actor") || str(pf, "key") != str(a.proof, "key") {
					return bad
				}
				rh, e := Commitment(k.key, "request/v1", attempt)
				if e != nil {
					return bad
				}
				if state == "EXPIRED" {
					if at.Before(a.expires) || rh != a.request {
						return bad
					}
				} else if state == "INVALIDATED" && str(m, "reason_code") == "IDEMPOTENCY_KEY_REUSE" {
					if rh == a.request {
						return bad
					}
				} else if state == "INVALIDATED" && rh == a.request {
					proof := obj(pf, "proof")
					if proof == nil || !historyEqual(obj(proof, "request"), attempt) || str(proof, "actor") != str(pf, "actor") || str(proof, "key") != str(pf, "key") {
						return bad
					}
					k = historyTrust(trusted, pol, str(attempt, "action"), str(proof, "definition_hash"))
					if k == nil {
						return incomplete
					}
					reason := str(m, "reason_code")
					as, _, _, e := historyAssess(k, s, tenant, w, at, proof, reason != "APPROVAL_BINDING_MISMATCH")
					if e != nil {
						return bad
					}
					if reason == "APPROVAL_BINDING_MISMATCH" {
						if as.BindingCommitment == a.binding && as.Effect == "REQUIRE_APPROVAL" {
							return bad
						}
					} else if as.Effect != "DENY" || as.Reason != reason {
						return bad
					}
				} else {
					return bad
				}
			}
			a.review = state
		case "APPROVAL_CONSUMED":
			a := s.actions[id]
			if a == nil || a.review != "APPROVED" || a.reviewer == "" || a.reviewer == str(a.proof, "actor") || a.decided.IsZero() || at.Before(a.decided) || !at.Before(a.expires) || str(pf, "approval_id") != a.approval || str(pf, "binding") != a.binding || str(m, "request_sha256") != a.request {
				return bad
			}
			a.review = "CONSUMED"
			a.consumed = at
		case "EXECUTION_COMPLETED", "EXECUTION_FAILED", "EXECUTION_OUTCOME_UNKNOWN":
			a := s.actions[id]
			if a == nil || !a.dispatch || a.outcome != "DISPATCHED" || str(m, "request_sha256") != a.request {
				return bad
			}
			k = historyTrust(trusted, a.policy, str(obj(a.proof, "request"), "action"), a.definition)
			if k == nil {
				return incomplete
			}
			source := sourceResult{unknown: flag(pf, "unknown"), failed: flag(pf, "failed")}
			if source.unknown && source.failed {
				return bad
			}
			rr, ok := pf["raw_rows"].([]any)
			if !ok {
				return bad
			}
			for _, v := range rr {
				r, ok := v.(Object)
				if !ok {
					return bad
				}
				source.rows = append(source.rows, r)
			}
			summary := Object{"records": int64(0), "bytes": int64(0), "categories": []any{}}
			clean := []any{}
			status, reason := "COMPLETED", a.reason
			if source.unknown {
				status, reason = "OUTCOME_UNKNOWN", "EXECUTION_OUTCOME_UNKNOWN"
			} else if source.failed {
				status, reason = "FAILED", "EXECUTION_FAILED_SAFE"
			} else {
				sm, rows, e := validateSourceRows(k.key, a.projection, source)
				if e != nil {
					status, reason = "FAILED", e.Error()
				} else {
					summary = sm
					for _, r := range rows {
						clean = append(clean, r)
					}
				}
			}
			if len(clean) > 0 {
				if _, e := s.chain(a.grant, at); e != nil {
					status, reason = "FAILED", e.Error()
					clean = []any{}
					summary = Object{"records": int64(0), "bytes": int64(0), "categories": []any{}}
				}
			}
			h, e := Commitment(k.key, "result/v1", Object{"summary": summary, "rows": clean})
			if e != nil || typ != "EXECUTION_"+status || reason != str(m, "reason_code") || h != str(m, "response_sha256") || !historyEqual(summary, pf["summary"]) || !historyEqual(clean, pf["rows"]) {
				return bad
			}
			a.status = status
			a.outcome = status
			a.result = h
			if status == "OUTCOME_UNKNOWN" {
				report.UnknownOutcomes++
			}
			a.disclosureExpected = integer(summary, "records") > 0
			a.projection = projection{}
			a.proof["disclosure_summary"] = summary
		case "DATA_DISCLOSED":
			a := s.actions[id]
			if a == nil || !a.disclosureExpected || a.disclosed || str(m, "response_sha256") != a.result || str(m, "request_sha256") != a.request || !historyEqual(pf["summary"], a.proof["disclosure_summary"]) {
				return bad
			}
			a.disclosed = true
			report.Disclosures++
			req := obj(a.proof, "request")
			g := s.grants[a.grant]
			report.DisclosureSummaries = append(report.DisclosureSummaries, Object{"action_id": id, "grant_id": a.grant, "authority_hash": g.authorityHash, "purpose": str(req, "purpose"), "destination": str(req, "destination"), "summary": pf["summary"], "request_hash": a.request})
		case "EVIDENCE_EXPORTED":
			if id != "" {
				return bad
			}
			if f := obj(pf, "final"); f != nil {
				if !historyEqual(f, s.final()) {
					return bad
				}
			} else if j == len(mats)-1 {
				return bad
			}
		default:
			return bad
		}
	}
	if s.root == "" || len(s.received) != len(s.actions) {
		return bad
	}
	for _, a := range s.actions {
		if a.disclosureExpected != a.disclosed || a.review == "CONSUMED" && !a.dispatch || a.effect == "REQUIRE_APPROVAL" && a.approval == "" || a.effect == "ALLOW" && !a.dispatch {
			return bad
		}
		if a.outcome == "DISPATCHED" {
			report.OpenDispatches++
		}
	}
	if report.OpenDispatches > 0 {
		report.Status = "INCOMPLETE"
		report.Reason = "UNRESOLVED_DISPATCH"
	}
	return report
}
