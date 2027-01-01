package kernel

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"
)

var r2Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
var r2BundleID = regexp.MustCompile(`^bundle_[0-9a-f]{32}$`)

// R2Bundle contains only the verified minimized export produced after the
// authorized application call. The transport owns actual filesystem writes.
type R2Bundle struct {
	ID               string
	Events, Manifest []byte
	Result           Object
}

func (s *R2Store) export(ctx context.Context, i r2Identity, id string) (*R2Bundle, error) {
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, errStore
	}
	defer tx.Rollback()
	w, e := r2Lock(ctx, tx, i, id)
	if e != nil {
		return nil, e
	}
	if !r2Live(i, w, time.Now()) {
		return nil, Code("WORKFLOW_NOT_FOUND")
	}
	rows, e := tx.QueryContext(ctx, "SELECT material,digest FROM finserv_r2b.events WHERE tenant=$1 AND workflow=$2 ORDER BY ordinal", i.tenant, id)
	if e != nil {
		return nil, errStore
	}
	defer rows.Close()
	events := []any{}
	hashes := []any{}
	size := 0
	for rows.Next() {
		var material []byte
		var digest string
		if e = rows.Scan(&material, &digest); e != nil {
			return nil, errStore
		}
		size += len(material)
		if size > MaxJSON/2 {
			return nil, Code("EVIDENCE_INCOMPLETE")
		}
		v, e := Decode(bytes.NewReader(material))
		if e != nil {
			return nil, errStore
		}
		m, ok := v.(Object)
		if !ok {
			return nil, errStore
		}
		actual, e := Digest(m)
		if e != nil || actual != digest {
			return nil, Code("AUDIT_CHAIN_MISMATCH")
		}
		events = append(events, m)
		hashes = append(hashes, digest)
	}
	if rows.Err() != nil || len(events) == 0 {
		return nil, errStore
	}
	if e = rows.Close(); e != nil {
		return nil, errStore
	}
	if !r2VerifyChain(events, hashes[len(hashes)-1].(string)) {
		return nil, Code("AUDIT_CHAIN_MISMATCH")
	}
	if e = safeCommit(tx); e != nil {
		return nil, e
	}
	data, e := Canonical(events)
	if e != nil {
		return nil, e
	}
	bundle, e := randomID("bundle_")
	if e != nil {
		return nil, e
	}
	digest, e := Digest(events)
	if e != nil {
		return nil, e
	}
	manifest := Object{"schema_version": "evidence-bundle-manifest/v1", "bundle_id": bundle, "workflow_id": id, "tenant_id": i.tenant, "generated_at": time.Now().UTC().Format(time.RFC3339Nano), "redaction_profile": "minimized-control/v1", "files": []any{Object{"path": "events.json", "sha256": digest}}, "audit_event_sha256s": hashes}
	mh, e := Digest(manifest)
	if e != nil {
		return nil, e
	}
	manifest["manifest_sha256"] = mh
	mb, e := Canonical(manifest)
	if e != nil {
		return nil, e
	}
	return &R2Bundle{ID: bundle, Events: data, Manifest: mb, Result: manifest}, nil
}
func r2VerifyChain(events []any, anchor string) bool {
	if len(events) == 0 || len(anchor) != 64 {
		return false
	}
	prev := strings.Repeat("0", 64)
	tenant, workflow, profile := "", "", ""
	for ix, v := range events {
		m, ok := v.(Object)
		if !ok || !r2SafeEvent(m) || str(m, "version") != "r2b-event/v1" || integer(m, "ordinal") != int64(ix+1) || str(m, "previous") != prev {
			return false
		}
		if ix == 0 {
			tenant, workflow, profile = str(m, "tenant"), str(m, "workflow"), str(m, "profile")
		}
		if str(m, "tenant") != tenant || str(m, "workflow") != workflow || str(m, "profile") != profile {
			return false
		}
		h, e := Digest(m)
		if e != nil {
			return false
		}
		prev = h
	}
	return prev == anchor
}

// R2VerifyEvidence verifies the independent expected event anchor and manifest
// file digest. It deliberately reports incomplete semantic decision replay.
// Raw input reconstruction is impossible by design and never claimed.
func R2VerifyEvidence(eventsJSON, manifestJSON []byte, anchor string) string {
	v, e := Decode(bytes.NewReader(eventsJSON))
	if e != nil {
		return "MISMATCH"
	}
	events, ok := v.([]any)
	if !ok || !r2VerifyChain(events, anchor) {
		return "MISMATCH"
	}
	v, e = Decode(bytes.NewReader(manifestJSON))
	if e != nil {
		return "MISMATCH"
	}
	m, ok := v.(Object)
	if !ok {
		return "MISMATCH"
	}
	first, ok := events[0].(Object)
	if !ok || len(m) != 9 || str(m, "schema_version") != "evidence-bundle-manifest/v1" || str(m, "redaction_profile") != "minimized-control/v1" || str(m, "tenant_id") != str(first, "tenant") || str(m, "workflow_id") != str(first, "workflow") {
		return "MISMATCH"
	}
	if !r2BundleID.MatchString(str(m, "bundle_id")) {
		return "MISMATCH"
	}
	if _, e = time.Parse(time.RFC3339Nano, str(m, "generated_at")); e != nil {
		return "MISMATCH"
	}
	claimed := str(m, "manifest_sha256")
	delete(m, "manifest_sha256")
	got, e := Digest(m)
	if e != nil || got != claimed {
		return "MISMATCH"
	}
	files := arr(m, "files")
	if len(files) != 1 {
		return "MISMATCH"
	}
	f, ok := files[0].(Object)
	if !ok || len(f) != 2 || str(f, "path") != "events.json" {
		return "MISMATCH"
	}
	rawHash := sha256.Sum256(eventsJSON)
	if hex.EncodeToString(rawHash[:]) != str(f, "sha256") {
		return "MISMATCH"
	}
	hs := arr(m, "audit_event_sha256s")
	if len(hs) != len(events) {
		return "MISMATCH"
	}
	for ix, event := range events {
		d, e := Digest(event)
		if e != nil || hs[ix] != d {
			return "MISMATCH"
		}
	}
	return "INCOMPLETE"
}

// Reject unexpected fields or values before exporting data from the database.
func r2SafeEvent(m Object) bool {
	if len(m) != 21 {
		return false
	}
	for _, k := range []string{"version", "previous", "tenant", "workflow", "grant", "expiry", "event", "actor", "time", "profile", "action_id", "kind", "state", "effect", "reason", "request_commitment", "binding", "approval_state"} {
		if _, ok := m[k].(string); !ok {
			return false
		}
	}
	for _, k := range []string{"ordinal", "increment", "records"} {
		if _, ok := m[k].(int64); !ok {
			return false
		}
	}
	if !r2Hex.MatchString(str(m, "profile")) || !r2Hex.MatchString(str(m, "previous")) || !r2ID.MatchString(str(m, "workflow")) || !strings.HasPrefix(str(m, "workflow"), "wf_") || !r2ID.MatchString(str(m, "grant")) || !strings.HasPrefix(str(m, "grant"), "grant_") {
		return false
	}
	if str(m, "tenant") != "tenant-demo" && str(m, "tenant") != "tenant-other" {
		return false
	}
	for _, k := range []string{"time", "expiry"} {
		if _, e := time.Parse(time.RFC3339Nano, str(m, k)); e != nil {
			return false
		}
	}
	if integer(m, "ordinal") <= 0 || integer(m, "increment") < 0 || integer(m, "increment") > 1000000 || integer(m, "records") < 0 || integer(m, "records") > 1 {
		return false
	}
	switch str(m, "actor") {
	case "issuer-demo", "agent-demo", "reviewer-demo", "admin-demo":
	default:
		return false
	}
	switch str(m, "event") {
	case "START", "REVOKE":
		return str(m, "action_id") == "" && str(m, "kind") == "" && str(m, "state") == "" && str(m, "effect") == "" && str(m, "reason") == "" && str(m, "request_commitment") == "" && str(m, "binding") == "" && str(m, "approval_state") == ""
	case "ASSESS", "REVIEW", "INVALIDATE", "INTENT", "OUTCOME":
	default:
		return false
	}
	if !r2ID.MatchString(str(m, "action_id")) || !strings.HasPrefix(str(m, "action_id"), "act_") || !r2Hex.MatchString(str(m, "request_commitment")) || !r2Hex.MatchString(str(m, "binding")) {
		return false
	}
	switch str(m, "kind") {
	case "conformance.read", "conformance.write":
	default:
		return false
	}
	switch str(m, "state") {
	case "DENIED", "PENDING_APPROVAL", "DISPATCHED", "COMPLETED", "FAILED", "OUTCOME_UNKNOWN":
	default:
		return false
	}
	switch str(m, "effect") {
	case "ALLOW", "DENY", "REQUIRE_APPROVAL":
	default:
		return false
	}
	switch str(m, "approval_state") {
	case "", "PENDING", "APPROVED", "REJECTED", "INVALIDATED", "CONSUMED":
	default:
		return false
	}
	switch str(m, "reason") {
	case "POLICY_ALLOW", "POLICY_REQUIRES_APPROVAL", "POLICY_DEFAULT_DENY", "POLICY_DENY", "PACK_CONFORMANCE_WRITE_TOO_LARGE", "AUTHORITY_BOUND_EXCEEDED", "EXECUTION_OUTCOME_UNKNOWN":
	default:
		return false
	}
	return true
}
