package kernel

import (
	"bytes"
	"time"
)

type r2ReplayAction struct {
	facts           Object
	state, approval string
}

// R2ReplayDecisions reconstructs fixed-profile policy decisions and the recorded
// transition/authority history using safe facts only. An independently obtained
// anchor is required. It cannot reconstruct raw requests or authenticate
// hidden observations, historic credential generations or downstream truth.
func R2ReplayDecisions(p *R2Profile, eventsJSON, manifestJSON []byte, anchor string) (string, int) {
	if p == nil || R2VerifyEvidence(eventsJSON, manifestJSON, anchor) == "MISMATCH" {
		return "MISMATCH", 0
	}
	v, e := Decode(bytes.NewReader(eventsJSON))
	if e != nil {
		return "MISMATCH", 0
	}
	events, ok := v.([]any)
	if !ok {
		return "MISMATCH", 0
	}
	s := &R2Store{profile: p}
	count := 0
	states := map[string]*r2ReplayAction{}
	var w r2Workflow
	var last time.Time
	for _, raw := range events {
		m, ok := raw.(Object)
		if !ok || str(m, "profile") != p.binding {
			return "MISMATCH", count
		}
		now, e := time.Parse(time.RFC3339Nano, str(m, "time"))
		if e != nil || now.Before(last) {
			return "MISMATCH", count
		}
		last = now
		i, ok := r2Role(str(m, "tenant"), Caller, now.Add(time.Hour))
		if !ok {
			return "MISMATCH", count
		}
		id, event, actor := str(m, "action_id"), str(m, "event"), str(m, "actor")
		expiry, e := time.Parse(time.RFC3339Nano, str(m, "expiry"))
		if e != nil {
			return "MISMATCH", count
		}
		if event == "START" {
			if w.id != "" || actor != "issuer-demo" || !expiry.After(now) || integer(m, "increment") != 0 || integer(m, "records") != 0 {
				return "MISMATCH", count
			}
			w.id, w.grant, w.expiry = str(m, "workflow"), str(m, "grant"), expiry
			continue
		}
		if w.id == "" || w.id != str(m, "workflow") || w.grant != str(m, "grant") || !w.expiry.Equal(expiry) {
			return "MISMATCH", count
		}
		if event == "REVOKE" {
			if w.revoked || (actor != "issuer-demo" && actor != "admin-demo") || integer(m, "increment") != 0 || integer(m, "records") != 0 {
				return "MISMATCH", count
			}
			w.revoked = true
			for _, a := range states {
				if a.approval == "PENDING" || a.approval == "APPROVED" {
					a.approval = "INVALIDATED"
				}
			}
			continue
		}
		kind, inc, records := str(m, "kind"), integer(m, "increment"), integer(m, "records")
		if (kind == "conformance.read" && inc != 0) || (kind == "conformance.write" && records != 0) {
			return "MISMATCH", count
		}
		if event == "ASSESS" {
			if w.revoked || !now.Before(w.expiry) || actor != "agent-demo" || states[id] != nil {
				return "MISMATCH", count
			}
			q := Object{"schema_version": "action-request/v1", "request_id": "replay-safe-placeholder", "tenant_id": i.tenant, "workflow_id": w.id, "grant_id": w.grant, "action": kind, "resource": Object{"case_id": "case-demo-001"}, "purpose": "conformance_test", "destination": "INTERNAL_SERVICE"}
			switch kind {
			case "conformance.read":
				q["payload"] = Object{"value": ""}
				q["requested_data"] = Object{"fields": []any{}, "categories": []any{}, "max_records": records}
			case "conformance.write":
				q["payload"] = Object{"increment": inc}
			default:
				return "MISMATCH", count
			}
			a, e := s.assess(i, w, q, now)
			if e != nil {
				return "INCOMPLETE", count
			}
			if a.Effect == "ALLOW" && !r2Within(w, inc, records) {
				a.Effect, a.Reason = "DENY", "AUTHORITY_BOUND_EXCEEDED"
			}
			if a.Effect != str(m, "effect") || a.Reason != str(m, "reason") {
				return "MISMATCH", count
			}
			state, approval := "", ""
			switch a.Effect {
			case "ALLOW":
				state = "DISPATCHED"
			case "DENY":
				state = "DENIED"
			case "REQUIRE_APPROVAL":
				state, approval = "PENDING_APPROVAL", "PENDING"
			default:
				return "MISMATCH", count
			}
			if state != str(m, "state") || approval != str(m, "approval_state") {
				return "MISMATCH", count
			}
			states[id] = &r2ReplayAction{facts: m, state: state, approval: approval}
			count++
			continue
		}
		a := states[id]
		if a == nil {
			return "MISMATCH", count
		}
		for _, k := range []string{"kind", "increment", "records", "effect", "request_commitment", "binding"} {
			if a.facts[k] != m[k] {
				return "MISMATCH", count
			}
		}
		reason := str(a.facts, "reason")
		if event != "OUTCOME" && str(m, "reason") != reason {
			return "MISMATCH", count
		}
		switch event {
		case "REVIEW":
			if w.revoked || !now.Before(w.expiry) || actor != "reviewer-demo" || a.state != "PENDING_APPROVAL" || a.approval != "PENDING" || str(m, "state") != "PENDING_APPROVAL" {
				return "MISMATCH", count
			}
			state := str(m, "approval_state")
			if state != "APPROVED" && state != "REJECTED" {
				return "MISMATCH", count
			}
			a.approval = state
		case "INVALIDATE":
			if w.revoked || !now.Before(w.expiry) || actor != "agent-demo" || a.state != "PENDING_APPROVAL" || (a.approval != "PENDING" && a.approval != "APPROVED") || str(m, "state") != "PENDING_APPROVAL" || str(m, "approval_state") != "INVALIDATED" {
				return "MISMATCH", count
			}
			a.approval = "INVALIDATED"
		case "INTENT":
			if w.revoked || !now.Before(w.expiry) || actor != "agent-demo" || !r2Within(w, inc, records) || str(m, "state") != "DISPATCHED" {
				return "MISMATCH", count
			}
			if a.state == "PENDING_APPROVAL" && a.approval == "APPROVED" {
				a.approval = "CONSUMED"
			} else if a.state != "DISPATCHED" || a.approval != "" {
				return "MISMATCH", count
			}
			if a.approval != str(m, "approval_state") {
				return "MISMATCH", count
			}
			a.state = "INTENT"
			w.actions++
			w.increment += inc
			w.records += records
			w.bytes += records * 4096
		case "OUTCOME":
			// A result can be recorded after revocation or expiry, but never authorizes a new intent.
			if actor != "agent-demo" || a.state != "INTENT" || a.approval != str(m, "approval_state") {
				return "MISMATCH", count
			}
			state := str(m, "state")
			if state == "OUTCOME_UNKNOWN" {
				reason = "EXECUTION_OUTCOME_UNKNOWN"
			} else if state != "COMPLETED" {
				return "MISMATCH", count
			}
			if str(m, "reason") != reason {
				return "MISMATCH", count
			}
			a.state = state
		default:
			return "MISMATCH", count
		}
	}
	// Binding continuity is checked, not historical HMAC recomputation from
	// missing sensitive originals. Incomplete is intentional even for a valid chain.
	return "INCOMPLETE", count
}
