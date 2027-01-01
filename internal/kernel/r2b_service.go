package kernel

import (
	"context"
	"io"
	"regexp"
	"strings"
	"time"
)

// R2Call is an in-process application request, not a listener or network
// transport. The composition root enforces local TLS and framing; the kernel
// authenticates and authorizes each protected operation independently.
type R2Call struct {
	Method, Path, Authorization, CorrelationID, IdempotencyKey, ContentType string
	ContentLength                                                           int64
	HasBody                                                                 bool
	Body                                                                    io.Reader
}
type R2Reply struct {
	Status int
	Body   Object
	Bundle *R2Bundle
}

var r2Correlation = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func r2Reply(status int, m Object) R2Reply { return R2Reply{Status: status, Body: m} }
func r2Problem(status int, code, correlation, id string) R2Reply {
	m := Object{"schema_version": "problem/v1", "status": status, "code": code, "correlation_id": correlation}
	if id != "" {
		m["action_id"] = id
	}
	return r2Reply(status, m)
}
func r2Error(e error, corr string) R2Reply {
	code, status := "INTERNAL_ERROR", 500
	if c, ok := e.(Code); ok {
		code = string(c)
		switch code {
		case "ROLE_NOT_AUTHORIZED", "GRANT_SCOPE_MISMATCH", "DATA_SCOPE_MISMATCH", "AUTHORITY_BOUND_EXCEEDED", "GRANT_EXPIRED":
			status = 403
		case "WORKFLOW_NOT_FOUND", "ACTION_NOT_FOUND", "APPROVAL_NOT_FOUND":
			status = 404
		case "APPROVAL_INVALIDATED", "APPROVAL_EXPIRED", "APPROVAL_BINDING_MISMATCH", "IDEMPOTENCY_KEY_REUSE":
			status = 409
		case "REQUEST_BODY_TOO_LARGE":
			status = 413
		case "CONTENT_TYPE_NOT_JSON":
			status = 415
		case "AUDIT_PERSISTENCE_FAILED":
			status = 503
			code = "SERVICE_UNAVAILABLE"
		default:
			status = 400
			code = "INVALID_REQUEST"
		}
	}
	return r2Problem(status, code, corr, "")
}

func (s *R2Store) r2Body(r R2Call, schema string) (Object, error) {
	if r.ContentType != "application/json" {
		return nil, Code("CONTENT_TYPE_NOT_JSON")
	}
	if r.ContentLength > MaxJSON {
		return nil, Code("REQUEST_BODY_TOO_LARGE")
	}
	if r.Body == nil {
		return nil, invalid
	}
	if schema != "" {
		return s.profile.template.contracts.Decode(schema, r.Body)
	}
	v, e := Decode(r.Body)
	if e != nil {
		return nil, e
	}
	m, ok := v.(Object)
	if !ok {
		return nil, invalid
	}
	return m, nil
}

func (s *R2Store) Handle(ctx context.Context, r R2Call) R2Reply {
	corr := r.CorrelationID
	if !r2Correlation.MatchString(corr) {
		return r2Problem(400, "INVALID_CORRELATION_ID", "unavailable", "")
	}
	bad := func(status int, code string) R2Reply { return r2Problem(status, code, corr, "") }
	if s == nil || s.profile == nil || len(r.Path) > 256 {
		return bad(503, "SERVICE_UNAVAILABLE")
	}
	if r.Path == "/healthz" || r.Path == "/readyz" {
		if r.Method != "GET" {
			return bad(405, "METHOD_NOT_ALLOWED")
		}
		if r.HasBody {
			return bad(400, "INVALID_REQUEST")
		}
		if r.Path == "/healthz" {
			return r2Reply(200, Object{"status": "alive"})
		}
		if s.ready(ctx) != nil {
			return bad(503, "SERVICE_UNAVAILABLE")
		}
		return r2Reply(200, Object{"status": "ready"})
	}
	token := r.Authorization
	if !strings.HasPrefix(token, "Bearer ") {
		return bad(401, "AUTHENTICATION_REQUIRED")
	}
	i, ok := s.profile.registry.verify(strings.TrimPrefix(token, "Bearer "), time.Now())
	if !ok {
		return bad(401, "AUTHENTICATION_REQUIRED")
	}
	path := strings.Split(r.Path, "/")
	method := "POST"
	route := ""
	id := ""
	switch {
	case r.Path == "/v1/workflows":
		route = "start"
	case r.Path == "/v1/actions":
		route = "submit"
	case r.Path == "/v1/evidence/exports":
		route = "export"
	case len(path) == 5 && path[1] == "v1" && path[2] == "workflows" && path[4] == "revoke":
		route, id = "revoke", path[3]
	case len(path) == 4 && path[1] == "v1" && path[2] == "actions":
		route, id, method = "status", path[3], "GET"
	case len(path) == 5 && path[1] == "v1" && path[2] == "approvals" && path[4] == "decisions":
		route, id = "decide", path[3]
	default:
		return bad(404, "RESOURCE_NOT_FOUND")
	}
	if r.Method != method {
		return bad(405, "METHOD_NOT_ALLOWED")
	}
	if id != "" && (!r2ID.MatchString(id) || (route == "revoke" && !strings.HasPrefix(id, "wf_")) || (route == "status" && !strings.HasPrefix(id, "act_")) || (route == "decide" && !strings.HasPrefix(id, "approval_"))) {
		return bad(404, "RESOURCE_NOT_FOUND")
	}
	if route != "submit" && r.IdempotencyKey != "" {
		return bad(400, "INVALID_REQUEST")
	}
	if (route == "revoke" || route == "status") && (r.HasBody) {
		return bad(400, "INVALID_REQUEST")
	}

	switch route {
	case "start":
		if i.role != Issuer {
			return bad(403, "ROLE_NOT_AUTHORIZED")
		}
		m, e := s.r2Body(r, "workflow-start/v1")
		if e != nil {
			return r2Error(e, corr)
		}
		v, e := s.start(ctx, i, m)
		if e != nil {
			return r2Error(e, corr)
		}
		return r2Reply(201, Object{"schema_version": "workflow-start-result/v1", "workflow_id": v.WorkflowID, "grant_id": v.GrantID, "authority_context_sha256": v.AuthorityCommitment, "correlation_id": corr})
	case "revoke":
		if e := s.revoke(ctx, i, id); e != nil {
			return r2Error(e, corr)
		}
		return r2Reply(200, Object{"schema_version": "workflow-revoke-result/v1", "workflow_id": id, "status": "REVOKED", "correlation_id": corr})
	case "submit":
		if i.role != Caller {
			return bad(403, "ROLE_NOT_AUTHORIZED")
		}
		m, e := s.r2Body(r, "action-request/v1")
		if e != nil {
			return r2Error(e, corr)
		}
		v, e := s.submit(ctx, i, r.IdempotencyKey, m)
		if e != nil {
			return r2Error(e, corr)
		}
		if v.Status == "OUTCOME_UNKNOWN" {
			return r2Problem(503, "EXECUTION_OUTCOME_UNKNOWN", corr, v.ActionID)
		}
		status := 200
		if v.Status == "PENDING_APPROVAL" {
			status = 202
		}
		return r2Reply(status, r2Result(v, corr))
	case "status":
		v, e := s.status(ctx, i, id)
		if e != nil {
			return r2Error(e, corr)
		}
		return r2Reply(200, r2Result(v, corr))
	case "decide":
		if i.role != Reviewer {
			return bad(403, "ROLE_NOT_AUTHORIZED")
		}
		m, e := s.r2Body(r, "approval-decision/v1")
		if e != nil {
			return r2Error(e, corr)
		}
		state, e := s.decide(ctx, i, id, m)
		if e != nil {
			return r2Error(e, corr)
		}
		return r2Reply(200, Object{"schema_version": "approval-decision-result/v1", "approval_id": id, "state": state, "correlation_id": corr})
	case "export":
		if i.role != Reviewer && i.role != "ADMIN" {
			return bad(403, "ROLE_NOT_AUTHORIZED")
		}
		m, e := s.r2Body(r, "")
		if e != nil {
			return r2Error(e, corr)
		}
		id := str(m, "workflow_id")
		if len(m) != 1 || !r2ID.MatchString(id) || !strings.HasPrefix(id, "wf_") {
			return bad(400, "INVALID_REQUEST")
		}
		bundle, e := s.export(ctx, i, id)
		if e != nil {
			return r2Error(e, corr)
		}
		return R2Reply{Status: 200, Body: bundle.Result, Bundle: bundle}
	}
	return bad(404, "RESOURCE_NOT_FOUND")
}
func r2Result(v DurableResult, corr string) Object {
	m := Object{"schema_version": "action-result/v1", "action_id": v.ActionID, "status": v.Status, "decision": v.Effect, "reason_code": v.Reason, "correlation_id": corr}
	if v.ApprovalID != "" {
		m["approval_id"] = v.ApprovalID
	}
	return m
}
