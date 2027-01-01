package kernel

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"regexp"
	"sync"
	"time"
)

// Identity is a trusted integration input, never decoded from action JSON.
// Authentication of these identities belongs to the R2 transport boundary.
type Identity struct{ Tenant, Actor, Role string }

const (
	Issuer   = "ISSUER"
	Caller   = "CALLER"
	Reviewer = "REVIEWER"
)

type catalogEntry struct {
	definition, profile Object
	digest              string
}
type grant struct {
	scope                             Object
	hash, authorityHash, workflow, id string
	expiry                            time.Time
	revoked                           bool
}
type approval struct {
	id, tenant, workflow, grant, actor, binding, key, requestHash, reviewer, state string
	expiry                                                                         time.Time
}
type actionRecord struct {
	requestHash string
	result      Assessment
}
type intKey struct{ tenant, actor, workflow, key string }

// Assessment is control-only. ALLOW does not mean a downstream dispatch has
// occurred. No payload, fact value, resource value or adapter credentials are
// exposed. A production executor must not use this preview as a dispatch token.
type Assessment struct {
	Effect, Reason, RuleID, ApprovalID, RequestCommitment, BindingCommitment string
}
type Workflow struct{ WorkflowID, GrantID, AuthorityCommitment string }
type ApprovalStatus struct{ ID, State string }

type Kernel struct {
	mu        sync.Mutex
	contracts *Contracts
	policy    *Policy
	actions   map[string]catalogEntry
	grants    map[string]*grant
	approvals map[string]*approval
	records   map[intKey]actionRecord
	key       []byte
	now       func() time.Time
}

var actionRE = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)
var keyRE = regexp.MustCompile(`^[!-~]{1,128}$`)

func validAction(s string) bool { return len(s) >= 3 && len(s) <= 128 && actionRE.MatchString(s) }
func allowedIdentity(i Identity, role string) bool {
	return i.Tenant != "" && i.Actor != "" && i.Role == role
}
func randomID(prefix string) (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", Code("AUDIT_PERSISTENCE_FAILED")
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func sensitivity(s string) int {
	switch s {
	case "D0_PUBLIC":
		return 0
	case "D1_INTERNAL":
		return 1
	case "D2_CUSTOMER_CONFIDENTIAL":
		return 2
	case "D3_RESTRICTED":
		return 3
	}
	return 99
}

// New creates an explicitly volatile, offline assessment kernel from trusted
// repository configuration. No credentials, endpoint URLs or adapters exist.
func New(c *Contracts, policy io.Reader, catalog io.Reader, profiles []io.Reader, evidenceKey []byte) (*Kernel, error) {
	if c == nil || len(evidenceKey) < 32 {
		return nil, invalid
	}
	p, e := c.LoadPolicy(policy)
	if e != nil {
		return nil, e
	}
	cat, e := c.Decode("action-catalog/v1", catalog)
	if e != nil {
		return nil, e
	}
	ps := map[string]Object{}
	for _, r := range profiles {
		prof, e := c.Decode("data-access-profile/v1", r)
		if e != nil {
			return nil, e
		}
		id := str(prof, "profile_id")
		if ps[id] != nil {
			return nil, invalid
		}
		seen := map[string]bool{}
		for _, v := range arr(prof, "field_rules") {
			f := v.(Object)
			n := str(f, "field")
			if seen[n] || sensitivity(str(f, "sensitivity")) > sensitivity(str(prof, "maximum_sensitivity")) {
				return nil, invalid
			}
			seen[n] = true
		}
		ps[id] = prof
	}
	k := &Kernel{contracts: c, policy: p, actions: map[string]catalogEntry{}, grants: map[string]*grant{}, approvals: map[string]*approval{}, records: map[intKey]actionRecord{}, key: append([]byte(nil), evidenceKey...), now: time.Now}
	for _, v := range arr(cat, "actions") {
		a := v.(Object)
		name := str(a, "name")
		prof := ps[str(a, "data_access_profile_id")]
		if !validAction(name) || prof == nil || k.actions[name].definition != nil {
			return nil, invalid
		}
		if (str(a, "impact_class") == "I0_METADATA" || str(a, "impact_class") == "I1_READ") && flag(a, "mutating") {
			return nil, invalid
		}
		if sensitivity(str(a, "data_sensitivity")) > sensitivity(str(prof, "maximum_sensitivity")) {
			return nil, invalid
		}
		d, e := Digest(Object{"definition": a, "profile": prof})
		if e != nil {
			return nil, e
		}
		k.actions[name] = catalogEntry{a, prof, d}
	}
	return k, nil
}

// StartWorkflow accepts only a trusted issuer. Delegation requires verified
// ancestor scope snapshots and transactional parent accounting, not just hashes;
// this initial slice explicitly refuses nonempty chains.
func (k *Kernel) StartWorkflow(i Identity, r io.Reader) (Workflow, error) {
	if !allowedIdentity(i, Issuer) {
		return Workflow{}, Code("ROLE_NOT_AUTHORIZED")
	}
	m, e := k.contracts.Decode("workflow-start/v1", r)
	if e != nil {
		return Workflow{}, e
	}
	if str(m, "tenant_id") != i.Tenant {
		return Workflow{}, Code("GRANT_SCOPE_MISMATCH")
	}
	ctx := obj(m, "authority_context")
	if len(arr(ctx, "delegation_chain")) != 0 {
		return Workflow{}, Code("AUTHORITY_CONTEXT_INVALID")
	}
	exp, e := time.Parse(time.RFC3339Nano, str(m, "expires_at"))
	if e != nil {
		return Workflow{}, invalid
	}
	m["expires_at"] = exp.UTC().Format(time.RFC3339Nano)
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.now().Before(exp) {
		return Workflow{}, Code("GRANT_EXPIRED")
	}
	if len(k.grants) >= 4096 {
		return Workflow{}, Code("AUTHORITY_BOUND_EXCEEDED")
	}
	if str(m, "policy_id") != k.policy.id {
		return Workflow{}, Code("POLICY_NOT_FOUND")
	}
	for _, a := range arr(m, "allowed_actions") {
		if k.actions[a.(string)].definition == nil {
			return Workflow{}, Code("ACTION_NOT_REGISTERED")
		}
	}
	w, e := randomID("wf_")
	if e != nil {
		return Workflow{}, e
	}
	id, e := randomID("grant_")
	if e != nil {
		return Workflow{}, e
	}
	d, e := Commitment(k.key, "grant/v1", m)
	if e != nil {
		return Workflow{}, e
	}
	ah, e := Commitment(k.key, "authority/v1", ctx)
	if e != nil {
		return Workflow{}, e
	}
	k.grants[id] = &grant{scope: m, hash: d, authorityHash: ah, workflow: w, id: id, expiry: exp}
	return Workflow{w, id, ah}, nil
}

func (k *Kernel) Revoke(i Identity, id string) error {
	if !allowedIdentity(i, Issuer) {
		return Code("ROLE_NOT_AUTHORIZED")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	g := k.grants[id]
	if g == nil || str(g.scope, "tenant_id") != i.Tenant {
		return Code("GRANT_NOT_FOUND")
	}
	g.revoked = true
	for _, a := range k.approvals {
		if a.grant == id && (a.state == "PENDING" || a.state == "APPROVED") {
			a.state = "INVALIDATED"
		}
	}
	return nil
}

func asValues(v any) []any {
	switch x := v.(type) {
	case string:
		return []any{x}
	case []any:
		return x
	}
	return nil
}

// Every submitted resource key is constrained; every mandatory projection key
// is present. Unknown required keys, missing grant keys and empty arrays deny.
func resourceAllowed(req, scope Object, required []any) bool {
	for _, key := range required {
		if _, ok := req[key.(string)]; !ok {
			return false
		}
	}
	for key, v := range req {
		a, b := asValues(v), asValues(scope[key])
		if len(a) == 0 || len(b) == 0 || !subset(a, b) {
			return false
		}
	}
	return true
}

func deny(reason string) Assessment { return Assessment{Effect: "DENY", Reason: reason} }

func (k *Kernel) context(i Identity, m Object) (*grant, catalogEntry, Assessment) {
	if str(m, "tenant_id") != i.Tenant {
		return nil, catalogEntry{}, deny("GRANT_SCOPE_MISMATCH")
	}
	g := k.grants[str(m, "grant_id")]
	if g == nil || str(g.scope, "tenant_id") != i.Tenant {
		return nil, catalogEntry{}, deny("GRANT_NOT_FOUND")
	}
	if g.workflow != str(m, "workflow_id") || str(obj(obj(g.scope, "authority_context"), "acting_actor"), "actor_id") != i.Actor {
		return nil, catalogEntry{}, deny("GRANT_SCOPE_MISMATCH")
	}
	if g.revoked {
		return nil, catalogEntry{}, deny("GRANT_REVOKED")
	}
	if !k.now().Before(g.expiry) {
		return nil, catalogEntry{}, deny("GRANT_EXPIRED")
	}
	a := k.actions[str(m, "action")]
	if a.definition == nil {
		return nil, catalogEntry{}, deny("ACTION_NOT_REGISTERED")
	}
	if !has(arr(g.scope, "allowed_actions"), str(m, "action")) {
		return nil, catalogEntry{}, deny("ACTION_NOT_IN_GRANT")
	}
	if !has(arr(g.scope, "allowed_purposes"), str(m, "purpose")) {
		return nil, catalogEntry{}, deny("PURPOSE_NOT_AUTHORIZED")
	}
	if !has(arr(g.scope, "allowed_destinations"), str(m, "destination")) {
		return nil, catalogEntry{}, deny("DESTINATION_NOT_AUTHORIZED")
	}
	if !resourceAllowed(obj(m, "resource"), obj(g.scope, "resource_scope"), arr(obj(a.definition, "authorization_projection"), "resource_keys")) {
		return nil, catalogEntry{}, deny("RESOURCE_SCOPE_MISMATCH")
	}
	if integer(obj(g.scope, "authority_bounds"), "max_action_count") == 0 || integer(obj(g.scope, "authority_bounds"), "max_fan_out") == 0 {
		return nil, catalogEntry{}, deny("AUTHORITY_BOUND_EXCEEDED")
	}
	return g, a, Assessment{}
}

// Synthetic pack facts are extracted from schema-checked payloads by trusted
// code. This is the only implemented pack; arbitrary pack names never select code.
func factsFor(a catalogEntry, m Object) (Object, error) {
	p := obj(m, "payload")
	var facts Object
	switch str(a.definition, "fact_extractor") {
	case "conformance_read_facts":
		if str(a.definition, "payload_schema_id") != "conformance-read/v1" || len(p) != 1 {
			return nil, Code("ACTION_SCHEMA_INVALID")
		}
		v, ok := p["value"].(string)
		if !ok || len(v) > 4096 {
			return nil, Code("ACTION_SCHEMA_INVALID")
		}
		facts = Object{}
	case "conformance_write_facts":
		if str(a.definition, "payload_schema_id") != "conformance-write/v1" || len(p) != 1 {
			return nil, Code("ACTION_SCHEMA_INVALID")
		}
		n, ok := p["increment"].(int64)
		if !ok || n < 0 {
			return nil, Code("ACTION_SCHEMA_INVALID")
		}
		facts = Object{"increment": n}
	default:
		return nil, Code("FACT_EXTRACTION_FAILED")
	}
	for _, key := range arr(obj(a.definition, "authorization_projection"), "fact_keys") {
		if _, ok := facts[key.(string)]; !ok {
			return nil, Code("FACT_EXTRACTION_FAILED")
		}
	}
	return facts, nil
}

func checkData(a catalogEntry, g *grant, m Object) string {
	d, p := obj(g.scope, "data_scope"), a.profile
	if sensitivity(str(a.definition, "data_sensitivity")) > sensitivity(str(d, "maximum_sensitivity")) {
		return "DATA_SENSITIVITY_EXCEEDED"
	}
	if !has(arr(p, "allowed_purposes"), str(m, "purpose")) {
		return "PURPOSE_NOT_AUTHORIZED"
	}
	if !has(arr(p, "allowed_destinations"), str(m, "destination")) {
		return "DESTINATION_NOT_AUTHORIZED"
	}
	rd := obj(m, "requested_data")
	if rd == nil {
		if str(a.definition, "impact_class") == "I1_READ" {
			return "DATA_SCOPE_MISMATCH"
		}
		return ""
	}
	n := integer(rd, "max_records")
	if n > integer(d, "max_records_per_action") || n > integer(p, "default_max_records") || n > integer(obj(g.scope, "authority_bounds"), "max_total_records") {
		return "DATA_DISCLOSURE_BOUND_EXCEEDED"
	}
	if n > 1 && (!flag(d, "bulk_access") || str(p, "bulk_access") != "EXPLICIT_ONLY") {
		return "BULK_ACCESS_NOT_AUTHORIZED"
	}
	if !subset(arr(rd, "categories"), arr(d, "allowed_categories")) {
		return "DATA_FIELD_NOT_AUTHORIZED"
	}
	for _, field := range arr(rd, "fields") {
		found := false
		for _, raw := range arr(p, "field_rules") {
			f := raw.(Object)
			if f["field"] != field {
				continue
			}
			found = true
			if has(arr(d, "denied_fields"), field) || str(f, "disclosure") == "DENY" || sensitivity(str(f, "sensitivity")) > sensitivity(str(d, "maximum_sensitivity")) || (!has(arr(d, "allowed_fields"), field) && !has(arr(d, "allowed_categories"), f["category"])) {
				return "DATA_FIELD_NOT_AUTHORIZED"
			}
		}
		if !found {
			return "DATA_FIELD_NOT_AUTHORIZED"
		}
	}
	// Sensitive profiles require explicit fields, source projection capability,
	// and no category-only request. Response enforcement remains unimplemented.
	if sensitivity(str(a.definition, "data_sensitivity")) >= 2 {
		if len(arr(rd, "fields")) == 0 || (str(p, "source_projection") != "REQUIRED" && str(p, "source_projection") != "PREFERRED") {
			return "DATA_SCOPE_MISMATCH"
		}
	}
	return ""
}

// Assess evaluates a synthetic request, creates a pending review if required,
// and returns a control decision only. No usage counter is consumed because no
// disclosure or dispatch is possible. Do not interpret ALLOW as a capability.
func (k *Kernel) Assess(i Identity, key string, r io.Reader) (Assessment, error) {
	if !allowedIdentity(i, Caller) {
		return deny("ROLE_NOT_AUTHORIZED"), Code("ROLE_NOT_AUTHORIZED")
	}
	if !keyRE.MatchString(key) {
		return deny("IDEMPOTENCY_KEY_REQUIRED"), Code("IDEMPOTENCY_KEY_REQUIRED")
	}
	m, e := k.contracts.Decode("action-request/v1", r)
	if e != nil {
		return Assessment{}, e
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	// Authenticate the referenced workflow before looking up idempotency state.
	// A same-identity request mutation invalidates the prior review even when
	// the mutated scope would itself fail subsequent authorization.
	existing := k.grants[str(m, "grant_id")]
	if existing == nil || str(existing.scope, "tenant_id") != i.Tenant {
		return deny("GRANT_NOT_FOUND"), nil
	}
	if str(m, "tenant_id") != i.Tenant || existing.workflow != str(m, "workflow_id") ||
		str(obj(obj(existing.scope, "authority_context"), "acting_actor"), "actor_id") != i.Actor {
		return deny("GRANT_SCOPE_MISMATCH"), nil
	}
	h, e := Commitment(k.key, "request/v1", m)
	if e != nil {
		return Assessment{}, e
	}
	ik := intKey{i.Tenant, i.Actor, existing.workflow, key}
	if prior, ok := k.records[ik]; ok && prior.requestHash != h {
		if p := k.approvals[prior.result.ApprovalID]; p != nil && (p.state == "APPROVED" || p.state == "PENDING") {
			p.state = "INVALIDATED"
		}
		return deny("IDEMPOTENCY_KEY_REUSE"), nil
	}
	g, a, denied := k.context(i, m)
	if denied.Effect != "" {
		return denied, nil
	}
	facts, e := factsFor(a, m)
	if e != nil {
		return deny(e.Error()), nil
	}
	if e = k.contracts.Validate("facts/v1", facts); e != nil {
		return deny("FACT_EXTRACTION_FAILED"), nil
	}
	if n, ok := facts["increment"].(int64); ok {
		bound, exists := obj(obj(g.scope, "authority_bounds"), "numeric_limits")["conformance_increment"].(int64)
		if !exists || n > bound {
			return deny("AUTHORITY_BOUND_EXCEEDED"), nil
		}
	}
	if reason := checkData(a, g, m); reason != "" {
		return deny(reason), nil
	}
	authority := obj(g.scope, "authority_context")
	inputs := map[string]Object{
		"facts":     facts,
		"actor":     obj(authority, "acting_actor"),
		"principal": obj(authority, "requesting_principal"),
		"authority": {"authority_source": str(authority, "authority_source"), "delegation_depth": int64(len(arr(authority, "delegation_chain")))},
		"workflow":  {"workflow_type": str(g.scope, "workflow_type"), "tenant_id": i.Tenant},
		"grant":     {"grant_id": g.id},
		"action":    {"name": str(m, "action"), "impact_class": str(a.definition, "impact_class"), "mutating": flag(a.definition, "mutating")},
		"data":      {"sensitivity": str(a.definition, "data_sensitivity"), "purpose": str(m, "purpose"), "destination": str(m, "destination")},
		"approval":  {},
	}
	decision := k.policy.evaluate(str(m, "action"), str(a.definition, "impact_class"), str(a.definition, "data_sensitivity"), inputs)
	fh, e := Commitment(k.key, "facts/v1", facts)
	if e != nil {
		return Assessment{}, e
	}
	binding, e := Commitment(k.key, "approval-binding/v1", Object{"request": h, "grant": g.hash, "authority": g.authorityHash, "definition": a.digest, "policy": k.policy.digest, "facts": fh, "workflow": g.workflow, "actor": i.Actor, "tenant": i.Tenant})
	if e != nil {
		return Assessment{}, e
	}
	out := Assessment{Effect: decision.Effect, Reason: decision.Reason, RuleID: decision.RuleID, RequestCommitment: h, BindingCommitment: binding}
	if prior, ok := k.records[ik]; ok {
		if prior.result.BindingCommitment != binding {
			if p := k.approvals[prior.result.ApprovalID]; p != nil {
				p.state = "INVALIDATED"
			}
			return deny("APPROVAL_BINDING_MISMATCH"), nil
		}
		if p := k.approvals[prior.result.ApprovalID]; p != nil {
			if !k.now().Before(p.expiry) && (p.state == "PENDING" || p.state == "APPROVED") {
				p.state = "EXPIRED"
			}
			if p.state == "INVALIDATED" || p.state == "REJECTED" || p.state == "EXPIRED" {
				return deny("APPROVAL_" + p.state), nil
			}
		}
		return prior.result, nil
	}
	if decision.Effect == "REQUIRE_APPROVAL" {
		id, e := randomID("approval_")
		if e != nil {
			return Assessment{}, e
		}
		exp := k.now().Add(5 * time.Minute)
		if g.expiry.Before(exp) {
			exp = g.expiry
		}
		k.approvals[id] = &approval{id: id, tenant: i.Tenant, workflow: g.workflow, grant: g.id, actor: i.Actor, binding: binding, key: key, requestHash: h, state: "PENDING", expiry: exp}
		out.ApprovalID = id
	}
	// Bound volatile memory independently of the grant's future usage counters.
	if len(k.records) >= 4096 {
		if out.ApprovalID != "" {
			delete(k.approvals, out.ApprovalID)
		}
		return deny("AUTHORITY_BOUND_EXCEEDED"), nil
	}
	k.records[ik] = actionRecord{h, out}
	return out, nil
}

func (k *Kernel) Review(i Identity, id string, approve bool) (ApprovalStatus, error) {
	if !allowedIdentity(i, Reviewer) {
		return ApprovalStatus{}, Code("ROLE_NOT_AUTHORIZED")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	a := k.approvals[id]
	if a == nil || a.tenant != i.Tenant {
		return ApprovalStatus{}, Code("APPROVAL_NOT_FOUND")
	}
	if a.actor == i.Actor {
		return ApprovalStatus{}, Code("APPROVAL_REQUESTER_REVIEWER_CONFLICT")
	}
	if a.state != "PENDING" {
		return ApprovalStatus{}, Code("APPROVAL_INVALIDATED")
	}
	if !k.now().Before(a.expiry) {
		a.state = "EXPIRED"
		return ApprovalStatus{id, a.state}, Code("APPROVAL_EXPIRED")
	}
	g := k.grants[a.grant]
	if g == nil || g.revoked || !k.now().Before(g.expiry) {
		a.state = "INVALIDATED"
		return ApprovalStatus{id, a.state}, Code("APPROVAL_INVALIDATED")
	}
	a.reviewer = i.Actor
	if approve {
		a.state = "APPROVED"
	} else {
		a.state = "REJECTED"
	}
	// CONSUMED is deliberately not exposed: it requires a durable unique
	// dispatch guard and revalidation transaction, which are not in this slice.
	return ApprovalStatus{id, a.state}, nil
}
