package kernel

import (
	"reflect"
	"time"
)

// NarrowScope compares full trusted snapshots rather than accepting a caller's
// claimed digest. Constraints may be narrowed, never removed or broadened.
func NarrowScope(parent, child Object) error {
	widen := Code("DELEGATION_SCOPE_WIDENING")
	for _, k := range []string{"tenant_id", "workflow_type", "policy_id"} {
		if str(parent, k) != str(child, k) {
			return widen
		}
	}
	pc, cc := obj(parent, "authority_context"), obj(child, "authority_context")
	if !reflect.DeepEqual(pc["requesting_principal"], cc["requesting_principal"]) ||
		str(pc, "authority_source") != str(cc, "authority_source") {
		return widen
	}
	for _, k := range []string{"allowed_actions", "allowed_purposes", "allowed_destinations"} {
		if !subset(arr(child, k), arr(parent, k)) {
			return widen
		}
	}
	pr, cr := obj(parent, "resource_scope"), obj(child, "resource_scope")
	// Preserve every parent constraint, and refuse new unknown resource keys.
	if len(pr) != len(cr) {
		return widen
	}
	for key, pv := range pr {
		cv, ok := cr[key]
		if !ok || len(asValues(cv)) == 0 || !subset(asValues(cv), asValues(pv)) {
			return widen
		}
	}
	pd, cd := obj(parent, "data_scope"), obj(child, "data_scope")
	if sensitivity(str(cd, "maximum_sensitivity")) > sensitivity(str(pd, "maximum_sensitivity")) ||
		!subset(arr(cd, "allowed_fields"), arr(pd, "allowed_fields")) ||
		!subset(arr(cd, "allowed_categories"), arr(pd, "allowed_categories")) ||
		!subset(arr(pd, "denied_fields"), arr(cd, "denied_fields")) ||
		(flag(cd, "bulk_access") && !flag(pd, "bulk_access")) {
		return widen
	}
	for _, k := range []string{"max_records_per_action", "max_bytes_per_action"} {
		if integer(cd, k) > integer(pd, k) {
			return widen
		}
	}
	pb, cb := obj(parent, "authority_bounds"), obj(child, "authority_bounds")
	for _, k := range []string{"max_action_count", "max_total_records", "max_total_bytes", "max_delegation_depth", "max_fan_out"} {
		if integer(cb, k) > integer(pb, k) {
			return widen
		}
	}
	pn, cn := obj(pb, "numeric_limits"), obj(cb, "numeric_limits")
	if len(pn) != len(cn) {
		return widen
	}
	for n, pv := range pn {
		pvInt, pok := pv.(int64)
		cv, ok := cn[n].(int64)
		if !pok || !ok || cv < 0 || pvInt < 0 || cv > pvInt {
			return widen
		}
	}
	pe, e := time.Parse(time.RFC3339Nano, str(parent, "expires_at"))
	if e != nil {
		return widen
	}
	ce, e := time.Parse(time.RFC3339Nano, str(child, "expires_at"))
	if e != nil || ce.After(pe) {
		return widen
	}
	return nil
}

func appendDelegation(key []byte, parent, child Object, now time.Time) error {
	if e := NarrowScope(parent, child); e != nil {
		return e
	}
	pc, cc := obj(parent, "authority_context"), obj(child, "authority_context")
	if len(arr(cc, "delegation_chain")) != 0 {
		return Code("AUTHORITY_CONTEXT_INVALID")
	}
	chain := arr(pc, "delegation_chain")
	depth := int64(len(chain) + 1)
	if depth > 8 || depth > integer(obj(parent, "authority_bounds"), "max_delegation_depth") ||
		depth > integer(obj(child, "authority_bounds"), "max_delegation_depth") {
		return Code("DELEGATION_DEPTH_EXCEEDED")
	}
	from, to := str(obj(pc, "acting_actor"), "actor_id"), str(obj(cc, "acting_actor"), "actor_id")
	if from == to {
		return Code("DELEGATION_SCOPE_WIDENING")
	}
	for _, v := range chain {
		h := v.(Object)
		if str(h, "delegator_id") == to || str(h, "delegate_id") == to {
			return Code("DELEGATION_SCOPE_WIDENING")
		}
	}
	// Commit the full child scope with an empty chain; chain lineage is separately bound in authority digest.
	d, e := Commitment(key, "delegation-scope/v1", child)
	if e != nil {
		return e
	}
	hop := Object{"delegator_id": from, "delegate_id": to, "scope_sha256": d, "issued_at": now.UTC().Format(time.RFC3339Nano), "expires_at": str(child, "expires_at")}
	cc["delegation_chain"] = append(append([]any(nil), chain...), hop)
	return nil
}
