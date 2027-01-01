package kernel

import (
	"io"
	"reflect"
	"sort"
	"strings"
)

type Policy struct {
	id, version, digest string
	rules               []Object
	source              Object
}
type Decision struct{ Effect, Reason, RuleID, PolicyDigest string }

func (c *Contracts) LoadPolicy(r io.Reader) (*Policy, error) {
	m, e := c.Decode("policy/v1", r)
	if e != nil {
		return nil, Code("POLICY_INVALID")
	}
	d, e := Digest(m)
	if e != nil {
		return nil, e
	}
	p := &Policy{id: str(m, "policy_id"), version: str(m, "version"), digest: d, source: m}
	seen := map[string]bool{}
	for _, raw := range arr(m, "rules") {
		rule := raw.(Object)
		id := str(rule, "rule_id")
		if seen[id] {
			return nil, Code("POLICY_INVALID")
		}
		seen[id] = true
		// Only a single trailing segment wildcard is implemented in R1.
		// Reject unsupported patterns atomically; never broaden an exact rule.
		a := str(rule, "action")
		if strings.Contains(a, "*") && !(a == "*" || (strings.HasSuffix(a, ".*") && strings.Count(a, "*") == 1 && validAction(strings.TrimSuffix(a, ".*")+".x"))) {
			return nil, Code("POLICY_INVALID")
		}
		if a != "" && !strings.Contains(a, "*") && !validAction(a) {
			return nil, Code("POLICY_INVALID")
		}
		for _, raw := range arr(rule, "predicates") {
			pr := raw.(Object)
			op := str(pr, "operator")
			v, present := pr["value"]
			switch op {
			case "PRESENT", "ABSENT":
				if present {
					return nil, Code("POLICY_INVALID")
				}
			case "INT_GTE", "INT_LTE":
				if _, ok := v.(int64); !ok {
					return nil, Code("POLICY_INVALID")
				}
			case "IN", "NOT_IN":
				if _, ok := v.([]any); !ok {
					return nil, Code("POLICY_INVALID")
				}
			case "CONTAINS":
				if _, ok := v.(string); !ok {
					return nil, Code("POLICY_INVALID")
				}
			case "EQ", "NEQ":
				if !present {
					return nil, Code("POLICY_INVALID")
				}
			default:
				return nil, Code("POLICY_INVALID")
			}
		}
		p.rules = append(p.rules, rule)
	}
	sort.Slice(p.rules, func(i, j int) bool {
		a, b := p.rules[i], p.rules[j]
		if integer(a, "priority") == integer(b, "priority") {
			return str(a, "rule_id") < str(b, "rule_id")
		}
		return integer(a, "priority") > integer(b, "priority")
	})
	return p, nil
}

func actionMatches(pattern, name string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, ".*") {
		prefix := strings.TrimSuffix(pattern, "*")
		return strings.HasPrefix(name, prefix) && len(name) > len(prefix)
	}
	return pattern == name
}

// predicate uses typed comparisons; missing values do not satisfy negative
// comparisons. Type mismatch never authorizes, including NEQ and NOT_IN.
func predicate(p Object, inputs map[string]Object) bool {
	v, exists := inputs[str(p, "source")][str(p, "key")]
	want := p["value"]
	switch str(p, "operator") {
	case "PRESENT":
		return exists
	case "ABSENT":
		return !exists
	}
	if !exists {
		return false
	}
	switch str(p, "operator") {
	case "EQ", "NEQ":
		if reflect.TypeOf(v) != reflect.TypeOf(want) {
			return false
		}
		equal := reflect.DeepEqual(v, want)
		if str(p, "operator") == "EQ" {
			return equal
		}
		return !equal
	case "IN", "NOT_IN":
		s, ok := v.(string)
		if !ok {
			return false
		}
		in := has(want.([]any), s)
		if str(p, "operator") == "IN" {
			return in
		}
		return !in
	case "INT_GTE", "INT_LTE":
		n, ok := v.(int64)
		if !ok {
			return false
		}
		w := want.(int64)
		if str(p, "operator") == "INT_GTE" {
			return n >= w
		}
		return n <= w
	case "CONTAINS":
		a, ok := v.([]any)
		return ok && has(a, want)
	}
	return false
}

func (p *Policy) evaluate(name, impact, sensitivity string, inputs map[string]Object) Decision {
	for _, r := range p.rules {
		if !actionMatches(str(r, "action"), name) {
			continue
		}
		if a, ok := r["impact_classes"].([]any); ok && !has(a, impact) {
			continue
		}
		if a, ok := r["data_sensitivities"].([]any); ok && !has(a, sensitivity) {
			continue
		}
		match := true
		for _, pr := range arr(r, "predicates") {
			if !predicate(pr.(Object), inputs) {
				match = false
				break
			}
		}
		if match {
			return Decision{str(r, "effect"), str(r, "reason_code"), str(r, "rule_id"), p.digest}
		}
	}
	return Decision{"DENY", "POLICY_DEFAULT_DENY", "", p.digest}
}
