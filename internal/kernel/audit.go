package kernel

import (
	"strings"
	"time"
)

// VerifyAuditMaterials verifies a sequence against an independently supplied
// expected count and final digest. This is fixture-level chain verification;
// no evidence export, anchoring, or claim of immutability is made.
func VerifyAuditMaterials(materials []Object, expectedCount int, expectedFinal string) error {
	if expectedCount <= 0 || len(materials) != expectedCount || len(expectedFinal) != 64 {
		return Code("AUDIT_CHAIN_MISMATCH")
	}
	prev := strings.Repeat("0", 64)
	var workflow, tenant string
	ids := map[string]bool{}
	for i, m := range materials {
		if i == 0 {
			workflow = str(m, "workflow_id")
			tenant = str(m, "tenant_id")
		}
		id := str(m, "event_id")
		if workflow == "" || tenant == "" || id == "" || ids[id] || str(m, "schema_version") != "audit-hash-material/v1" ||
			str(m, "workflow_id") != workflow || str(m, "tenant_id") != tenant || integer(m, "sequence") != int64(i+1) || str(m, "previous_event_sha256") != prev {
			return Code("AUDIT_CHAIN_MISMATCH")
		}
		t, e := time.Parse(time.RFC3339Nano, str(m, "occurred_at"))
		if e != nil || str(m, "occurred_at") != t.UTC().Format(time.RFC3339Nano) {
			return Code("AUDIT_CHAIN_MISMATCH")
		}
		ids[id] = true
		prev, e = Digest(m)
		if e != nil {
			return e
		}
	}
	if prev != expectedFinal {
		return Code("AUDIT_CHAIN_MISMATCH")
	}
	return nil
}
