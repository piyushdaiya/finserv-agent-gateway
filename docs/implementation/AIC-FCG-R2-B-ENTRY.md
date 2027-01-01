# R2-B implementation entry — proposed review packet

**State: HOLD — entry prerequisites outstanding, no implementation or operational test performed.** This is public source-bound product-local preparation, not a release. R1.4 consolidated PR #5 merged commit 08de5cc0bcdfb6aaf54132387c581992a1bb4d37, reviewed candidate head 30fce4061ce6c59093ec3f9683a89357c3dd7899, previously qualified tree bd7e6ab08bd7731f03c868beb3abbfe4e284a388. GitHub compare reports no changed files from candidate head to merge; main identical to merge at inspection. Human GitHub APPROVED review was recorded on PR #5 before merge; review body empty, so scope of security/dependency review and branch-protection evidence not inferred. Verify exact merged tree locally and record S2 disposition. All 13 residual IDs OPEN, 63/76 mapped, full acceptance HOLD.

## Local product decisions requiring acceptance

- [ADR 0010 — Trusted identity and entitlement](../adr/0010-r2-trusted-identity-and-entitlement.md)
- [ADR 0011 — HTTP contract and resource authorization](../adr/0011-r2-http-contract-and-resource-authorization.md) (explicit success schema/error/status/role delta; actual canonical OpenAPI/schema edits and manifest requalification in R2-B after approval)
- [ADR 0012 — Minimized persistence and offline decision replay](../adr/0012-r2-minimized-persistence-and-decision-replay.md)
- [ADR 0013 — Single broker, verified HTTPS and isolated operations](../adr/0013-r2-broker-verified-https-and-operations.md)

The baseline manifest remains unchanged because these are proposed new ADRs, not accepted normative amendments; when accepted, update baseline/versioned manifest and affected contracts through reviewed implementation PR with receipts. Design selection does not substitute for data minimization evidence. No weakening of mandatory case or hidden role/status change. A later accepted ADR explicitly supersedes conflicting normative text; implementation requalification after any changed baseline.

## Entry checklist

- [x] R1 source PR merged, GitHub recorded approval, no compared file differences, merged main ref observed.
- [ ] Local exact merged tree confirmation (Git tree SHA) and S2 evidence: human security-focused review, dependency/license review, exact-head required checks, branch protection/rules and no unreviewed waivers. No signed or independent R5 assurance inferred.
- [ ] Qualified human reviews proposed ADRs/contract delta, owner accepts, reviewer disposition and merge of product-local decision PR recorded. If CORE-025/replay conflict or any required contract choice remains unresolved, hold implementation. Explicitly do not accept raw storage as encryption-only.
- [ ] Read-only host/tool/image/DB capacity preflight with no secrets. Operator approves new isolated synthetic database and actual HTTPS fixture, no reuse or mutation of legacy R1 DB or other services. Pin compiler/security disposition and approved dependency graph.
- [ ] Source branch from exact accepted main, machine-readable scope and implementation plan; actual code candidate and owner-local/hosted evidence are subsequent. No code or database mutation in this packet.

## R2-B implementation handoff order (one implementation package, not serial feature releases)

1. Amend canonical OpenAPI/response/error schemas and normative docs/manifest based on accepted ADR, validate dialect/reference compatibility and baseline fixtures.
2. Compose authenticated HTTP service and trusted registry, strict parser, tenant-scoped internal lookup and workflow revoke/reviewer roles; explicit authorization middleware.
3. Implement clean minimized profile/store and durable broker, replay/evidence typed facts/commitments, separate raw fixture harness. Preserve common evaluation and R1 regression; never silently weaken policy or acceptance.
4. Implement verified HTTPS read/write counter conformance fixture and bounded client, no redispatch. Actual TLS/identity/deny/unknown tests, approval and transactional concurrency, safe repeat result.
5. Source-bound tests/receipts: nine residual cases CORE-025, DATA-009, SEC-004, SEC-006, SEC-007, SEC-008, SEC-011, SEC-014, SEC-020 only close if direct evidence passes; rerun prior 63; 72/76 conditional. Remainings SEC-016, SEC-017, SEC-018, SEC-024 OPEN until relevant later integration/assurance/release gate. Full R1/full release remains HOLD.

No production data, payment initiation, live side effects, agents/LLMs or public listener. No test result fabricated. No source changes before product decisions accepted.
