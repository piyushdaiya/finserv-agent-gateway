# AIC-FCG-R1 — offline governance core, initial candidate

Status: **HOLD — exact Go toolchain and full core acceptance not yet qualified.**

Canonical design base: `7a1904f0852f596a2509d7063d2a2e0b69c395d7`, tree
`c4722ebe32604f7b43205114b0346037abf7ee33`.
No existing schema, API, acceptance case, manifest or security workflow is changed.
This is an additive implementation increment, not a release or a change to the
normative baseline. The previous design remains authoritative.

## Implemented in candidate source (Go tests still to run)

- Bounded strict integer JSON, duplicate-key detection, Unicode scalar handling
  and deterministic canonical UTF-8 JSON.
- Pinned schema vocabulary validation, rejection of extra normative fields, and
  offline policy activation (typed predicates, priority/tie ordering, default deny).
- Trusted integration identity, direct issuer workflow/grant creation, tenant,
  action, actor, purpose, destination, resource and initial numeric-bound checks.
- Synthetic conformance-only fact extraction and data profile entitlement checks.
- Keyed request, authority and fact commitments; approval binding, tenant and
  actor separation, expiry, revocation/invalidation, volatile idempotency.
- Offline audit material fixture hashing and externally anchored count/final
  digest checks for tampering; no network calls.
- No HTTP endpoints, no credentials, no model, no real financial workflow,
  no adapter or dispatch API. A policy ALLOW is an assessment, not execution.

## Conservative implementation decisions and restrictions

The baseline pins Go 1.26.7. The initial module uses only its standard library.
All incoming numeric values are signed 64-bit integers; floating point, exponent
notation, surrogate-only escapes, depth >48 and bodies >1 MiB are refused. This
is a narrower, fail-closed profile; review and explicitly ratify its compatibility
before a public API release. Policy action patterns accept exact names, global
asterisk or a trailing namespace wildcard only. Missing or type-incompatible
facts do not satisfy negative predicates. The policy metadata vocabulary in this
initial slice is a bounded subset populated from trusted state; expanding that
vocabulary is an explicit next task, not authority inferred from free text.

The trusted identity argument represents an authenticated upstream integration,
not an authentication mechanism. No production transport, persistent issuer,
or reviewer service is provided. Direct grants only: any nonempty delegation
chain fails closed because its scope hashes alone are not enough to establish
ancestor scopes or transactional parent limits. Proof of delegation remains open.

Assessments are volatile, bounded to 4096 records and direct grants to 4096.
Only initial numeric, record and fan-out checks are made; no cumulative action,
record, byte, or delegation accounting is claimed. No adapter can run, even
after human review. Approval state is intentionally not consumed and no
downstream dispatch guard is implemented. Expiration of the review uses five
minutes, capped by grant expiry; it is a synthetic candidate choice, not a
normative production timeout. The result is internal, not the frozen API DTO.

Requests and extracted facts are held transiently. Trusted grant scope is held
in memory; assessments retain keyed commitments and control metadata only.
No raw result can be persisted or disclosed because no execution path exists.
Protected key management, durable redaction, source projection, returned-field
enforcement and data disclosure evidence must still be implemented/tested.

The local chain verifier uses a separately trusted expected count and final
digest; it is not full evidence export/replay or external integrity anchoring.
No SHA-only confidential-value commitment is used for assessed requests.
No claim of tamper-proof or immutable storage.

## Mandatory work remaining before R1 closeout

1. Run exact Go formatting/compiler/tests/race/fuzz/bench; remediate failures.
2. Ratify the implementation restrictions and complete schema/semantic conformance
   and all policy metadata/facts/projection coverage.
3. Implement verified delegation, immutable grant snapshots and transactional
   relational state including cumulative counters, idempotency, audit and
   approval consumption. Implement durable redaction/key management.
4. Implement controlled synthetic broker, single-dispatch transaction, safe
   unknown-outcome behavior and source/result data controls. No real adapter.
5. Complete evidence bundle serialization and network-free deterministic replay.
6. Execute every 76 mandatory cases with owning assertions and exact evidence,
   run the existing hosted security gate, security scans and applicable build/
   provenance/SBOM gates. R2 API integration follows only after appropriate
   R1 closure. No CI baseline is to be weakened to obtain a green badge.

The package acceptance matrix is a mapping of candidate tests and outstanding
requirements, not a claim that tests executed. Historical baseline CI does not
qualify this source.
