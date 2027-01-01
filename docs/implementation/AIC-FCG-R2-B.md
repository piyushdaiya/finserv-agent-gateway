# AIC-FCG-R2-B — Authenticated API, Minimized Governance Persistence and Secure Conformance Adapter Implementation

**State: implementation candidate, restricted synthetic-only profile. Full R2-B acceptance HOLD.**

## Source and approvals
- PR #6 merged at `39ace58e6f89abc872b4f0df3be1ae4f91abcf3c`, approved by repository owner account; exact head `04bc6016d00cf01ff650940ae25c1fe0bab4765a`; both existing hosted checks reported success. Review body was empty. No independent/complete S2 disposition is inferred.
- Author reconstruction from blob-verified GitHub files: tree `663f20373ac0352b7324a72c04c578a8ee881702`. Removing PR #6's five documentation additions reproduces the qualified R1.4 tree `bd7e6ab08bd7731f03c868beb3abbfe4e284a388`. Local staging verifies actual merged main tree independently.
- The owner reported successful dedicated PostgreSQL readiness and migration/runtime permission preflight. No live credentials included in this package.
- ADRs 0010–0013 merged as owner-approved direction. The amended canonical contracts and new source remain candidates requiring review/qualification.

## Implemented candidate scope
- Eight fixed routes on loopback TLS, bounded JSON, bearer verification, role/tenant checks and server-owned synthetic identity. Exactly two demo tenants, fixed fixture principal/actor/issuer/reviewer/admin roles, and a fixed server-owned workflow template; caller cannot supply alternative grants or executable packs.
- Separate `finserv_r2b` schema, role guards and version/profile binding; runtime cannot initialize schema, delete events or mutate legacy R1. Fixed synthetic profile rather than a generic entitlement system.
- Transient raw inputs, keyed request and idempotency commitments, control metadata and numeric facts only. No original request body, raw key, correlation, approval comment or source rows persisted. Common R1 deterministic kernel performs policy assessment; R2 reserves the fixed approved synthetic scope in the same locked transaction as unique intent. Review never dispatches. Committed/unknown intents are never sent again. No real business side effect.
- Adapter accepts a pinned operator-owned HTTPS loopback endpoint with explicit test CA and hostname verification, no proxy, redirect following or retry. Test fixture uses token+binding and a synthetic counter; no customer data and no model. Result is control-only.
- Default export derives allowlisted safe events directly, verifies chain, writes private bundle. Offline independent anchor and file hash checks plus deterministic safe-fact decision recomputation. It deliberately returns INCOMPLETE for full historic replay; original raw request cannot be reconstructed.
- HTTP schemas expanded from 15 to 22 and design manifest rehashed; existing regression fixture schemas remain compatible.

## Acceptance limits (not waived)
This candidate is not a complete implementation of the full R2-A acceptance contract. Dynamic credential generation/version rotation/revocation and generalized per-workflow entitlements, trusted child-grant provisioning and lineage in the minimized profile, wider data classifications/projection, full historic replay and approval/entitlement binding recomputation, all-sink/WAL/backup canary testing, restart and secure TLS/adversarial matrix remain incomplete. The fixture only exercises fixed D0 control data; unsupported scope is refused. No claim of full CORE-025, DATA-009, SEC-004, SEC-006, SEC-007, SEC-008, SEC-011, SEC-014 or SEC-020 closure. Prior 63 mappings are preserved, not newly requalified by author. 72/76 is conditional target, not a result. Four later controls SEC-016, SEC-017, SEC-018, SEC-024 remain open. Full release HOLD.

No database changes on the author's machine, live OptiPlex services, no public listener. Owner qualification uses the specifically provisioned R2-B database via loopback SSH tunnel; no R1 reuse. Migration and runtime credentials injected separately, never logged. Local tests create only synthetic records; repeat tests need the same owner-held qualification key. Actual Go build/compilation, race/coverage/benchmark, PostgreSQL execution, vulnerability/static/secret scanners and exact-head hosted CI are required before a merge recommendation. Do not weaken checks or approve on the basis of a partial passing suite.

## R2-B R1 boundary correction

The owner's exact initial formatted candidate tree
`5f4837d4ae6d434ee4cfaf5a3433fa0e0dbe2932` compiled and passed Go vet,
but the R1 regression test `TestR14KernelBoundary` correctly rejected
`crypto/tls` in `internal/kernel/r2b_broker.go`. This was an architecture
defect in the initial candidate, not a scanner false positive.

- The original R14 boundary test and permitted kernel import list are
  preserved byte-for-byte. The R1 broker/adapter dispatch path is unchanged.
- HTTP ingress, TLS client, verified HTTPS dispatch and evidence file writes
  now live in `internal/r2btransport`. The kernel retains deterministic
  assessment, authorization, durable transactional intent, safe-fact evidence
  construction and replay. Its in-process application call still authenticates
  the bearer and authorizes each protected operation.
- The R2 broker creates the opaque, single-use dispatch capability only after
  successful intent/reservation commit. The private state is shared across
  copies; nil, forged zero values, malformed or consumed capabilities cannot
  trigger a send. The transport's private network method is called only by its
  capability-consuming dispatch implementation. This is a trusted in-process
  composition boundary, not isolation against malicious code already executing
  in that process.
- New tests cover capability consumption under concurrency and exact
  production dispatch/egress call-site inventories. The original R1 boundary
  and R2 integration assertions are retained; the actual HTTPS/PG integration
  test is now in the transport package and concurrent submissions exercise HTTP.
- No database schema, migration, fixture, contract, dependency, R1 operational
  configuration or control-register changes are introduced by this correction.
  The existing R2-B key and isolated database are reused without reset.
- The initial runtime hold occurred before PostgreSQL integration. The corrected
  source still requires a fresh compile/vet/test/race/coverage/fuzz/benchmark
  pass, the R2 DB test and independent security/hosted CI; no additional control
  closure or production release is claimed.
