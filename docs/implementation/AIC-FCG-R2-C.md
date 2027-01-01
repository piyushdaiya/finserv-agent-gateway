# AIC-FCG-R2-C — Operational foundation candidate (restricted)
Baseline: merged FinServ PR #7. This scope adds operational qualification
documentation, harnesses, license material and the residual register. No
production kernel, API, policy, migration, credential, dependency or existing
CI source changes.

## Scope and evidence
- Preserve 63/76 mapped controls, all 13 OPEN, zero newly closed and no waiver.
  Normative requirements and open dispositions are in scripts/r2c/residual-controls.json.
- Historical tests, race, coverage (80/80/90), network-denied replay, fuzz and
  benchmarks are required. Exercise the real binary process separately,
  including race instrumentation of the test harness, not of the production binary.
- Verify repeat build with the pinned compiler and dependency lock, linked
  packages/modules, reviewed root and discovered nested license files, Go
  LICENSE/PATENTS/vendor notices and Apache-2.0 text. This does not demonstrate
  cross-platform reproducibility, signed SLSA provenance or license clearance
  for a distributed product.
- Bounded synthetic demonstration: loopback TLS, separate migration/runtime
  roles, repeated migration, authentication denial, read, separate reviewer
  approval, ambiguous write, process stop/restart, completed and ambiguous
  resubmission, no duplicate external effect, foreign tenant denial, revocation.
  The synthetic downstream fixture stays alive throughout. This is not
  in-flight crash testing, adapter crash/restart or database failover.
- Report only aggregate measurements; do not include identifiers, tokens,
  payloads, concrete infrastructure paths or raw logs. Representative canary
  checks are not assurance over every sink. No external monitoring, model,
  MCP service or permanent listener is required.
- Backup/restore semantics are independently qualified per recovery.md.
  Process restart is not proof of database recovery or enterprise RPO/RTO.

## Execution and publication boundaries
Use explicitly authorized isolated synthetic PostgreSQL and temporary private
connectivity; never use customer data, live systems or shared production services.
Stop on unknown outcomes; do not auto-retry or extend authority. A private
operator runbook records deployment-specific identifiers and qualification
receipts outside this public repository. A documentation-only revision may
reference earlier execution evidence only after exact executable and contract
equivalence is verified. Fresh source-bound security scans, offline replay,
hosted CI and qualified human review are required for the revised tree.
Do not distribute backups, credentials, private measurements or operational
logs. Publication of source for review is not production release authorization.
Full acceptance and R3 implementation remain HOLD pending separate decisions.
