# AIC-FCG-R2-B.4 — Final Coverage Closure, Security Assurance and Release Qualification (candidate)

## Exact owner-reported predecessor
Tree 5831963c16048cc077c60f3557cf8a6e5643512a; all 33 required tests, 17 R1 and four R2 PostgreSQL tests, race, contract, fuzz, benchmarks and network-denied Mac offline replay passed. Combined coverage 2840/3644 (77.94%); R2-B 873/1079 (80.91%); critical 292/328 (89.02%). Minimum required totals 2916/3644, 864/1079, 296/328. Thus at least 76 new covered statements overall, four in critical governance, with no regression in R2-B. Coverage gate HOLD.

## Scope
Test-only Go delta plus qualification harness and this note. Preserve production Go, SQL, contract/index manifest, dependency versions, external service behavior and prior mandatory tests. Add:
- R2 transactional fault assertions for status, review, invalidation, consumption, start, revoke and export using one-shot test driver faults. Assert rollback, audit count, reservation and approval state; no adapter calls on failed pre-intent operations.
- R1 historical transaction fault regression for start, delegation, approval, revocation and post-intent completion; assert durable authority/evidence unchanged on failed operations and no redispatch on ambiguous completion.
- Canonical JSON, trusted catalog/configuration, schema vocabulary and action-scope negative validation.
- Minimized evidence type/enum/hash/manifest validation and safe-fact historic approve/reject/invalidate/revoke replay.
- Private evidence sink, invalid path, duplicate directory and partial bundle rejection.

38 top-level required tests: original 33 plus five. 18 R1 DB, five R2 DB, 15 others. Require both combined and race receipts, plus actual network-denied replay. Coverage denominator and previously achieved covered counts are pinned; no excluded source, changed thresholds, or manufactured coverage. Database checks use existing synthetic instances and test-generated identifiers only.

## Release and residual control
Current mapping remains 63/76; 72/76 is a conditional target, not a ratified result. No newly closed controls by author. Offline replay cannot independently reconstruct missing original raw input or historic entitlement/approval binding. Coverage alone cannot resolve CORE-025 or the deferred cases. The exact formatted candidate must be locally qualified, then scanned on OptiPlex-1 and reviewed with the full control register and hosted CI. Do not push or merge automatically. R2-B remains restricted synthetic-only; no real PII or production execution.

## Owner-observed performance reference
Median assessment 73.636 microseconds/op; token verification 359.9 ns/op; local HTTPS readiness 2.330ms/op; authenticated HTTPS action status 6.519ms/op. These are three-sample synthetic local/tunnel measurements, not production latency or throughput commitments. Re-run existing benchmark suite without changing the benchmarks.
