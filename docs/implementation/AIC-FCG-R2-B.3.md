# AIC-FCG-R2-B.3 — Qualification Recovery and Residual Control Coverage

## Observed predecessor evidence (owner execution, January 1, 2027)

Exact tree: `5e8ff3e2a5da416533883036c5f987c7547da4fc`.
Required test receipts 29/29, including 17/17 R1 and 2/2 R2 PostgreSQL tests;
race run passed. Mac offline historical fixture and safe-fact replay retry both
passed under the platform network sandbox. Earlier automatic offline run omitted
the sandbox on Darwin. Coverage remains HOLD: combined 74.77% / 80%, R2-B
70.37% / 80%, critical broker/identity/dispatch 71.04% / 90%.
No release or residual-control ratification follows from these results.

## Reviewed candidate delta

* Use explicit platform network denial for replay: Linux seccomp runner,
  Darwin sandbox-exec, fail closed on missing/unsupported tools.
* Add unit-level negative validation, synthetic database-backed broker control
  assertions and one-shot injected database operation failures before and after
  committed intent, including modeled commit acknowledgment loss. Assertions
  cover durable row/reservation presence, dispatch count, idempotent retry and
  unknown outcome. No real downstream send in these tests.
* Exercise startup rejection paths using an argument-local FlagSet. No new
  routes, new network access, stronger authority, or change to the production
  broker, identity registry, evidence, SQL, schemas or dependencies.
* Preserve all previous mandatory tests and coverage denominators. New
  top-level mandatory count 33 (17 R1 DB, four R2 DB, 12 other).
  Require all in actual combined and race runs. Serialize test packages sharing
  the isolated R2 database; preserve concurrency inside existing tests. Continue coverage gate even
  after successful offline qualification.
* Scope injected SQL fixture changes to new random synthetic identifiers;
  retain database isolation. Test-only driver wrapping is not a production
  runtime fault facility, process-crash or real distributed failure test.

## Acceptance policy

Baseline mapping remains 63/76; 72/76 is conditional. No controls newly mapped
by this candidate; no weakening of 80/80/90 statement coverage targets or
historical replay, data minimization, security, hosted CI, or review gates.
Owner run, Linux scans and hosted checks remain required. Offline safe-fact
replay does not recover original payloads or historical credential/approval
entitlements. Full R2-B remains HOLD.
