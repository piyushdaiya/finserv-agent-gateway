# AIC-FCG-R1.4 — Residual Control Closure, Security Remediation and Consolidated Release Qualification

**Status: source candidate; synthetic kernel only. Full release remains HOLD.**

## Source and evidence baseline

- Canonical main: `7a1904f0852f596a2509d7063d2a2e0b69c395d7`.
- R1.3 owner-qualified staged tree: `61d9c3770efac4081a7a8f946582b8a90ed31eb3`.
- R1.3 Linux source archive checksum: `126bf0e9c5635520a7173be30c041d33ff9ab532fb7b852b665361d144b022a0`.
- R1.3: 57 scoped synthetic assertions, one scan-dependent SBOM assertion; 75.7% statement coverage; ~70.66 µs in-memory assessment, not PostgreSQL latency.
- R1.3 scanner findings: two Staticcheck diagnostics at the same timestamp assignment; ten Gosec G104 unchecked result-set closure findings; 28 Govulncheck standard-library finding records (not 28 proven reachable vulnerabilities). Gitleaks and SBOM passed.
- All earlier qualified source and historical R1.3 receipts remain immutable; R1.4 uses a separate staged worktree.

## Controlled toolchain change

Go 1.26.7 → **1.26.12** (December 8, 2026 security release, official https://go.dev/doc/devel/release and https://go.dev/dl/). Exact archive SHA256:

| Platform | SHA256 |
|---|---|
| Mac ARM64 | `8b4ad658d0e26c675a8ea1577dd19720e0abaa71d1b74745fb780e271889674d` |
| Linux AMD64 | `625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f` |

The Go directive, existing P1 security installer and gate, and R1.4 local/hosted gates all bind the new compiler. Historical R1.3 scripts/documents retain their old pin; its unmerged workflow is replaced in place with the R1.4 mapped qualification job (historical filename retained to avoid two contradictory workflows). Existing scanner versions remain unchanged and Go-built scanners must be rebuilt with the new compiler. The Go module content lock must remain exactly `092c58bca6fe11238869064604a2e88ae692493c62ad3ef5b1f35261d79951e2`. No dependency upgrade or finding waiver is silently applied. The baseline Govulncheck parser handles a JSON stream rather than assuming one object per line.

## Implementation and regression evidence

- Broker time is sampled **after** acquiring its transaction/workflow lock; pre-lock dead assignment removed.
- Both protected and historical exports check all explicit result-set closure/iteration errors, convert driver errors to a stable code, and return no partial artifact and no committed export event on failure. Existing rollback remains in place.
- `TestR14EvidenceCloseFailClosed` checks close/iteration fault classification.
- `TestPostgresR14GrantMutation` simulates a privileged synthetic DB scope replacement with coherent authentication, verifying binding invalidation, persistence of invalidation, inability to revive after restoring the original grant, and corrupted-grant fail-closed behavior. This is not an exposed grant-edit API.
- `TestPostgresR14ExportRollback` alters one synthetic audit record's bytes without changing its hash; both exports must reject it and roll back the attempted export event.
- `TestR14KernelBoundary` scans tracked in-package Go source at test time, enforcing an explicit import inventory and exactly one executor method selection in Submit. It is a direct kernel boundary assertion, not an independent audit of all transitive dependencies or a future API/model integration.
- `TestPostgresR14InputIsolation` checks representative external string-valued fields and invalid idempotency key against an approval-required synthetic operation; no unauthorized execution. Does not claim every present/future field surface has been independently reviewed.
- All previous R1.3 owning tests, five fuzz targets, race tests, PostgreSQL tests and offline replay denial canary are retained. Module graph and module license-file hashes are inventoried; license obligations require human review.
- No schema migration, production credentials, new permanent service, actual banking/agent/model adapter, or HAEP dependency introduced.

## Acceptance disposition

The immutable contract contains 76 mandatory IDs. The R1.4 map has **60** scoped synthetic assertions, **3** scan-dependent assertions and **13** unresolved/partial. Those counts are *maximum targets*, not actual results. The new tests support CORE-017, CORE-030, SEC-005 only for the standalone synthetic scope. Extra failure-path/injection tests are required by the mapped evidence gate without changing unresolved control requirements.

| Unresolved | Disposition | Required evidence |
|---|---|---|
| CORE-025 | R1 design decision | Configured sensitive values must be redacted before durable request/result persistence. The synthetic protected replay design intentionally retains encrypted original observations; encryption is not equivalent to pre-persistence redaction. No real customer data authorized. Redesign/decision must resolve tension with exact replay. |
| DATA-009, SEC-007 | R1 assurance | Independent D2/D3/secrets/credentials log, export and persistence sweep; current synthetic canaries/secret scan are insufficient for complete acceptance. |
| SEC-004 | R1 assurance | Full independently reviewed input-field injection matrix; newly added representative regression is not exhaustive. |
| SEC-011 | R1 assurance | Five real kernel fuzz targets are enforced; independent frozen release corpus and bypass review remain. |
| SEC-014 | R1 assurance | Exact dependency lock/module graph/SBOM/license inventory; human dependency/license review and disposition. |
| SEC-006, SEC-008, SEC-020 | R2 API/transport | Actual alternate endpoint/recovery and adapter paths, TLS verification, principal authentication. |
| SEC-017, SEC-018 | R4 agent integration | Actual model, RAG, MCP/tool/peer-agent inputs cannot mutate authority/configuration. |
| SEC-024 | R4/R5 readiness | Emergency disable/revocation operations and controlled blast-radius rehearsal. |
| SEC-016 | Release | Source-bound hosted run, build artifacts and signed attestation at declared SLSA target; no executable production artifact in R1. |

`R14_MAPPED_EVIDENCE_GATE=PASS` requires all 60 owning synthetic test receipts, all three scan-dependent assertions, Gitleaks and extra R1.4 regression tests. Passing this gate supports preparing a **draft PR** and nothing beyond that. The full 76-case acceptance gate stays HOLD. `--require-complete` intentionally returns nonzero; the hosted job uses `--require-mapped` to distinguish successfully executed scoped checks from release authorization. Unresolved items remain open rather than converted to PASS or permanent N/A.

Source-bound local receipts record SHA256 values; they are not signed provenance. The hosted workflow prints exact source tree, commit and receipt digests; successful hosted checks still do not certify release provenance, production suitability or independent review. No merge or release authorized by this candidate.
