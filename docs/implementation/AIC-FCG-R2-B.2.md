# AIC-FCG-R2-B.2 — Control Closure, Adversarial Security Assurance, Historical Regression and Consolidated Release Qualification

Candidate only. Qualified predecessor b75a4da14a1e9fdcc30ceaf4f4af814d4bc53bda; prior local direct tests and DB race passed. R1 PostgreSQL was omitted and 25.2% coverage was unit-only. No new environment, mutation of R1 storage or DB migration is required. Current fixed D0 synthetic profile remains unchanged.

## Implemented delta

- Bind default manifest metadata to its event chain; reject additional manifest/file fields and malformed bundle identity. Validate per-action safe fact, commitment/binding continuity, actor roles, policy decision/state, once-only reservation and outcome, monotonic event time, grant/expiry match and revocation in offline replay. Historic credential generation, original request and derived binding cannot be independently reconstructed; valid bounded replay deliberately remains INCOMPLETE.
- Independently test rehashed semantic mutations, invalid TLS certificate hostname/expiry/trust, redirect, malformed/oversized/ambiguous responses, unauthorized ingress, duplicate header, query/path encoding and rate exhaustion.
- Dedicated R2 database tests include actual forbidden DML and role reversal; inspect every configured table and decoded event sink, direct export and response for raw/hex/base64 representations of randomized synthetic canaries. Correlation is deliberately echoed but must not persist. This is not WAL, PostgreSQL log or backup inspection; dynamic entitlements remain unsupported.
- Cross-package combined coverage on both independent DBs, exact 17 R1 + two R2 DB tests required in combined and race JSON receipts, artifact replay, fuzz targets, kernel and HTTPS DB-backed readiness/authenticated action-status benchmarks. Thresholds: combined 80%, R2 files 80%, broker/identity/dispatch file group 90% (not per-branch). Readiness and authenticated status lookup are measured; full business action throughput is not claimed.
- Local Linux security reuses qualified R1.4 tools on an exact source archive; hosted workflow uses the existing pinned PostgreSQL image variable and creates new ephemeral synthetic databases only. No PR or release authorization inferred.

## Residual status

| Control | Candidate evidence | Still required |
|---|---|---|
| CORE-025 | Fixed-profile all-table/export canaries; semantic replay negatives | Historic authorization/approval binding and all sinks including WAL/log/backup |
| DATA-009 | D0 fixture scoped tests | Broader classification/projection and backup/restore |
| SEC-004 | Ingress, framing and auth negatives | Full route/abuse/load matrix |
| SEC-006 | Existing single-path source guards and replay intent checks | Independent bypass review |
| SEC-007 | Raw/hex/base64 canaries across configured tables, events, responses, export | WAL/log/backup and error/recovery sinks |
| SEC-008 | Actual expired/untrusted/wrong-host TLS, redirect and response adversarial tests | Independent review and complete fault matrix |
| SEC-011 | DB role reversal plus forbidden DML | Full privilege/restore review |
| SEC-014 | Exact local isolated DB binding and readiness benchmark | Recovery/operational rehearsal |
| SEC-020 | Fixed trusted registry and cross-tenant/role tests | Dynamic entitlement lifecycle and lineage |

No new 76-case closure is claimed in advance or inferred from aggregate tests. 72/76 remains conditional. All nine target controls remain OPEN until direct reviewed evidence supports closure. Prior accepted restricted R1 baseline is not silently promoted. No real data, production release or new public endpoint.
