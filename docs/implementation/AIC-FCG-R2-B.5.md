# R2-B.5 — Dependency and security remediation, residual review

Candidate; synthetic only. Source baseline is the exact locally qualified
R2-B.4-R1 tree 21301f762b798b245b3cf803cce1272790b5f7df. Prior 38/38 tests,
18/18 R1 database tests, 5/5 R2 database tests, and combined/R2/critical
coverage 82.38/87.58/93.60 percent are owner receipts, not this candidate's
results. The prior Linux scans held.

* Owner-resolved lock: x/text 0.29.0 -> 0.41.0, x/sync 0.17.0 -> 0.22.0;
  checksum graph x/mod 0.27.0 -> 0.38.0 and x/tools 0.36.0 -> 0.48.0.
  No pgx or compiler change. Both exact owner lock hashes are enforced by
  the active R14 and R2 qualification scripts. Historical R13 scripts and
  previous Git trees/receipts are not rewritten. New scanner results, SBOM,
  dependency graph and human license disposition are required.
* ST1012: rename the synthetic transaction fault sentinel.
* G304: operator-selected absolute clean config path, owned non-group/world
  writable parent, os.Root anchored lookup, no-follow/nonblocking open,
  regular single-link owner-held 0600 file, inode checks and bounded read.
  Ancestor aliases (e.g. macOS /var) may exist; the checked parent is anchored
  and its final component must not be a symlink. No claim of protection
  against privileged local actors. The API never selects the config path.
* Gitleaks: all five exact fixture SHA-256 pins are represented as their
  natural fixed-size binary digest type, compared directly; fixture bytes,
  names and expected digests are unmodified. No scanner exceptions or
  disabled rules. The prior reported matches were on this pin table.
* All former required tests remain; one new filesystem boundary test.
  Production statements changed, so old denominators cannot be locked;
  previous covered-statement floors and 80/80/90 thresholds remain.
  Actual denominator and percentages must be reported.

## Residual register and decision

63/76 remains the previously ratified mapping; 72/76 is conditional only.
This candidate closes no additional case by assertion, including CORE-025.
Fixed-profile safe facts and offline continuity do not prove historical
input/entitlement/approval replay or all persistence sinks. No raw real data
or production execution authorized.

| ID | Remaining gate |
|---|---|
| CORE-025 | Original input/entitlement binding and all sink qualification |
| DATA-009 | Broader classification/projection and independent sink sweeps |
| SEC-004 | Complete input-surface adversarial review |
| SEC-006 | Independent bypass/recovery/adapter enforcement review |
| SEC-007 | WAL/log/backup/operational evidence sweep |
| SEC-008 | Broader transport and endpoint review beyond synthetic HTTPS |
| SEC-011 | Independent frozen corpus and bypass review |
| SEC-014 | New scans, SBOM, exact graph and human dependency/license review |
| SEC-020 | Dynamic credential/entitlement lifecycle and generalization |
| SEC-016 | Release provenance and signed attestation |
| SEC-017 | Model/RAG/peer-agent integration |
| SEC-018 | Live model/tool enforcement |
| SEC-024 | Operational emergency disable and blast-radius rehearsal |

Local and hosted technical qualification may support a restricted owner
decision; no automatic PR, merge, deployment or full R2 acceptance.
