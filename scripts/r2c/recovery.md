# Synthetic backup / restore qualification
## Preconditions and scope
1. Confirm the exact authorized synthetic source identity, pinned database image,
   server version, isolated connectivity, role split, profile binding and schema.
   Preserve unrelated environments. Use no real data; do not log credentials.
2. Obtain explicit owner consent for a protected source backup and a distinct
   isolated empty restore target. Use unique credentials, no public listener,
   separate migrator and least-privilege runtime roles, and private temporary
   connectivity. Preserve the application's validated connection constraints;
   never restore over the source or historical test databases.
3. Quiesce the controlled source snapshot: no active actions or in-flight calls.
   Use matching-major PostgreSQL client tools. Record server/schema version,
   reviewed role matrix, profile binding, archive hash and length in private
   receipts. Restrict private files/directories and encrypt backups at rest.
   Keep keys separate from backup material; do not include secrets in receipts.
4. Create a transactionally consistent logical archive of the synthetic schema;
   verify the archive listing, hash, independent pre-backup state digest and
   tamper rejection. Inventory ownership and ACL requirements separately;
   do not restore cluster-global objects or existing role passwords.
5. Restore only to the confirmed empty isolated target with fail-on-error and
   transaction semantics. Recreate reviewed permissions without runtime
   escalation. Verify schema, constraints, profile/key binding, row equivalence,
   event chains, replay limitations, and absence of representative raw canaries.
   Rehearse completed and unknown outcomes without duplicate dispatch using
   independent synthetic effect counts. Fail closed on wrong key, tampering,
   role drift or schema mismatch. Never auto-retry unknown external outcomes.
6. Retain private source and target identity, backup and restore hashes, measured
   times, observed row loss, fingerprints, replay verdict and negative cases.
   Report only bounded synthetic results; no enterprise RPO/RTO or durability
   guarantee. Require separate owner consent for exact-scoped cleanup.

Deployment-specific instructions and evidence are maintained privately.
A backup test does not close residual controls or certify production readiness.
Historical execution receipts apply only to their recorded tree; a documentation
revision requires source-equivalence verification, fresh security and hosted
review, and no inferred control closure.
