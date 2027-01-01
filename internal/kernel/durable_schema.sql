-- Applied only by InitSynthetic on a dedicated finserv_r1_test_* database.
-- No DROP, ALTER of existing services, extensions, or role changes.
CREATE SCHEMA IF NOT EXISTS finserv_r1;
CREATE TABLE IF NOT EXISTS finserv_r1.version (
  id boolean PRIMARY KEY DEFAULT true CHECK(id), version integer NOT NULL CHECK(version=1)
);
INSERT INTO finserv_r1.version(id,version) VALUES(true,1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS finserv_r1.workflows (
  tenant text NOT NULL, workflow text NOT NULL, created_at timestamptz NOT NULL,
  PRIMARY KEY(tenant,workflow)
);
CREATE TABLE IF NOT EXISTS finserv_r1.grants (
  tenant text NOT NULL, workflow text NOT NULL, grant_id text NOT NULL,
  parent_id text, scope_cipher bytea NOT NULL, scope_hash text NOT NULL,
  authority_hash text NOT NULL, expires_at timestamptz NOT NULL,
  revoked boolean NOT NULL DEFAULT false,
  used_actions bigint NOT NULL DEFAULT 0 CHECK(used_actions>=0),
  used_records bigint NOT NULL DEFAULT 0 CHECK(used_records>=0),
  used_bytes bigint NOT NULL DEFAULT 0 CHECK(used_bytes>=0),
  used_numeric jsonb NOT NULL DEFAULT '{}'::jsonb,
  PRIMARY KEY(tenant,workflow,grant_id),
  FOREIGN KEY(tenant,workflow) REFERENCES finserv_r1.workflows(tenant,workflow),
  FOREIGN KEY(tenant,workflow,parent_id) REFERENCES finserv_r1.grants(tenant,workflow,grant_id)
);
CREATE TABLE IF NOT EXISTS finserv_r1.actions (
  tenant text NOT NULL, workflow text NOT NULL, actor text NOT NULL,
  idem text NOT NULL, action_id text NOT NULL, grant_id text NOT NULL,
  request_hash text NOT NULL, binding text NOT NULL, decision text NOT NULL, reason text NOT NULL,
  policy_hash text NOT NULL, definition_hash text NOT NULL,
  status text NOT NULL CHECK(status IN ('DENIED','PENDING_APPROVAL','DISPATCHED','COMPLETED','FAILED','OUTCOME_UNKNOWN')),
  request_cipher bytea NOT NULL, snapshot_cipher bytea NOT NULL,
  result_summary bytea, result_cipher bytea, outcome_reason text, created_at timestamptz NOT NULL,
  PRIMARY KEY(tenant,workflow,actor,idem),
  UNIQUE(tenant,workflow,action_id),
  FOREIGN KEY(tenant,workflow,grant_id) REFERENCES finserv_r1.grants(tenant,workflow,grant_id)
);
CREATE TABLE IF NOT EXISTS finserv_r1.approvals (
  tenant text NOT NULL, workflow text NOT NULL, approval_id text NOT NULL, action_id text NOT NULL,
  requester text NOT NULL, reviewer text, binding text NOT NULL,
  state text NOT NULL CHECK(state IN ('PENDING','APPROVED','REJECTED','EXPIRED','INVALIDATED','CONSUMED')),
  expires_at timestamptz NOT NULL, decided_at timestamptz, consumed_at timestamptz,
  PRIMARY KEY(tenant,workflow,approval_id), UNIQUE(tenant,workflow,action_id),
  FOREIGN KEY(tenant,workflow,action_id) REFERENCES finserv_r1.actions(tenant,workflow,action_id)
);
CREATE TABLE IF NOT EXISTS finserv_r1.executions (
  tenant text NOT NULL, workflow text NOT NULL, action_id text NOT NULL,
  dispatch_at timestamptz NOT NULL, finish_at timestamptz,
  outcome text NOT NULL CHECK(outcome IN ('DISPATCHED','COMPLETED','FAILED','OUTCOME_UNKNOWN')),
  result_commitment text, PRIMARY KEY(tenant,workflow,action_id),
  FOREIGN KEY(tenant,workflow,action_id) REFERENCES finserv_r1.actions(tenant,workflow,action_id)
);
CREATE TABLE IF NOT EXISTS finserv_r1.audit (
  tenant text NOT NULL, workflow text NOT NULL, seq bigint NOT NULL CHECK(seq>0),
  event_id text NOT NULL UNIQUE, material bytea NOT NULL, event_hash text NOT NULL,
  PRIMARY KEY(tenant,workflow,seq),
  FOREIGN KEY(tenant,workflow) REFERENCES finserv_r1.workflows(tenant,workflow)
);
-- R1.3 isolated-only additive journal. No backfill of earlier workflows.
CREATE TABLE IF NOT EXISTS finserv_r1.history (
  tenant text NOT NULL, workflow text NOT NULL, seq bigint NOT NULL CHECK(seq>0),
  event_hash text NOT NULL, proof_cipher bytea NOT NULL,
  PRIMARY KEY(tenant,workflow,seq),
  FOREIGN KEY(tenant,workflow,seq) REFERENCES finserv_r1.audit(tenant,workflow,seq)
);
