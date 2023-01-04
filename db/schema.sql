-- RoleGate API (Jan 2023 · Flagship #1) — Identity, Token Families & Immutable Security Audit

CREATE TABLE IF NOT EXISTS users (
  user_id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  department TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('VIEWER', 'ORG_MANAGER', 'SECURITY_AUDITOR', 'SUPER_ADMIN')),
  password_salt TEXT NOT NULL,
  password_hash_hex TEXT NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS refresh_token_families (
  family_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(user_id),
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED_REUSE_THEFT', 'LOGGED_OUT')),
  current_generation INTEGER NOT NULL CHECK (current_generation >= 1),
  user_agent_hint TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_id TEXT PRIMARY KEY,
  family_id TEXT NOT NULL REFERENCES refresh_token_families(family_id),
  generation INTEGER NOT NULL CHECK (generation >= 1),
  token_hash_hex TEXT UNIQUE NOT NULL,
  issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  used_at TIMESTAMPTZ,
  UNIQUE(family_id, generation)
);

CREATE TABLE IF NOT EXISTS api_service_keys (
  key_id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  scope TEXT NOT NULL,
  created_by TEXT NOT NULL REFERENCES users(user_id),
  revoked BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_audit_log (
  audit_id TEXT PRIMARY KEY,
  seq_no BIGSERIAL UNIQUE NOT NULL,
  event_type TEXT NOT NULL,
  actor_user_id TEXT,
  actor_role TEXT,
  target_path TEXT NOT NULL,
  http_status INTEGER NOT NULL,
  family_id TEXT,
  correlation_id TEXT NOT NULL,
  detail TEXT NOT NULL,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS idempotency_ledger (
  idempotency_key TEXT PRIMARY KEY,
  request_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION forbid_security_audit_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'Append-only security audit violation: security_audit_log rows are immutable and cannot be updated or deleted.'
    USING ERRCODE = '55000';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_immutable_security_audit ON security_audit_log;
CREATE TRIGGER trg_immutable_security_audit
  BEFORE UPDATE OR DELETE ON security_audit_log
  FOR EACH ROW EXECUTE FUNCTION forbid_security_audit_mutation();
