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
