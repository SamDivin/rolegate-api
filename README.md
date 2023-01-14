# RoleGate API — Flagship #1 (Month 13 · Jan 2023)

**Domain**: Core Backend Security & Zero-Trust Identity Control Plane  
**Polyglot Stack**: ISO C++20 (`PBKDF2-HMAC-SHA256`) + PostgreSQL 16 (`PL/pgSQL`) + TypeScript + Zod + React 18

## Societal Problem
Early-stage platforms frequently leak sensitive tenant data because authorization checks are scattered inconsistently across handlers and stolen refresh tokens remain valid indefinitely.

## Flagship Security Guarantees
- **Declarative RBAC Permission Guards**: Centralized `requirePermission(...)` + global Zod validation pipe enforced across all 7 protected routes (`35-cell` automated `401/403/2xx` test matrix).
- **HttpOnly SameSite=Strict Cookie Sessions**: Zero `localStorage` token exposure to XSS.
- **Refresh-Token Family Rotation & Reuse-Theft Lockdown**: Replaying any previously rotated refresh token immediately transitions the entire `refresh_token_families` record to `REVOKED_REUSE_THEFT`.
- **Compiled ISO C++20 Cryptographic Kernel**: RFC-verified 10,000-round `PBKDF2-HMAC-SHA256` and constant-time MAC verification.
- **Append-Only Security Audit Stream**: PostgreSQL `BEFORE UPDATE OR DELETE` trigger (`ERRCODE 55000`).
