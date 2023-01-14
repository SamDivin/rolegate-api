# RoleGate API — Flagship #1 (Month 13 · Jan 2023)

**Domain**: Core Backend Security & Zero-Trust Identity Control Plane  
**Polyglot Stack**: ISO C++20 (`PBKDF2-HMAC-SHA256`) + PostgreSQL 16 (`PL/pgSQL`) + TypeScript + Zod + React 18

## Societal Problem
Early-stage platforms frequently leak sensitive tenant data because authorization checks are scattered inconsistently across handlers and stolen refresh tokens remain valid indefinitely.

## Flagship Security Guarantees
- **Declarative RBAC Permission Guards**: Centralized `requirePermission(...)` + global Zod validation pipe enforced across all 7 protected routes (`35-cell` automated `401/403/2xx` test matrix).
