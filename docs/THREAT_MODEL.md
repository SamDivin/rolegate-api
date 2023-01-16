# Threat Model — RoleGate API

1. **Refresh Token Theft & Replay**: Mitigated by single-use generation rotation and instant family-wide `REVOKED_REUSE_THEFT` lockdown.
2. **Broken Function-Level Authorization (BOLA/BFLA)**: Mitigated by declarative `requirePermission` guards and verified by a 35-cell `401/403` automated matrix.
3. **Timing Side-Channel on Password/MAC Comparison**: Mitigated by volatile constant-time byte comparison in compiled ISO C++20 (`token_crypto_cpp20.cpp`).
4. **Audit Log Erasure by Compromised App User**: Mitigated by PostgreSQL trigger `forbid_security_audit_mutation()`.
