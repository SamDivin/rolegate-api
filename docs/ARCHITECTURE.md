# Architecture Decision Records — RoleGate API (Flagship #1)

## ADR-001: Refresh-Token Family Reuse Detection (`REVOKED_REUSE_THEFT`)
- **Decision**: Track monotonically increasing `current_generation` per `family_id`. Presenting a refresh token whose `used_at IS NOT NULL` or `generation < current_generation` proves credential theft and revokes the entire family atomically.

## ADR-002: Authoritative DB Role Lookup on Access Verification
- **Decision**: Even with a valid C++20 HMAC cookie signature, `verifyAccessCookie` checks `refresh_token_families.status = 'ACTIVE'` and reads the live `users.role` from PostgreSQL, ensuring role demotions and theft lockdowns take effect in `0ms`.
