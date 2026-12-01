# Verification matrix

Run `npm ci && npm run build && npm run typecheck && npm test`.

The checked-in Vitest suite evaluates five principal states across seven protected routes (35 authorization cells), plus refresh rotation/reuse lockdown and audit immutability. The native C++20 crypto self-test is part of the repository test command. Review `tests/` for exact assertions; no load-test percentile is claimed.
