# Dependency and verification review

The Q1 snapshot now uses Zod 4.6.7+, Vitest 4.1.12+ and esbuild 0.28.2+ to address findings surfaced during handover. Lockfiles pin the resolved dependency tree. Node 20.19+ is required by the upgraded test toolchain.

Verification commands: `npm ci`, `npm run build`, `npm run typecheck`, `npm test`, `npm audit --audit-level=moderate`.

All commands passed in this sandbox after the dependency upgrade; npm audit reported zero known findings for this repository's installed dependency tree. This is a point-in-time registry result, not a guarantee against unknown vulnerabilities, insecure deployment or application flaws.

No Docker runtime was available for container execution verification. The browser workbench uses React/Express/PGlite adaptations. Framework-specific NestJS/Next.js/Expo clients described in the curriculum are not implemented in this snapshot. Persistence, deployed identity controls and regulatory/security certification are separate acceptance gates.
