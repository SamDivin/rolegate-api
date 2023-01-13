import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { DEMO_PASSWORD, createRoleGateDb } from '../src/db/database.js';
import { createRoleGateApp } from '../src/server/app.js';
import { PROTECTED_ENDPOINTS, ROLES, roleHasPermission, type Role } from '../src/shared/contracts.js';

const ROLE_EMAILS: Record<Role, string> = {
  VIEWER: 'viewer@rolegate.rw',
  ORG_MANAGER: 'manager@rolegate.rw',
  SECURITY_AUDITOR: 'auditor@rolegate.rw',
  SUPER_ADMIN: 'admin@rolegate.rw',
};

function payloadFor(epId: string): Record<string, unknown> {
  if (epId === 'ep-invite') {
    return { email: 'newhire@rolegate.rw', fullName: 'Mutoni Grace', department: 'Ops' };
  }
  if (epId === 'ep-keys') {
    return { label: 'Nightly Sync Key', scope: 'SYNC_DIRECTORY' };
  }
  if (epId === 'ep-role') {
    return { targetUserId: 'usr-viewer-01', newRole: 'VIEWER' };
  }
  return { reason: 'Automated matrix verification' };
}

describe('RoleGate API (Flagship #1) — Automated 401/403 RBAC Matrix, Refresh Reuse Theft & Immutability', () => {
  it('verifies all 35 cells (Unauthenticated + 4 Roles × 7 Protected Endpoints) enforce exact 401/403/2xx codes', async () => {
    const db = await createRoleGateDb();
    const app = createRoleGateApp(db);

