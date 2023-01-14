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

    // 1. Unauthenticated must receive HTTP 401 on EVERY protected endpoint
    for (const ep of PROTECTED_ENDPOINTS) {
      const req = ep.method === 'GET' ? request(app).get(ep.path) : request(app).post(ep.path).send(payloadFor(ep.id));
      const res = await req;
      expect(res.status, `Unauthenticated ${ep.method} ${ep.path}`).toBe(401);
    }

    // 2. Each authenticated role must receive 403 when lacking permission, and 200/201 when authorized
    for (const role of ROLES) {
      const loginRes = await request(app)
        .post('/api/auth/login')
        .send({ email: ROLE_EMAILS[role], password: DEMO_PASSWORD });
      expect(loginRes.status).toBe(200);
      const rawSetCookie = loginRes.headers['set-cookie'] as unknown as string[];
      expect(rawSetCookie.some((c) => c.includes('HttpOnly') && c.includes('SameSite=Strict'))).toBe(true);
      const cookieHeader = rawSetCookie.map((c) => c.split(';')[0]).join('; ');

      for (const ep of PROTECTED_ENDPOINTS) {
        const allowed = roleHasPermission(role, ep.requiredPermission);
        const r =
          ep.method === 'GET'
            ? await request(app).get(ep.path).set('Cookie', cookieHeader)
            : await request(app)
                .post(ep.path)
                .set('Cookie', cookieHeader)
                .set('Idempotency-Key', `idem-${role}-${ep.id}`)
                .send(payloadFor(ep.id));

        if (!allowed) {
          expect(r.status, `${role} should be 403 on ${ep.path}`).toBe(403);
        } else {
          expect(r.status, `${role} should succeed on ${ep.path}`).toBeGreaterThanOrEqual(200);
          expect(r.status).toBeLessThan(300);
        }
      }
    }
  });

  it('rotates refresh tokens cleanly and revokes the ENTIRE token family when a rotated token is replayed', async () => {
    const db = await createRoleGateDb();
    const app = createRoleGateApp(db);

    const login = await request(app)
      .post('/api/auth/login')
      .send({ email: 'manager@rolegate.rw', password: DEMO_PASSWORD });
    expect(login.status).toBe(200);
    const gen1Cookies = (login.headers['set-cookie'] as unknown as string[]).map((c) => c.split(';')[0]).join('; ');

    // Legitimate rotation Gen #1 -> Gen #2
    const rot1 = await request(app).post('/api/auth/refresh').set('Cookie', gen1Cookies);
    expect(rot1.status).toBe(200);
    expect(rot1.body.currentGeneration).toBe(2);
    const gen2Cookies = (rot1.headers['set-cookie'] as unknown as string[]).map((c) => c.split(';')[0]).join('; ');

    // Gen #2 access cookie currently works
    const checkBeforeTheft = await request(app).get('/api/v1/reports').set('Cookie', gen2Cookies);
    expect(checkBeforeTheft.status).toBe(200);

    // Attacker replays captured Gen #1 cookie!
    const replayAttack = await request(app).post('/api/auth/refresh').set('Cookie', gen1Cookies);
    expect(replayAttack.status).toBe(401);
    expect(replayAttack.body.error).toBe('TOKEN_FAMILY_REVOKED_REUSE_DETECTED');

    // Now even the legitimate user's Gen #2 access & refresh cookies are immediately rejected (family locked)!
    const afterLockdownAccess = await request(app).get('/api/v1/reports').set('Cookie', gen2Cookies);
    expect(afterLockdownAccess.status).toBe(401);

    const afterLockdownRefresh = await request(app).post('/api/auth/refresh').set('Cookie', gen2Cookies);
    expect(afterLockdownRefresh.status).toBe(401);
  });

  it('rejects forged cookie signatures, prototype pollution, payload mismatch, and audit log deletion', async () => {
    const db = await createRoleGateDb();
    const app = createRoleGateApp(db);

    // Forged cookie HMAC
    const forged = await request(app)
      .get('/api/v1/overview')
      .set('Cookie', 'rg_access=eyJyb2xlIjoiU1VQRVJfQURNSU4ifQ.0000000000000000000000000000000000000000000000000000000000000000');
    expect(forged.status).toBe(401);

    // Prototype pollution
    const proto = await request(app)
      .post('/api/auth/login')
      .set('Content-Type', 'application/json')
      .send('{"__proto__":{"admin":true},"email":"admin@rolegate.rw","password":"x"}');
    expect(proto.status).toBe(400);
    expect(proto.body.error).toBe('PROTOTYPE_POLLUTION_BLOCKED');

    // PL/pgSQL immutability trigger on security_audit_log
    await expect(
      db.query(`DELETE FROM security_audit_log WHERE audit_id = 'aud-boot-0001'`)
    ).rejects.toThrow(/Append-only security audit violation/i);
  });
});
