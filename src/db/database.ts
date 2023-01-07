import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PGlite } from '@electric-sql/pglite';
import { cppDerivePasswordHash } from '../crypto/cppCrypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_SQL = fs.readFileSync(path.resolve(__dirname, '../../db/schema.sql'), 'utf8');

export const DEMO_PASSWORD = 'Kigali-ZeroTrust-2023!';

export async function createRoleGateDb(): Promise<PGlite> {
  const db = new PGlite();
  await db.exec(SCHEMA_SQL);

  const seeds = [
    {
      id: 'usr-viewer-01',
      email: 'viewer@rolegate.rw',
      name: 'Keza Aline',
      dept: 'Customer Support',
      role: 'VIEWER',
      salt: 'salt-rw-viewer-01',
    },
    {
      id: 'usr-manager-02',
      email: 'manager@rolegate.rw',
      name: 'Mugisha Eric',
      dept: 'Operations & Directory',
      role: 'ORG_MANAGER',
      salt: 'salt-rw-manager-02',
    },
    {
      id: 'usr-auditor-03',
      email: 'auditor@rolegate.rw',
      name: 'Uwase Sandrine',
      dept: 'Risk & Compliance',
      role: 'SECURITY_AUDITOR',
      salt: 'salt-rw-auditor-03',
    },
    {
      id: 'usr-admin-04',
      email: 'admin@rolegate.rw',
      name: 'Kwitonda Sam Divin',
      dept: 'Platform Security',
      role: 'SUPER_ADMIN',
      salt: 'salt-rw-admin-04',
    },
  ];

  for (const s of seeds) {
    const hash = cppDerivePasswordHash(DEMO_PASSWORD, s.salt);
    await db.query(
      `INSERT INTO users (user_id, email, full_name, department, role, password_salt, password_hash_hex)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (email) DO NOTHING`,
      [s.id, s.email, s.name, s.dept, s.role, s.salt, hash]
    );
  }

  await db.query(
    `INSERT INTO security_audit_log
       (audit_id, event_type, actor_user_id, actor_role, target_path, http_status, family_id, correlation_id, detail)
     VALUES ($1, 'CONTROL_PLANE_BOOT', 'usr-admin-04', 'SUPER_ADMIN', '/system/init', 200, NULL, 'boot-2023-01', 'Initialized declarative RBAC policy table and PL/pgSQL immutability triggers')`,
    ['aud-boot-0001']
  );

  return db;
}
