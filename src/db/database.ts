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
