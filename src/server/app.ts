import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { PGlite } from '@electric-sql/pglite';
import express, {
  type Express,
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response,
} from 'express';
import type { ZodTypeAny } from 'zod';
import {
  cppSignHmac,
  cppVerifyHmac,
  cppVerifyPasswordHash,
  sha256Hex,
} from '../crypto/cppCrypto.js';
import { DEMO_PASSWORD } from '../db/database.js';
import {
  AssignRoleSchema,
  CreateServiceKeySchema,
  EmergencyRotateSchema,
  InviteMemberSchema,
  LoginSchema,
  PROTECTED_ENDPOINTS,
  hasDangerousKeys,
  roleHasPermission,
  type Permission,
  type Role,
} from '../shared/contracts.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../../public');

export interface Principal {
  userId: string;
  email: string;
  fullName: string;
  role: Role;
  familyId: string;
}

interface AuthedRequest extends Request {
  principal?: Principal;
  correlationId?: string;
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const pair of cookieHeader.split(';')) {
    const eq = pair.indexOf('=');
    if (eq > 0) {
      const k = pair.slice(0, eq).trim();
      const v = decodeURIComponent(pair.slice(eq + 1).trim());
      out[k] = v;
    }
  }
  return out;
}

export function createRoleGateApp(
  db: PGlite,
  signingSecret = 'rg-kigali-flagship-hmac-secret-2023'
): Express {
  const app = express();
  app.disable('x-powered-by');

  app.use((req: AuthedRequest, res: Response, next: NextFunction) => {
    req.correlationId = crypto.randomUUID();
    res.setHeader('X-Correlation-Id', req.correlationId);
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });

  app.use(express.text({ type: 'application/json', limit: '16kb' }));

  // Global JSON & Prototype Pollution Pipe
  app.use((req: AuthedRequest, res: Response, next: NextFunction) => {
    if (typeof req.body === 'string' && req.body.length > 0) {
      try {
        const parsed = JSON.parse(req.body) as unknown;
        if (hasDangerousKeys(parsed)) {
          res.status(400).json({
            error: 'PROTOTYPE_POLLUTION_BLOCKED',
            message: 'Dangerous prototype keys are prohibited.',
            correlationId: req.correlationId,
          });
          return;
        }
        req.body = parsed;
      } catch {
        res.status(400).json({
          error: 'MALFORMED_JSON',
          message: 'Body must be valid JSON.',
          correlationId: req.correlationId,
        });
        return;
      }
    }
    next();
  });

  function mintAccessToken(p: Principal): string {
    const exp = Math.floor(Date.now() / 1000) + 900; // 15 min short-lived access cookie
    const payloadB64 = Buffer.from(JSON.stringify({ ...p, exp }), 'utf8').toString('base64url');
    const sig = cppSignHmac(signingSecret, payloadB64);
    return `${payloadB64}.${sig}`;
  }

  async function verifyAccessCookie(rawCookie: string | undefined): Promise<Principal | null> {
    if (!rawCookie) return null;
    const dot = rawCookie.indexOf('.');
    if (dot <= 0) return null;
    const payloadB64 = rawCookie.slice(0, dot);
    const sig = rawCookie.slice(dot + 1);
    if (!/^[0-9a-f]{64}$/.test(sig)) return null;
    if (!cppVerifyHmac(signingSecret, payloadB64, sig)) return null;

    try {
      const decoded = JSON.parse(
        Buffer.from(payloadB64, 'base64url').toString('utf8')
      ) as Principal & { exp: number };
      if (decoded.exp < Math.floor(Date.now() / 1000)) return null;

      // Verify token family is still ACTIVE and read authoritative server-side role from DB
      const famCheck = await db.query<{
        status: string;
        role: Role;
        is_active: boolean;
        full_name: string;
        email: string;
      }>(
        `SELECT f.status, u.role, u.is_active, u.full_name, u.email
           FROM refresh_token_families f
           JOIN users u ON u.user_id = f.user_id
          WHERE f.family_id = $1 AND u.user_id = $2`,
        [decoded.familyId, decoded.userId]
      );
      const row = famCheck.rows[0];
      if (!row || row.status !== 'ACTIVE' || !row.is_active) return null;

      return {
        userId: decoded.userId,
        email: row.email,
        fullName: row.full_name,
        role: row.role,
        familyId: decoded.familyId,
      };
    } catch {
      return null;
    }
  }

  function setSessionCookies(res: Response, accessToken: string, refreshOpaque: string): void {
    res.setHeader('Set-Cookie', [
      `rg_access=${encodeURIComponent(accessToken)}; HttpOnly; Path=/; SameSite=Strict; Max-Age=900`,
      `rg_refresh=${encodeURIComponent(refreshOpaque)}; HttpOnly; Path=/; SameSite=Strict; Max-Age=604800`,
    ]);
  }

  function clearSessionCookies(res: Response): void {
    res.setHeader('Set-Cookie', [
      'rg_access=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0',
      'rg_refresh=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0',
    ]);
  }

  async function recordAudit(
    eventType: string,
    req: AuthedRequest,
    httpStatus: number,
    detail: string,
    overrideFamilyId?: string
  ): Promise<void> {
    await db.query(
      `INSERT INTO security_audit_log
         (audit_id, event_type, actor_user_id, actor_role, target_path, http_status, family_id, correlation_id, detail)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        `aud-${crypto.randomUUID().slice(0, 10)}`,
        eventType,
        req.principal?.userId ?? null,
        req.principal?.role ?? null,
        `${req.method} ${req.path}`,
        httpStatus,
        overrideFamilyId ?? req.principal?.familyId ?? null,
        req.correlationId ?? 'corr-none',
        detail,
      ]
    );
