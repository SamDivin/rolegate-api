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
  }

  // Global Zod Validation Pipe Decorator
  function validateBody(schema: ZodTypeAny): RequestHandler {
    return (req: AuthedRequest, res: Response, next: NextFunction) => {
      const parsed = schema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: 'ZOD_VALIDATION_PIPE_REJECTED',
          message: 'Request payload failed strict schema validation.',
          issues: parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`),
          correlationId: req.correlationId,
        });
        return;
      }
      req.body = parsed.data;
      next();
    };
  }

  // Declarative RBAC Guard Decorator
  function requirePermission(permission: Permission): RequestHandler {
    return async (req: AuthedRequest, res: Response, next: NextFunction) => {
      const cookies = parseCookies(req.headers.cookie);
      const principal = await verifyAccessCookie(cookies.rg_access);

      if (!principal) {
        await recordAudit('AUTHN_REJECTED_401', req, 401, `Missing/invalid session for ${permission}`);
        res.status(401).json({
          error: 'UNAUTHENTICATED',
          message: 'Valid HttpOnly session cookie required.',
          requiredPermission: permission,
          correlationId: req.correlationId,
        });
        return;
      }

      req.principal = principal;
      if (!roleHasPermission(principal.role, permission)) {
        await recordAudit(
          'RBAC_FORBIDDEN_403',
          req,
          403,
          `Role ${principal.role} lacks permission ${permission}`
        );
        res.status(403).json({
          error: 'FORBIDDEN_INSUFFICIENT_ROLE',
          message: `Role '${principal.role}' does not grant '${permission}'.`,
          requiredPermission: permission,
          actorRole: principal.role,
          correlationId: req.correlationId,
        });
        return;
      }

      next();
    };
  }

  async function withIdempotency(
    req: AuthedRequest,
    res: Response,
    handler: () => Promise<{ status: number; body: Record<string, unknown> }>
  ): Promise<void> {
    const idemKey = req.header('Idempotency-Key')?.trim();
    if (!idemKey || idemKey.length < 6 || idemKey.length > 128) {
      res.status(400).json({
        error: 'MISSING_IDEMPOTENCY_KEY',
        message: 'Mutating protected endpoints require an Idempotency-Key header.',
        correlationId: req.correlationId,
      });
      return;
    }

    const scopedKey = `${req.principal?.userId ?? 'anon'}:${req.method}:${req.path}:${idemKey}`;
    const reqHash = sha256Hex(JSON.stringify(req.body ?? {}));

    const existing = await db.query<{ request_hash: string; response_json: string }>(
      `SELECT request_hash, response_json FROM idempotency_ledger WHERE idempotency_key = $1`,
      [scopedKey]
    );
    if (existing.rows[0]) {
      if (existing.rows[0].request_hash !== reqHash) {
        res.status(422).json({
          error: 'IDEMPOTENCY_PAYLOAD_MISMATCH',
          message: 'Idempotency-Key reused with altered payload.',
          correlationId: req.correlationId,
        });
        return;
      }
      res.status(200).json({ ...(JSON.parse(existing.rows[0].response_json) as object), replayed: true });
      return;
    }

    const out = await handler();
    if (out.status >= 200 && out.status < 300) {
      await db.query(
        `INSERT INTO idempotency_ledger (idempotency_key, request_hash, status_code, response_json)
         VALUES ($1, $2, $3, $4)`,
        [scopedKey, reqHash, out.status, JSON.stringify(out.body)]
      );
    }
    res.status(out.status).json(out.body);
  }

  // --- Public Auth & Metadata Endpoints ---
  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      service: 'rolegate-api',
      flagship: 1,
      engine: 'ISO-C++20-PBKDF2-HMAC-SHA256 + PostgreSQL-PLpgSQL-RBAC',
    });
  });

  app.get('/api/auth/personas', async (_req: Request, res: Response) => {
    const users = await db.query<{
      user_id: string;
      email: string;
      full_name: string;
      department: string;
      role: Role;
    }>(`SELECT user_id, email, full_name, department, role FROM users ORDER BY user_id ASC`);
    res.json({
      demoPassword: DEMO_PASSWORD,
      personas: users.rows.map((u) => ({
        userId: u.user_id,
        email: u.email,
        fullName: u.full_name,
        department: u.department,
        role: u.role,
      })),
      endpoints: PROTECTED_ENDPOINTS,
    });
  });

  app.get('/api/auth/me', async (req: AuthedRequest, res: Response) => {
    const cookies = parseCookies(req.headers.cookie);
    const principal = await verifyAccessCookie(cookies.rg_access);
    if (!principal) {
      res.status(200).json({ authenticated: false, principal: null });
      return;
    }
    const fam = await db.query<{
      family_id: string;
      status: string;
      current_generation: number;
    }>(
      `SELECT family_id, status, current_generation FROM refresh_token_families WHERE family_id = $1`,
      [principal.familyId]
    );
    res.json({
      authenticated: true,
      principal,
      tokenFamily: fam.rows[0] ?? null,
    });
  });

  async function issueNewSessionForUser(
    user: { user_id: string; email: string; full_name: string; role: Role },
    req: AuthedRequest,
    res: Response
  ): Promise<{ principal: Principal; familyId: string; generation: number; refreshOpaque: string }> {
    const familyId = `fam-${crypto.randomUUID().slice(0, 10)}`;
    const refreshSecret = crypto.randomBytes(24).toString('base64url');
    const refreshOpaque = `${familyId}.1.${refreshSecret}`;
    const tokenHash = sha256Hex(refreshOpaque);

    await db.query(
      `INSERT INTO refresh_token_families (family_id, user_id, status, current_generation, user_agent_hint)
       VALUES ($1, $2, 'ACTIVE', 1, $3)`,
      [familyId, user.user_id, String(req.headers['user-agent'] ?? 'browser').slice(0, 80)]
    );
    await db.query(
      `INSERT INTO refresh_tokens (token_id, family_id, generation, token_hash_hex)
       VALUES ($1, $2, 1, $3)`,
      [`rt-${crypto.randomUUID().slice(0, 10)}`, familyId, tokenHash]
    );

    const principal: Principal = {
      userId: user.user_id,
      email: user.email,
      fullName: user.full_name,
      role: user.role,
      familyId,
    };
    req.principal = principal;
    const accessToken = mintAccessToken(principal);
    setSessionCookies(res, accessToken, refreshOpaque);
    await recordAudit('SESSION_ISSUED', req, 200, `Issued family ${familyId} gen #1`, familyId);
    return { principal, familyId, generation: 1, refreshOpaque };
  }

  app.post('/api/auth/login', validateBody(LoginSchema), async (req: AuthedRequest, res: Response) => {
    const { email, password } = req.body as { email: string; password: string };
    const uRes = await db.query<{
