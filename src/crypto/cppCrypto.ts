import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const BIN_PATH = path.join(REPO_ROOT, 'native_bin/token_crypto_cpp20');

const PBKDF2_ITERS = 10_000;

function ensureNative(): void {
  if (!fs.existsSync(BIN_PATH)) {
    execFileSync('make', ['-C', path.join(REPO_ROOT, 'native'), 'all'], { stdio: 'pipe' });
  }
}

function clean(s: string): string {
  return s.replace(/[\t\r\n]/g, '');
}

export function cppDerivePasswordHash(password: string, salt: string): string {
  ensureNative();
  const out = execFileSync(BIN_PATH, [], {
    input: `PBKDF2\t${clean(password)}\t${clean(salt)}\t${PBKDF2_ITERS}\n`,
    encoding: 'utf8',
  });
  return (JSON.parse(out) as { derivedHex: string }).derivedHex;
}

export function cppVerifyPasswordHash(
  password: string,
  salt: string,
  expectedHex: string
): boolean {
  ensureNative();
  const out = execFileSync(BIN_PATH, [], {
    input: `VERIFY_PBKDF2\t${clean(password)}\t${clean(salt)}\t${PBKDF2_ITERS}\t${clean(expectedHex)}\n`,
    encoding: 'utf8',
  });
  return (JSON.parse(out) as { valid: boolean }).valid;
}

export function cppSignHmac(secret: string, payload: string): string {
  ensureNative();
  const out = execFileSync(BIN_PATH, [], {
    input: `SIGN_HMAC\t${clean(secret)}\t${clean(payload)}\n`,
    encoding: 'utf8',
  });
  return (JSON.parse(out) as { signatureHex: string }).signatureHex;
}

export function cppVerifyHmac(secret: string, payload: string, expectedHex: string): boolean {
  ensureNative();
  const out = execFileSync(BIN_PATH, [], {
    input: `VERIFY_HMAC\t${clean(secret)}\t${clean(payload)}\t${clean(expectedHex)}\n`,
    encoding: 'utf8',
  });
  return (JSON.parse(out) as { valid: boolean }).valid;
}

export function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw).digest('hex');
}
