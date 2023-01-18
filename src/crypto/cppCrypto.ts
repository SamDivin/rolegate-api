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
