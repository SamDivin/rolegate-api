import { z } from 'zod';

export const LOCALES = ['en', 'rw', 'fr'] as const;
export type Locale = (typeof LOCALES)[number];

export const ROLES = [
  'VIEWER',
  'ORG_MANAGER',
  'SECURITY_AUDITOR',
  'SUPER_ADMIN',
] as const;
export type Role = (typeof ROLES)[number];

export const PERMISSIONS = [
  'overview:read',
  'reports:read',
  'members:invite',
  'keys:manage',
  'audit:read',
  'roles:assign',
  'system:rotate_secrets',
] as const;
export type Permission = (typeof PERMISSIONS)[number];

export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  VIEWER: ['overview:read'],
  ORG_MANAGER: ['overview:read', 'reports:read', 'members:invite', 'keys:manage'],
  SECURITY_AUDITOR: ['overview:read', 'reports:read', 'audit:read'],
  SUPER_ADMIN: [
    'overview:read',
    'reports:read',
    'members:invite',
    'keys:manage',
    'audit:read',
    'roles:assign',
    'system:rotate_secrets',
  ],
};

export function roleHasPermission(role: Role, perm: Permission): boolean {
  return ROLE_PERMISSIONS[role].includes(perm);
}

const SAFE_TEXT = /^[^\u0000-\u001F\u007F<>]+$/;

export function hasDangerousKeys(input: unknown, depth = 0): boolean {
  if (depth > 10) return true;
  if (input === null || typeof input !== 'object') return false;
  if (Array.isArray(input)) return input.some((x) => hasDangerousKeys(x, depth + 1));
  for (const key of Object.getOwnPropertyNames(input)) {
