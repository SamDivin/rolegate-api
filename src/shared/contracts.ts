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
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') return true;
    if (hasDangerousKeys((input as Record<string, unknown>)[key], depth + 1)) return true;
  }
  return false;
}

export const LoginSchema = z
  .object({
    email: z.string().trim().email().max(120),
    password: z.string().min(8).max(128),
  })
  .strict();

export const InviteMemberSchema = z
  .object({
    email: z.string().trim().email().max(120),
    fullName: z.string().trim().min(2).max(100).regex(SAFE_TEXT),
    department: z.string().trim().min(2).max(80).regex(SAFE_TEXT),
  })
  .strict();

export const CreateServiceKeySchema = z
  .object({
    label: z.string().trim().min(3).max(80).regex(SAFE_TEXT),
    scope: z.enum(['READ_METRICS', 'SYNC_DIRECTORY', 'WEBHOOK_INGEST']),
  })
  .strict();

export const AssignRoleSchema = z
  .object({
    targetUserId: z.string().trim().min(3).max(64).regex(SAFE_TEXT),
    newRole: z.enum(ROLES),
  })
  .strict();

export const EmergencyRotateSchema = z
  .object({
    reason: z.string().trim().min(5).max(160).regex(SAFE_TEXT),
  })
  .strict();

export interface ProtectedEndpointSpec {
  id: string;
  method: 'GET' | 'POST';
  path: string;
  requiredPermission: Permission;
  description: string;
  allowedRoles: Role[];
}

export const PROTECTED_ENDPOINTS: ProtectedEndpointSpec[] = [
  {
    id: 'ep-overview',
    method: 'GET',
    path: '/api/v1/overview',
    requiredPermission: 'overview:read',
    description: 'Read tenant workspace posture & active session telemetry',
    allowedRoles: ['VIEWER', 'ORG_MANAGER', 'SECURITY_AUDITOR', 'SUPER_ADMIN'],
  },
  {
    id: 'ep-reports',
    method: 'GET',
    path: '/api/v1/reports',
    requiredPermission: 'reports:read',
    description: 'Export quarterly operational compliance summary',
    allowedRoles: ['ORG_MANAGER', 'SECURITY_AUDITOR', 'SUPER_ADMIN'],
  },
  {
    id: 'ep-invite',
    method: 'POST',
    path: '/api/v1/members/invite',
    requiredPermission: 'members:invite',
    description: 'Provision new directory member (Idempotent)',
    allowedRoles: ['ORG_MANAGER', 'SUPER_ADMIN'],
  },
  {
    id: 'ep-keys',
    method: 'POST',
    path: '/api/v1/service-keys',
    requiredPermission: 'keys:manage',
    description: 'Mint scoped machine-to-machine API key (Idempotent)',
    allowedRoles: ['ORG_MANAGER', 'SUPER_ADMIN'],
  },
  {
    id: 'ep-audit',
    method: 'GET',
    path: '/api/v1/audit-trail',
    requiredPermission: 'audit:read',
    description: 'Inspect immutable PL/pgSQL security audit stream',
    allowedRoles: ['SECURITY_AUDITOR', 'SUPER_ADMIN'],
  },
  {
    id: 'ep-role',
    method: 'POST',
    path: '/api/v1/users/role',
    requiredPermission: 'roles:assign',
    description: 'Elevate or restrict principal RBAC role assignment',
    allowedRoles: ['SUPER_ADMIN'],
  },
  {
    id: 'ep-rotate',
    method: 'POST',
    path: '/api/v1/system/emergency-rotate',
    requiredPermission: 'system:rotate_secrets',
    description: 'Revoke active refresh-token families org-wide',
    allowedRoles: ['SUPER_ADMIN'],
  },
];

export const ROLEGATE_I18N: Record<
  Locale,
  {
    brand: string;
    subtitle: string;
    navMatrix: string;
    navRotation: string;
    navConsole: string;
    navAudit: string;
    runMatrixBtn: string;
    simulateTheftBtn: string;
  }
> = {
  en: {
    brand: 'RoleGate Control Plane',
    subtitle: 'Declarative RBAC Guards · HttpOnly Session Rotation · C++20 PBKDF2-HMAC-SHA256',
    navMatrix: '35-Cell RBAC Matrix',
    navRotation: 'Token Reuse Lab',
    navConsole: 'Session & API Explorer',
    navAudit: 'Immutable Audit Log',
    runMatrixBtn: 'Run Live 35-Cell Endpoint Matrix',
    simulateTheftBtn: 'Simulate Refresh-Token Replay Attack',
  },
  rw: {
    brand: 'RoleGate Umutekano wa API',
    subtitle: 'Uburenganzira bwa RBAC · Guhindura Refresh-Token · C++20 PBKDF2-HMAC-SHA256',
    navMatrix: 'Imbonerahamwe ya RBAC',
    navRotation: 'Isuzuma rya Token Yibwe',
    navConsole: 'ugerageza API n’Umwirondoro',
    navAudit: 'Igitabo cy’Umutekano Kidahinduka',
    runMatrixBtn: 'Tangiza Isuzuma rya 401/403 Yose',
    simulateTheftBtn: 'Gerageza Kwiba Refresh-Token',
  },
  fr: {
    brand: 'Plan de Contrôle RoleGate',
    subtitle: 'Gardes RBAC Déclaratifs · Rotation Cookie HttpOnly · C++20 PBKDF2-HMAC-SHA256',
    navMatrix: 'Matrice RBAC 35-Cellules',
    navRotation: 'Labo Détection Vol Token',
    navConsole: 'Explorateur Session & API',
    navAudit: 'Journal d’Audit Immuable',
    runMatrixBtn: 'Exécuter la Matrice 401/403 en Direct',
    simulateTheftBtn: 'Simuler Rejeu de Refresh-Token',
  },
};
