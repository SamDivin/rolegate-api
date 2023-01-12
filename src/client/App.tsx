import React, { useEffect, useState } from 'react';
import {
  LOCALES,
  PROTECTED_ENDPOINTS,
  ROLEGATE_I18N,
  ROLES,
  roleHasPermission,
  type Locale,
  type ProtectedEndpointSpec,
  type Role,
} from '../shared/contracts.js';

interface PersonaInfo {
  userId: string;
  email: string;
  fullName: string;
  department: string;
  role: Role;
}

interface ActiveSession {
  authenticated: boolean;
  principal: {
    userId: string;
    email: string;
    fullName: string;
    role: Role;
    familyId: string;
  } | null;
  tokenFamily?: {
    family_id: string;
    status: string;
    current_generation: number;
  } | null;
}

interface AuditEntry {
  auditId: string;
  seqNo: number;
  eventType: string;
  actorRole: string;
  targetPath: string;
  httpStatus: number;
  familyId: string | null;
  correlationId: string;
  detail: string;
}

type ActorCol = 'UNAUTH' | Role;
const MATRIX_ACTORS: ActorCol[] = ['UNAUTH', ...ROLES];

export function App(): React.ReactElement {
  const [locale, setLocale] = useState<Locale>('en');
  const [tab, setTab] = useState<'matrix' | 'rotation' | 'audit'>('matrix');
  const [personas, setPersonas] = useState<PersonaInfo[]>([]);
  const [demoPassword, setDemoPassword] = useState<string>('');
  const [session, setSession] = useState<ActiveSession>({ authenticated: false, principal: null });

  const [matrixResults, setMatrixResults] = useState<
    Record<string, { status: number; ms: number }>
  >({});
  const [probing, setProbing] = useState<boolean>(false);

  const [theftTrace, setTheftTrace] = useState<{
    familyId: string;
    actor: string;
    steps: Array<{ step: number; label: string; status: string }>;
  } | null>(null);
  const [rotationMsg, setRotationMsg] = useState<string | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);

  const t = ROLEGATE_I18N[locale];

  useEffect(() => {
    void bootstrap();
  }, []);

  async function bootstrap(): Promise<void> {
    const res = await fetch('./api/auth/personas');
    if (res.ok) {
      const data = (await res.json()) as {
        demoPassword: string;
        personas: PersonaInfo[];
      };
      setPersonas(data.personas);
      setDemoPassword(data.demoPassword);
    }
    await refreshMe();
  }

  async function refreshMe(): Promise<void> {
    const res = await fetch('./api/auth/me');
    if (res.ok) {
      const me = (await res.json()) as ActiveSession;
      setSession(me);
      if (me.authenticated && (me.principal?.role === 'SECURITY_AUDITOR' || me.principal?.role === 'SUPER_ADMIN')) {
        await loadAuditTrail();
      }
    }
  }

  async function loginAs(email: string, pwd = demoPassword): Promise<void> {
    await fetch('./api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: pwd }),
    });
    await refreshMe();
  }

  async function handleLogout(): Promise<void> {
    await fetch('./api/auth/logout', { method: 'POST' });
    await refreshMe();
  }

  async function handleRotateCookie(): Promise<void> {
    const res = await fetch('./api/auth/refresh', { method: 'POST' });
    const data = (await res.json()) as {
      rotated?: boolean;
      previousGeneration?: number;
      currentGeneration?: number;
      message?: string;
    };
    if (res.ok && data.rotated) {
      setRotationMsg(
        `Rotated HttpOnly cookie cleanly: Gen #${data.previousGeneration} → Gen #${data.currentGeneration}`
      );
    } else {
      setRotationMsg(data.message ?? 'Refresh rejected (log in first).');
    }
    await refreshMe();
  }

  async function handleSimulateTheft(): Promise<void> {
    const res = await fetch('./api/lab/simulate-reuse-theft', { method: 'POST' });
    if (res.ok) {
      setTheftTrace(await res.json());
      if (session.principal?.role === 'SUPER_ADMIN' || session.principal?.role === 'SECURITY_AUDITOR') {
