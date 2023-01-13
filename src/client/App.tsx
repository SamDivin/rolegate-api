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
        await loadAuditTrail();
      }
    }
  }

  async function loadAuditTrail(): Promise<void> {
    const res = await fetch('./api/v1/audit-trail');
    if (res.ok) {
      const data = (await res.json()) as { items: AuditEntry[] };
      setAuditLogs(data.items);
    }
  }

  function samplePayloadForEndpoint(ep: ProtectedEndpointSpec): Record<string, unknown> {
    if (ep.id === 'ep-invite') {
      return {
        email: `member.${Date.now() % 10000}@rolegate.rw`,
        fullName: 'Ndayisaba Claude',
        department: 'Engineering',
      };
    }
    if (ep.id === 'ep-keys') {
      return { label: 'Analytics Worker Key', scope: 'READ_METRICS' };
    }
    if (ep.id === 'ep-role') {
      return { targetUserId: 'usr-viewer-01', newRole: 'VIEWER' };
    }
    return { reason: 'Scheduled matrix verification drill' };
  }

  async function runLiveMatrixProbe(): Promise<void> {
    if (!demoPassword || personas.length === 0) return;
    setProbing(true);
    const nextMap: Record<string, { status: number; ms: number }> = {};

    try {
      for (const actor of MATRIX_ACTORS) {
        if (actor === 'UNAUTH') {
          await fetch('./api/auth/logout', { method: 'POST' });
        } else {
          const p = personas.find((x) => x.role === actor);
          if (p) {
            await fetch('./api/auth/login', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ email: p.email, password: demoPassword }),
            });
          }
        }

        for (const ep of PROTECTED_ENDPOINTS) {
          const t0 = performance.now();
          const relUrl = `.${ep.path}`;
          const init: RequestInit = {
            method: ep.method,
            headers:
              ep.method === 'POST'
                ? {
                    'Content-Type': 'application/json',
                    'Idempotency-Key': `probe-${actor}-${ep.id}-${Date.now()}`,
                  }
                : undefined,
            body: ep.method === 'POST' ? JSON.stringify(samplePayloadForEndpoint(ep)) : undefined,
          };
          const resp = await fetch(relUrl, init);
          const ms = Math.max(1, Math.round(performance.now() - t0));
          nextMap[`${ep.id}:${actor}`] = { status: resp.status, ms };
          setMatrixResults({ ...nextMap });
        }
      }
      // Leave signed in as SUPER_ADMIN so user can inspect audit logs immediately
      const admin = personas.find((x) => x.role === 'SUPER_ADMIN');
      if (admin) await loginAs(admin.email, demoPassword);
    } finally {
      setProbing(false);
    }
  }

  return (
    <div className="rg-shell">
      <aside className="rg-rail">
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
          <div className="rg-brand">
            <div className="rg-brand-icon" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                <circle cx="12" cy="11" r="2.5" />
                <path d="M12 13.5V16" />
              </svg>
            </div>
            <div>
              <div className="rg-brand-title">{t.brand}</div>
              <span className="rg-flagship-tag">FLAGSHIP #1 · JAN 2023</span>
            </div>
          </div>

          <nav className="rg-nav" aria-label="Control Plane Sections">
            <button
              type="button"
              className={`rg-nav-btn ${tab === 'matrix' ? 'active' : ''}`}
              onClick={() => setTab('matrix')}
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <rect x="3" y="3" width="7" height="7" rx="1" />
                <rect x="14" y="3" width="7" height="7" rx="1" />
                <rect x="3" y="14" width="7" height="7" rx="1" />
                <rect x="14" y="14" width="7" height="7" rx="1" />
              </svg>
              <span>{t.navMatrix}</span>
            </button>

            <button
              type="button"
              className={`rg-nav-btn ${tab === 'rotation' ? 'active' : ''}`}
              onClick={() => setTab('rotation')}
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M21 2v6h-6" />
                <path d="M3 12a9 9 0 0 1 15-6.7L21 8" />
                <path d="M3 22v-6h6" />
                <path d="M21 12a9 9 0 0 1-15 6.7L3 16" />
              </svg>
              <span>{t.navRotation}</span>
            </button>

            <button
              type="button"
              className={`rg-nav-btn ${tab === 'audit' ? 'active' : ''}`}
              onClick={() => {
                setTab('audit');
                void loadAuditTrail();
              }}
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
                <path d="M14 2v6h6" />
                <path d="M8 13h8" />
                <path d="M8 17h8" />
              </svg>
              <span>{t.navAudit}</span>
            </button>
          </nav>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div className="rg-session-box">
            <div style={{ display: 'flex', alignItems: 'center', fontWeight: 700, marginBottom: '0.3rem' }}>
              <span className={`rg-live-dot ${session.authenticated ? '' : 'off'}`} />
              <span>{session.authenticated ? session.principal?.role : 'UNAUTHENTICATED'}</span>
            </div>
            {session.authenticated && session.principal ? (
              <>
                <div style={{ color: 'var(--rail-muted)' }}>{session.principal.email}</div>
                <div className="mono" style={{ fontSize: '0.68rem', color: '#a5b4fc', marginTop: '0.25rem' }}>
                  {session.principal.familyId} · GEN #{session.tokenFamily?.current_generation ?? 1}
                </div>
              </>
            ) : (
              <div style={{ color: 'var(--rail-muted)' }}>No HttpOnly cookie active</div>
            )}
          </div>

          <div className="rg-locale-bar" role="group" aria-label="Language">
            {LOCALES.map((loc) => (
              <button
                key={loc}
                type="button"
                className={locale === loc ? 'active' : ''}
                onClick={() => setLocale(loc)}
              >
                {loc.toUpperCase()}
              </button>
            ))}
          </div>
        </div>
      </aside>

      <main className="rg-main">
        <header className="rg-header">
          <div>
            <h1>{t.brand}</h1>
            <p>{t.subtitle}</p>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            {session.authenticated && (
              <>
                <button type="button" className="rg-btn-secondary" onClick={() => void handleRotateCookie()}>
                  ↻ Rotate Refresh Cookie
                </button>
                <button type="button" className="rg-btn-secondary" onClick={() => void handleLogout()}>
                  Sign Out (Clear Cookies)
                </button>
              </>
            )}
          </div>
        </header>

        <section aria-label="Persona Switcher">
          <div style={{ fontSize: '0.72rem', fontWeight: 800, textTransform: 'uppercase', color: 'var(--muted)', marginBottom: '0.5rem' }}>
            One-Click HttpOnly Cookie Persona Switcher (Server-Verified RBAC)
          </div>
          <div className="rg-persona-strip">
            {personas.map((p) => {
              const isCurrent = session.principal?.email === p.email;
              return (
                <button
                  key={p.userId}
                  type="button"
                  className={`rg-persona-card ${isCurrent ? 'active' : ''}`}
                  onClick={() => void loginAs(p.email)}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.35rem' }}>
                    <strong style={{ fontSize: '0.84rem' }}>{p.fullName}</strong>
                    <span className="rg-role-pill">{p.role}</span>
                  </div>
                  <div className="mono" style={{ fontSize: '0.72rem', color: 'var(--muted)' }}>
                    {p.email}
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        {rotationMsg && (
          <div
            role="status"
            style={{
              padding: '0.7rem 0.95rem',
              borderRadius: '8px',
              background: 'var(--emerald-soft)',
              border: '1px solid rgba(5,150,105,0.3)',
              color: 'var(--emerald)',
              fontSize: '0.8rem',
              fontWeight: 700,
            }}
          >
            ✓ {rotationMsg}
          </div>
        )}

        {tab === 'matrix' && (
          <section className="rg-card">
            <div className="rg-card-head">
              <div>
                <h2>Declarative RBAC Endpoint Matrix (7 Protected Routes × 5 Principal States)</h2>
                <div style={{ fontSize: '0.78rem', color: 'var(--muted)', marginTop: '0.15rem' }}>
                  Verifies zero scattered route checks: unauthenticated requests return 401 and lower-privilege roles return 403.
                </div>
              </div>
              <button
                type="button"
                className="rg-btn-primary"
                disabled={probing}
                onClick={() => void runLiveMatrixProbe()}
              >
                {probing ? 'Probing 35 Live Cells…' : `▶ ${t.runMatrixBtn}`}
              </button>
            </div>

            <div className="rg-matrix-wrap">
              <table className="rg-matrix">
                <thead>
                  <tr>
                    <th>Protected Endpoint &amp; Guard Decorator</th>
                    <th>UNAUTH</th>
                    {ROLES.map((r) => (
                      <th key={r}>{r}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {PROTECTED_ENDPOINTS.map((ep) => (
                    <tr key={ep.id}>
                      <td>
                        <div>
                          <span className={`rg-method ${ep.method}`}>{ep.method}</span>
                          <code className="mono" style={{ fontWeight: 700 }}>
                            {ep.path}
                          </code>
                        </div>
                        <div style={{ fontSize: '0.72rem', color: 'var(--muted)', marginTop: '0.2rem' }}>
                          <code>@RequirePermission(&apos;{ep.requiredPermission}&apos;)</code> · {ep.description}
                        </div>
                      </td>

                      {MATRIX_ACTORS.map((actor) => {
                        const live = matrixResults[`${ep.id}:${actor}`];
                        const expectedStatus =
                          actor === 'UNAUTH'
                            ? 401
                            : roleHasPermission(actor, ep.requiredPermission)
                            ? ep.method === 'POST' && (ep.id === 'ep-invite' || ep.id === 'ep-keys')
                              ? 201
                              : 200
                            : 403;

                        const status = live?.status ?? expectedStatus;
                        const badgeCls =
                          status < 300 ? 's200' : status === 401 ? 's401' : 's403';
                        return (
                          <td key={actor}>
                            <span className={`rg-cell-badge ${live ? badgeCls : 'idle'}`}>
                              {live
                                ? `${status < 300 ? '✓' : status === 401 ? '⊘' : '✕'} ${status} (${live.ms}ms)`
                                : `Policy: ${expectedStatus}`}
                            </span>
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'rotation' && (
          <section className="rg-card">
            <div className="rg-card-head">
              <div>
                <h2>Refresh-Token Family Rotation &amp; Reuse-Theft Detonation Lab</h2>
                <div style={{ fontSize: '0.78rem', color: 'var(--muted)', marginTop: '0.15rem' }}>
                  If a stolen Generation #1 refresh cookie is replayed after legitimate rotation to Generation #2, RoleGate revokes the entire token family immediately.
                </div>
              </div>
              <button
                type="button"
                className="rg-btn-danger"
                onClick={() => void handleSimulateTheft()}
              >
                ⚡ {t.simulateTheftBtn}
              </button>
            </div>

            {theftTrace ? (
              <div>
                <div className="mono" style={{ fontSize: '0.78rem', fontWeight: 700, color: 'var(--crimson)' }}>
                  LOCKDOWN TRIGGERED · Family: {theftTrace.familyId} · Principal: {theftTrace.actor}
                </div>
                <div className="rg-dag-grid">
                  {theftTrace.steps.map((st) => (
                    <article
                      key={st.step}
                      className={`rg-dag-step ${st.step >= 3 ? 'alert' : ''}`}
                    >
                      <div className="mono" style={{ fontSize: '0.68rem', fontWeight: 800, color: 'var(--muted)' }}>
                        STEP 0{st.step}
                      </div>
                      <div style={{ fontWeight: 800, fontSize: '0.86rem', margin: '0.25rem 0' }}>
                        {st.label}
                      </div>
                      <code className="mono" style={{ fontSize: '0.72rem' }}>
                        {st.status}
                      </code>
                    </article>
                  ))}
                </div>
              </div>
            ) : (
              <p style={{ fontSize: '0.84rem', color: 'var(--muted)' }}>
                Click <strong>{t.simulateTheftBtn}</strong> above to execute a real database token-family theft sequence and inspect the resulting lockdown trace.
              </p>
            )}
          </section>
        )}

        {tab === 'audit' && (
          <section className="rg-card">
            <div className="rg-card-head">
              <div>
                <h2>Immutable PL/pgSQL Security Audit Stream</h2>
                <div style={{ fontSize: '0.78rem', color: 'var(--muted)' }}>
                  Protected by <code>@RequirePermission(&apos;audit:read&apos;)</code> (`SECURITY_AUDITOR` or `SUPER_ADMIN` required).
                </div>
              </div>
              <button type="button" className="rg-btn-secondary" onClick={() => void loadAuditTrail()}>
                ↻ Refresh Stream
              </button>
            </div>

            {auditLogs.length === 0 ? (
              <p style={{ fontSize: '0.84rem', color: 'var(--muted)' }}>
                Sign in as <strong>Uwase Sandrine (SECURITY_AUDITOR)</strong> or <strong>Kwitonda Sam Divin (SUPER_ADMIN)</strong> above to read the protected security audit log.
              </p>
            ) : (
              <div>
                {auditLogs.map((row) => (
                  <div key={row.auditId} className="rg-audit-row">
                    <div>
                      <strong className="mono">#{row.seqNo} · {row.eventType}</strong>{' '}
                      <span style={{ color: 'var(--muted)' }}>({row.actorRole})</span>
                      <div style={{ color: 'var(--muted)', fontSize: '0.74rem' }}>
                        {row.targetPath} — {row.detail}
                      </div>
                    </div>
                    <span
                      className={`rg-cell-badge ${
                        row.httpStatus < 300 ? 's200' : row.httpStatus === 401 ? 's401' : 's403'
                      }`}
                    >
                      HTTP {row.httpStatus}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
