// App shell: login gate, sidebar, topbar, command palette, event slide-over.
import React, { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { api, ApiError } from './api';
import { useApp, type PageId } from './state';
import { SEV, alpha, sevColor, age, fmtTime, fmtHistory, initials, logSevColor } from './format';
import { Card, Button, Avatar, BrandMark, GlowDot, Modal, SevBadge, Spark, Field, Skeleton, Busy, Tabs, Input, Textarea, ImpersonationBar} from './ui';
import { GoogleIcon, MicrosoftIcon, GitHubIcon } from './icons';
import { topLayer } from './toplayer';
import {
  ActivityIcon,
  ArrowDownIcon,
  ArrowRightIcon,
  BellRingIcon,
  BoxesIcon,
  Building2Icon,
  CalendarClockIcon,
  ChartColumnIcon,
  CheckIcon,
  ChevronUpIcon,
  ChevronsLeftIcon,
  ChevronsRightIcon,
  FilterIcon,
  GemIcon,
  GlobeIcon,
  InboxIcon,
  LayoutDashboardIcon,
  LayoutGridIcon,
  MenuIcon,
  MessageSquarePlusIcon,
  MoonIcon,
  RadarIcon,
  RadioIcon,
  Rows3Icon,
  Rows4Icon,
  ScrollTextIcon,
  SearchIcon,
  SettingsIcon,
  ShieldAlertIcon,
  SunIcon,
  TableIcon,
  TriangleAlertIcon,
  UserCheckIcon,
  UserPlusIcon,
  UsersIcon,
  XIcon,
  ZapIcon,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import type { CaseRow, EventDetail, User, Impersonating } from './types';
import Monitor from './pages/Monitor';
import Classic from './pages/Classic';
import Dashboard from './pages/Dashboard';
import Assets from './pages/Assets';
import Cases from './pages/Cases';
import Incidents from './pages/Incidents';
import StatusPageAdmin from './pages/StatusPageAdmin';
import Synthetics from './pages/Synthetics';
import Reputation from './pages/Reputation';
import Vendors from './pages/Vendors';
import OnCall from './pages/OnCall';
import LogsPage from './pages/LogsPage';
import Rules from './pages/Rules';
import Analytics from './pages/Analytics';
import Users from './pages/Users';
import Settings from './pages/Settings';
import Pipeline from './pages/Pipeline';
import Automation from './pages/Automation';
import SuperAdmin from './pages/SuperAdmin';
import ComponentLab from './pages/ComponentLab';
import Onboarding from './pages/Onboarding';
import OrgSwitcher from './OrgSwitcher';
import type { BillingStatus, PlansResponse } from './types';

const NAV: { id: string; label: string; icon: LucideIcon; sub?: boolean }[] = [
  { id: 'monitor', label: 'Monitor', icon: ActivityIcon },
  { id: 'classic', label: 'Classic View', icon: TableIcon, sub: true },
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboardIcon },
  { id: 'assets', label: 'Assets', icon: BoxesIcon },
  { id: 'cases', label: 'Cases', icon: InboxIcon },
  { id: 'incidents', label: 'Incidents', icon: TriangleAlertIcon },
  { id: 'bridge', label: 'Bridge', icon: RadioIcon, sub: true },
  { id: 'statuspage', label: 'Status Page', icon: GlobeIcon },
  { id: 'synthetics', label: 'Synthetics', icon: RadarIcon },
  { id: 'reputation', label: 'Reputation', icon: ShieldAlertIcon },
  { id: 'vendors', label: 'Vendors', icon: Building2Icon },
  { id: 'logs', label: 'Logs', icon: ScrollTextIcon },
  { id: 'rules', label: 'Alert Rules', icon: BellRingIcon },
  { id: 'oncall', label: 'On-Call', icon: CalendarClockIcon },
  { id: 'analytics', label: 'Analytics', icon: ChartColumnIcon },
];
const ADMIN_NAV: { id: string; label: string; icon: LucideIcon }[] = [
  { id: 'users', label: 'Users', icon: UsersIcon },
  { id: 'pipeline', label: 'Log Pipeline', icon: FilterIcon },
  { id: 'automation', label: 'Automation', icon: ZapIcon },
  { id: 'settings', label: 'Settings', icon: SettingsIcon },
];
const PLATFORM_NAV: { id: string; label: string; icon: LucideIcon }[] = [
  { id: 'platform', label: 'Platform', icon: GemIcon },
  { id: 'components', label: 'Component Lab', icon: LayoutGridIcon },
];
// Bridge is the one lazy page: it carries livekit-client (~large) into its own
// chunk, so the common bundle stays untouched for everyone who never opens it.
const Bridge = React.lazy(() => import('./pages/Bridge'));

// Typed against PAGE_IDS on purpose: a page that is not routable is a build
// error here, not a nav item that quietly renders Monitor (see state.tsx).
const PAGES: Record<PageId, React.ElementType> = {
  monitor: Monitor, classic: Classic, dashboard: Dashboard, assets: Assets, cases: Cases,
  incidents: Incidents, bridge: Bridge, statuspage: StatusPageAdmin, synthetics: Synthetics,
  reputation: Reputation, vendors: Vendors,
  logs: LogsPage, rules: Rules, oncall: OnCall, analytics: Analytics, users: Users, pipeline: Pipeline,
  automation: Automation, settings: Settings, platform: SuperAdmin, components: ComponentLab,
};

// Suspense fallback while a lazy page chunk loads — skeleton, per the rules.
function PageLoading() {
  return (
    <div className="page">
      <Busy>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(340px, 1fr))', gap: 12 }}>
          {[0, 1, 2, 3].map((i) => <Skeleton key={i} h={180} />)}
        </div>
      </Busy>
    </div>
  );
}

// The MCP OAuth consent screen sends an unauthenticated visitor here with
// ?next=<authorize url>. Once they are signed in, hand them straight back so the
// connection flow continues instead of dead-ending in the dashboard.
//
// Captured at MODULE LOAD, into sessionStorage, because the param does not
// survive long enough to be read from an effect: the magic-link path calls
// history.replaceState('/app/login') before it sets the user, and social sign-in
// navigates the whole page away to /api/auth/<provider>. Only the password login
// would still have it in the URL.
//
// Only same-origin `/oauth/` paths are honoured — re-checked on read, since
// sessionStorage is attacker-writable — so this can never become an open redirect.
const NEXT_KEY = 'opscat-oauth-next';

// True for exactly the render in which an ACTIVATION link (not a routine
// magic-link sign-in) created the session. The Shell reads it once to offer
// "set a password" — an offer, because the account works passwordless and the
// same mail always gets them back in. A module-level flag rather than state:
// Login unmounts and Shell mounts in the same page load, so there is nothing to
// pass it through, and putting it in storage would make it survive a reload and
// re-open the dialog for no reason.
let justInvited = false;

function isSafeNext(v: string | null): v is string {
  return !!v && v.startsWith('/oauth/');
}

(function captureNextParam() {
  const next = new URLSearchParams(window.location.search).get('next');
  if (isSafeNext(next)) sessionStorage.setItem(NEXT_KEY, next);
})();

function consumeNextParam(): string | null {
  const next = sessionStorage.getItem(NEXT_KEY);
  if (!isSafeNext(next)) return null;
  sessionStorage.removeItem(NEXT_KEY);
  return next;
}

// True while the sign-in was started by the OpsCat mobile app. There the page offers
// existing accounts only: App Review asks for in-app account deletion wherever an app
// can create an account (5.1.1(v)), and for an equivalent private login beside every
// social one (4.8). Social sign-in stays where no mail can be sent, because a sign-in
// link is what replaces it.
function signingInFromApp(): boolean {
  const next = sessionStorage.getItem(NEXT_KEY);
  if (!isSafeNext(next)) return false;
  return new URLSearchParams(next.split('?')[1] || '').get('redirect_uri') === 'opscat://auth';
}

export default function App() {
  const app = useApp();
  const [booting, setBooting] = useState(true);

  useEffect(() => {
    api.get<{ user: User; csrf: string; impersonating?: Impersonating }>('/api/auth/me')
      .then((r) => app.setUser(r.user, r.csrf, r.impersonating ?? null))
      .catch(() => {})
      .finally(() => setBooting(false));
  }, []);

  useEffect(() => {
    if (!app.user) return;
    const next = consumeNextParam();
    if (next) window.location.replace(next);
  }, [app.user]);

  if (booting) return <Splash />;
  if (!app.user) return <Login />;
  // wait until the caller's orgs are known before choosing onboarding vs. the app
  if (app.activeOrgId == null) return <Splash />;
  const activeOrg = app.orgs.find((o) => o.orgId === app.activeOrgId);
  // a freshly-created cloud org greets its admin with the full-screen setup flow
  if (app.edition === 'cloud' && app.user.role === 'admin' && activeOrg && !activeOrg.onboardingDone) {
    return <Onboarding />;
  }
  return <Shell />;
}

// Boot gate: we do not know yet whether the app shell or the login form comes
// next, so this stays a neutral placeholder rather than a fake shell.
function Splash() {
  return (
    <div className="screen-center" style={{ alignItems: 'center', justifyContent: 'center' }}>
      <Busy>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10, width: 220 }}>
          <Skeleton h={14} w="55%" />
          <Skeleton h={10} />
          <Skeleton h={10} w="80%" />
        </div>
      </Busy>
    </div>
  );
}

// ---------------------------------------------------------------- login

type LoginMode = 'password' | 'magic' | 'signup';
const OAUTH_ERRORS: Record<string, string> = {
  oauth: 'Social sign-in failed. Please try again.',
  email: 'We could not verify the e-mail address of that account.',
  disabled: 'Your account is disabled — contact your administrator.',
  nosignup: 'Sign-ups are currently closed for this instance.',
  pending: 'Your account is still waiting for approval. You will get an e-mail as soon as it is ready.',
};
// Not errors: the request went through, there is just nothing to sign in to yet.
const LOGIN_NOTICES: Record<string, string> = {
  pending: 'Thanks — your request has been received. You will get an e-mail as soon as your account is approved.',
};

type AuthFlags = { google: boolean; microsoft: boolean; github: boolean; signupsOpen: boolean;
  signupApproval: boolean; mail: boolean };
const NO_AUTH: AuthFlags = { google: false, microsoft: false, github: false, signupsOpen: false,
  signupApproval: false, mail: false };
const OAUTH_PROVIDERS: { key: 'google' | 'microsoft' | 'github'; label: string;
  Icon: React.ComponentType<{ size?: number }> }[] = [
  { key: 'google', label: 'Continue with Google', Icon: GoogleIcon },
  { key: 'microsoft', label: 'Continue with Microsoft', Icon: MicrosoftIcon },
  { key: 'github', label: 'Continue with GitHub', Icon: GitHubIcon },
];

function Login() {
  const app = useApp();
  const [mode, setMode] = useState<LoginMode>('password');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [orgName, setOrgName] = useState('');
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [auth, setAuth] = useState<AuthFlags>(NO_AUTH);
  const [fromApp] = useState(signingInFromApp);
  const social = (auth.google || auth.microsoft || auth.github) && !(fromApp && auth.mail);

  // public plans/auth flags
  useEffect(() => {
    api.get<PlansResponse>('/api/plans')
      .then((r) => setAuth({ ...NO_AUTH, ...(r.auth || {}) }))
      .catch(() => {});
  }, []);

  // magic-link token / oauth error in URL?
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const token = params.get('token');
    const oauthErr = params.get('error');
    const notice = params.get('notice');
    if (token) {
      history.replaceState(null, '', '/app/login');
      api.post<{ user: User; csrf: string; invited?: boolean }>('/api/auth/magic-login', { token })
        .then((r) => {
          // The token is already out of the URL; land on /app rather than leaving
          // a signed-in session sitting on the /app/login path (a reload would
          // then take an activated user back to a login screen they are past).
          history.replaceState(null, '', '/app');
          justInvited = !!r.invited;
          app.setUser(r.user, r.csrf);
        })
        .catch((e) => setErr(e.message));
    } else if (oauthErr) {
      history.replaceState(null, '', '/app/login');
      setErr(OAUTH_ERRORS[oauthErr] || 'Sign-in failed. Please try again.');
    } else if (notice && LOGIN_NOTICES[notice]) {
      history.replaceState(null, '', '/app/login');
      setMsg(LOGIN_NOTICES[notice]);
    }
  }, []);

  // No mail transport, no magic link: the route answers {ok:true} either way (it
  // must not leak whether an address exists), so a tab offered here would look
  // like it worked and silently never deliver anything.
  const tabs: LoginMode[] = [
    'password' as LoginMode,
    ...(auth.mail ? ['magic' as LoginMode] : []),
    ...(auth.signupsOpen && !fromApp ? ['signup' as LoginMode] : []),
  ];
  const tabLabel = (m: LoginMode) => m === 'password' ? 'Password' : m === 'magic' ? 'Magic Link'
    : auth.signupApproval ? 'Request access' : 'Sign up';

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(''); setMsg(''); setBusy(true);
    try {
      if (mode === 'password') {
        const r = await api.post<{ user: User; csrf: string }>('/api/auth/login', { email, password });
        app.setUser(r.user, r.csrf);
      } else if (mode === 'signup') {
        // No password and no session: the server answers the same for every
        // address, and the way in arrives by mail — after approval where the
        // instance asks for one, straight away where it does not.
        const body: Record<string, string> = { email, name };
        if (orgName.trim()) body.orgName = orgName.trim();
        const r = await api.post<{ ok: boolean; pending?: boolean }>('/api/auth/signup', body);
        setMsg(r.pending
          ? LOGIN_NOTICES.pending
          : 'Thanks — check your inbox for a link to activate your account.');
        setName(''); setOrgName('');
      } else {
        await api.post('/api/auth/magic-link', { email });
        setMsg(fromApp
          ? 'If this address has an account, a sign-in link is on its way. Open it on this phone, then return to the app and sign in again.'
          : 'If this address has an account, a sign-in link is on its way.');
      }
    } catch (ex) {
      setErr(ex instanceof ApiError ? ex.message : 'network error');
    } finally { setBusy(false); }
  };

  return (
    <div className="screen-center" style={{ padding: 16 }}>
      <form onSubmit={submit} className="card" style={{ width: '100%', maxWidth: 340, margin: 'auto', padding: 28 }}>
        <div className="row" style={{ gap: 10, marginBottom: 18 }}>
          <BrandMark size={30} />
          <div>
            <div className="font-bold text-text0" style={{ fontSize: 'var(--t-xl)'}}>OpsCat</div>
            <div className="text-xs text-text2">Infrastructure Ops Platform</div>
          </div>
        </div>
        {/* The second hand-rolled tab bar, same shape and same #388bfd literal as the
            one in the Vendors modal — this is what a component with no single home
            costs twice. No useTab: nobody is signed in yet, so there is no /app path
            to put a tab segment in, and the login mode is not a place anyway. */}
        <Tabs value={mode} onChange={(m) => { setMode(m); setErr(''); setMsg(''); }}
          tabs={tabs.map((m) => [m, tabLabel(m)] as const)} />
        {mode === 'signup' && (
          <Field label="Name">
            <Input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Jane Doe" />
          </Field>
        )}
        <Field label="E-Mail">
          <Input type="email" required value={email} onChange={(e) => setEmail(e.target.value)}
            placeholder="you@company.com" autoFocus />
        </Field>
        {mode === 'password' && (
          <Field label="Password">
            <Input type="password" required
              value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••••••" />
          </Field>
        )}
        {mode === 'signup' && (
          <Field label="Organization name (optional)">
            <Input value={orgName} onChange={(e) => setOrgName(e.target.value)} placeholder="Acme Inc." />
          </Field>
        )}
        {mode === 'signup' && auth.signupApproval && (
          <div className="text-xs text-text2" style={{ marginBottom: 10 }}>
            New accounts are reviewed before they are activated. You will get an e-mail with
            a sign-in link once yours is approved.
          </div>
        )}
        {err && <div className="text-sm" style={{ color: SEV.critical, marginBottom: 8 }}>{err}</div>}
        {msg && <div className="text-sm" style={{ color: SEV.green, marginBottom: 8 }}>{msg}</div>}
        <Button variant="primary" block disabled={busy}>
          {busy ? '…' : mode === 'password' ? 'Sign in' : mode === 'signup'
            ? (auth.signupApproval ? 'Request access' : 'Create account') : 'Send sign-in link'}
        </Button>
        {social && (
          <>
            <div className="row text-text3 text-xs" style={{ gap: 8, margin: '14px 0 12px'}}>
              <span style={{ flex: 1, height: 1, background: 'var(--bg3)' }} />
              <span>or</span>
              <span style={{ flex: 1, height: 1, background: 'var(--bg3)' }} />
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {OAUTH_PROVIDERS.filter((p) => auth[p.key]).map((p) => (
                <Button block key={p.key} type="button"
 style={{ gap: 8 }}
 onClick={() => { window.location.href = `/api/auth/${p.key}`; }}>
                  <p.Icon size={15} />
                  {p.label}
                </Button>
              ))}
            </div>
          </>
        )}
      </form>
    </div>
  );
}

// ---------------------------------------------------------------- shell

function Shell() {
  const app = useApp();
  const [collapsed, setCollapsed] = useState(false);
  const [drawer, setDrawer] = useState(false); // phone: sidebar as slide-in drawer
  const [showPalette, setShowPalette] = useState(false);
  const [showProfile, setShowProfile] = useState(false);
  const [leaving, setLeaving] = useState(false); // returning to the platform account
  // Forced when an admin issued a password that is out there in a chat somewhere;
  // merely offered right after an activation link, where no such secret exists.
  const [showPwModal, setShowPwModal] = useState(() => {
    const open = !!app.user?.mustChangePassword || justInvited;
    justInvited = false;
    return open;
  });
  const [edition, setEdition] = useState<string | null>(null);
  const [billing, setBilling] = useState<BillingStatus | null>(null);
  const Page = PAGES[app.nav as PageId] || Monitor;

  useEffect(() => {
    api.get<PlansResponse>('/api/plans').then((r) => setEdition(r.edition)).catch(() => {});
    api.get<BillingStatus>('/api/billing/status').then(setBilling).catch(() => {});
  }, []);

  const nearLimit = !!billing && billing.plan === 'free'
    && (['users', 'checks', 'sensors', 'snmpTargets', 'agents', 'apiKeys'] as const).some((k) => {
      const lim = billing.limits[k]; const used = billing.usage[k];
      return lim > 0 && used / lim >= 0.9;
    });

  const sevCounts = useMemo(() => {
    const c = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const e of app.events) {
      if (e.severity >= 80) c.critical++;
      else if (e.severity >= 60) c.high++;
      else if (e.severity >= 40) c.medium++;
      else if (e.severity >= 20) c.low++;
    }
    return c;
  }, [app.events]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        // A modal owns the screen while it is open. showModal() makes everything
        // outside the dialog INERT — and the top layer changes painting, not
        // inertness — so a palette opened now would be visible and dead. (Before
        // the dialog it was merely painted underneath, which was no better.)
        if (document.querySelector('dialog[open]')) return;
        setShowPalette((s) => !s);
      } else if (e.key === 'Escape') {
        setShowPalette(false); setShowProfile(false); app.setSelectedEvent(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const activeCases = useMemo(() => app.events.filter((e) => e.severity >= 60).length, [app.events]);

  return (
    <div className="shell">
      {/* Above everything, including the rail: an operator must see this before
          they see anything they might act on. */}
      {app.impersonating && (
        <ImpersonationBar
          email={app.impersonating.operator ? app.user?.email ?? null : null}
          org={app.impersonating.org}
          canReturn={app.impersonating.canReturn}
          busy={leaving}
          onReturn={() => { setLeaving(true); app.stopImpersonating().catch(() => setLeaving(false)); }} />
      )}
      {/* sidebar — on phones a slide-in drawer (.shell-rail in tokens.css) */}
      {drawer && <div className="overlay-dim" onClick={() => setDrawer(false)} />}
      <aside className={`shell-rail ${drawer ? 'open' : ''}`}
        style={{ width: collapsed ? 48 : 196, transition: 'width 0.2s', flexShrink: 0,
        background: 'var(--bg1)', borderRight: '1px solid var(--bg3)', display: 'flex',
        flexDirection: 'column', padding: '10px 8px' }}>
        <div className="row" style={{ justifyContent: collapsed ? 'center' : 'space-between',
          padding: '2px 4px 12px', flexDirection: collapsed ? 'column' : 'row', gap: 8 }}>
          <div className="row" style={{ gap: 8 }}>
            <BrandMark size={26} />
            {!collapsed && <span className="text-base font-bold text-text0">OpsCat</span>}
          </div>
          <button onClick={() => setCollapsed(!collapsed)} className="tb-hide-m"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            style={{ color: 'var(--text3)', display: 'inline-flex' }}>
            {collapsed ? <ChevronsRightIcon size={15} /> : <ChevronsLeftIcon size={15} />}
          </button>
        </div>
        {/* The nav list is the ONLY thing that scrolls in here. On a phone the rail is
            a fixed, full-height drawer, so once the entries outgrow the viewport
            (super-admin adds a PLATFORM section) there is nothing to scroll and the
            account block below is simply pushed off the screen. This is not the
            "document scrolls on phones" rule — that governs the PAGE; a fixed drawer
            needs its own window, like .page-console. */}
        <div className="rail-nav">
        {!collapsed && <div className="micro text-2xs" style={{ letterSpacing: '0.12em', padding: '4px 10px' }}>
          OPERATIONS</div>}
        {NAV.map((n) => (
          <button key={n.id} className={`nav-item ${n.sub && !collapsed ? 'sub' : ''} ${app.nav === n.id ? 'active' : ''}`}
            onClick={() => { app.setNav(n.id); setDrawer(false); }} title={n.label}
            style={collapsed ? { justifyContent: 'center', paddingLeft: 10 } : undefined}>
            <span style={{ width: 16, display: 'flex', justifyContent: 'center', flexShrink: 0 }}>
              <n.icon size={14} /></span>
            {!collapsed && <span style={{ flex: 1 }}>{n.label}</span>}
            {!collapsed && n.id === 'monitor' && app.events.length > 0 && (
              <span className="mono text-2xs font-semibold" style={{ padding: '1px 6px',
                borderRadius: 8, background: sevCounts.critical ? alpha(SEV.critical, 0.15) : 'var(--bg3)',
                color: sevCounts.critical ? SEV.critical : 'var(--text2)' }}>{app.events.length}</span>
            )}
            {!collapsed && n.id === 'cases' && activeCases > 0 && (
              <span className="mono text-2xs font-semibold text-text2" style={{ padding: '1px 6px',
                borderRadius: 8, background: 'var(--bg3)'}}>{activeCases}</span>
            )}
          </button>
        ))}
        {!collapsed && <div className="micro text-2xs" style={{ letterSpacing: '0.12em',
          padding: '12px 10px 4px' }}>ADMIN</div>}
        {ADMIN_NAV.map((n) => (
          <button key={n.id} className={`nav-item ${app.nav === n.id ? 'active' : ''}`}
            onClick={() => { app.setNav(n.id); setDrawer(false); }} title={n.label}
            style={collapsed ? { justifyContent: 'center', paddingLeft: 10 } : undefined}>
            <span style={{ width: 16, display: 'flex', justifyContent: 'center', flexShrink: 0 }}>
              <n.icon size={14} /></span>
            {!collapsed && <span>{n.label}</span>}
          </button>
        ))}
        {app.user?.isSuperAdmin && edition === 'cloud' && <>
          {!collapsed && <div className="micro text-2xs" style={{ letterSpacing: '0.12em',
            padding: '12px 10px 4px' }}>PLATFORM</div>}
          {PLATFORM_NAV.map((n) => (
            <button key={n.id} className={`nav-item ${app.nav === n.id ? 'active' : ''}`}
              onClick={() => { app.setNav(n.id); setDrawer(false); }} title={n.label}
              style={collapsed ? { justifyContent: 'center', paddingLeft: 10 } : undefined}>
              <span style={{ width: 16, display: 'flex', justifyContent: 'center', flexShrink: 0,
                color: SEV.purple }}><n.icon size={14} /></span>
              {!collapsed && <span>{n.label}</span>}
            </button>
          ))}
        </>}
        </div>
        {/* account menu — the single place for profile actions (no topbar duplicate).
            Pinned: .rail-nav takes the slack, so this stays reachable however long
            the nav list grows. */}
        <div className="rail-foot" style={{ position: 'relative', borderTop: '1px solid var(--bg3)' }}>
          <button onClick={() => setShowProfile(!showProfile)} className="row" title="Account"
            style={{ padding: '8px 6px', width: '100%', textAlign: 'left',
              justifyContent: collapsed ? 'center' : 'flex-start' }}>
            <span style={{ position: 'relative' }}>
              <Avatar i={initials(app.user!.name)} c={app.user!.color || '#7c3aed'} />
              <span style={{ position: 'absolute', right: -1, bottom: -1, width: 8, height: 8,
                borderRadius: '50%', background: SEV.green, border: '2px solid var(--bg1)' }} />
            </span>
            {!collapsed && (
              <div style={{ minWidth: 0, flex: 1 }}>
                <div className="text-sm font-semibold text-text0" style={{ whiteSpace: 'nowrap',
                  overflow: 'hidden', textOverflow: 'ellipsis' }}>{app.user!.name}</div>
                <div className="mono text-2xs text-text3">{app.user!.role}</div>
              </div>
            )}
            {!collapsed && <span className="text-text3"><ChevronUpIcon size={12} /></span>}
          </button>
          {showProfile && (
            <div style={{ position: 'absolute', left: 6, bottom: 50, width: 200, zIndex: 'var(--z-rail-pop)',
              background: 'var(--bg1)', border: '1px solid var(--border)', borderRadius: 8,
              boxShadow: '0 8px 24px rgba(0,0,0,0.4)', padding: 6 }}>
              <div style={{ padding: '6px 10px', borderBottom: '1px solid var(--bg3)', marginBottom: 4 }}>
                <div className="text-sm font-semibold text-text0" style={{ overflow: 'hidden',
                  textOverflow: 'ellipsis' }}>{app.user!.email}</div>
                <div className="mono text-2xs text-text3">{app.user!.role}</div>
              </div>
              <button className="nav-item" onClick={() => { setShowProfile(false); setShowPwModal(true); }}>
                Change password</button>
              <button className="nav-item" onClick={app.logout} style={{ color: SEV.critical }}>Sign out</button>
            </div>
          )}
        </div>
      </aside>

      {/* main column */}
      <div className="shell-main">
        {/* topbar — sticky on phones, where the document itself scrolls */}
        <header className="shell-top">
          <button className="shell-burger" onClick={() => setDrawer(true)} title="Menu">
            <MenuIcon size={17} /></button>
          <OrgSwitcher edition={edition} />
          <span className="row tb-hide-m" style={{ gap: 6 }}>
            <span className={app.connected ? 'pulse' : ''} style={{ width: 7, height: 7, borderRadius: '50%',
              background: app.connected ? SEV.green : SEV.critical }} />
            <span className="mono text-2xs font-semibold" style={{
              color: app.connected ? SEV.green : SEV.critical }}>
              {app.connected ? 'IN SYNC' : 'OFFLINE'}
            </span>
          </span>
          {/* No backend label and no plan pill here: neither told an operator
              anything they act on, and the top bar is the most expensive real
              estate in the app. The plan lives on Settings; only the nudge that
              needs a decision stays. */}
          {edition === 'cloud' && nearLimit && (
            <button className="mono tb-hide-m" onClick={() => app.setNav('settings')}
              title="Approaching a plan limit"
              style={{ fontSize: 'var(--t-2xs)', fontWeight: 700, color: SEV.medium,
                display: 'inline-flex', alignItems: 'center', gap: 3 }}>
              Upgrade <ArrowRightIcon size={12} /></button>
          )}
          <button onClick={() => setShowPalette(true)} className="row tb-hide-m" style={{ width: 220,
            justifyContent: 'space-between', background: 'var(--bg2)', border: '1px solid var(--bg3)',
            borderRadius: 6, padding: '5px 10px', color: 'var(--text3)', fontSize: 'var(--t-sm)' }}>
            <span>Search events, cases…</span><kbd>⌘K</kbd>
          </button>
          <div style={{ flex: 1 }} />
          <button className="shell-burger" onClick={() => setShowPalette(true)} title="Search">
            <SearchIcon size={15} /></button>
          <span className="row mono tb-hide-m text-xs font-semibold" style={{ gap: 10}}>
            {([['critical', sevCounts.critical], ['high', sevCounts.high], ['medium', sevCounts.medium],
              ['low', sevCounts.low]] as const).map(([band, count]) => (
              <span key={band} className="row" style={{ gap: 4, color: count ? SEV[band] : 'var(--text3)' }}>
                <span className="sev-dot" style={{ background: count ? SEV[band] : 'var(--text3)' }} />{count}
              </span>
            ))}
          </span>
          <span className="row tb-hide-m" style={{ gap: 0, border: '1px solid var(--bg3)', borderRadius: 5, overflow: 'hidden' }}>
            {(['comfortable', 'compact'] as const).map((d) => (
              <button key={d} onClick={() => app.setDensity(d)} title={d}
                style={{ padding: '4px 8px',
                  background: app.density === d ? 'var(--bg3)' : 'transparent',
                  color: app.density === d ? 'var(--text0)' : 'var(--text3)' }}>
                {d === 'comfortable' ? <Rows3Icon size={13} /> : <Rows4Icon size={13} />}
              </button>
            ))}
          </span>
          <button onClick={() => app.setTheme(app.theme === 'dark' ? 'light' : 'dark')}
            title="Toggle theme" style={{ color: 'var(--text2)' }}>
            {app.theme === 'dark' ? <MoonIcon size={14} /> : <SunIcon size={14} />}
          </button>
        </header>

        <main className="shell-body">
          <React.Suspense fallback={<PageLoading />}>
            <Page />
          </React.Suspense>
        </main>
      </div>

      {showPalette && <Palette onClose={() => setShowPalette(false)} />}
      {app.selectedEvent !== null && <EventSlideOver id={app.selectedEvent} />}
      {showPwModal && <ChangePassword onClose={() => setShowPwModal(false)}
        forced={!!app.user?.mustChangePassword} />}
    </div>
  );
}

// ---------------------------------------------------------------- change password

function ChangePassword({ onClose, forced }: { onClose: () => void; forced: boolean }) {
  const app = useApp();
  const [cur, setCur] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [err, setErr] = useState('');
  // Nothing to prove when there is no password to prove: an account activated by
  // link has none, and ownership of the address was proven by opening the link.
  // The server agrees (auth.js) — asking here for something it will not check
  // would just be a field nobody can fill in.
  const first = app.user?.hasPassword === false;
  const noCurrent = forced || first;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setErr('');
    if (next !== repeat) { setErr('passwords do not match'); return; }
    try {
      await api.post('/api/auth/change-password',
        noCurrent ? { newPassword: next } : { currentPassword: cur, newPassword: next });
      app.setUser({ ...app.user!, mustChangePassword: false, hasPassword: true });
      onClose();
    } catch (ex) { setErr(ex instanceof ApiError ? ex.message : 'error'); }
  };
  const title = forced ? 'Set a new password' : first ? 'Set a password' : 'Change password';
  return (
    <Modal title={title} onClose={forced ? () => {} : onClose} hideClose={forced}>
      {forced && <div className="text-sm text-text2" style={{ marginBottom: 10 }}>
        Your password was issued by an administrator — please set your own before continuing.</div>}
      {!forced && first && <div className="text-sm text-text2" style={{ marginBottom: 10 }}>
        Welcome to OpsCat. Your account has no password yet — set one now if you like, or skip
        it and sign in with a link whenever you need to.</div>}
      <form onSubmit={submit}>
        {!noCurrent && <Field label="Current password">
          <Input type="password" required value={cur} onChange={(e) => setCur(e.target.value)} />
        </Field>}
        <Field label="New password (min. 12 characters)">
          <Input type="password" required minLength={12} value={next} onChange={(e) => setNext(e.target.value)} />
        </Field>
        <Field label="Repeat new password">
          <Input type="password" required minLength={12} value={repeat} onChange={(e) => setRepeat(e.target.value)} />
        </Field>
        {err && <div className="text-sm" style={{ color: SEV.critical, marginBottom: 8 }}>{err}</div>}
        <Button variant="primary" block >Save</Button>
        {forced && <Button block type="button" onClick={app.logout}
 style={{ marginTop: 8 }}>Sign out</Button>}
        {!forced && first && <Button block type="button" onClick={onClose}
 style={{ marginTop: 8 }}>Skip for now</Button>}
      </form>
    </Modal>
  );
}

// ---------------------------------------------------------------- command palette

function Palette({ onClose }: { onClose: () => void }) {
  const app = useApp();
  const [q, setQ] = useState('');
  const [cases, setCases] = useState<CaseRow[]>([]);
  const inputRef = useRef<HTMLInputElement>(null);
  const layerRef = useRef<HTMLDivElement>(null);
  useEffect(() => { inputRef.current?.focus(); }, []);
  useEffect(() => { api.get<CaseRow[]>('/api/cases').then(setCases).catch(() => {}); }, []);
  // Cmd-K works while a Modal is open, and a modal shown with showModal() makes the
  // whole rest of the document INERT — so a palette left in the page would be visible
  // and dead. It goes into the top layer with everything else that floats.
  useLayoutEffect(() => {
    const el = layerRef.current;
    topLayer(el, true);
    return () => topLayer(el, false);
  }, []);

  const ql = q.toLowerCase();
  const navHits = NAV.concat(ADMIN_NAV).filter((n) => !q || n.label.toLowerCase().includes(ql));
  const eventHits = q ? app.events.filter((e) =>
    `${e.name} ${e.device} ${e.description}`.toLowerCase().includes(ql)).slice(0, 6) : [];
  const caseHits = q ? cases.filter((c) =>
    `${c.label} ${c.name} ${c.device}`.toLowerCase().includes(ql)).slice(0, 4) : [];

  return (
    <div className="top-layer" ref={layerRef}>
      <div className="overlay-dim" onClick={onClose} />
      <div className="palette">
        <Input ref={inputRef} value={q} onChange={(e) => setQ(e.target.value)}
          placeholder="Search pages, events, cases…" />
        <div style={{ maxHeight: 380, overflowY: 'auto', padding: 6 }}>
          {!q && <div className="micro text-2xs" style={{ padding: '6px 10px'}}>PAGES</div>}
          {navHits.map((n) => (
            <button key={n.id} className="nav-item" onClick={() => { app.setNav(n.id); onClose(); }}>
              <span style={{ width: 16, display: 'flex', justifyContent: 'center' }}>
                <n.icon size={14} /></span>{n.label}
            </button>
          ))}
          {eventHits.length > 0 && <div className="micro text-2xs" style={{ padding: '6px 10px'}}>EVENTS</div>}
          {eventHits.map((e) => (
            <button key={e.id} className="nav-item"
              onClick={() => { app.setNav('monitor'); app.setSelectedEvent(e.id); onClose(); }}>
              <span className="sev-dot" style={{ background: sevColor(e.severity), width: 6, height: 6 }} />
              <span className="mono text-sm">{e.name}</span>
              <span className="text-text3 text-xs">{e.device}</span>
            </button>
          ))}
          {caseHits.length > 0 && <div className="micro text-2xs" style={{ padding: '6px 10px'}}>CASES</div>}
          {caseHits.map((c) => (
            <button key={c.id} className="nav-item" onClick={() => { app.setNav('cases'); onClose(); }}>
              <span className="mono text-sm" style={{ color: SEV.low }}>{c.label}</span>
              <span className="text-sm">{c.name}</span>
              <span className="text-text3 text-xs">{c.device}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- event slide-over

// the label column is a grid TRACK, so no row's value can shift it (see below)
// grid-exempt DETAIL_COLS: a label/value layout inside the slide-over, not a table —
// two tracks, one label column and one value column, with no columns to weigh.
const DETAIL_COLS = '90px minmax(0, 1fr)';

// What an entry in the event history says it is. The verb is past tense on purpose:
// the panel is a record of what happened, not a list of buttons.
const TIMELINE_VERB: Record<string, string> = {
  detected: 'detected', assign: 'assigned to', downgrade: 'downgraded',
  finish: 'finished', note: 'noted', reopen: 'reopened',
  case_status: 'moved the case', root_cause: 'set the root cause',
};

function EventSlideOver({ id }: { id: number }) {
  const app = useApp();
  const [detail, setDetail] = useState<EventDetail | null>(null);
  const [note, setNote] = useState('');
  const [showNote, setShowNote] = useState(false);
  const load = () => api.get<EventDetail>(`/api/events/${id}`).then(setDetail).catch(() => app.setSelectedEvent(null));
  useEffect(() => { load(); }, [id]);

  if (!detail) return null;
  const c = sevColor(detail.severity);
  // what each action would still change — the buttons below read these, and the
  // server refuses the same three with a 409
  const assignedToMe = detail.assigned?.id === app.user?.id;
  const atFloor = detail.severity <= 10;
  const finished = detail.status !== 'active';
  const act = async (action: string, extra?: object) => {
    await api.post(`/api/events/${id}/action`, { action, ...extra });
    app.refreshEvents(); load();
  };

  return (
    <>
      <div className="overlay-dim" onClick={() => app.setSelectedEvent(null)} />
      <div className="slide-over">
        <div style={{ padding: '18px 20px', borderBottom: '1px solid var(--bg3)' }}>
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <SevBadge score={detail.severity} />
            <button onClick={() => app.setSelectedEvent(null)} aria-label="Close"
              style={{ color: 'var(--text2)', display: 'inline-flex' }}><XIcon size={18} /></button>
          </div>
          <div className="mono font-semibold text-text0" style={{ fontSize: 18, margin: '10px 0 4px' }}>
            {detail.name}
          </div>
          <div className="mono text-sm text-text2">
            {detail.device}{detail.ip ? ` · ${detail.ip}` : ''}
          </div>
        </div>
        <div style={{ padding: '14px 20px', display: 'flex', gap: 10 }}>
          {[['SCORE', String(detail.severity)], ['HITS', String(detail.hits)],
            ['AGE', age(Date.now() - detail.firstSeen)]].map(([l, v]) => (
            <Card key={l} style={{ flex: 1, padding: '10px 12px', textAlign: 'center' }}>
              <div className="micro" style={{ fontSize: 'var(--t-2xs)' }}>{l}</div>
              <div className="mono font-bold" style={{ fontSize: 22, color: c }}>{v}</div>
            </Card>
          ))}
        </div>
        <div style={{ padding: '0 20px 14px' }}>
          <div className="micro text-2xs" style={{ marginBottom: 6 }}>HIT TREND</div>
          {/* fluid: the panel is 520px on a desktop and 92vw on a phone — a fixed
              width here is a width the panel has to scroll to */}
          <Spark data={detail.spark || []} fluid h={36} color={c} />
        </div>
        <div style={{ padding: '0 20px 14px' }}>
          <div className="micro text-2xs" style={{ marginBottom: 6 }}>DETAILS</div>
          {/* A GRID, not a flex row. `width: 90` on a flex item is a suggestion —
              flex-shrink lets the longest value squeeze its own label, so each row
              started its value at a different x (measured: 68.3px next to 90px, and
              the reader sees a ragged column). A grid track cannot be shrunk by a
              sibling. `start` puts the label on the value's FIRST line rather than
              centring it against a three-line description. */}
          {([['Description', detail.description || '—'], ['Target', detail.target || '—'],
            ['Status', detail.status], ['First seen', fmtTime(detail.firstSeen)],
            ['Last seen', fmtTime(detail.lastSeen)],
            ['Case', detail.case ? `${detail.case.label} (${detail.case.status})` : '—'],
            ['Assigned', detail.assigned ? detail.assigned.n : 'unassigned']] as const).map(([k, v]) => (
            <div key={k} style={{ display: 'grid', gridTemplateColumns: DETAIL_COLS, gap: 8,
              alignItems: 'start', padding: '4px 0', borderBottom: '1px solid var(--bg3)' }}>
              <span className="text-xs text-text3">{k}</span>
              {/* `anywhere`, not `break-all`: break-all chops every line at the box
                  edge regardless of words ("interfac|e"), which is unreadable for a
                  description written in prose. `anywhere` wraps between words and
                  only splits a token — a URL, an OID, a 40-char hostname — when that
                  token genuinely does not fit, which is the case it was added for. */}
              <span className="mono text-sm text-text1" style={{ overflowWrap: 'anywhere' }}>{v}</span>
            </div>
          ))}
        </div>
        {/* Every action states when it is spent. A button that stays live after it has
            done its job invites the second click, and the second click is the one that
            asks "did the first one work?" — which is the question the panel exists to
            answer. The server enforces the same three guards with a 409, because a
            disabled button is a courtesy, not a lock. */}
        {/* Icons come from lucide-react, never a unicode glyph: "✓" and "↓" are TEXT,
            so they take the font's own metrics and baseline instead of the 13px box
            every other icon in the app sits in — which is why they never lined up
            with their label. `.btn` is already an inline-flex with a 6px gap, so the
            icon needs no spacing of its own. */}
        <div style={{ padding: '0 20px 14px', display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Button size="sm" style={{ color: SEV.purple }} disabled={assignedToMe}
            title={assignedToMe ? 'already assigned to you' : undefined}
            onClick={() => act('assign')}>
            {assignedToMe ? <UserCheckIcon size={13} /> : <UserPlusIcon size={13} />}
            {assignedToMe ? 'Assigned to you' : 'Assign to me'}</Button>
          <Button size="sm" style={{ color: SEV.medium }} disabled={atFloor}
            title={atFloor ? 'severity is already at the floor' : undefined}
            onClick={() => act('downgrade')}>
            <ArrowDownIcon size={13} /> Downgrade</Button>
          <Button size="sm" style={{ color: SEV.green }} disabled={finished}
            title={finished ? 'this event is already finished' : undefined}
            onClick={() => act('finish')}>
            <CheckIcon size={13} /> {finished ? 'Case finished' : 'Finish Case'}</Button>
          <Button size="sm" style={{ color: SEV.cyan }} onClick={() => setShowNote(!showNote)}>
            <MessageSquarePlusIcon size={13} /> Add Note</Button>
        </div>
        {showNote && (
          <div style={{ padding: '0 20px 14px' }}>
            <Textarea className="rca" value={note} onChange={(e) => setNote(e.target.value)}
              placeholder="Note for the case…" />
            <Button variant="primary" size="sm" style={{ marginTop: 6 }} disabled={!note.trim()}
 onClick={() => { act('note', { note }); setShowNote(false); setNote(''); }}>Save note</Button>
          </div>
        )}
        {/* HISTORY — the handover question ("who touched this, and what did they say?")
            answered in the panel that raises it. Notes used to go into a single
            `cases.note` column that the next note overwrote and no screen displayed,
            so writing one looked exactly like losing one. */}
        <div style={{ padding: '0 20px 14px' }}>
          <div className="micro text-2xs" style={{ marginBottom: 6 }}>HISTORY</div>
          {detail.timeline.map((t, i) => (
            <div key={i} style={{ display: 'grid', gridTemplateColumns: DETAIL_COLS, gap: 8,
              alignItems: 'start', padding: '5px 0', borderBottom: '1px solid var(--bg3)' }}>
              <span className="mono text-xs text-text3">{fmtHistory(t.ts)}</span>
              <span style={{ minWidth: 0 }}>
                <span className="row" style={{ gap: 5, flexWrap: 'wrap' }}>
                  {t.user
                    ? <Avatar i={t.user.i} c={t.user.c} size={16} />
                    : <GlowDot color="var(--text3)" />}
                  <span className="text-xs text-text2">
                    {t.user ? t.user.n : 'OpsCat'} {TIMELINE_VERB[t.action] || t.action}
                  </span>
                </span>
                {t.detail && (
                  <span className="mono text-xs text-text1" style={{ display: 'block',
                    marginTop: 2, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{t.detail}</span>
                )}
              </span>
            </div>
          ))}
        </div>
        <div style={{ padding: '0 20px 20px' }}>
          <div className="micro text-2xs" style={{ marginBottom: 6 }}>RECENT SYSLOGS · {detail.device}</div>
          {detail.recentLogs.length === 0 && <div className="text-sm text-text3">no recent logs</div>}
          {detail.recentLogs.map((l, i) => (
            <div key={i} style={{ padding: 'var(--log-py) 0', borderBottom: '1px solid var(--bg3)',
              display: 'flex', gap: 8 }}>
              <span className="mono text-xs text-text3" style={{ flexShrink: 0 }}>
                {fmtTime(l.ts)}</span>
              <span className="mono text-xs" style={{ color: logSevColor(l.sev), overflowWrap: 'anywhere' }}>
                {l.line}</span>
            </div>
          ))}
        </div>
      </div>
    </>
  );
}
