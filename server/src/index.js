'use strict';
const path = require('path');
const fs = require('fs');
const express = require('express');
const config = require('./config');
const db = require('./db'); // opens the connection; db.init() below finishes the job
const edition = require('./edition'); // sets plan enforcement (community vs cloud)
const { securityHeaders } = require('./security');
const { seed } = require('./engine/seed');

const app = express();
app.disable('x-powered-by');
if (config.trustProxy) app.set('trust proxy', 1);

app.use(securityHeaders);
// Stripe webhook needs the raw body for signature verification — must run
// before the JSON parser consumes the stream.
app.use('/api/billing/webhook', express.raw({ type: '*/*', limit: '1mb' }));
// same story for the LiveKit webhook (OpsCat Bridge)
app.use('/api/hooks/livekit', express.raw({ type: '*/*', limit: '1mb' }));
// Bridge speech chunks (audio/* only — the JSON room routes stay untouched)
// 1 MB is about four minutes of Opus, and the browser cuts at every pause — the
// 4 MB this used to allow was read into memory for anyone holding a session.
app.use('/api/room', express.raw({ type: 'audio/*', limit: '1mb' }));
app.use(express.json({ limit: '1mb' }));
// the public status page's "report a problem" form posts urlencoded
app.use(express.urlencoded({ extended: false, limit: '64kb' }));

// unauthenticated: health + public status page
// BEFORE public.js: a status page on its own verified domain answers at that
// host's root, and public.js owns `/` for the marketing site.
app.use(require('./routes/status'));
app.use(require('./routes/ack'));      // /a/:token — acknowledge from a phone, no session
app.use(require('./routes/voice'));    // /v/:token/* — the provider's call flow + DTMF ack
app.use(require('./routes/public'));

// open ingest surface (API-key / agent-token / probe-key auth)
app.use('/v1', require('./routes/heartbeat')); // public ping, token-in-URL auth
app.use('/v1', require('./routes/approvals').v1); // a pipeline asks for an approval (scope `approvals`)
app.use('/v1', require('./routes/ingest'));
// The push relay a self-hosted OpsCat reaches a phone through. EE: the module
// holds the Apple sender and is absent from the community build, where there
// is nothing to relay with. It answers 404 itself while no key is configured.
try { app.use(require('./ee/apns').router); } catch (e) { /* EE module absent */ }

// API contract: the spec generated from the zod schemas that validate the
// traffic (lib/openapi.js), and a server-rendered reference for humans. Public
// and unauthenticated on purpose — a client has to be able to read the contract
// before it holds a credential, and the document carries shapes, never data.
app.get('/openapi.json', (req, res) => {
  res.type('application/json').send(JSON.stringify(require('./lib/openapi').buildOpenApiDocument(), null, 2));
});
app.get('/docs', (req, res) => {
  const oa = require('./lib/openapi');
  res.type('html').send(oa.renderDocsPage(oa.buildOpenApiDocument()));
});

/* Root llms.txt — the one place an agent looks to find everything else.
 *
 * Generated rather than a checked-in file, so it cannot describe an endpoint
 * this instance does not serve: the counts come from the live registry and the
 * URLs from this instance's own baseUrl, which matters for self-hosted
 * installs that are not opscat.io. */
app.get('/llms.txt', (req, res) => {
  const { registeredRoutes } = require('./lib/route-schema');
  const documented = registeredRoutes().filter((r) => !r.internal).length;
  res.type('text/plain').send(
`# OpsCat

Infrastructure ops: events, cases, logs, synthetic checks, incidents, on-call
and the monitored inventory.

## For agents

- MCP server: ${config.baseUrl}/mcp  (Streamable HTTP, OAuth 2.1 — see /mcp/llms.txt)
- The REST contract is also an MCP resource: opscat://openapi

## REST API

- Spec:      ${config.baseUrl}/openapi.json   (${documented} endpoints documented)
- Reference: ${config.baseUrl}/docs

The spec is generated from the zod schemas that validate the traffic, so it
describes what the server enforces rather than what someone remembered to write
down. Routes not yet migrated to schema-first registration are ABSENT from it
rather than guessed at — an incomplete document that is true.

## Public, no credential needed

- Status page JSON: ${config.baseUrl}/status.json
`);
});

// MCP: the OAuth 2.1 authorization server (+ .well-known discovery, which MUST
// live at the app root) and the Streamable HTTP endpoint. Both carry their own
// auth — Bearer for /mcp, the browser session for the consent screen — so they
// mount before the session-guarded /api routers.
app.use(require('./routes/mcp-oauth'));
app.use(require('./routes/mcp'));

// IMPORTANT: mount specific /api/* routers BEFORE the broad '/api' ops router,
// whose requireSession applies to everything under it. Public routes (plans,
// signup, Google OAuth, the Stripe webhook) must be reachable without a session.
app.use('/api/auth', require('./routes/auth'));
app.use('/api/auth', require('./routes/oauth-github')); // community: GitHub login
let eeOAuth = false;
try { app.use('/api/auth', require('./routes/oauth')); eeOAuth = true; } catch (e) { /* EE module absent */ }

// public config for the login/pricing UI (no auth): plans, edition, auth options
app.get('/api/plans', (req, res) => res.json({
  edition: edition.EDITION,
  plans: require('./plans').publicPlans(),
  auth: {
    google: eeOAuth && !!config.google.clientId,
    microsoft: eeOAuth && !!config.microsoft.clientId,
    github: !!config.github.clientId,
    signupsOpen: config.signupsOpen && edition.isCloud() && require('./mailer').mailConfigured(),
    // Whether a signup waits for a platform operator. The form words its
    // button and its confirmation from this — "request access", not "create
    // account" — so nobody is told they have an account they cannot open yet.
    signupApproval: config.signupApproval,
    // Whether this instance can send mail at all. The login screen hides the
    // magic-link tab without it (the route silently no-ops), and the invite
    // dialog says "send an invitation" instead of promising one it cannot send.
    mail: require('./mailer').mailConfigured(),
  },
  /* Whether this instance HAS a managed syslog gateway. Without one the mode
   * cannot be offered — the endpoint route refuses to store it — so the UI has
   * to know before it draws the choice rather than after the 400. Same shape
   * and same reason as `auth.mail` above: an instance fact the screen needs to
   * avoid promising something the server will not do. */
  syslog: {
    managed: !!config.syslogHost,
    // All three or none — the endpoint route refuses the mode otherwise, so the
    // screen must know before it draws the choice rather than after the 400.
    tunnel: !!(config.tunnelNet && config.tunnelEndpoint && config.tunnelPubkey),
  },
}));

// Enterprise-edition routes (billing / super-admin / self-service orgs). Self-guard by edition + role.
try { app.use('/api/billing', require('./routes/billing')); } catch (e) { /* EE module absent */ }
try { app.use('/api/superadmin', require('./routes/superadmin')); } catch (e) { /* EE module absent */ }
try { app.use('/api/orgs', require('./routes/orgs')); } catch (e) { /* EE module absent */ }
// Crash reports from the mobile app: read in the platform console, so cloud only
// (routes/app-crashes.js says why). A self-hosted server answers 404 and the app drops them.
if (edition.isCloud()) { try { app.use('/api/app', require('./routes/app-crashes')); } catch (e) { /* EE module absent */ } }

// OpsCat Bridge (community core; the hosted cloud gates by plan): mounts
// specific /api paths, everything else falls through to ops below.
app.use('/api', require('./routes/bridge'));

// session-authenticated app APIs — ops is the catch-all for the remaining
// /api/* routes, so it MUST be mounted last.
app.use('/api/admin', require('./routes/admin'));
app.use('/api/synthetics', require('./routes/synthetics'));
app.use('/api/syslog', require('./routes/syslog'));
app.use('/api/reputation', require('./routes/reputation'));
app.use('/api/vendors', require('./routes/vendors'));
app.use('/api/approvals', require('./routes/approvals').api);
app.use('/api/oncall', require('./routes/oncall'));
// The widgets on a phone show event counts by band: a loud event is worth a silent "look again".
require('./engine/pipeline').on('event', require('./lib/widget-refresh').onEvent);
app.use('/api', require('./routes/ops'));

// --- static: marketing site at /, app SPA at /app ---
const pub = config.publicDir;         // built web/ (app), served under /app
const wwwDir = config.wwwDir;          // marketing static, served at /
// host-agent files (repo root /agent, /app/agent in the Docker image) so a
// server can be onboarded with a single command, no checkout needed:
//   curl -fsSL https://<host>/agent/install.sh | sudo OPSCAT_URL=… OPSCAT_AGENT_TOKEN=… sh
const agentDir = path.join(__dirname, '..', '..', 'agent');
if (fs.existsSync(agentDir)) {
  app.use('/agent', express.static(agentDir, { maxAge: '5m', index: false }));
}
/* Syslog collector files, same idea as the agent above:
 *   curl -fsSL https://<host>/collector/install.sh | sudo OPSCAT_URL=… OPSCAT_COLLECTOR_KEY=… sh
 *
 * `syslog.js` is served from src/lib rather than kept as a copy under
 * collector/. The installer fetches it into the install directory, so the
 * parser the customer runs is byte-for-byte the one this server's harness
 * pins — there is no second file in the repository that could drift from it.
 * Explicit route rather than a second static mount: exactly one file out of
 * src/lib is public, and a mount would eventually expose the next one. */
const collectorDir = path.join(__dirname, '..', '..', 'collector');
if (fs.existsSync(collectorDir)) {
  app.use('/collector', express.static(collectorDir, { maxAge: '5m', index: false }));
  app.get('/collector/syslog.js', (req, res) => {
    res.type('application/javascript');
    res.sendFile(path.join(__dirname, 'lib', 'syslog.js'));
  });
}
const appIndex = path.join(pub, 'index.html');
if (fs.existsSync(pub)) {
  app.use('/app', express.static(pub, { maxAge: '1h', index: 'index.html' }));
  // Express 5 / path-to-regexp v8: wildcards must be NAMED — a bare '*' throws at
  // registration. '*splat' is the SPA catch-all that serves index.html for deep links.
  app.get(['/app', '/app/*splat'], (req, res) => res.sendFile(appIndex));
}
if (wwwDir && fs.existsSync(wwwDir)) {
  // `extensions`: /privacy and /support are the addresses the App Store listing names.
  app.use(express.static(wwwDir, { maxAge: '1h', index: 'index.html', extensions: ['html'] }));
  app.get('/', (req, res) => res.sendFile(path.join(wwwDir, 'index.html')));
} else if (fs.existsSync(pub)) {
  app.get('/', (req, res) => res.redirect('/app'));
} else {
  app.get('/', (req, res) => res.json({ service: 'opscat', note: 'frontend not built' }));
}

// JSON 404 + error handler (never leak stack traces)
app.use((req, res) => res.status(404).json({ error: 'not found' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'invalid JSON body' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'body too large' });
  }
  console.error('unhandled error:', err && err.message);
  res.status(500).json({ error: 'internal error' });
});

/* ── bootstrap + engines ────────────────────────────────────────────────────
 *
 * The storage layer is async, so none of this can happen at require time any
 * more. The order is the point, and `app.listen` is LAST on purpose:
 *
 *   1. db.init()  — schema.sql (idempotent) plus any migration this database
 *                   has not seen, then the settings preload and the app secret.
 *                   Everything after this reads settings from a warm cache.
 *   2. seed()     — the default org, the first super-admin, defaults.
 *   3. engines    — timers, which are free to be late.
 *   4. listen     — only once the above has finished, so the first request
 *                   cannot arrive at a half-built database.
 *
 * That also makes `waitForServer()` in the harnesses a stricter gate than it
 * used to be: /api/health answering now means the app is fully booted, where
 * before it meant the port was open and seeding might still be running.
 *
 * A failure here must not leave a process running that answers nothing — it
 * exits non-zero, which is what the container's restart policy is for.
 */
async function boot() {
  await db.init();
  // Today's allowances (mail, events, platform speech) as the last process left
  // them — before anything can spend one, i.e. before listen.
  await require('./lib/day-budget').load();
  /* ClickHouse holds the log LINES when it is configured, and nothing else
   * (src/db/log-store.js). Configured-but-unreachable is a HARD FAILURE, not a
   * fallback: silently serving logs from Postgres instead would split one
   * organisation's lines across two stores with no error anywhere, and the
   * split is invisible until someone searches for a line that is in the other
   * one. Unset is a supported configuration and skips this entirely — the
   * community edition runs that way.
   *
   * `depends_on: service_healthy` in both compose files means the ordinary
   * start-up race does not reach here; what does reach here is a wrong URL, a
   * wrong password, or a ClickHouse that died. All three are worth a
   * non-zero exit and a restart rather than a half-working install. */
  const clickhouse = require('./db/clickhouse');
  if (await clickhouse.init()) {
    console.log(`log store: clickhouse (${config.clickhouseUrl}, db=${config.clickhouseDatabase})`);
  } else {
    console.log('log store: postgres (CLICKHOUSE_URL unset)');
  }
  await seed();
  await require('./lib/starter-rules').backfillStarterRules();   // before the engines can raise anything
  require('./engine/alerts').start();
  require('./engine/automations').start();
  require('./engine/scout').start();
  require('./engine/synthetics').start();
  require('./engine/reputation').start();
  require('./engine/snmp').start();
  require('./engine/heartbeats').start();
  require('./engine/exposure').start();       // outside-in port check of the hosts agents run on
  require('./engine/vendors').start();
  require('./engine/reports').start();
  require('./engine/retention').start();
  require('./engine/reconcile').start(); // orphan sweeper for provisioned sensor nodes
  require('./engine/oncall').start();        // on-call gap watch (docs/ONCALL-V1.md)
  require('./engine/alert-chain').start();   // escalation clock — sweeps timers due while we were down
  require('./engine/bridge-insights').start(); // Bridge AI analyzer (docs/BRIDGE.md phase 3)
  require('./lib/day-budget').start();       // writes the allowances behind every minute + on SIGTERM

  app.listen(config.port, () => {
    console.log(`OpsCat server listening on :${config.port}`);
    // Not awaited: a slow or unreachable mail provider must not hold up boot.
    require('./mailer').describe().then((d) => console.log(`mail transport: ${d}`), () => {});
  });
}

boot().catch((e) => {
  console.error('boot failed:', e);
  process.exit(1);
});

/* In production a rejected promise must not take the server down: one failed
 * alert delivery is not a reason to stop ingesting logs. Under test it must do
 * exactly that.
 *
 * The reason is the Postgres port. Once the storage layer is async, a forgotten
 * `await` shows up as an unhandled rejection and NOTHING ELSE — the request
 * still answers 200, the harness still records a PASS, and the only trace is a
 * line on stderr that a green CI run scrolls past. Logging it is how a missed
 * await stays invisible for a release. Exiting non-zero is how it becomes a
 * build failure.
 *
 * NODE_ENV=test is set by run-e2e.js, so this is live for every harness. */
process.on('unhandledRejection', (e) => {
  console.error('unhandledRejection', e);
  if (process.env.NODE_ENV === 'test') {
    console.error('exiting non-zero: an unhandled rejection under test is a failure, not a log line');
    process.exit(1);
  }
});
