'use strict';
/* Agent enrollment: the `enroll` key scope and POST /v1/agents/enroll.
 *
 * Hermetic: throwaway database, own port (3179), no network.
 *
 * ── What is being opened, and what has to stay shut ─────────────────────────
 *
 * The management API refuses API keys for anything that mints a credential.
 * `enroll` is the one deliberate exception: a provisioning script may register
 * the Host Agent of the server it is about to boot. The exception is only
 * acceptable while it stays exactly that narrow, so every edge of it is a
 * check here — and the ones worth keeping are the ones that assert on an
 * ABSENCE: a refusal that still wrote an agent row, or still returned a token,
 * is not a refusal.
 *
 *   * an enroll key works on /v1/agents/enroll and NOWHERE else;
 *   * no other scope works on /v1/agents/enroll;
 *   * it only ever ADDS a record in ITS OWN organization;
 *   * a name whose agent has ever reported is refused, and that agent's token
 *     keeps working (a route that re-issued would let a leaked key silence a
 *     monitored host) — while a record that NEVER reported is re-issued, which
 *     is what lets a refused cloud order be retried under the same name;
 *   * the org's `agents` allowance holds;
 *   * a revoked key enrolls nothing.
 *
 * Cloud edition, like e2e-collector: community sets `enforce=false`, so it
 * cannot tell a working plan ceiling from a missing one.
 *
 *   cd server && node run-e2e.js enroll
 */
const fs = require('fs');
const os = require('os');
const path = require('path');

const { chk, report, onExit, die } = require('./e2e-lib').harness();

// Environment BEFORE any src/ require — config.js and db.js are singletons.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-enroll-'));
process.env.OPSCAT_DATA_DIR = tmp;
onExit(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.OPSCAT_SECRET = 'e2e-enroll-secret';
process.env.PORT = '3179';
process.env.OPSCAT_EDITION = 'cloud';
process.env.OPSCAT_BASE_URL = 'http://127.0.0.1:3179';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';
process.env.MAIL_TRANSPORT = 'off'; // no live mail, whatever key or relay is exported
delete process.env.SMTP_HOST;

require('./src/index.js'); // boots the app on :3179

const { addMembership } = require('./src/db');
const q = require('./src/db/shim');
const { hashPassword, now, newId, sha256 } = require('./src/util');
const tokens = require('./src/lib/tokens');

const BASE = 'http://127.0.0.1:3179';
const PASS = 'e2e-user-password-1';
const sleep = (ms) => new Promise((res) => setTimeout(res, ms));

async function mkOrg(name, plan) {
  const id = newId();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, ?, ?, ?, 'active', ?)`).run(id, name, name.toLowerCase(), plan, now());
  return id;
}
async function mkUser(email, role, orgId) {
  const { salt, hash } = hashPassword(PASS);
  const uid = newId();
  await q.prepare(`INSERT INTO users (id, org_id, email, name, role, is_super_admin, pass_salt, pass_hash,
      color, active, must_change_password, created_at)
    VALUES (?, ?, ?, ?, ?, 0, ?, ?, '#388bfd', 1, 0, ?)`)
    .run(uid, orgId, email, email.split('@')[0], role, salt, hash, now());
  await addMembership(uid, orgId, role);
  return email;
}
async function login(email) {
  for (let i = 0; i < 40; i++) {
    let r;
    try {
      r = await fetch(`${BASE}/api/auth/login`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password: PASS }),
      });
    } catch { await sleep(50); continue; }
    if (r.status === 429) { await sleep(1000); continue; }
    const j = await r.json().catch(() => null);
    return { cookie: (r.headers.get('set-cookie') || '').split(';')[0], csrf: j && j.csrf };
  }
  throw new Error(`login for ${email} stayed rate-limited`);
}
async function call(sess, method, p, body) {
  const headers = { cookie: sess.cookie };
  if (method !== 'GET') { headers['X-OpsCat-CSRF'] = sess.csrf; headers['Content-Type'] = 'application/json'; }
  const r = await fetch(BASE + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  return { status: r.status, j: await r.json().catch(() => null) };
}
/** A request the way a provisioning script makes it: bearer key, JSON body. */
async function withKey(key, method, p, body) {
  const headers = { 'content-type': 'application/json' };
  if (key) headers.authorization = `Bearer ${key}`;
  const r = await fetch(BASE + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  return { status: r.status, j: await r.json().catch(() => null) };
}
const enroll = (key, body) => withKey(key, 'POST', '/v1/agents/enroll', body);
const agentRows = async (orgId, name) => q.prepare(
  'SELECT id, org_id, name, grp, token_hash, auto_update FROM agents WHERE org_id = ? AND name = ?').all(orgId, name);
const agentCount = async (orgId) => (await q.prepare('SELECT COUNT(*) AS c FROM agents WHERE org_id = ?').get(orgId)).c;
const beat = (token) => withKey(token, 'POST', '/v1/agents/heartbeat', { hostname: 'h', version: '0.0.0' });

async function waitForServer() {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${BASE}/api/health`)).ok) return true; } catch { /* not yet */ }
    await sleep(100);
  }
  return false;
}

async function main() {
  if (!(await waitForServer())) throw new Error('server did not come up');
  // Free plan: the `agents` allowance is 2 — small enough to hit on purpose.
  const ACME = await mkOrg('AcmeEnroll', 'free');
  const OTHER = await mkOrg('OtherEnroll', 'enterprise');
  const lead = await login(await mkUser('lead@acme-enroll.test', 'lead', ACME));
  const otherLead = await login(await mkUser('lead@other-enroll.test', 'lead', OTHER));

  // ── minting the key ────────────────────────────────────────────────────────
  const mk = await call(lead, 'POST', '/api/admin/apikeys', { name: 'provisioner', scopes: ['enroll'] });
  chk('a lead can create a key with the enroll scope', mk.status === 200 && typeof mk.j.key === 'string', JSON.stringify(mk.j));
  const KEY = mk.j.key;
  const listed = (await call(lead, 'GET', '/api/admin/apikeys')).j.find((k) => k.name === 'provisioner');
  chk('… and it carries enroll and nothing else', listed && listed.scopes.join(',') === 'enroll', JSON.stringify(listed));
  const ingestKey = (await call(lead, 'POST', '/api/admin/apikeys', { name: 'ingest-only', scopes: ['ingest'] })).j.key;

  // ── the happy path ─────────────────────────────────────────────────────────
  const a = await enroll(KEY, { name: 'web-01', group: 'edge' });
  chk('an enroll key registers an agent', a.status === 200, JSON.stringify(a.j));
  chk('the token comes from the credential table (oca_)', tokens.pattern('agentToken').test(a.j.token), a.j.token && a.j.token.slice(0, 4));
  const rows = await agentRows(ACME, 'web-01');
  chk('exactly one row, in the KEY\'s organization', rows.length === 1 && (await agentCount(OTHER)) === 0);
  chk('only the hash of the token is stored', rows[0].token_hash === sha256(a.j.token) && rows[0].token_hash !== a.j.token);
  chk('group and auto-update are set', rows[0].grp === 'edge' && Number(rows[0].auto_update) === 1);
  chk('the install command carries the token and ships logs by default',
    a.j.installCommand.includes(`OPSCAT_AGENT_TOKEN=${a.j.token}`) && a.j.installCommand.includes('OPSCAT_AGENT_FLAGS="--logs"')
    && a.j.installCommand.startsWith(`curl -fsSL ${BASE}/agent/install.sh`), a.j.installCommand);
  chk('the minted token really is an agent credential', (await beat(a.j.token)).status === 200);
  chk('a fresh record is not marked re-issued', a.j.reissued === false);
  const noLogs = await enroll(KEY, { name: 'web-02', logs: false });
  chk('logs:false leaves --logs out', noLogs.status === 200 && noLogs.j.installCommand.includes('OPSCAT_AGENT_FLAGS=""'), JSON.stringify(noLogs.j));

  // ── a record that never reported is re-issued (the retried provision) ──────
  const again = await enroll(KEY, { name: 'web-02', group: 'retry' });
  chk('enrolling a never-seen name again is 200 and says so', again.status === 200 && again.j.reissued === true, JSON.stringify(again.j));
  chk('… same record, not a second one', again.j.id === noLogs.j.id && (await agentRows(ACME, 'web-02')).length === 1);
  chk('… with a NEW token', again.j.token !== noLogs.j.token && (await agentRows(ACME, 'web-02'))[0].token_hash === sha256(again.j.token));
  chk('… the superseded token is dead', (await beat(noLogs.j.token)).status === 401);
  chk('… and the new one works', (await beat(again.j.token)).status === 200);
  const third = await enroll(KEY, { name: 'web-02' });
  chk('once it HAS reported, the same call is 409', third.status === 409, JSON.stringify(third.j));
  chk('… and its token survives that', (await beat(again.j.token)).status === 200);
  const audit = await q.prepare("SELECT user_id, detail FROM audit_log WHERE org_id = ? AND action = 'agent_enroll' ORDER BY id").all(ACME);
  chk('each enrollment is in the audit log, attributed to the key', audit.length === 3 && audit[0].user_id === null
    && audit[0].detail.includes('web-01') && audit[0].detail.includes('provisioner'), JSON.stringify(audit));

  // ── an existing name is refused, never re-issued ───────────────────────────
  const dup = await enroll(KEY, { name: 'web-01' });
  chk('a name that exists is 409', dup.status === 409, JSON.stringify(dup.j));
  chk('… with no token in the answer', !dup.j || dup.j.token === undefined);
  chk('… and still exactly one row for it', (await agentRows(ACME, 'web-01')).length === 1);
  chk('… whose ORIGINAL token keeps working', (await beat(a.j.token)).status === 200
    && (await agentRows(ACME, 'web-01'))[0].token_hash === sha256(a.j.token));

  // ── the plan ceiling ───────────────────────────────────────────────────────
  const over = await enroll(KEY, { name: 'web-03' });
  chk('the org\'s agents allowance holds (free plan: 2)', over.status === 402, JSON.stringify(over.j));
  chk('… and nothing was written', (await agentRows(ACME, 'web-03')).length === 0 && (await agentCount(ACME)) === 2);

  // ── bad input ──────────────────────────────────────────────────────────────
  for (const [label, body] of [['no name', {}], ['empty name', { name: '   ' }], ['a 101-char name', { name: 'x'.repeat(101) }],
    ['a non-string name', { name: 7 }], ['a non-boolean logs', { name: 'ok-name', logs: 'yes' }]]) {
    const r = await enroll(KEY, body);
    chk(`${label} is 400`, r.status === 400, `${r.status} ${JSON.stringify(r.j)}`);
  }
  chk('… and none of them created an agent', (await agentCount(ACME)) === 2);
  /* A provisioning system checks a stored key by posting an EMPTY body: 400 has
   * to mean "the key and its scope were accepted", so authentication must be
   * decided before validation. If validation ever ran first, a revoked or
   * wrong-scope key would look healthy to that check. */
  chk('an empty body with an unknown key is 401, not 400', (await enroll('ock_' + 'e'.repeat(48), {})).status === 401);
  chk('an empty body with an ingest key is 403, not 400', (await enroll(ingestKey, {})).status === 403);

  // ── the scope works nowhere else, and nothing else works here ──────────────
  chk('no key at all is 401', (await enroll(null, { name: 'x-1' })).status === 401);
  chk('an unknown key is 401', (await enroll('ock_' + 'f'.repeat(48), { name: 'x-2' })).status === 401);
  const wrongScope = await enroll(ingestKey, { name: 'x-3' });
  chk('an ingest key cannot enroll', wrongScope.status === 403, JSON.stringify(wrongScope.j));
  chk('an agent token cannot enroll', (await enroll(a.j.token, { name: 'x-4' })).status === 401);
  chk('… and none of those wrote a row', (await agentCount(ACME)) === 2);

  const ing = await withKey(KEY, 'POST', '/v1/ingest/logs', { logs: [{ device: 'd', line: 'from an enroll key', sev: 4 }] });
  chk('an enroll key is refused on /v1/ingest/logs', ing.status === 403, JSON.stringify(ing.j));
  for (const [method, p] of [['GET', '/api/events'], ['GET', '/api/admin/agents'], ['GET', '/api/admin/apikeys']]) {
    const r = await withKey(KEY, method, p);
    chk(`an enroll key cannot ${method} ${p}`, r.status === 401 || r.status === 403, String(r.status));
  }
  const mint = await withKey(KEY, 'POST', '/api/admin/apikeys', { name: 'escalated', scopes: ['api'], role: 'admin' });
  chk('an enroll key cannot mint an API key', mint.status === 401 || mint.status === 403, String(mint.status));
  chk('… and no such key exists', !(await q.prepare("SELECT id FROM api_keys WHERE name = 'escalated'").get()));
  const del = await withKey(KEY, 'DELETE', `/api/admin/agents/${rows[0].id}`);
  chk('an enroll key cannot delete an agent', del.status === 401 || del.status === 403, String(del.status));
  chk('… and the agent is still there', (await agentRows(ACME, 'web-01')).length === 1);

  // ── tenancy ────────────────────────────────────────────────────────────────
  const otherKey = (await call(otherLead, 'POST', '/api/admin/apikeys', { name: 'provisioner', scopes: ['enroll'] })).j.key;
  const same = await enroll(otherKey, { name: 'web-01' });
  chk('another organization may use the same agent name', same.status === 200, JSON.stringify(same.j));
  chk('… and it lands in that organization only', (await agentRows(OTHER, 'web-01')).length === 1 && (await agentCount(ACME)) === 2);

  // ── revocation ─────────────────────────────────────────────────────────────
  const rev = await call(otherLead, 'PATCH', `/api/admin/apikeys/${(await call(otherLead, 'GET', '/api/admin/apikeys')).j[0].id}`, { active: false });
  chk('the key can be revoked', rev.status === 200, JSON.stringify(rev.j));
  const after = await enroll(otherKey, { name: 'after-revoke' });
  chk('a revoked key is 401', after.status === 401, String(after.status));
  chk('… and enrolled nothing', (await agentRows(OTHER, 'after-revoke')).length === 0);
}

main().then(report).catch(die);
