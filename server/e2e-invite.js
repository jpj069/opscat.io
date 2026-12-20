'use strict';
/* End-to-end check for the account-activation flow (docs/API.md § Users).
 *
 * Deliberately hermetic: throwaway database, and no mail ever leaves the process
 * — the mailer is exercised for real up to the transport call, which a sink
 * intercepts and records. So this runs in CI without network and without a mail
 * provider, and still proves the mail was BUILT correctly (subject, link, TTL).
 *
 * The flow it guards has two halves that must not be confused:
 *
 *   mail configured  -> the account is created with NO password and gets a
 *                       single-use activation link. Nothing is ever handed over,
 *                       so there is nothing to force a change of.
 *   no mail (or the
 *   send failed)     -> fallback to the one-time password an admin relays, and
 *                       THEN must_change_password applies and the forced dialog
 *                       stays hard.
 *
 * Getting that split wrong is silent in both directions: a broken link path
 * leaves a colleague locked out of an account that looks fine in the user list,
 * and a broken fallback path leaves an admin with no credential to hand over.
 *
 *   cd server && node e2e-invite.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');

const { chk, untilAsync, report, onExit, die } = require('./e2e-lib').harness();

// Environment BEFORE any src/ require — db.js and config.js are singletons.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-invite-'));
process.env.OPSCAT_DATA_DIR = tmp;
onExit(() => fs.rmSync(tmp, { recursive: true, force: true }));
process.env.OPSCAT_SECRET = 'e2e-invite-secret';
process.env.PORT = '3119';
process.env.OPSCAT_EDITION = 'community';
process.env.OPSCAT_BASE_URL = 'https://ops.e2e.test';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';
process.env.MAIL_TRANSPORT = 'off'; // the sink below is the only transport

// --- mail sink: capture the finished message where a transport would send it.
// The mailer's own code path (selection, headers, body) still runs; only the
// provider call is replaced, so nothing leaves the process.
const mailer = require('./src/mailer');
const MAILS = [];
let mailFails = false;
const mailSink = async (msg) => {
  if (mailFails) throw new Error('stub 500: upstream down');
  MAILS.push(msg);
};
mailer._setTestSink(mailSink);
const realFetch = global.fetch;

require('./src/index.js'); // boots the app on :3119

const { addMembership, schemaVersion } = require('./src/db');
// Fixtures and read-back go through the SHIM, so they land in the database
// `run-e2e.js` handed this process in DATABASE_URL — the same one the code under
// test reads. A connection the harness opened for itself would be a different
// session, and a fixture written there surfaces as a foreign-key violation
// several calls later, pointing at the wrong thing entirely.
const q = require('./src/db/shim');
const { hashPassword, now, sha256, newId, DEFAULT_ORG_ID } = require('./src/util');
const config = require('./src/config');
const sec = require('./src/security');
const plans = require('./src/plans');

const BASE = 'http://127.0.0.1:3119';
const PASS = 'e2e-user-password-1';
const lastMail = () => MAILS[MAILS.length - 1];
const tokenIn = (mail) => (mail.html.match(/\/app\/login\?token=([A-Za-z0-9_-]+)/) || [])[1];
const userRow = (email) => q.prepare('SELECT * FROM users WHERE email = ?').get(email);
const tokensFor = (id) => q.prepare('SELECT * FROM login_tokens WHERE user_id = ?').all(id);

async function mkUser(email, role, orgId) {
  const { salt, hash } = hashPassword(PASS);
  const uid = newId();
  await q.prepare(`INSERT INTO users (id, org_id, email, name, role, is_super_admin, pass_salt, pass_hash,
      color, active, must_change_password, created_at)
    VALUES (?, ?, ?, ?, ?, 0, ?, ?, '#388bfd', 1, 0, ?)`)
    .run(uid, orgId, email, email.split('@')[0], role, salt, hash, now());
  await addMembership(uid, orgId, role);
  return { id: uid, email };
}

// The auth limiter is real (10/min per IP) and this harness signs in more often than
// that. Waiting for the bucket keeps the limiter in the test instead of loosening it —
// and a 429 must NEVER be returned as a session, because the next call then fails with
// 401 and the check reads as "a non-admin cannot invite" when nobody was even signed in.
// That exact misreading cost a debugging round.
async function login(email, password = PASS) {
  for (let i = 0; i < 40; i++) {
    const r = await realFetch(`${BASE}/api/auth/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    if (r.status === 429) { await new Promise((res) => setTimeout(res, 1000)); continue; }
    let j = null;
    try { j = await r.json(); } catch { /* non-JSON */ }
    return { cookie: (r.headers.get('set-cookie') || '').split(';')[0], csrf: j && j.csrf,
      user: j && j.user, status: r.status };
  }
  throw new Error(`login for ${email} stayed rate-limited — the harness cannot continue`);
}

async function call(sess, method, p, body) {
  const headers = { cookie: sess.cookie };
  if (method !== 'GET') { headers['X-OpsCat-CSRF'] = sess.csrf; headers['Content-Type'] = 'application/json'; }
  const r = await realFetch(BASE + p, {
    method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  let j = null;
  try { j = await r.json(); } catch { /* non-JSON */ }
  return { status: r.status, j, cookie: (r.headers.get('set-cookie') || '').split(';')[0] };
}

async function anon(method, p, body) {
  const r = await realFetch(BASE + p, {
    method, headers: { 'Content-Type': 'application/json' },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  let j = null;
  try { j = await r.json(); } catch { /* non-JSON */ }
  return { status: r.status, j, cookie: (r.headers.get('set-cookie') || '').split(';')[0] };
}

async function waitForServer() {
  for (let i = 0; i < 50; i++) {
    try { if ((await realFetch(`${BASE}/api/health`)).ok) return true; } catch { /* not yet */ }
    await new Promise((res) => setTimeout(res, 100));
  }
  return false;
}

async function main() {
  chk('server boots and answers /api/health', await waitForServer());

  // ── migration ─────────────────────────────────────────────────────────────
  /* Asked of the SCHEMA rather than of `PRAGMA table_info`, which exists on one
   * engine only: selecting the column succeeds where it exists and raises where
   * it does not, on both. Same for the version — `schemaVersion()` is db.js's
   * single accessor, reading `user_version` on SQLite and the
   * `schema_migrations` row on Postgres, where the schema is created fresh at
   * v-latest and there is no pragma to read. */
  const purposeCol = await q.prepare('SELECT purpose FROM login_tokens LIMIT 1').all()
    .then(() => true, (e) => String(e.message));
  chk('login_tokens carries a purpose column', purposeCol === true, String(purposeCol));
  chk('user_version is at least 13', await schemaVersion() >= 13, String(await schemaVersion()));

  const admin = await login('seed-admin@e2e.test', 'seed-admin-password-1');
  chk('seeded admin can sign in', admin.status === 200 && admin.user.role === 'admin', String(admin.status));
  chk('a password account reports hasPassword', admin.user.hasPassword === true);

  // ── 1. invitation by link (mail configured) ───────────────────────────────
  const inv = await call(admin, 'POST', '/api/admin/users',
    { email: 'newbie@e2e.test', name: 'New Bie', role: 'analyst' });
  chk('invite answers 200', inv.status === 200, JSON.stringify(inv.j));
  chk('invite reports invited, not a password',
    inv.j.invited === true && inv.j.initialPassword === undefined, JSON.stringify(inv.j));

  const nb = await userRow('newbie@e2e.test');
  chk('invited account has NO password', nb.pass_hash === '' && nb.pass_salt === '');
  chk('invited account is not forced to change one', nb.must_change_password === 0);
  chk('invited account is active', nb.active === 1);

  const toks = await tokensFor(nb.id);
  chk('exactly one activation token exists', toks.length === 1, String(toks.length));
  chk('the token has purpose invite', toks[0] && toks[0].purpose === 'invite');
  const ttlDays = toks[0] ? (toks[0].expires_at - toks[0].created_at) / 86400000 : 0;
  chk('the token lives 7 days', Math.abs(ttlDays - 7) < 0.01, `${ttlDays}d`);

  const mail = lastMail();
  chk('an invitation mail was built', !!mail && mail.to[0] === 'newbie@e2e.test');
  chk('the subject names the invitation', /invited/i.test(mail.subject), mail.subject);
  chk('the body carries an activation link on the configured base URL',
    mail.html.includes(`${config.baseUrl}/app/login?token=`), config.baseUrl);
  chk('the body says the link is single-use and expires', /once/i.test(mail.html) && /7 days/.test(mail.html));
  const token = tokenIn(mail);
  chk('the mailed token matches the stored hash',
    !!token && sha256(token) === toks[0].token_hash);

  // an account with no password must be unreachable by password, whatever is sent
  const guess = await login('newbie@e2e.test', 'anything-at-all-1234');
  chk('password login is refused for a passwordless account', guess.status === 401, String(guess.status));
  const empty = await login('newbie@e2e.test', '');
  chk('an empty password is refused too', empty.status !== 200, String(empty.status));

  // ── 2. accepting the invitation ───────────────────────────────────────────
  const acc = await anon('POST', '/api/auth/magic-login', { token });
  chk('the activation link signs the user in', acc.status === 200, JSON.stringify(acc.j));
  chk('the response flags it as an activation', acc.j.invited === true);
  chk('the activated user still has no password', acc.j.user.hasPassword === false);
  chk('the activated user is not force-prompted', acc.j.user.mustChangePassword === false);
  const NB = { cookie: acc.cookie, csrf: acc.j.csrf };

  const replay = await anon('POST', '/api/auth/magic-login', { token });
  chk('the activation link is single-use', replay.status === 401, String(replay.status));

  /* Waited, not read straight: `audit()` is fire-and-forget by design, so the
   * row lands after the response. The deadline keeps a missing row a FAIL. */
  chk('the acceptance is audited',
    !!await untilAsync(() => q.prepare(
      "SELECT 1 FROM audit_log WHERE action = 'invite_accepted' AND user_id = ?").get(nb.id)));
  chk('the invitation itself is audited',
    !!await untilAsync(() => q.prepare("SELECT 1 FROM audit_log WHERE action = 'user_invited'").get()));

  // ── 3. setting the first password needs no current one ────────────────────
  const NEW = 'chosen-by-the-user-1';
  const setPw = await call(NB, 'POST', '/api/auth/change-password', { newPassword: NEW });
  chk('a first password is set without proving an old one', setPw.status === 200, JSON.stringify(setPw.j));
  const me = await call(NB, 'GET', '/api/auth/me');
  chk('/me now reports hasPassword', me.j.user.hasPassword === true);
  const after = await login('newbie@e2e.test', NEW);
  chk('the chosen password works', after.status === 200, String(after.status));
  const tooShort = await call(NB, 'POST', '/api/auth/change-password', { newPassword: 'short' });
  chk('the 12-character minimum still applies', tooShort.status === 400, String(tooShort.status));

  // a user WITH a password must still prove it
  const noProof = await call(after, 'POST', '/api/auth/change-password', { newPassword: 'another-password-1' });
  chk('a voluntary change still requires the current password', noProof.status === 400, String(noProof.status));
  const wrongProof = await call(after, 'POST', '/api/auth/change-password',
    { currentPassword: 'nope-nope-nope', newPassword: 'another-password-1' });
  chk('a wrong current password is refused', wrongProof.status === 401, String(wrongProof.status));

  // ── 4. a magic link must not void a pending invitation ────────────────────
  const inv2 = await call(admin, 'POST', '/api/admin/users',
    { email: 'pending@e2e.test', name: 'Pen Ding', role: 'analyst' });
  chk('second invitation sent', inv2.j.invited === true);
  const pend = await userRow('pending@e2e.test');
  const inviteHash = (await tokensFor(pend.id))[0].token_hash;
  await anon('POST', '/api/auth/magic-link', { email: 'pending@e2e.test' });
  const stillThere = await tokensFor(pend.id);
  chk('requesting a magic link keeps the pending invitation',
    stillThere.some((t) => t.token_hash === inviteHash), JSON.stringify(stillThere.map((t) => t.purpose)));
  chk('and adds a login token beside it',
    stillThere.some((t) => t.purpose === 'login'), JSON.stringify(stillThere.map((t) => t.purpose)));

  // ── 5. the send fails -> fall back to a password, never a dead account ─────
  mailFails = true;
  const broke = await call(admin, 'POST', '/api/admin/users',
    { email: 'nomail@e2e.test', name: 'No Mail', role: 'analyst' });
  mailFails = false;
  chk('a failed send still answers 200', broke.status === 200, String(broke.status));
  chk('a failed send returns a one-time password', typeof broke.j.initialPassword === 'string');
  chk('a failed send says so', broke.j.mailFailed === true);
  const nm = await userRow('nomail@e2e.test');
  chk('the fallback account must change its password', nm.must_change_password === 1);
  const nmLogin = await login('nomail@e2e.test', broke.j.initialPassword);
  chk('the fallback password works', nmLogin.status === 200, String(nmLogin.status));
  chk('and the browser is told to force a change', nmLogin.user.mustChangePassword === true);

  // ── 6. no mail transport at all -> the documented fallback ────────────────
  mailer._setTestSink(null);
  const offline = await call(admin, 'POST', '/api/admin/users',
    { email: 'offline@e2e.test', name: 'Off Line', role: 'analyst' });
  chk('without a transport an invite returns a password',
    typeof offline.j.initialPassword === 'string' && offline.j.invited === undefined,
    JSON.stringify(offline.j));
  const off = await userRow('offline@e2e.test');
  chk('that account is forced to change it', off.must_change_password === 1);
  chk('and no activation token was minted', (await tokensFor(off.id)).length === 0);

  // reset without a transport keeps the old behaviour too
  const offReset = await call(admin, 'PATCH', `/api/admin/users/${off.id}`, { resetPassword: true });
  chk('a reset without a transport returns a password',
    typeof offReset.j.initialPassword === 'string' && offReset.j.invited === undefined);
  mailer._setTestSink(mailSink);

  // ── 7. reset by link ──────────────────────────────────────────────────────
  const victim = await mkUser('victim@e2e.test', 'analyst', DEFAULT_ORG_ID);
  const V = await login('victim@e2e.test');
  chk('the user has a session before the reset', V.status === 200);
  const reset = await call(admin, 'PATCH', `/api/admin/users/${victim.id}`, { resetPassword: true });
  chk('a reset with mail sends a link', reset.j.invited === true, JSON.stringify(reset.j));
  const vr = await userRow('victim@e2e.test');
  chk('the reset clears the password', vr.pass_hash === '' && vr.must_change_password === 0);
  const oldPw = await login('victim@e2e.test', PASS);
  chk('the old password stops working', oldPw.status === 401, String(oldPw.status));
  const vSession = await call(V, 'GET', '/api/auth/me');
  chk('the reset signed every session out', vSession.status === 401, String(vSession.status));
  chk('the reset mail is a reset, not an invitation', /new .*password/i.test(lastMail().subject),
    lastMail().subject);
  const vTok = await tokensFor(victim.id);
  chk('a 7-day activation token was minted for the reset',
    vTok.length === 1 && vTok[0].purpose === 'invite');
  const vBack = await anon('POST', '/api/auth/magic-login', { token: tokenIn(lastMail()) });
  chk('the reset link signs them back in', vBack.status === 200, String(vBack.status));

  // ── 8. the deliberate escape hatch: manual:true ───────────────────────────
  // A colleague whose mailbox is not reachable yet, a shared NOC account. It must
  // be a CHOICE — never reachable by accident, and never the default.
  const man = await call(admin, 'POST', '/api/admin/users',
    { email: 'manual@e2e.test', name: 'Man Ual', role: 'analyst', manual: true });
  chk('manual:true returns a one-time password even with mail configured',
    typeof man.j.initialPassword === 'string' && man.j.invited === undefined, JSON.stringify(man.j));
  const mu = await userRow('manual@e2e.test');
  chk('the manual account is forced to change it', mu.must_change_password === 1);
  chk('no activation token was minted for it', (await tokensFor(mu.id)).length === 0);
  chk('and no mail went out', lastMail().to[0] !== 'manual@e2e.test');
  chk('the manual password works', (await login('manual@e2e.test', man.j.initialPassword)).status === 200);
  // anything other than the literal true keeps the safe path
  const notManual = await call(admin, 'POST', '/api/admin/users',
    { email: 'truthy@e2e.test', name: 'Tru Thy', role: 'analyst', manual: 'yes' });
  chk('a truthy-but-not-true manual keeps the link path', notManual.j.invited === true,
    JSON.stringify(notManual.j));

  // ── 9. the admin can SEE who never activated ──────────────────────────────
  const list = (await call(admin, 'GET', '/api/admin/users')).j;
  const row = (e) => list.find((u) => u.email === e);
  chk('a user who never opened the link is pending', row('pending@e2e.test').pending === true);
  chk('an activated user is not pending', row('newbie@e2e.test').pending === false);
  chk('a one-time-password account is not pending', row('manual@e2e.test').pending === false);
  chk('the admin itself is not pending', row('seed-admin@e2e.test').pending === false);

  // ── 10. the instance advertises whether it can mail at all ────────────────
  const pub = await (await realFetch(`${BASE}/api/plans`)).json();
  chk('/api/plans reports mail configured', pub.auth.mail === true, JSON.stringify(pub.auth));
  mailer._setTestSink(null);
  const pub2 = await (await realFetch(`${BASE}/api/plans`)).json();
  chk('and reports it false without a transport', pub2.auth.mail === false);
  mailer._setTestSink(mailSink);

  // ── 11. platform-initiated org creation takes the SAME path ───────────────
  // It used to be the odd one out: a random password, no mail, and — the part that
  // made it the weakest of the three — must_change_password = 0, so the secret the
  // operator read out over the phone stayed valid forever.
  const sa = admin; // the seeded first admin IS the super-admin — no second sign-in
  const org = await call(sa, 'POST', '/api/superadmin/orgs',
    { orgName: 'Acme Inc', email: 'owner@acme.test', name: 'Own Er', plan: 'free' });
  chk('creating an org answers 200', org.status === 200, JSON.stringify(org.j));
  chk('the owner is invited, not handed a password',
    org.j.invited === true && org.j.initialPassword === undefined, JSON.stringify(org.j));
  const owner = await userRow('owner@acme.test');
  chk('the owner has no password', owner.pass_hash === '');
  chk('and is not forced to change one', owner.must_change_password === 0);
  const oTok = await tokensFor(owner.id);
  chk('an activation token was minted for the owner',
    oTok.length === 1 && oTok[0].purpose === 'invite');
  chk('the mail names the organization', /Acme Inc/.test(lastMail().subject), lastMail().subject);
  chk('the activation link signs the owner in',
    (await anon('POST', '/api/auth/magic-login', { token: tokenIn(lastMail()) })).status === 200);

  const newOrg = await q.prepare("SELECT * FROM organizations WHERE slug LIKE 'acme%'").get();
  chk('the new org is on the free plan and active',
    newOrg.plan === 'free' && newOrg.status === 'active');
  // `free` is forever — nothing ever read trial_ends_at to expire anything, and the
  // billing page showed a trial end date on a plan that does not end.
  chk('no trial end date is invented for a forever plan', newOrg.trial_ends_at === null,
    String(newOrg.trial_ends_at));

  // an address that already has an account becomes the owner — multi-org is supported
  const attach = await call(sa, 'POST', '/api/superadmin/orgs',
    { orgName: 'Second Corp', email: 'newbie@e2e.test', name: 'New Bie', plan: 'free' });
  chk('an existing account can own a new org', attach.status === 200 && attach.j.attached === true,
    JSON.stringify(attach.j));
  chk('it is the SAME user, not a second account',
    attach.j.ownerId === (await userRow('newbie@e2e.test')).id);
  chk('their password is left untouched', (await userRow('newbie@e2e.test')).pass_hash !== '');
  chk('and they got no invitation mail', lastMail().to[0] !== 'newbie@e2e.test');
  chk('they hold an admin membership in the new org',
    (await q.prepare("SELECT role FROM memberships WHERE user_id = ? AND org_id = ?")
      .get(attach.j.ownerId, attach.j.orgId))?.role === 'admin');

  // the manual escape hatch, and the must_change guard that used to be missing
  const orgMan = await call(sa, 'POST', '/api/superadmin/orgs',
    { orgName: 'Manual Ltd', email: 'owner2@acme.test', name: 'Man Ual', plan: 'free', manual: true });
  chk('manual:true hands over a one-time password',
    typeof orgMan.j.initialPassword === 'string' && orgMan.j.invited === undefined);
  chk('and THAT owner must change it',
    (await userRow('owner2@acme.test')).must_change_password === 1);
  const oIn = await login('owner2@acme.test', orgMan.j.initialPassword);
  chk('the handed-over password works', oIn.status === 200, String(oIn.status));
  chk('and the browser is told to force a change', oIn.user.mustChangePassword === true);

  /* ── 11b. the org-creation TRANSACTION actually rolls back ────────────────
   *
   * `createOrganizationWithOwner` writes the org, the owner, an admin
   * membership, four org settings and a starter component inside ONE
   * `q.withTx`. The membership and the settings go through db.js's spine
   * helpers, and those are the interesting ones: unawaited, their writes leave
   * the transaction. On SQLite they would still land (one connection), so
   * nothing looks wrong here — but under node-postgres they run on a different
   * pooled client and commit independently of the org and owner rows, which
   * means a failed signup leaves a member of an organisation that does not
   * exist. The plan calls this out as the one hole that appears at the DRIVER
   * SWAP rather than at conversion time; this check is what will notice.
   *
   * The failure is injected at the LAST write in the body — a trigger that
   * aborts the starter-component insert — so everything under test has already
   * been written when the rollback happens. Anything else would prove nothing.
   */
  const countRows = async (t) => (await q.prepare(`SELECT COUNT(*) c FROM ${t}`).get()).c;
  const beforeRollback = { m: await countRows('memberships'), s: await countRows('org_settings'),
    o: await countRows('organizations'), u: await countRows('users') };
  /* The injected failure: a plpgsql function behind a FOR EACH ROW trigger,
   * which aborts the LAST write inside ee/accounts.js's withTx — after the
   * membership and the four org settings have gone in. */
  await q.run("CREATE FUNCTION e2e_rollback_probe() RETURNS trigger AS $$ "
    + "BEGIN RAISE EXCEPTION 'e2e injected failure'; END; $$ LANGUAGE plpgsql");
  await q.run('CREATE TRIGGER e2e_rollback_probe BEFORE INSERT ON components '
    + 'FOR EACH ROW EXECUTE FUNCTION e2e_rollback_probe()');
  const doomed = await call(sa, 'POST', '/api/superadmin/orgs',
    { orgName: 'Doomed GmbH', email: 'doomed@acme.test', name: 'Doo Med', plan: 'free' });
  await q.run('DROP TRIGGER e2e_rollback_probe ON components');
  await q.run('DROP FUNCTION e2e_rollback_probe()');
  chk('a failure inside the org-creation transaction is reported, not swallowed',
    doomed.status === 500, `got ${doomed.status}`);
  const ghostOrg = await q.prepare("SELECT id FROM organizations WHERE name = 'Doomed GmbH'").get();
  chk('…and the organization row is gone', !ghostOrg, JSON.stringify(ghostOrg));
  chk('…and the owner account with it', !await userRow('doomed@acme.test'));
  const ghostMem = (await q.prepare(`SELECT COUNT(*) c FROM memberships m
    LEFT JOIN organizations o ON o.id = m.org_id WHERE o.id IS NULL`).get()).c;
  chk('…and NO membership points at an organization that does not exist',
    ghostMem === 0, `${ghostMem} orphaned membership(s)`);
  const ghostSettings = (await q.prepare(`SELECT COUNT(*) c FROM org_settings s
    LEFT JOIN organizations o ON o.id = s.org_id WHERE o.id IS NULL`).get()).c;
  chk('…and no org settings either', ghostSettings === 0, `${ghostSettings} orphaned setting(s)`);
  // Row COUNTS, not only orphans: a rollback that half-worked can leave the
  // membership and the four settings attached to an organization that survived,
  // which no orphan query would ever see.
  const afterRollback = { m: await countRows('memberships'), s: await countRows('org_settings'),
    o: await countRows('organizations'), u: await countRows('users') };
  chk('…and nothing at all was written — every table is exactly where it was',
    JSON.stringify(afterRollback) === JSON.stringify(beforeRollback),
    `${JSON.stringify(beforeRollback)} -> ${JSON.stringify(afterRollback)}`);

  // ── 12. gating and the multi-org path are untouched ───────────────────────
  const grunt = await mkUser('grunt@e2e.test', 'analyst', DEFAULT_ORG_ID);
  const G = await login('grunt@e2e.test');
  const denied = await call(G, 'POST', '/api/admin/users',
    { email: 'sneak@e2e.test', name: 'Sneak', role: 'admin' });
  chk('a non-admin cannot invite', denied.status === 403, String(denied.status));
  chk('and no account was created', !await userRow('sneak@e2e.test'));

  // no hard-coded id: earlier sections now create organizations of their own, and a
  // fixture that pins a primary key breaks the moment something is added above it.
  const otherOrgId = newId();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, 'Other Org', 'other', 'enterprise', 'active', ?)`).run(otherOrgId, now());
  const outsider = await mkUser('outsider@e2e.test', 'admin', otherOrgId);
  await q.prepare("UPDATE users SET name = 'Olivia Outsider' WHERE id = ?").run(outsider.id);
  const O = await login('outsider@e2e.test');
  const member = (uid, orgId) => q.prepare('SELECT role FROM memberships WHERE user_id = ? AND org_id = ?').get(uid, orgId);
  const joinRows = async (uid) => (await tokensFor(uid)).filter((t) => t.purpose === 'join');
  // The auth limiter (10/min per address) is real and this file redeems more
  // links than that. Nothing below is about the limiter, so its bucket for
  // link redemption is emptied rather than waited out six seconds a link.
  const redeem = (token) => {
    for (const k of sec.authLimiter.buckets.keys()) if (k.startsWith('mt:')) sec.authLimiter.buckets.delete(k);
    return anon('POST', '/api/auth/magic-login', { token });
  };

  // a third organization the invited account has nothing to do with
  const tinyOrg = newId();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, 'Tiny Org', 'tiny', 'free', 'active', ?)`).run(tinyOrg, now());
  await mkUser('tiny-admin@e2e.test', 'admin', tinyOrg);
  await mkUser('tiny-two@e2e.test', 'analyst', tinyOrg);
  const filler = await mkUser('filler@e2e.test', 'analyst', otherOrgId);
  const T = await login('tiny-admin@e2e.test');

  // ── 13. an EXISTING account is asked, not attached ────────────────────────
  // `users` is one row per address across every organization. Typing a known
  // address used to make that account a member on the spot.
  const mailsBefore = MAILS.length;
  const addExisting = await call(admin, 'POST', '/api/admin/users',
    { email: 'outsider@e2e.test', name: 'Out Sider', role: 'lead' });
  chk('an existing account is INVITED to join — the answer attaches nothing and carries no account id',
    addExisting.status === 200 && addExisting.j.invited === true && addExisting.j.added === undefined
    && addExisting.j.id === undefined, JSON.stringify(addExisting.j));
  chk('…no membership exists until its owner accepts', !(await member(outsider.id, DEFAULT_ORG_ID)));
  chk('its password is left alone', (await userRow('outsider@e2e.test')).pass_hash !== '');
  const joinMail = lastMail();
  chk('…one mail went to the account\'s own address, saying what accepting does',
    MAILS.length === mailsBefore + 1 && joinMail.to[0] === 'outsider@e2e.test'
    && /invited to join/i.test(joinMail.subject) && /as lead/.test(joinMail.text) && !!tokenIn(joinMail)
    && joinMail.text.includes(tokenIn(joinMail)), `${joinMail.to} / ${joinMail.subject}`);
  const jr = await joinRows(outsider.id);
  chk('…the link is a hashed, expiring `join` token naming this organization and the offered role',
    jr.length === 1 && jr[0].token_hash === sha256(tokenIn(joinMail)) && jr[0].org_id === DEFAULT_ORG_ID
    && jr[0].role === 'lead' && jr[0].used_at === null
    && Math.abs(Number(jr[0].expires_at) - Number(jr[0].created_at) - 7 * 86400000) < 1000, JSON.stringify(jr));

  const listed = (await call(admin, 'GET', '/api/admin/users')).j.find((u) => u.email === 'outsider@e2e.test');
  chk('the user list shows the invitation — with what the admin typed and nothing the account holds',
    !!listed && listed.invitation === true && listed.pending === true && listed.role === 'lead'
    && listed.name === 'outsider' && listed.lastSeenAt === null && !JSON.stringify(listed).includes('Olivia'),
    JSON.stringify(listed));
  const roleEarly = await call(admin, 'PATCH', `/api/admin/users/${outsider.id}`, { role: 'admin' });
  chk('an invited account is not a member: the organization cannot edit it', roleEarly.status === 404, String(roleEarly.status));

  // asking for a sign-in link must not void the invitation (same table)
  await anon('POST', '/api/auth/magic-link', { email: 'outsider@e2e.test' });
  chk('requesting a sign-in link leaves the invitation alone', (await joinRows(outsider.id)).length === 1);
  const firstJoinToken = tokenIn(joinMail);

  // a second invitation supersedes the first — one live link per organization
  const reinvite = await call(admin, 'POST', '/api/admin/users',
    { email: 'outsider@e2e.test', name: 'x', role: 'analyst' });
  const secondJoinToken = tokenIn(lastMail());
  chk('inviting again replaces the earlier link instead of adding a second one',
    reinvite.j.invited === true && secondJoinToken !== firstJoinToken && (await joinRows(outsider.id)).length === 1
    && (await joinRows(outsider.id))[0].role === 'analyst');
  chk('…and the earlier link is dead', (await redeem(firstJoinToken)).status === 401 && !(await member(outsider.id, DEFAULT_ORG_ID)));

  // taking it back: only the inviting organization, and then the link is dead
  // asked by an organization the account is NOT in (so the route reaches the
  // invitation path at all) and by the account's own — neither is the inviter
  const foreignRevoke = await call(T, 'PATCH', `/api/admin/users/${outsider.id}`, { revokeInvitation: true });
  const ownOrgRevoke = await call(O, 'PATCH', `/api/admin/users/${outsider.id}`, { revokeInvitation: true });
  chk('another organization cannot withdraw this one\'s invitation',
    foreignRevoke.status === 404 && ownOrgRevoke.j?.revoked !== true,
    `${foreignRevoke.status} ${JSON.stringify(foreignRevoke.j)} / ${JSON.stringify(ownOrgRevoke.j)}`);
  chk('…it is still there', (await joinRows(outsider.id)).length === 1);
  const revoke = await call(admin, 'PATCH', `/api/admin/users/${outsider.id}`, { revokeInvitation: true });
  chk('the inviting organization can withdraw it', revoke.status === 200 && revoke.j.revoked === true, JSON.stringify(revoke.j));
  chk('…a withdrawn link joins nothing',
    (await redeem(secondJoinToken)).status === 401 && !(await member(outsider.id, DEFAULT_ORG_ID))
    && !(await call(admin, 'GET', '/api/admin/users')).j.some((u) => u.email === 'outsider@e2e.test'));
  chk('withdrawing twice is a 404, not a second success',
    (await call(admin, 'PATCH', `/api/admin/users/${outsider.id}`, { revokeInvitation: true })).status === 404);

  // accepting: the membership is created by the person it is about
  await call(admin, 'POST', '/api/admin/users', { email: 'outsider@e2e.test', name: 'x', role: 'lead' });
  const acceptTok = tokenIn(lastMail());
  const accepted = await redeem(acceptTok);
  chk('opening the link signs its owner in and names the organization joined',
    accepted.status === 200 && accepted.j.user?.email === 'outsider@e2e.test' && typeof accepted.j.joined === 'string'
    && accepted.j.invited === false && !!accepted.cookie, JSON.stringify(accepted.j));
  chk('…the membership exists now, in the offered role', (await member(outsider.id, DEFAULT_ORG_ID))?.role === 'lead');
  const sidRow = await q.prepare('SELECT active_org_id FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 1').get(outsider.id);
  chk('…and the session opens in the organization just joined', sidRow?.active_org_id === DEFAULT_ORG_ID, JSON.stringify(sidRow));
  chk('…the joining is in that organization\'s audit trail, under the member\'s own name',
    !!(await q.prepare("SELECT 1 FROM audit_log WHERE org_id = ? AND user_id = ? AND action = 'member_joined'")
      .get(DEFAULT_ORG_ID, outsider.id)));
  chk('the link works once', (await redeem(acceptTok)).status === 401);
  const asMember = (await call(admin, 'GET', '/api/admin/users')).j.find((u) => u.email === 'outsider@e2e.test');
  chk('once accepted the row is an ordinary member', !!asMember && asMember.invitation === undefined && asMember.name === 'Olivia Outsider');
  chk('adding the same account twice is refused',
    (await call(admin, 'POST', '/api/admin/users',
      { email: 'outsider@e2e.test', name: 'Out Sider', role: 'lead' })).status === 409);
  chk('outsider still belongs to its own org', !!(await member(outsider.id, otherOrgId)));

  // an organization that cannot take the member refuses BEFORE the link is spent
  plans.setEnforce(true); // community applies no seat cap; the cap is what is being asked here
  try {
    const tinyInv = await call(T, 'POST', '/api/admin/users', { email: 'outsider@e2e.test', name: 'x', role: 'analyst' });
    const tinyTok = tokenIn(lastMail());
    chk('fixture: an organization with a free seat can invite', tinyInv.j.invited === true, JSON.stringify(tinyInv.j));
    await addMembership(filler.id, tinyOrg, 'analyst'); // the last seat goes to somebody else meanwhile
    const full = await redeem(tinyTok);
    chk('a link into an organization with no free seat is refused…', full.status === 402 && /no free seat/.test(full.j?.error || ''),
      `${full.status} ${JSON.stringify(full.j)}`);
    chk('…joins nothing, signs nobody in, and is NOT spent',
      !(await member(outsider.id, tinyOrg)) && !full.cookie && (await joinRows(outsider.id)).some((t) => t.org_id === tinyOrg && t.used_at === null));
    await q.prepare("UPDATE organizations SET status = 'suspended' WHERE id = ?").run(tinyOrg);
    await q.prepare('DELETE FROM memberships WHERE user_id = ? AND org_id = ?').run(filler.id, tinyOrg);
    const susp = await redeem(tinyTok);
    chk('a link into a suspended organization is refused and joins nothing',
      susp.status === 403 && !(await member(outsider.id, tinyOrg)) && !susp.cookie, `${susp.status} ${JSON.stringify(susp.j)}`);
    await q.prepare("UPDATE organizations SET status = 'active' WHERE id = ?").run(tinyOrg);
    const roomNow = await redeem(tinyTok);
    chk('…and the same link works once the organization can take the member',
      roomNow.status === 200 && (await member(outsider.id, tinyOrg))?.role === 'analyst', `${roomNow.status} ${JSON.stringify(roomNow.j)}`);
  } finally { plans.setEnforce(false); }

  // a self-hosted instance whose mail is down must still be able to add its own accounts
  mailFails = true;
  const direct = await call(admin, 'POST', '/api/admin/users', { email: 'filler@e2e.test', name: 'x', role: 'analyst' });
  mailFails = false;
  chk('community: a failed invitation mail falls back to attaching, and says so in the answer',
    direct.status === 200 && direct.j.added === true && !!(await member(filler.id, DEFAULT_ORG_ID))
    && (await joinRows(filler.id)).length === 0, JSON.stringify(direct.j));

  // ── summary ───────────────────────────────────────────────────────────────
  report();
}

main().catch(die);
