'use strict';
/* End-to-end check for On-Call slice 3 — the loud channels (docs/ONCALL-V1.md).
 *
 * Hermetic: throwaway DB, no provider, no push service. The telephony `webhook`
 * implementation points at a local stub, which is the honest thing to exercise
 * here — it is the bring-your-own path a self-hoster actually uses, and it is
 * the only one whose whole request can be inspected. Twilio and Vonage are
 * checked where they can be without an account: the CALL FLOW documents they
 * fetch from us, which is where the acknowledgement lives.
 *
 * Two environment choices, both deliberate:
 *
 *  - **Community edition + `OPSCAT_ALLOW_PRIVATE_TARGETS=1`**, because the
 *    telephony webhook goes through the real SSRF guard and the stub is on
 *    loopback. A failure reading "target resolves to a private address" is the
 *    guard working and the flag missing.
 *  - The PLAN GATE is therefore tested by turning enforcement on explicitly
 *    (`plans.setEnforce`) around those checks rather than by running the whole
 *    app in the cloud edition. That is a narrower claim and it is stated where
 *    it is made: it proves the gate's logic, and separately that the community
 *    edition does not apply it.
 *
 * What it guards:
 *   - a phone number is CIPHERTEXT at rest and round-trips through the helper;
 *   - an UNVERIFIED number is never rung, and says why;
 *   - verification: a code by SMS, hashed, expiring, five tries and no more;
 *   - the plan gate on `sms`/`voice`, and that the CE has none;
 *   - the adapter: what a `webhook` gateway receives, and the cost it reports
 *     landing in the notification log;
 *   - the voice round trip — **fetching the call flow must not acknowledge**
 *     (the provider fetches it before anyone has heard anything), only the
 *     digit `1` does, and a wrong digit does not;
 *   - Web Push: the VAPID key, one row per browser, a malformed subscription
 *     refused, and the subscription stored encrypted;
 *   - a verification belongs to the ORGANIZATION whose provider sent the code
 *     (migration 046): verified in A is unverified in B — skipped there WITH the
 *     reason in B's notification log and no SMS sent — a code sent through A's
 *     provider cannot be confirmed in B, verifying in B leaves A's row alone,
 *     and an org on the `webhook` provider (which reads the code itself) gets a
 *     number that is usable for its own alerts only;
 *   - migration 046 on data that predates it: attribution from the audit trail
 *     where it still exists, the home organization otherwise, never "everywhere".
 *
 *   cd server && node e2e-loud.js
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');

/* The shared helpers, not a private copy of `chk`.
 *
 * The one-liner this replaces records a PASS for anything truthy — and a
 * Promise is truthy. With the fixtures on the async shim every assertion below
 * reads a row, so a single missed `await` would have turned its check
 * permanently green. `e2e-lib`'s chk throws on a thenable instead.
 */
const { chk, report, die } = require('./e2e-lib').harness();

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-loud-'));
process.env.OPSCAT_DATA_DIR = tmp;
process.env.OPSCAT_SECRET = 'e2e-loud-secret';
process.env.PORT = '3151';
process.env.OPSCAT_EDITION = 'community';
process.env.OPSCAT_BASE_URL = 'http://127.0.0.1:3151';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';
process.env.OPSCAT_ALLOW_PRIVATE_TARGETS = '1';
process.env.MAIL_TRANSPORT = 'off'; // no live mail, whatever key or relay is exported
delete process.env.SMTP_HOST;

require('./src/index.js');

const { addMembership, setOrgSetting, schemaVersion } = require('./src/db');
// Fixtures and read-back go through the SHIM, so they land in the database
// `run-e2e.js` handed this process in DATABASE_URL — the same one the code under
// test reads. A connection the harness opened for itself would be a different
// session, and a fixture written there surfaces as a foreign-key violation
// several calls later, pointing at the wrong thing entirely.
const q = require('./src/db/shim');
const { hashPassword, now, newId, DEFAULT_ORG_ID, sha256 } = require('./src/util');
const contacts = require('./src/lib/contacts');
const telephony = require('./src/lib/telephony');
const plans = require('./src/plans');
const chain = require('./src/engine/alert-chain');

const BASE = 'http://127.0.0.1:3151';
const STUB = 'http://127.0.0.1:3152';
const PASS = 'e2e-user-password-1';

// ---- the gateway stub -------------------------------------------------------
const gateway = [];
let gatewayFails = false;
const stub = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    let parsed = {};
    try { parsed = JSON.parse(body); } catch { /* not ours */ }
    gateway.push({ ...parsed, _path: req.url });
    if (gatewayFails) return res.writeHead(500).end('nope');
    res.writeHead(200, { 'Content-Type': 'application/json' })
      .end(JSON.stringify({ id: `stub-${gateway.length}`, price: '0.0075' }));
  });
});

// ---- fixtures ---------------------------------------------------------------
async function mkOrg(name, plan = 'enterprise') {
  const id = newId();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, ?, ?, ?, 'active', ?)`).run(id, name, name.toLowerCase(), plan, now());
  return id;
}
async function mkUser(email, role, orgId = DEFAULT_ORG_ID) {
  const { salt, hash } = hashPassword(PASS);
  const uid = newId();
  await q.prepare(`INSERT INTO users (id, org_id, email, name, role, is_super_admin, pass_salt, pass_hash,
      color, active, must_change_password, created_at)
    VALUES (?, ?, ?, ?, ?, 0, ?, ?, '#388bfd', 1, 0, ?)`)
    .run(uid, orgId, email, email.split('@')[0], role, salt, hash, now());
  await addMembership(uid, orgId, role);
  return { id: uid, email, name: email.split('@')[0] };
}
// `insert()` (RETURNING id), never lastInsertRowid — the shim refuses it, and
// node-postgres has no such field at all.
async function mkCase(severity = 90, orgId = DEFAULT_ORG_ID) {
  return Number(await q.prepare(`INSERT INTO cases (org_id, event_id, name, device, severity, status, opened_at)
    VALUES (?, NULL, 'disk_full', 'core-01', ?, 'open', ?)`).insert(orgId, severity, now()));
}

async function login(email, password = PASS) {
  for (let i = 0; i < 40; i++) {
    const r = await fetch(`${BASE}/api/auth/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    if (r.status === 429) { await new Promise((res) => setTimeout(res, 1000)); continue; }
    let j = null; try { j = await r.json(); } catch { /* non-JSON */ }
    return { cookie: (r.headers.get('set-cookie') || '').split(';')[0], csrf: j && j.csrf, status: r.status };
  }
  throw new Error(`login for ${email} stayed rate-limited`);
}
async function call(sess, method, p, body) {
  const headers = { cookie: sess.cookie };
  if (method !== 'GET') { headers['X-OpsCat-CSRF'] = sess.csrf; headers['Content-Type'] = 'application/json'; }
  const r = await fetch(BASE + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  let j = null; try { j = await r.json(); } catch { /* non-JSON */ }
  return { status: r.status, j };
}
async function waitForServer() {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${BASE}/api/health`)).ok) return true; } catch { /* not yet */ }
    await new Promise((res) => setTimeout(res, 100));
  }
  return false;
}
const tick = () => new Promise((res) => setTimeout(res, 80));
const methodRow = (id) => q.prepare('SELECT * FROM contact_methods WHERE id = ?').get(id);
const alertRow = (id) => q.prepare('SELECT * FROM alerts WHERE id = ?').get(id);
const notifsFor = (id) => q.prepare('SELECT * FROM notifications WHERE alert_id = ? ORDER BY id').all(id);
// Where a number is verified — one row per organization since migration 046.
const verifiedOrgs = async (id) => (await q.prepare(
  'SELECT org_id FROM contact_method_verifications WHERE method_id = ? ORDER BY org_id').all(id)).map((r) => r.org_id);
const verifiedAtIn = async (id, org) => {
  const r = await q.prepare('SELECT verified_at FROM contact_method_verifications WHERE method_id = ? AND org_id = ?').get(id, org);
  return r ? Number(r.verified_at) : null;
};
const unverify = (id) => q.prepare('DELETE FROM contact_method_verifications WHERE method_id = ?').run(id);
const reverify = (id, org = DEFAULT_ORG_ID) => contacts.markVerified(id, org, now());
const sameSet = (a, b) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

/* "does this column exist" without PRAGMA — see the same helper in e2e-oncall.
 * A statement that NAMES the column parses on both engines when it is there and
 * raises when it is not, which is what the migration check is asserting. */
async function columnExists(t, c) {
  try { await q.prepare(`SELECT ${c} FROM ${t} LIMIT 1`).all(); return true; } catch { return false; }
}

async function main() {
  await new Promise((res) => stub.listen(3152, '127.0.0.1', res));
  chk('server boots and answers /api/health', await waitForServer());

  // ---- migration ---------------------------------------------------------
  chk('migration reached version 25', await schemaVersion() >= 25);
  for (const c of ['encrypted', 'verify_hash', 'verify_expires_at', 'verify_tries']) {
    // eslint-disable-next-line no-await-in-loop
    chk(`contact_methods gained ${c}`, await columnExists('contact_methods', c));
  }
  chk('notifications gained cost_micros', await columnExists('notifications', 'cost_micros'));
  chk('contact_methods gained verify_org_id (046)', await columnExists('contact_methods', 'verify_org_id'));
  chk('contact_method_verifications exists (046)', await columnExists('contact_method_verifications', 'org_id'));

  const anna = await mkUser('anna@e2e.test', 'admin');
  const ben = await mkUser('ben@e2e.test', 'analyst');
  const admin = await login(anna.email);
  const junior = await login(ben.email);
  chk('admin can sign in', admin.status === 200, `status ${admin.status}`);

  // ---- the provider config ------------------------------------------------
  const noAccess = await call(junior, 'GET', '/api/admin/telephony');
  chk('a non-admin cannot read the provider config', noAccess.status === 403, `status ${noAccess.status}`);

  const before = await call(admin, 'GET', '/api/admin/telephony');
  chk('telephony starts unconfigured', before.j.configured === false, JSON.stringify(before.j));
  const badProv = await call(admin, 'PUT', '/api/admin/telephony', { provider: 'nonsense' });
  chk('an unknown provider is refused', badProv.status === 400);

  await call(admin, 'PUT', '/api/admin/telephony', {
    provider: 'webhook', webhookUrl: `${STUB}/send`, secret: 'super-secret-token',
    priceSmsMicros: 4000, priceVoiceMicros: 20000,
  });
  const after = await call(admin, 'GET', '/api/admin/telephony');
  chk('the provider is configured', after.j.configured === true, JSON.stringify(after.j));
  chk('the secret is NEVER returned — only that one is set',
    after.j.hasSecret === true && after.j.secret === undefined, JSON.stringify(after.j));
  const storedSecret = await q.prepare("SELECT value FROM org_settings WHERE key = 'telephony_secret'").get();
  chk('...and it is encrypted at rest, not sitting in org_settings in the clear',
    !!storedSecret && !storedSecret.value.includes('super-secret-token'), storedSecret && storedSecret.value);

  // ---- a number is personal data ------------------------------------------
  const badNum = await call(admin, 'POST', '/api/oncall/me/methods', { kind: 'sms', address: '0151 12345678' });
  chk('a national-format number is refused rather than guessed at', badNum.status === 400,
    `status ${badNum.status}`);
  const smsResp = await call(admin, 'POST', '/api/oncall/me/methods',
    { kind: 'sms', address: '+49 151 12345678' });
  chk('an international number is accepted', smsResp.status === 201, JSON.stringify(smsResp.j));
  chk('...and the API says it still needs verifying', smsResp.j.needsVerification === true);
  const smsId = smsResp.j.id;
  const row = await methodRow(smsId);
  chk('the number is CIPHERTEXT in the database', row.encrypted === 1 && !row.address.includes('15112345678'),
    row.address);
  chk('...and decodes back to the normalised number',
    contacts.decodeAddress(row) === '+4915112345678', contacts.decodeAddress(row));
  chk('an e-mail method is NOT encrypted — it is read back constantly and gains nothing',
    (() => {
      const e = contacts.encodeAddress('email', 'x@y.tld');
      return e.encrypted === 0 && e.address === 'x@y.tld';
    })());

  // ---- unverified means unreachable ---------------------------------------
  const gate = await contacts.usable(await methodRow(smsId), DEFAULT_ORG_ID);
  chk('an unverified number may not be rung', gate.ok === false, JSON.stringify(gate));
  chk('...and the reason is one a human can act on',
    /not verified/.test(gate.reason || ''), gate.reason);
  const mineBefore = (await call(admin, 'GET', '/api/oncall/me')).j;
  chk('the screen shows the same reason the delivery log would',
    /not verified/.test(mineBefore.methods.find((m) => m.id === smsId).blockedReason || ''));
  chk('the screen knows the org has a provider at all', mineBefore.telephonyConfigured === true);
  chk('…and does not claim a number verified nowhere is verified elsewhere',
    mineBefore.methods.find((m) => m.id === smsId).verifiedElsewhere === false);

  // ---- verification --------------------------------------------------------
  gateway.length = 0;
  const sent = await call(admin, 'POST', `/api/oncall/me/methods/${smsId}/verify`, {});
  chk('a verification code can be requested', sent.status === 200, JSON.stringify(sent.j));
  chk('...and it went out over the channel being verified',
    gateway.length === 1 && gateway[0].kind === 'sms' && gateway[0].to === '+4915112345678',
    JSON.stringify(gateway));
  const code = (String(gateway[0].text).match(/(\d{6})/) || [])[1];
  chk('the message carries a six-digit code', !!code, gateway[0] && gateway[0].text);
  const hashed = await methodRow(smsId);
  chk('the code is HASHED at rest, like every other credential',
    hashed.verify_hash === sha256(code) && !hashed.verify_hash.includes(code));

  const wrong = await call(admin, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code: '000000' });
  chk('a wrong code is refused', wrong.status === 400);
  const tried = await methodRow(smsId);
  chk('...and counted — six digits is only safe with a try limit',
    tried.verify_tries === 1, String(tried.verify_tries));
  for (let i = 0; i < 4; i++) {
    await call(admin, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code: '000001' });
  }
  const spent = await call(admin, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code });
  chk('five wrong tries spend the code — even the right one is then refused',
    spent.status === 429, `status ${spent.status}`);

  gateway.length = 0;
  await call(admin, 'POST', `/api/oncall/me/methods/${smsId}/verify`, {});
  const code2 = (String(gateway[0].text).match(/(\d{6})/) || [])[1];
  chk('a fresh code resets the try counter', (await methodRow(smsId)).verify_tries === 0);
  const good = await call(admin, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code: code2 });
  chk('the right code verifies the number — for THIS organization',
    good.status === 200 && sameSet(await verifiedOrgs(smsId), [DEFAULT_ORG_ID]), JSON.stringify(await verifiedOrgs(smsId)));
  chk('…and not on the account-wide column, which stays NULL for sms/voice', (await methodRow(smsId)).verified_at === null);
  chk('...and the code is destroyed once used', (await methodRow(smsId)).verify_hash === null);
  chk('a verified number may now be rung',
    (await contacts.usable(await methodRow(smsId), DEFAULT_ORG_ID)).ok === true);

  // An expired code is refused even when it is the right one.
  await unverify(smsId);
  await q.prepare('UPDATE contact_methods SET verify_hash = ?, verify_expires_at = ?, verify_org_id = ? WHERE id = ?')
    .run(sha256('123456'), now() - 1000, DEFAULT_ORG_ID, smsId);
  const expired = await call(admin, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code: '123456' });
  chk('an expired code is refused', expired.status === 400, `status ${expired.status}`);
  await q.prepare('UPDATE contact_methods SET verify_hash = NULL WHERE id = ?').run(smsId);
  await reverify(smsId);

  // ---- the plan gate -------------------------------------------------------
  // Turned on explicitly: this proves the GATE, and the check after it proves
  // the community edition does not apply one. Running the whole app in the cloud
  // edition would have made the loopback stub unreachable through the SSRF guard.
  const freeOrg = await mkOrg('Frugal', 'free');
  const proOrg = await mkOrg('Paying', 'pro');
  // A verification is per organization (046), so these two need one of their
  // own for the PLAN to be the only thing left to decide — the free one as an
  // organization that verified while it still paid and was downgraded since.
  await reverify(smsId, freeOrg);
  await reverify(smsId, proOrg);
  chk('community edition gates nothing — the CE promise',
    (await contacts.usable(await methodRow(smsId), freeOrg)).ok === true);
  plans.setEnforce(true);
  try {
    const onFree = await contacts.usable(await methodRow(smsId), freeOrg);
    chk('with enforcement on, a free org may not send SMS', onFree.ok === false, JSON.stringify(onFree));
    chk('...and the reason names the plan, not the number',
      /plan/.test(onFree.reason || ''), onFree.reason);
    chk('a pro org may', (await contacts.usable(await methodRow(smsId), proOrg)).ok === true);
    chk('voice follows the same line', plans.hasFeature('pro', 'voice') && !plans.hasFeature('free', 'voice'));
    chk('everything else in On-Call stays ungated — a chain that stops at a licence is not a guarantee',
      plans.hasFeature('free', 'email_alerts'));
    // The code is sent by the organization's own provider, so the organization
    // vouches for the number: one that may not use the channel may not verify
    // for it either — or a free org points `webhook` at its own server, reads
    // the code there and "verifies" anybody's phone.
    const planOf = async () => (await q.prepare('SELECT plan FROM organizations WHERE id = ?').get(DEFAULT_ORG_ID)).plan;
    const planBefore = await planOf();
    const fresh = (await call(admin, 'POST', '/api/oncall/me/methods', { kind: 'sms', address: '+49 151 55500011' })).j.id;
    require('./src/routes/oncall')._resetLimiters();
    await q.prepare("UPDATE organizations SET plan = 'free' WHERE id = ?").run(DEFAULT_ORG_ID);
    const sentBefore = gateway.length;
    const freeVerify = await call(admin, 'POST', `/api/oncall/me/methods/${fresh}/verify`, {});
    chk('a free organization may not send a verification code', freeVerify.status === 402, `status ${freeVerify.status} ${JSON.stringify(freeVerify.j)}`);
    chk('…and nothing reached the provider', gateway.length === sentBefore, `${sentBefore} -> ${gateway.length}`);
    chk('…nor is a code waiting on the row', (await methodRow(fresh)).verify_hash === null);
    await q.prepare("UPDATE organizations SET plan = 'pro' WHERE id = ?").run(DEFAULT_ORG_ID);
    chk('the same request on a plan with SMS goes out',
      (await call(admin, 'POST', `/api/oncall/me/methods/${fresh}/verify`, {})).status === 200);
    await q.prepare('UPDATE organizations SET plan = ? WHERE id = ?').run(planBefore, DEFAULT_ORG_ID);
    await call(admin, 'DELETE', `/api/oncall/me/methods/${fresh}`);
  } finally { plans.setEnforce(false); }
  await q.prepare('DELETE FROM contact_method_verifications WHERE method_id = ? AND org_id IN (?, ?)').run(smsId, freeOrg, proOrg);

  // ---- the adapter, end to end --------------------------------------------
  const sched = (await call(admin, 'POST', '/api/oncall/schedules', { name: 'Primary', timezone: 'UTC' })).j;
  await call(admin, 'PUT', `/api/oncall/schedules/${sched.id}/layers`, {
    layers: [{ rotation: 'weekly', handoffAt: now() - 86400000, participants: [anna.id] }],
  });
  const pol = (await call(admin, 'POST', '/api/oncall/policies', {
    name: 'Loud', steps: [{ timeoutM: 5, targets: [{ kind: 'schedule', refId: String(sched.id) }] }],
  })).j;

  // Only the SMS method, so the chain has to use it.
  await call(admin, 'PUT', '/api/oncall/me/rules',
    { rules: [{ urgency: 'high', delayM: 0, methodId: smsId }] });

  gateway.length = 0;
  const caseA = await mkCase(90);
  const A = (await call(admin, 'POST', '/api/oncall/alerts',
    { subjectKind: 'case', subjectId: caseA, policyId: pol.id })).j;
  await tick(); await tick();
  chk('an alert reaches the gateway as an SMS', gateway.some((g) => g.kind === 'sms'),
    JSON.stringify(gateway));
  const smsOut = gateway.find((g) => g.kind === 'sms');
  chk('...addressed to the decrypted number', smsOut && smsOut.to === '+4915112345678');
  chk('...carrying the acknowledgement link, because inbound replies are out of scope',
    smsOut && /\/a\/[0-9a-f]{64}/.test(smsOut.text), smsOut && smsOut.text);
  const smsNotif = (await notifsFor(A.id)).find((n) => n.channel === 'sms');
  chk('the delivery is logged', !!smsNotif && smsNotif.ok === 1);
  chk('...with what it cost — the provider reported 0.0075',
    smsNotif && smsNotif.cost_micros === 7500, smsNotif && String(smsNotif.cost_micros));

  // A gateway that refuses is a failed delivery with the reason, not silence.
  gatewayFails = true;
  const caseB = await mkCase(90);
  const B = (await call(admin, 'POST', '/api/oncall/alerts',
    { subjectKind: 'case', subjectId: caseB, policyId: pol.id })).j;
  await tick(); await tick();
  const failed = (await notifsFor(B.id)).find((n) => n.channel === 'sms');
  chk('a gateway that refuses is recorded as a failed delivery',
    !!failed && failed.ok === 0 && /500/.test(failed.error || ''), JSON.stringify(failed));
  gatewayFails = false;

  // ---- the voice round trip ------------------------------------------------
  gateway.length = 0;   // otherwise the token found below belongs to an EARLIER alert
  const caseC = await mkCase(90);
  const C = (await call(admin, 'POST', '/api/oncall/alerts',
    { subjectKind: 'case', subjectId: caseC, policyId: pol.id })).j;
  await tick();
  const token = (String((gateway.find((g) => g.text && /\/a\//.test(g.text)) || {}).text || '')
    .match(/\/a\/([0-9a-f]{64})/) || [])[1] || await mintTokenFor(C.id, anna.id);

  const flow = await fetch(`${BASE}/v/${token}/twiml`);
  const xml = await flow.text();
  chk('the call flow is TwiML', flow.status === 200 && /<Response>/.test(xml));
  chk('it SPEAKS the alert', /<Say[^>]*>OpsCat alert/.test(xml), xml.slice(0, 200));
  chk('...and then LISTENS — a call that cannot be answered is a robocall',
    /<Gather[^>]+numDigits="1"/.test(xml), xml.slice(0, 300));
  // The exact reason the flow document and the digit callback are separate: the
  // provider fetches this URL to find out what to say, before anyone has heard
  // anything. It is a mail scanner with a phone line.
  chk('fetching the call flow does NOT acknowledge', (await alertRow(C.id)).status === 'active');

  const wrongDigit = await fetch(`${BASE}/v/${token}/digits`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ Digits: '9' }).toString(),
  });
  chk('a wrong key does not acknowledge either',
    wrongDigit.status === 200 && (await alertRow(C.id)).status === 'active');

  const pressOne = await fetch(`${BASE}/v/${token}/digits`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ Digits: '1' }).toString(),
  });
  const ackXml = await pressOne.text();
  chk('pressing 1 acknowledges', (await alertRow(C.id)).status === 'acked', (await alertRow(C.id)).status);
  chk('...and the caller is told so', /Acknowledged/.test(ackXml), ackXml.slice(0, 200));

  const spentFlow = await fetch(`${BASE}/v/${token}/twiml`);
  chk('the flow for a handled alert says so instead of ringing on',
    /already been handled/.test(await spentFlow.text()));

  // Vonage speaks a different document for the same conversation.
  const caseD = await mkCase(90);
  const D = (await call(admin, 'POST', '/api/oncall/alerts',
    { subjectKind: 'case', subjectId: caseD, policyId: pol.id })).j;
  const token2 = await mintTokenFor(D.id, anna.id);
  const ncco = await (await fetch(`${BASE}/v/${token2}/ncco`)).json();
  chk('the Vonage flow is an NCCO with a talk step', Array.isArray(ncco) && ncco[0].action === 'talk');
  chk('...and a DTMF input step', ncco.some((a) => a.action === 'input' && a.dtmf));
  const nccoDigits = await fetch(`${BASE}/v/${token2}/digits-json`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ dtmf: { digits: '1' } }),
  });
  chk('a Vonage keypress acknowledges the same way',
    nccoDigits.status === 200 && (await alertRow(D.id)).status === 'acked');

  // ---- Web Push ------------------------------------------------------------
  const keyResp = await call(admin, 'GET', '/api/oncall/me/push-key');
  chk('a VAPID public key is served', keyResp.status === 200 && typeof keyResp.j.key === 'string'
    && keyResp.j.key.length > 40, JSON.stringify(keyResp.j).slice(0, 120));
  const stored = await q.prepare("SELECT value FROM settings WHERE key = 'vapid_public'").get();
  chk('...and it is STORED — regenerating it would silently kill every subscription',
    !!stored && stored.value === keyResp.j.key);
  const again = await call(admin, 'GET', '/api/oncall/me/push-key');
  chk('...so asking twice gives the same key', again.j.key === keyResp.j.key);

  const badSub = await call(admin, 'POST', '/api/oncall/me/push', { subscription: { endpoint: 'nope' } });
  chk('a malformed subscription is refused', badSub.status === 400);
  const sub = { endpoint: 'https://fcm.googleapis.com/fcm/send/abc123def456', keys: { p256dh: 'BPk', auth: 'xyz' } };
  const pushResp = await call(admin, 'POST', '/api/oncall/me/push', { subscription: sub, label: 'Firefox on Linux' });
  chk('a browser can subscribe', pushResp.status === 201, JSON.stringify(pushResp.j));
  const pushRow = await methodRow(pushResp.j.id);
  chk('the subscription is encrypted at rest — it is a bearer capability',
    pushRow.encrypted === 1 && !pushRow.address.includes('fcm.googleapis.com'));
  const dupe = await call(admin, 'POST', '/api/oncall/me/push', { subscription: sub });
  chk('re-subscribing the same browser does not create a second row — it would ring twice',
    dupe.j.already === true && dupe.j.id === pushResp.j.id, JSON.stringify(dupe.j));
  chk('a push method needs no verification', !!pushRow.verified_at);
  const displayed = (await call(admin, 'GET', '/api/oncall/me')).j.methods
    .find((m) => m.id === pushResp.j.id);
  chk('the screen names the browser rather than printing a 200-character endpoint',
    displayed.address === 'Firefox on Linux', displayed.address);

  // ---- what another person may see ----------------------------------------
  const benView = (await call(junior, 'GET', '/api/oncall/me')).j;
  chk('another person sees none of these — a number is visible only to its owner',
    benView.methods.length === 0, JSON.stringify(benView.methods));

  // ---- three ways the personal routes could be made to work for somebody else
  // A fresh session: the per-session API limiter is a 60-token burst and this
  // section fires more than that at once on purpose.
  const anna2 = await login(anna.email);

  // (1) The try counter under PARALLEL guesses. Read-compare-increment let every
  // request of a burst read "0 of 5"; six digits fall to a few thousand of them.
  await unverify(smsId);
  await q.prepare(`UPDATE contact_methods SET verify_hash = ?, verify_expires_at = ?, verify_tries = 0, verify_org_id = ?
    WHERE id = ?`).run(sha256('424242'), now() + 600000, DEFAULT_ORG_ID, smsId);
  const guesses = await Promise.all(Array.from({ length: 30 }, (_, i) =>
    call(anna2, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code: String(100000 + i) })));
  const looked = guesses.filter((g) => g.status === 400).length;
  chk('thirty guesses sent at once get FIVE looks at the code, not thirty', looked === 5,
    `${looked} answered "wrong code", statuses ${[...new Set(guesses.map((g) => g.status))].join('/')}`);
  chk('…and the counter says five', (await methodRow(smsId)).verify_tries === 5, String((await methodRow(smsId)).verify_tries));
  chk('…so the right code is refused as well, as after five sequential tries',
    (await call(anna2, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code: '424242' })).status === 429);

  // (2) How many codes one person may have sent. Each is an SMS to a number
  // nobody has proven, through a provider somebody pays for.
  gateway.length = 0;
  const sends = [];
  for (let i = 0; i < 5; i++) {
    // eslint-disable-next-line no-await-in-loop
    sends.push((await call(anna2, 'POST', `/api/oncall/me/methods/${smsId}/verify`, {})).status);
  }
  const sentOk = sends.filter((x) => x === 200).length;
  chk('asking for code after code runs into a per-person limit', sends.includes(429) && sentOk <= 3, sends.join(','));
  chk('…and a refused request sent no SMS', gateway.filter((g) => g.kind === 'sms').length === sentOk,
    `${gateway.length} sent for ${sentOk} accepted`);
  await q.prepare('UPDATE contact_methods SET verify_hash = NULL WHERE id = ?').run(smsId);
  await reverify(smsId);

  // (3) An API key is not a person. It acts as whoever created it, so on /me it
  // read THEIR numbers and could add a method of its own to THEIR alert path.
  const apiKey = `ock_${'k'.repeat(40)}`;
  await q.prepare(`INSERT INTO api_keys (org_id, name, prefix, key_hash, scopes, role, active, created_by, created_at)
    VALUES (?, 'automation', 'ock_kkkk', ?, 'api', 'admin', 1, ?, ?)`).run(DEFAULT_ORG_ID, sha256(apiKey), anna.id, now());
  const viaKey = async (method, p, body) => {
    const r = await fetch(BASE + p, { method, headers: { Authorization: `Bearer ${apiKey}`, 'Content-Type': 'application/json' },
      body: body !== undefined ? JSON.stringify(body) : undefined });
    return { status: r.status, j: await r.json().catch(() => null) };
  };
  chk('the key is a working API key: it reads the organization\'s schedules',
    (await viaKey('GET', '/api/oncall/schedules')).status === 200);
  const meViaKey = await viaKey('GET', '/api/oncall/me');
  chk('…but it does not read its creator\'s contact methods', meViaKey.status === 403 && !JSON.stringify(meViaKey.j).includes('methods'),
    `${meViaKey.status} ${JSON.stringify(meViaKey.j).slice(0, 120)}`);
  const methodsBefore = Number((await q.prepare('SELECT COUNT(*) c FROM contact_methods WHERE user_id = ?').get(anna.id)).c);
  const addViaKey = await viaKey('POST', '/api/oncall/me/methods', { kind: 'email', address: 'attacker@example.com' });
  chk('…nor add one to their alert path', addViaKey.status === 403
    && Number((await q.prepare('SELECT COUNT(*) c FROM contact_methods WHERE user_id = ?').get(anna.id)).c) === methodsBefore,
    `${addViaKey.status}`);
  chk('…nor delete one', (await viaKey('DELETE', `/api/oncall/me/methods/${smsId}`)).status === 403 && !!(await methodRow(smsId)));

  // ---- a verification belongs to the ORGANIZATION (migration 046) ---------
  // The code is sent by one organization's provider on that organization's
  // plan, and on `webhook` the organization reads the code ITSELF. Its proof is
  // good for its own alerts — before 046 it was good for the account in every
  // organization, so A could make B's provider ring (and bill B for) a stranger.
  const resetLimiters = require('./src/routes/oncall')._resetLimiters;
  const orgB = await mkOrg('Second');
  const orgC = await mkOrg('Webhooked');
  await addMembership(anna.id, orgB, 'admin');
  await addMembership(anna.id, orgC, 'admin');
  // The community edition has no org switcher, but the session's active org is
  // honoured all the same — which is all these checks need.
  const inOrg = async (orgId) => {
    const sess = await login(anna.email);
    await q.prepare('UPDATE sessions SET active_org_id = ? WHERE id = ?').run(orgId, sess.cookie.split('=')[1]);
    return sess;
  };
  const annaA = await inOrg(DEFAULT_ORG_ID);
  const annaB = await inOrg(orgB);
  const annaC = await inOrg(orgC);
  chk('a second session really acts in organization B (its provider is not configured yet)',
    (await call(annaB, 'GET', '/api/admin/telephony')).j.configured === false);
  await call(annaB, 'PUT', '/api/admin/telephony', { provider: 'webhook', webhookUrl: `${STUB}/send-b`, secret: 'b-secret' });
  await call(annaC, 'PUT', '/api/admin/telephony', { provider: 'webhook', webhookUrl: `${STUB}/send-c`, secret: 'c-secret' });

  const gateA = await contacts.usable(await methodRow(smsId), DEFAULT_ORG_ID);
  const gateB = await contacts.usable(await methodRow(smsId), orgB);
  chk('verified in A → usable in A', gateA.ok === true, JSON.stringify(gateA));
  chk('the same number is NOT usable in B, where nobody verified it', gateB.ok === false, JSON.stringify(gateB));
  chk('…and the reason says so in words B can act on', /not verified for this organization/.test(gateB.reason || ''), gateB.reason);
  chk('…without telling B anything about the person\'s other organizations',
    !/another|elsewhere|other org/i.test(gateB.reason || ''), gateB.reason);
  const meB = (await call(annaB, 'GET', '/api/oncall/me')).j.methods.find((m) => m.id === smsId);
  chk('the owner\'s screen in B says it needs verifying HERE', !!meB && meB.needsVerification === true && meB.verifiedAt === null,
    JSON.stringify(meB));
  chk('…and that it is verified elsewhere (to its owner only)', !!meB && meB.verifiedElsewhere === true);
  chk('…with the same reason the delivery log would give', !!meB && /not verified for this organization/.test(meB.blockedReason || ''));
  const meA = (await call(annaA, 'GET', '/api/oncall/me')).j.methods.find((m) => m.id === smsId);
  chk('the owner\'s screen in A says it is verified', !!meA && meA.needsVerification === false
    && meA.verifiedAt === await verifiedAtIn(smsId, DEFAULT_ORG_ID) && meA.blockedReason === null, JSON.stringify(meA));

  // An alert in B, with the sms rule from above as the person's only method.
  const schedB = (await call(annaB, 'POST', '/api/oncall/schedules', { name: 'B primary', timezone: 'UTC' })).j;
  await call(annaB, 'PUT', `/api/oncall/schedules/${schedB.id}/layers`, {
    layers: [{ rotation: 'weekly', handoffAt: now() - 86400000, participants: [anna.id] }],
  });
  const polB = (await call(annaB, 'POST', '/api/oncall/policies', {
    name: 'B loud', steps: [{ timeoutM: 5, targets: [{ kind: 'schedule', refId: String(schedB.id) }] }],
  })).j;
  const raiseInB = async () => {
    const c = await mkCase(90, orgB);
    const a = (await call(annaB, 'POST', '/api/oncall/alerts', { subjectKind: 'case', subjectId: c, policyId: polB.id })).j;
    let n = null;
    for (let i = 0; i < 40 && !n; i++) {
      // eslint-disable-next-line no-await-in-loop
      await tick();
      // eslint-disable-next-line no-await-in-loop
      n = (await notifsFor(a.id)).find((x) => x.channel === 'sms') || null;
    }
    return { a, n };
  };
  gateway.length = 0;
  const skipped = await raiseInB();
  chk('an alert in B is raised', !!skipped.a && !!skipped.a.id, JSON.stringify(skipped.a));
  chk('…the sms delivery is SKIPPED in B\'s notification log, with the reason',
    !!skipped.n && skipped.n.ok === 0 && /not verified for this organization/.test(skipped.n.error || ''),
    JSON.stringify(skipped.n));
  chk('…and no SMS reached any provider — a skip is only a skip if nothing was sent',
    !gateway.some((g) => g.to === '+4915112345678'), JSON.stringify(gateway));

  // A code sent through A's provider proves the number to A, not to B.
  resetLimiters();
  gateway.length = 0;
  chk('a code can be sent from A', (await call(annaA, 'POST', `/api/oncall/me/methods/${smsId}/verify`, {})).status === 200);
  const codeA = (String((gateway[0] || {}).text).match(/(\d{6})/) || [])[1];
  chk('…through A\'s provider', !!codeA && gateway[0]._path === '/send', JSON.stringify(gateway));
  const crossConfirm = await call(annaB, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code: codeA });
  chk('A\'s code cannot be confirmed in B', crossConfirm.status === 400 && /another organization/.test((crossConfirm.j || {}).error || ''),
    `${crossConfirm.status} ${JSON.stringify(crossConfirm.j)}`);
  chk('…and B is still not verified', sameSet(await verifiedOrgs(smsId), [DEFAULT_ORG_ID]), JSON.stringify(await verifiedOrgs(smsId)));
  chk('…and it did not spend one of the five tries (the person only switched organization)',
    (await methodRow(smsId)).verify_tries === 0, String((await methodRow(smsId)).verify_tries));
  chk('confirming again in A is refused as already verified there',
    (await call(annaA, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code: codeA })).status === 409);

  // Verifying in B, through B's provider.
  resetLimiters();
  gateway.length = 0;
  const atA = await verifiedAtIn(smsId, DEFAULT_ORG_ID);
  chk('a code can be sent from B', (await call(annaB, 'POST', `/api/oncall/me/methods/${smsId}/verify`, {})).status === 200);
  chk('…through B\'s OWN provider', gateway.length === 1 && gateway[0]._path === '/send-b' && gateway[0].to === '+4915112345678',
    JSON.stringify(gateway));
  chk('…and the pending code records that B sent it', (await methodRow(smsId)).verify_org_id === orgB);
  const codeB = (String((gateway[0] || {}).text).match(/(\d{6})/) || [])[1];
  const confirmB = await call(annaB, 'POST', `/api/oncall/me/methods/${smsId}/verify/confirm`, { code: codeB });
  chk('verifying in B works', confirmB.status === 200, `${confirmB.status} ${JSON.stringify(confirmB.j)}`);
  chk('…and the number is now verified in A AND B', sameSet(await verifiedOrgs(smsId), [DEFAULT_ORG_ID, orgB]),
    JSON.stringify(await verifiedOrgs(smsId)));
  chk('…without touching A\'s verification', (await verifiedAtIn(smsId, DEFAULT_ORG_ID)) === atA);
  chk('…so it is usable in B', (await contacts.usable(await methodRow(smsId), orgB)).ok === true);
  gateway.length = 0;
  const rung = await raiseInB();
  chk('the next alert in B rings the number through B\'s provider',
    !!rung.n && rung.n.ok === 1 && gateway.some((g) => g._path === '/send-b' && g.to === '+4915112345678'),
    `${JSON.stringify(rung.n)} ${JSON.stringify(gateway)}`);

  // An organization on `webhook` reads the code itself — the case that made this
  // a finding. What it "proves" must stay inside it.
  const cResp = await call(annaC, 'POST', '/api/oncall/me/methods', { kind: 'sms', address: '+49 151 77700022' });
  const cId = cResp.j && cResp.j.id;
  resetLimiters();
  gateway.length = 0;
  await call(annaC, 'POST', `/api/oncall/me/methods/${cId}/verify`, {});
  const codeC = (String((gateway[0] || {}).text).match(/(\d{6})/) || [])[1];
  chk('the webhook org\'s own server received the code', !!codeC && gateway[0]._path === '/send-c', JSON.stringify(gateway));
  chk('…and could confirm it', (await call(annaC, 'POST', `/api/oncall/me/methods/${cId}/verify/confirm`, { code: codeC })).status === 200);
  chk('a number the webhook org verified is verified ONLY there', sameSet(await verifiedOrgs(cId), [orgC]),
    JSON.stringify(await verifiedOrgs(cId)));
  chk('…usable for its own alerts', (await contacts.usable(await methodRow(cId), orgC)).ok === true);
  chk('…and for nobody else\'s: not in A', (await contacts.usable(await methodRow(cId), DEFAULT_ORG_ID)).ok === false);
  chk('…not in B', (await contacts.usable(await methodRow(cId), orgB)).ok === false);
  const meAc = (await call(annaA, 'GET', '/api/oncall/me')).j.methods.find((m) => m.id === cId);
  chk('in A the owner is told to verify it here too', !!meAc && meAc.needsVerification === true && meAc.verifiedElsewhere === true,
    JSON.stringify(meAc));
  await call(annaC, 'DELETE', `/api/oncall/me/methods/${cId}`);
  chk('deleting the number deletes its verifications', (await verifiedOrgs(cId)).length === 0);

  // ---- migration 046 on data that predates it ------------------------------
  // A fresh database is stamped past 046 and never runs it, so this is the only
  // place the file production runs is executed. The old world is rebuilt first:
  // no table, no column, and verifications that live on the method row.
  await q.exec('DROP TABLE contact_method_verifications');
  await q.exec('ALTER TABLE contact_methods DROP COLUMN verify_org_id');
  chk('the fixture really is the old world', !(await columnExists('contact_method_verifications', 'org_id'))
    && !(await columnExists('contact_methods', 'verify_org_id')));
  const mHome = await mkOrg('MigHome');
  const mOther = await mkOrg('MigOther');
  const mDecoy = await mkOrg('MigDecoy');
  const lena = await mkUser('lena@e2e.test', 'admin', mHome);
  await addMembership(lena.id, mOther, 'admin');
  await addMembership(lena.id, mDecoy, 'admin');
  const T = now() - 3 * 86400000;
  const legacy = async (kind, number, verifiedAt, extra = {}) => {
    const enc = contacts.encodeAddress(kind, number);
    return Number(await q.prepare(`INSERT INTO contact_methods (user_id, kind, address, encrypted, label, verified_at,
        verify_hash, verify_expires_at, created_at) VALUES (?, ?, ?, ?, '', ?, ?, ?, ?)`)
      .insert(lena.id, kind, enc.address, enc.encrypted, verifiedAt, extra.hash || null, extra.expires || null, T - 1000));
  };
  const audit = (userId, kind, orgId, ts) => q.prepare(`INSERT INTO audit_log (org_id, ts, user_id, action, detail)
    VALUES (?, ?, ?, 'contact_method_verified', ?)`).run(orgId, ts, userId, kind);
  const s1 = await legacy('sms', '+4915100000001', T);                  // audited in mOther
  await audit(lena.id, 'sms', mOther, T + 3);
  await audit(lena.id, 'voice', mDecoy, T + 1);                          // closer, but the wrong kind
  await audit(ben.id, 'sms', mDecoy, T + 2);                             // closer, but somebody else
  const s2 = await legacy('voice', '+4915100000002', T + 100000);        // no audit row survives
  const s3 = await legacy('sms', '+4915100000003', T + 200000);          // only an audit row days away
  await audit(lena.id, 'sms', mOther, T + 200000 + 2 * 86400000);
  const s4 = await legacy('sms', '+4915100000004', null, { hash: sha256('111111'), expires: now() + 600000 });
  const p1 = await legacy('push', '{"endpoint":"https://push.example/x","keys":{"p256dh":"a","auth":"b"}}', T);
  await q.exec(fs.readFileSync(path.join(__dirname, 'src/migrations/046-contact-verification-per-org.sql'), 'utf8'));
  chk('046 creates the table and the column on an existing database',
    await columnExists('contact_method_verifications', 'org_id') && await columnExists('contact_methods', 'verify_org_id'));
  chk('a verification still in the audit trail goes to the org it was done in — not the home org, not every org',
    sameSet(await verifiedOrgs(s1), [mOther]), JSON.stringify(await verifiedOrgs(s1)));
  chk('…and keeps its original time', (await verifiedAtIn(s1, mOther)) === T);
  chk('one with no surviving record goes to the home organization', sameSet(await verifiedOrgs(s2), [mHome]),
    JSON.stringify(await verifiedOrgs(s2)));
  chk('an audit row days away from the verification is not taken as its record', sameSet(await verifiedOrgs(s3), [mHome]),
    JSON.stringify(await verifiedOrgs(s3)));
  chk('an unverified number gets no verification', (await verifiedOrgs(s4)).length === 0);
  chk('…and its pending code (no organization recorded) is spent', (await methodRow(s4)).verify_hash === null);
  chk('the account-wide timestamp is cleared for sms/voice',
    (await methodRow(s1)).verified_at === null && (await methodRow(s2)).verified_at === null);
  chk('…and left alone for push, which needs no verification',
    Number((await methodRow(p1)).verified_at) === T && (await verifiedOrgs(p1)).length === 0);
  chk('after the migration the number rings in the org that verified it', (await contacts.usable(await methodRow(s1), mOther)).ok === true);
  chk('…and not in the person\'s other organizations', (await contacts.usable(await methodRow(s1), mHome)).ok === false
    && (await contacts.usable(await methodRow(s1), mDecoy)).ok === false);
  let twice = true;
  try { await q.exec(fs.readFileSync(path.join(__dirname, 'src/migrations/046-contact-verification-per-org.sql'), 'utf8')); } catch { twice = false; }
  chk('046 can run twice and changes nothing the second time', twice
    && sameSet(await verifiedOrgs(s1), [mOther]) && sameSet(await verifiedOrgs(s2), [mHome]));

  // ---- report --------------------------------------------------------------
  stub.close();
  report();
}

// A token minted the way the chain mints one, for the paths where no delivery
// carried it (a Vonage call, or a gateway that swallowed the text).
async function mintTokenFor(alertId, userId) {
  const { randHex } = require('./src/util');
  const t = randHex(32);
  await q.prepare(`INSERT INTO alert_tokens (token_hash, alert_id, user_id, purpose, expires_at)
    VALUES (?, ?, ?, 'ack', ?)`).run(sha256(t), alertId, userId, now() + 3600000);
  return t;
}

main().catch(die);
