'use strict';
/* End-to-end check for app push — the OpsCat mobile app as a contact method
 * (lib/app-push.js, ee/apns.js).
 *
 * Hermetic: throwaway database, no Apple, no network. Apple is an HTTP/2 stub
 * on loopback that records what it was sent and answers from a script; the
 * relay of a self-hosted server is an HTTP stub of the same kind. The provider
 * key is an EC key minted here, so the JWT the sender signs is VERIFIED with
 * its public half rather than merely looked at.
 *
 * What it guards, in the order a phone meets it:
 *   - migration 042: an EXISTING database learns the new kind (the CHECK lives
 *     on the table, and CREATE TABLE IF NOT EXISTS is a no-op there);
 *   - a server that cannot ring a phone REFUSES to register one, and writes
 *     nothing — a method that accepts a device and then rings nothing is the
 *     failure the on-call module exists to prevent;
 *   - the device token is validated like the capability it is (it becomes a
 *     URL path at Apple), encrypted at rest, one row per token, visible only
 *     to its owner;
 *   - a real alert, through the real chain, carries ITS id and organization so
 *     a tap opens that alert — the web push never did — and only the first
 *     line of the message leaves the server;
 *   - a retired device deletes itself; a relay or Apple that merely failed
 *     does not cost the person their phone;
 *   - the provider token: ES256, the right claims, reused rather than minted
 *     per send, re-minted after Apple rejects it;
 *   - the relay endpoint forwards only the fields it names, has no credential
 *     and therefore a ceiling per phone, and does not exist on a server
 *     without a key.
 *
 * Without the EE module (the community build) the Apple and relay-endpoint
 * sections cannot run; the harness says so with a `!!` line and still checks
 * everything a community server does: registration, the relay CLIENT, the
 * chain, retirement.
 *
 *   cd server && node run-e2e.js apppush
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const http2 = require('http2');
const crypto = require('crypto');

const { chk, report, die, waitForServer, WAIT } = (() => {
  const lib = require('./e2e-lib');
  const h = lib.harness();
  return { ...h, waitForServer: lib.waitForServer, WAIT: h };
})();

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-apppush-'));
process.env.OPSCAT_DATA_DIR = tmp;
process.env.OPSCAT_SECRET = 'e2e-apppush-secret';
process.env.PORT = '3175';
// Cloud: the relay endpoint exists only there. On-call itself is core on every plan.
process.env.OPSCAT_EDITION = 'cloud';
process.env.OPSCAT_BASE_URL = 'http://127.0.0.1:3175';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';
process.env.MAIL_TRANSPORT = 'off';
delete process.env.SMTP_HOST;
for (const k of ['OPSCAT_APNS_KEY', 'OPSCAT_APNS_KEY_ID', 'OPSCAT_APNS_TEAM_ID', 'OPSCAT_APNS_HOST', 'OPSCAT_PUSH_RELAY_URL']) delete process.env[k];

require('./src/index.js');

const { addMembership } = require('./src/db');
const q = require('./src/db/shim');
const config = require('./src/config');
const { hashPassword, now, newId, DEFAULT_ORG_ID } = require('./src/util');
const contacts = require('./src/lib/contacts');
const appPush = require('./src/lib/app-push');
let apns = null;
try { apns = require('./src/ee/apns'); } catch { /* community build */ }

const BASE = 'http://127.0.0.1:3175';
const APPLE = 'http://127.0.0.1:3176';
const RELAY = 'http://127.0.0.1:3177/relay';
const PASS = 'e2e-user-password-1';
const TOKEN = 'a1b2c3d4'.repeat(8);              // 64 hex, as Apple hands out today
const TOKEN2 = 'ffee0011'.repeat(8);

// ---- Apple, as an HTTP/2 stub ----------------------------------------------
const apple = [];
let appleScript = () => ({ status: 200, body: '' });
const appleSrv = http2.createServer();
appleSrv.on('stream', (stream, headers) => {
  let body = '';
  stream.on('data', (c) => { body += c; });
  stream.on('end', () => {
    const seen = { path: headers[':path'], method: headers[':method'], headers, body: (() => { try { return JSON.parse(body); } catch { return body; } })() };
    apple.push(seen);
    const a = appleScript(seen);
    stream.respond({ ':status': a.status, 'content-type': 'application/json' });
    stream.end(a.body || '');
  });
});

// ---- a relay, as an HTTP stub ------------------------------------------------
const relay = [];
let relayScript = () => ({ status: 200, body: { ok: true } });
const relaySrv = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    let parsed = null; try { parsed = JSON.parse(body); } catch { /* recorded as null */ }
    relay.push({ url: req.url, body: parsed });
    const a = relayScript(parsed);
    res.writeHead(a.status, { 'content-type': 'application/json' }).end(JSON.stringify(a.body || {}));
  });
});

// ---- fixtures ----------------------------------------------------------------
async function mkUser(email, role) {
  const { salt, hash } = hashPassword(PASS);
  const uid = newId();
  await q.prepare(`INSERT INTO users (id, org_id, email, name, role, is_super_admin, pass_salt, pass_hash,
      color, active, must_change_password, created_at)
    VALUES (?, ?, ?, ?, ?, 0, ?, ?, '#388bfd', 1, 0, ?)`)
    .run(uid, DEFAULT_ORG_ID, email, email.split('@')[0], role, salt, hash, now());
  await addMembership(uid, DEFAULT_ORG_ID, role);
  return { id: uid, email };
}
async function login(email) {
  const r = await fetch(`${BASE}/api/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password: PASS }) });
  const j = await r.json().catch(() => null);
  return { cookie: (r.headers.get('set-cookie') || '').split(';')[0], csrf: j && j.csrf, status: r.status };
}
async function call(sess, method, p, body) {
  const headers = { cookie: sess.cookie };
  if (method !== 'GET') { headers['X-OpsCat-CSRF'] = sess.csrf; headers['Content-Type'] = 'application/json'; }
  const r = await fetch(BASE + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  let j = null; try { j = await r.json(); } catch { /* non-JSON */ }
  return { status: r.status, j };
}
const post = async (p, body) => {
  const r = await fetch(BASE + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  let j = null; try { j = await r.json(); } catch { /* non-JSON */ }
  return { status: r.status, j };
};
const methodRow = (id) => q.prepare('SELECT * FROM contact_methods WHERE id = ?').get(id);
const appRows = (uid) => q.prepare("SELECT * FROM contact_methods WHERE user_id = ? AND kind = 'app' ORDER BY id").all(uid);
const notifsFor = (id) => q.prepare('SELECT * FROM notifications WHERE alert_id = ? ORDER BY id').all(id);
const waitRow = (alertId) => WAIT.untilAsync(async () => (await notifsFor(alertId)).some((n) => n.channel === 'app'));
const device = (token = TOKEN, extra = {}) => ({ platform: 'ios', token, environment: 'production', ...extra });
const noTransport = () => { config.pushRelayUrl = null; config.apns.key = null; };

async function main() {
  await new Promise((res) => appleSrv.listen(3176, '127.0.0.1', res));
  await new Promise((res) => relaySrv.listen(3177, '127.0.0.1', res));
  chk('server boots and answers /api/health', await waitForServer(BASE));

  const anna = await mkUser('anna@e2e.test', 'admin');
  const ben = await mkUser('ben@e2e.test', 'analyst');
  const admin = await login(anna.email);
  const junior = await login(ben.email);
  chk('admin can sign in', admin.status === 200, `status ${admin.status}`);

  // ---- 1. migration 042 on a database that predates it ----------------------
  // A fresh database gets the new CHECK from schema.sql, so the migration never
  // runs in any harness. Put the OLD constraint back and run the file by hand:
  // that is the world production is in.
  const OLD = "('email','sms','voice','push','pushover','ntfy','telegram')";
  await q.exec(`ALTER TABLE contact_methods DROP CONSTRAINT contact_methods_kind_check;
    ALTER TABLE contact_methods ADD CONSTRAINT contact_methods_kind_check CHECK (kind IN ${OLD});`);
  const tryInsert = async () => {
    try {
      const id = await q.prepare(`INSERT INTO contact_methods (user_id, kind, address, encrypted, label, verified_at, created_at)
        VALUES (?, 'app', 'x', 0, '', 1, 1)`).insert(ben.id);
      await q.prepare('DELETE FROM contact_methods WHERE id = ?').run(id);
      return true;
    } catch { return false; }
  };
  chk('before migration 042 the table refuses kind "app" (the fixture really is the old world)', (await tryInsert()) === false);
  await q.exec(fs.readFileSync(path.join(__dirname, 'src/migrations/042-contact-method-app.sql'), 'utf8'));
  chk('migration 042 teaches an existing database the new kind', (await tryInsert()) === true);
  await q.exec(fs.readFileSync(path.join(__dirname, 'src/migrations/042-contact-method-app.sql'), 'utf8'));
  chk('…and applies a second time without error', (await tryInsert()) === true);

  // ---- 2. a server that cannot ring refuses the phone ------------------------
  noTransport();
  const info0 = await call(admin, 'GET', '/api/oncall/me/app-push');
  chk('with no key and no relay the server says it cannot ring', info0.status === 200 && info0.j.available === false, JSON.stringify(info0.j));
  const refused = await call(admin, 'POST', '/api/oncall/me/app-push', device());
  chk('…and refuses to register a phone', refused.status === 400 && /not configured/.test(refused.j.error), JSON.stringify(refused.j));
  chk('…writing nothing', (await appRows(anna.id)).length === 0);

  // ---- 3. registration (relay configured) -----------------------------------
  config.pushRelayUrl = RELAY;
  const info1 = await call(admin, 'GET', '/api/oncall/me/app-push');
  chk('with a relay configured the server can ring, and names the platforms',
    info1.j.available === true && JSON.stringify(info1.j.platforms) === '["ios"]', JSON.stringify(info1.j));

  for (const [why, bad] of [
    ['a token that is not hex', device('zz'.repeat(32))],
    ['a token with a path in it', device(`${'a'.repeat(60)}/../x`)],
    ['a short token', device('abcd')],
    ['no token', { platform: 'ios', environment: 'production' }],
    ['a platform we cannot ring yet', device(TOKEN, { platform: 'android' })],
    ['an environment that does not exist', device(TOKEN, { environment: 'staging' })],
  ]) {
    // eslint-disable-next-line no-await-in-loop
    const r = await call(admin, 'POST', '/api/oncall/me/app-push', bad);
    chk(`${why} is refused`, r.status === 400, `status ${r.status}`);
  }
  chk('…and none of them left a row', (await appRows(anna.id)).length === 0);

  const reg = await call(admin, 'POST', '/api/oncall/me/app-push', { ...device(TOKEN.toUpperCase()), label: 'iPhone von Anna' });
  chk('a phone can register', reg.status === 201 && Number.isInteger(reg.j.id), JSON.stringify(reg.j));
  const row = await methodRow(reg.j.id);
  chk('the device token is ciphertext at rest', row.encrypted === 1 && !row.address.includes(TOKEN) && !row.address.toLowerCase().includes(TOKEN));
  const stored = JSON.parse(contacts.decodeAddress(row));
  chk('…and decrypts to the device, token normalised to lower case',
    stored.token === TOKEN && stored.platform === 'ios' && stored.environment === 'production', JSON.stringify(stored));
  chk('an app method needs no verification', !!row.verified_at);
  const dupe = await call(admin, 'POST', '/api/oncall/me/app-push', device());
  chk('the same token again answers already:true with the SAME id — a twin would ring twice',
    dupe.status === 200 && dupe.j.already === true && dupe.j.id === reg.j.id, JSON.stringify(dupe.j));
  chk('…and there is still one row', (await appRows(anna.id)).length === 1);
  const mine = (await call(admin, 'GET', '/api/oncall/me')).j.methods.find((m) => m.id === reg.j.id);
  chk('the owner sees the phone by its name, never the token',
    !!mine && mine.kind === 'app' && mine.address === 'iPhone von Anna' && !JSON.stringify(mine).includes(TOKEN), JSON.stringify(mine));
  chk('another person sees none of it', (await call(junior, 'GET', '/api/oncall/me')).j.methods.length === 0);

  // ---- 4. the relay client: what leaves a self-hosted server ----------------
  relay.length = 0;
  const test1 = await call(admin, 'POST', `/api/oncall/me/methods/${reg.j.id}/test`);
  chk('a test send goes out through the relay', test1.status === 200 && relay.length === 1, `${test1.status} ${JSON.stringify(test1.j)} ${relay.length}`);
  const sent = relay[0] && relay[0].body;
  chk('…with the device', !!sent && JSON.stringify(sent.device) === JSON.stringify(device()), JSON.stringify(sent && sent.device));
  chk('…and exactly the fields the app needs — nothing else travels',
    !!sent && JSON.stringify(Object.keys(sent.notification).sort()) === '["alertId","body","orgId","server","title"]', JSON.stringify(sent && sent.notification));
  chk('…naming the server it came from', !!sent && sent.notification.server === BASE, sent && sent.notification.server);
  chk('…a test has no alert to open', !!sent && sent.notification.alertId === null);

  // A real alert through the real chain.
  const policy = await call(admin, 'POST', '/api/oncall/policies', { name: 'App', repeatN: 0, steps: [{ timeoutM: 5, targets: [{ kind: 'user', refId: anna.id }] }] });
  chk('a policy targeting the phone owner exists', policy.status === 201 || policy.status === 200, JSON.stringify(policy.j));
  const mkIncident = async (title) => (await call(admin, 'POST', '/api/incidents', { title, severity: 91 })).j;
  const raiseFor = async (title, message) => {
    const inc = await mkIncident(title);
    const a = (await call(admin, 'POST', '/api/oncall/alerts', { subjectKind: 'incident', subjectId: inc.id, policyId: policy.j.id, urgency: 'high', message })).j;
    // Delivery runs AFTER the response (fire-and-forget), so the notification
    // row is the thing to wait for — reading it on the next line is a bet on
    // scheduling. The row is written last, after the send returned.
    if (a && a.id) await waitRow(a.id);
    return a;
  };
  relay.length = 0;
  const a1 = await raiseFor('db-01 disk full', 'line one\nSECOND LINE with detail');
  chk('the alert is raised', Number.isInteger(a1.id), JSON.stringify(a1));
  chk('raising an alert rings the phone once', relay.length === 1, `${relay.length} relay calls`);
  const n1 = relay[0] && relay[0].body && relay[0].body.notification;
  chk('…carrying the alert\'s own id, so a tap opens THAT alert', !!n1 && n1.alertId === a1.id, JSON.stringify(n1));
  chk('…and the organization it belongs to', !!n1 && n1.orgId === DEFAULT_ORG_ID, n1 && n1.orgId);
  chk('the title is what happened, not a mail subject', !!n1 && n1.title === 'db-01 disk full', n1 && n1.title);
  chk('…the second line names the record and how bad it is', !!n1 && /^INC-\d+ · \w+ 91$/.test(n1.body), n1 && n1.body);
  chk('…and the free-text note does NOT leave the server', !!n1 && !JSON.stringify(n1).includes('line one') && !JSON.stringify(n1).includes('SECOND LINE'), JSON.stringify(n1));
  const log1 = (await notifsFor(a1.id)).filter((n) => n.channel === 'app');
  chk('the delivery is in the notification log as channel "app", successful', log1.length === 1 && log1[0].ok === 1, JSON.stringify(log1));

  // A relay that FAILED is not a phone that is gone.
  relayScript = () => ({ status: 500, body: { error: 'apple said no' } });
  const a2 = await raiseFor('api latency', 'x');
  const log2 = (await notifsFor(a2.id)).filter((n) => n.channel === 'app');
  chk('a failing relay is a failed delivery with the relay\'s reason', log2.length === 1 && log2[0].ok === 0 && /relay 500: apple said no/.test(log2[0].error), JSON.stringify(log2));
  chk('…and the phone stays registered', !!(await methodRow(reg.j.id)));
  config.pushRelayUrl = 'http://127.0.0.1:3179/closed';
  const a3 = await raiseFor('unreachable relay', 'x');
  const log3 = (await notifsFor(a3.id)).filter((n) => n.channel === 'app');
  chk('an unreachable relay is a failed delivery that says so', log3.length === 1 && log3[0].ok === 0 && /relay unreachable/.test(log3[0].error), JSON.stringify(log3));
  chk('…and the phone stays registered', !!(await methodRow(reg.j.id)));
  config.pushRelayUrl = RELAY;

  // Retired: the app was removed from the phone.
  relayScript = () => ({ status: 410, body: { gone: true } });
  const a4 = await raiseFor('gone device', 'x');
  const log4 = (await notifsFor(a4.id)).filter((n) => n.channel === 'app');
  chk('a retired device is a failed delivery that says the app was removed', log4.length === 1 && log4[0].ok === 0 && /removed from this phone/.test(log4[0].error), JSON.stringify(log4));
  chk('…and its row is deleted, so no later rung is spent on it', !(await methodRow(reg.j.id)));
  relayScript = () => ({ status: 200, body: { ok: true } });

  // ---- 5. Apple directly, and the relay endpoint (EE) ------------------------
  if (!apns) {
    console.log('!! e2e-apppush: the EE Apple sender is absent (community build) — the provider-token, direct-delivery and relay-endpoint checks did NOT run');
  } else {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    Object.assign(config.apns, { key: pem, keyId: 'KEYID12345', teamId: 'TEAMID9876', topic: 'de.hugolabs.opscat', host: APPLE });
    apns._reset();

    const reg2 = await call(admin, 'POST', '/api/oncall/me/app-push', { ...device(TOKEN2), label: 'iPhone 2' });
    chk('with an Apple key a phone registers', reg2.status === 201, JSON.stringify(reg2.j));
    apple.length = 0; relay.length = 0;
    const a5 = await raiseFor('direct delivery', 'first line\nsecond');
    chk('with a key the server talks to Apple itself — the relay is not used', apple.length === 1 && relay.length === 0, `${apple.length} apple, ${relay.length} relay`);
    const ap = apple[0] || { headers: {}, body: {} };
    chk('the request names the device in the path', ap.method === 'POST' && ap.path === `/3/device/${TOKEN2}`, `${ap.method} ${ap.path}`);
    chk('…with the app as topic, as a high-priority alert',
      ap.headers['apns-topic'] === 'de.hugolabs.opscat' && ap.headers['apns-push-type'] === 'alert' && ap.headers['apns-priority'] === '10', JSON.stringify(ap.headers));
    const exp = Number(ap.headers['apns-expiration']);
    chk('…that Apple may drop after an hour', exp > Date.now() / 1000 + 3000 && exp < Date.now() / 1000 + 3700, String(exp));
    chk('the payload shows what happened and which record', !!ap.body.aps && ap.body.aps.alert.title === 'direct delivery' && /^INC-\d+ · \w+ 91$/.test(ap.body.aps.alert.body), JSON.stringify(ap.body.aps));
    chk('…is time-sensitive, with a sound and the category the app\'s action hangs on',
      ap.body.aps['interruption-level'] === 'time-sensitive' && ap.body.aps.sound === 'default' && ap.body.aps.category === 'OPSCAT_ALERT', JSON.stringify(ap.body.aps));
    chk('…and carries the alert, the organization and the server for the tap',
      ap.body.alertId === a5.id && ap.body.orgId === DEFAULT_ORG_ID && ap.body.server === BASE, JSON.stringify(ap.body));

    const jwt = String(ap.headers.authorization || '').replace(/^bearer /, '');
    const [h, c, s] = jwt.split('.');
    const dec = (x) => { try { return JSON.parse(Buffer.from(x || '', 'base64url').toString('utf8')); } catch { return {}; } };
    chk('the provider token is ES256 with the key id', dec(h).alg === 'ES256' && dec(h).kid === 'KEYID12345', JSON.stringify(dec(h)));
    chk('…issued by the team, just now', dec(c).iss === 'TEAMID9876' && Math.abs(dec(c).iat - Date.now() / 1000) < 60, JSON.stringify(dec(c)));
    chk('…and its signature VERIFIES against the key (raw r||s, as JOSE wants)',
      !!s && crypto.verify('sha256', Buffer.from(`${h}.${c}`), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(s, 'base64url')));

    apple.length = 0;
    await call(admin, 'POST', `/api/oncall/me/methods/${reg2.j.id}/test`);
    chk('a second send REUSES the token (Apple refuses a new one per request)',
      apple.length === 1 && String(apple[0].headers.authorization).replace(/^bearer /, '') === jwt);

    appleScript = () => ({ status: 403, body: JSON.stringify({ reason: 'ExpiredProviderToken' }) });
    const a6 = await raiseFor('expired token', 'x');
    const log6 = (await notifsFor(a6.id)).filter((n) => n.channel === 'app');
    chk('Apple rejecting the token is a failed delivery with Apple\'s reason', log6.length === 1 && log6[0].ok === 0 && /apns 403: ExpiredProviderToken/.test(log6[0].error), JSON.stringify(log6));
    chk('…the phone stays registered', !!(await methodRow(reg2.j.id)));
    appleScript = () => ({ status: 200, body: '' });
    apple.length = 0;
    await new Promise((r) => setTimeout(r, 1100));   // a new `iat` second, so a re-mint is a different token
    await call(admin, 'POST', `/api/oncall/me/methods/${reg2.j.id}/test`);
    chk('…and the next send mints a NEW token instead of repeating the rejected one',
      apple.length === 1 && String(apple[0].headers.authorization).replace(/^bearer /, '') !== jwt);

    // The key as base64 of the PEM: the form that survives an env file.
    config.apns.key = Buffer.from(pem).toString('base64'); apns._reset(); apple.length = 0;
    const b64 = await call(admin, 'POST', `/api/oncall/me/methods/${reg2.j.id}/test`);
    chk('the key is accepted as base64 of the PEM too', b64.status === 200 && apple.length === 1, `${b64.status} ${JSON.stringify(b64.j)}`);
    config.apns.key = 'not a key at all'; apns._reset(); apple.length = 0;
    const junk = await call(admin, 'POST', `/api/oncall/me/methods/${reg2.j.id}/test`);
    chk('a key that is neither is an error that names the variable, and nothing is sent',
      junk.status !== 200 && apple.length === 0 && /OPSCAT_APNS_KEY/.test(JSON.stringify(junk.j)), `${junk.status} ${JSON.stringify(junk.j)}`);
    config.apns.key = pem; apns._reset();

    for (const [status, reason] of [[400, 'BadDeviceToken'], [410, 'Unregistered'], [400, 'DeviceTokenNotForTopic']]) {
      // eslint-disable-next-line no-await-in-loop
      const r = await call(admin, 'POST', '/api/oncall/me/app-push', device(TOKEN2));
      appleScript = () => ({ status, body: JSON.stringify({ reason }) });
      // eslint-disable-next-line no-await-in-loop
      await raiseFor(`gone ${reason}`, 'x');
      // eslint-disable-next-line no-await-in-loop
      chk(`Apple answering ${reason} retires the device`, !(await methodRow(r.j.id)));
    }
    appleScript = () => ({ status: 429, body: JSON.stringify({ reason: 'TooManyRequests' }) });
    const keep = await call(admin, 'POST', '/api/oncall/me/app-push', device(TOKEN2));
    await raiseFor('throttled', 'x');
    chk('Apple throttling us does NOT retire the device', !!(await methodRow(keep.j.id)));
    appleScript = () => ({ status: 200, body: '' });

    // ---- the relay endpoint --------------------------------------------------
    apple.length = 0;
    const note = { title: 'self-hosted alert', body: 'one line', alertId: 7, orgId: 'org-x', server: 'https://opscat.example.com' };
    const ok = await post('/v1/push/relay', { device: device(TOKEN), notification: { ...note, aps: { alert: 'INJECTED' }, extra: 'x' }, also: 'ignored' });
    chk('the relay forwards a self-hosted server\'s notification to Apple', ok.status === 200 && ok.j.ok === true && apple.length === 1, `${ok.status} ${JSON.stringify(ok.j)}`);
    const fwd = apple[0] || { body: {} };
    chk('…to the device the sender named', fwd.path === `/3/device/${TOKEN}`, fwd.path);
    chk('…with the sender\'s alert id, organization and server',
      fwd.body.alertId === 7 && fwd.body.orgId === 'org-x' && fwd.body.server === 'https://opscat.example.com', JSON.stringify(fwd.body));
    chk('…and ONLY the fields it names — a sender cannot write the Apple payload',
      JSON.stringify(Object.keys(fwd.body).sort()) === '["alertId","aps","orgId","server"]' && fwd.body.aps.alert.title === 'self-hosted alert' && !JSON.stringify(fwd.body).includes('INJECTED'),
      JSON.stringify(fwd.body));
    apple.length = 0;
    await post('/v1/push/relay', { device: device(TOKEN), notification: { title: 'T'.repeat(5000), body: 'B'.repeat(5000), alertId: '7; DROP', orgId: 'o'.repeat(500), server: 'javascript:alert(1)' } });
    const cut = (apple[0] || { body: { aps: { alert: {} } } }).body;
    chk('the relay bounds what a stranger sends: lengths capped, a non-integer alert id and a non-http server dropped',
      !!cut.aps.alert.title && cut.aps.alert.title.length === 200 && cut.aps.alert.body.length === 300
        && cut.alertId === null && cut.orgId.length === 64 && cut.server === null, JSON.stringify(cut).slice(0, 200));
    apple.length = 0;
    chk('a bad device is refused', (await post('/v1/push/relay', { device: device('nothex'), notification: note })).status === 400);
    chk('a notification without a title is refused', (await post('/v1/push/relay', { device: device(), notification: { body: 'x' } })).status === 400);
    chk('…and neither reached Apple', apple.length === 0);
    // Our own alerts never take the relay, so a relayed one that names THIS
    // server is somebody speaking in our name to a phone that is signed in here.
    const forged = await post('/v1/push/relay', { device: device(TOKEN),
      notification: { ...note, server: 'http://127.0.0.1:3175', alertId: 1, orgId: 'any' } });
    chk('a relayed notification that claims to come from THIS server is refused', forged.status === 400, `${forged.status}`);
    const forgedPath = await post('/v1/push/relay', { device: device(TOKEN),
      notification: { ...note, server: 'http://127.0.0.1:3175/some/path?x=1' } });
    chk('…however the address is spelled', forgedPath.status === 400, `${forgedPath.status}`);
    chk('…and nothing was sent to the phone', apple.length === 0, `${apple.length}`);
    appleScript = () => ({ status: 410, body: JSON.stringify({ reason: 'Unregistered' }) });
    const gone = await post('/v1/push/relay', { device: device(TOKEN), notification: note });
    chk('a retired device comes back as 410 gone, which is what the sender deletes on', gone.status === 410 && gone.j.gone === true, `${gone.status} ${JSON.stringify(gone.j)}`);
    appleScript = () => ({ status: 500, body: JSON.stringify({ reason: 'InternalServerError' }) });
    const bad = await post('/v1/push/relay', { device: device(TOKEN), notification: note });
    chk('Apple failing is a 502 with the reason — not "gone"', bad.status === 502 && /InternalServerError/.test(bad.j.error), `${bad.status} ${JSON.stringify(bad.j)}`);
    appleScript = () => ({ status: 200, body: '' });

    // No credential, so a ceiling per phone.
    apple.length = 0;
    const burst = [];
    for (let i = 0; i < 14; i++) burst.push(post('/v1/push/relay', { device: device('c0ffee11'.repeat(8)), notification: note }));
    const codes = (await Promise.all(burst)).map((r) => r.status);
    const refusedN = codes.filter((c2) => c2 === 429).length;
    chk('one phone cannot be flooded through the relay', refusedN >= 1 && codes.filter((c2) => c2 === 200).length <= 12, codes.join(','));
    chk('…and a refused request never reached Apple', apple.length === codes.filter((c2) => c2 === 200).length, `${apple.length} at apple vs ${codes.join(',')}`);

    const savedKey = config.apns.key;
    config.apns.key = null;
    const none = await post('/v1/push/relay', { device: device(), notification: note });
    chk('a server without a key has no relay endpoint at all (404, not 401)', none.status === 404, `status ${none.status}`);
    config.apns.key = savedKey;
    apns._reset();
  }

  appleSrv.close(); relaySrv.close();
  report();
}

main().catch(die);
