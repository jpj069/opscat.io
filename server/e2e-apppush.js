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

  // ---- 4b. the admin's view: who has the app, and a fire drill --------------
  // This section signs in AGAIN. The per-session API limiter is 300/minute with
  // a burst of 60, a harness runs in three seconds, and the ~50 calls below
  // spent the bucket the LATER sections need: on CI a registration further down
  // answered 429 and an old, unrelated check went red ("Apple throttling us
  // does NOT retire the device") — indistinguishable from a broken route.
  const drillAdmin = await login(anna.email);
  // A contact method belongs to a PERSON, so until this existed nobody but its
  // owner could see whether a phone was connected. The checks to keep are the
  // ones about what does NOT happen: no token in the list, nothing sent for a
  // refusal, nothing reachable across organizations, and no alert raised.
  const OTHER = newId();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
    VALUES (?, 'Other Org', 'other-org-apppush', 'enterprise', 'active', ?)`).run(OTHER, now());
  const zoe = { id: newId(), email: 'zoe@other.test' };
  {
    const { salt, hash } = hashPassword(PASS);
    await q.prepare(`INSERT INTO users (id, org_id, email, name, role, is_super_admin, pass_salt, pass_hash,
        color, active, must_change_password, created_at)
      VALUES (?, ?, ?, 'zoe', 'admin', 0, ?, ?, '#388bfd', 1, 0, ?)`).run(zoe.id, OTHER, zoe.email, salt, hash, now());
    await addMembership(zoe.id, OTHER, 'admin');
    const enc = contacts.encodeAddress('app', JSON.stringify(device('f00dface'.repeat(8))));
    await q.prepare(`INSERT INTO contact_methods (user_id, kind, address, encrypted, label, verified_at, created_at)
      VALUES (?, 'app', ?, ?, 'Zoes Phone', ?, ?)`).run(zoe.id, enc.address, enc.encrypted, now(), now());
  }
  const alertCount = async () => Number((await q.prepare('SELECT COUNT(*) AS c FROM alerts').get()).c);
  const drillAudits = async () => q.prepare("SELECT * FROM audit_log WHERE action = 'fire_drill' ORDER BY id").all();

  const devs = await call(drillAdmin, 'GET', '/api/oncall/app-devices');
  const annaRow = devs.j && devs.j.members && devs.j.members.find((m) => m.userId === anna.id);
  const benRow = devs.j && devs.j.members && devs.j.members.find((m) => m.userId === ben.id);
  chk('an admin sees who has the app connected', devs.status === 200 && devs.j.available === true
    && !!annaRow && annaRow.devices.length === 1 && annaRow.devices[0].label === 'iPhone von Anna'
    && annaRow.devices[0].platform === 'ios' && annaRow.devices[0].id === reg.j.id, JSON.stringify(devs.j));
  chk('…and who has NOT: a member without a phone is listed with none', !!benRow && benRow.devices.length === 0, JSON.stringify(benRow));
  chk('…the device token appears nowhere in it', !JSON.stringify(devs.j).includes(TOKEN));
  chk('…and nobody from another organization does either',
    !!devs.j.members && !devs.j.members.some((m) => m.userId === zoe.id) && !JSON.stringify(devs.j).includes('Zoes Phone'));
  chk('someone below admin does not get the list', (await call(junior, 'GET', '/api/oncall/app-devices')).status === 403);

  // A FIRE DRILL: a real alert to named people. The claims are that it is real
  // (it rings, appears in the list, is acknowledged like any other and the time
  // is measured), that it can never be mistaken for the real thing, and that a
  // rehearsal leaves no trace where real load is counted.
  // Migration 049 on a database that predates it. A fresh database gets the
  // table and the wider CHECK from schema.sql, so no harness would otherwise
  // run the file production runs: put the OLD world back and drive it by hand.
  await q.exec(`DROP TABLE fire_drills;
    ALTER TABLE alerts DROP CONSTRAINT alerts_subject_kind_check;
    ALTER TABLE alerts ADD CONSTRAINT alerts_subject_kind_check CHECK (subject_kind IN ('case','incident'));`);
  const tryDrillAlert = async () => {
    try {
      await q.withTx(async () => {
        await q.prepare(`INSERT INTO alerts (org_id, subject_kind, subject_id, urgency, source, created_at)
          VALUES (?, 'drill', 1, 'high', 'probe', ?)`).run(DEFAULT_ORG_ID, now());
        throw new Error('rollback');
      });
    } catch (e) { return e.message === 'rollback'; }
    return false;
  };
  chk('before migration 049 an alert cannot hang on a drill (the fixture really is the old world)', (await tryDrillAlert()) === false);
  const m049 = fs.readFileSync(path.join(__dirname, 'src/migrations/049-fire-drills.sql'), 'utf8');
  await q.exec(m049);
  chk('migration 049 teaches an existing database the drill', (await tryDrillAlert()) === true
    && (await q.prepare("SELECT to_regclass('fire_drills') AS t").get()).t === 'fire_drills');
  await q.exec(m049);
  chk('…and applies a second time without error', (await tryDrillAlert()) === true);

  const drillRows = async () => q.prepare('SELECT * FROM fire_drills ORDER BY id').all();
  relay.length = 0;
  const alertsBefore = await alertCount();
  const refusedDrill = await call(junior, 'POST', '/api/oncall/drills', { userIds: [anna.id] });
  chk('someone below admin cannot start a drill', refusedDrill.status === 403, String(refusedDrill.status));
  chk('…nor see the results', (await call(junior, 'GET', '/api/oncall/drills')).status === 403);
  for (const [why, body, want] of [
    ['a drill for nobody', { userIds: [] }, 400],
    ['a drill with no list at all', { title: 'x' }, 400],
    ['a person from another organization', { userIds: [zoe.id] }, 404],
    ['an id that is nobody', { userIds: [newId()] }, 404],
    ['one stranger among real members', { userIds: [anna.id, zoe.id] }, 404],
  ]) {
    // eslint-disable-next-line no-await-in-loop
    const r = await call(drillAdmin, 'POST', '/api/oncall/drills', body);
    chk(`${why} is refused (${want})`, r.status === want, `status ${r.status} ${JSON.stringify(r.j)}`);
  }
  chk('…and none of those refusals rang a phone, raised an alert, or left a drill or an audit row',
    relay.length === 0 && (await alertCount()) === alertsBefore && (await drillRows()).length === 0 && (await drillAudits()).length === 0,
    `${relay.length} sent, ${(await alertCount()) - alertsBefore} alerts, ${(await drillRows()).length} drills`);

  const t0 = Date.now();
  const drill = await call(drillAdmin, 'POST', '/api/oncall/drills',
    { userIds: [anna.id, ben.id, anna.id], title: '  Nachtübung\nBcc: x ', message: 'Bitte bestätigen' });
  chk('a drill starts', drill.status === 201 && Number.isInteger(drill.j.id) && drill.j.results.length === 2, `${drill.status} ${JSON.stringify(drill.j)}`);
  const forAnna = drill.j.results.find((r) => r.userId === anna.id);
  const forBen = drill.j.results.find((r) => r.userId === ben.id);
  chk('…with ONE alert per person, so each answer has its own clock — and a name given twice rings once',
    !!forAnna && !!forBen && forAnna.alertId !== forBen.alertId && (await alertCount()) === alertsBefore + 2, JSON.stringify(drill.j.results));
  chk('…Anna is reached on her phone', forAnna.delivered === 'app' && relay.length === 1, `${forAnna.delivered} ${relay.length}`);
  chk('…Ben, who has no phone, through the fallback every member has (the account e-mail) — a drill uses the real plan',
    forBen.delivered === 'email' || forBen.delivered === null, String(forBen.delivered));
  const dSent = relay[0] && relay[0].body;
  chk('the phone is told it is a drill, in the title', !!dSent && dSent.notification.title === 'Fire drill: Nachtübung Bcc: x', JSON.stringify(dSent && dSent.notification));
  chk('…and a tap opens THAT alert', !!dSent && dSent.notification.alertId === forAnna.alertId && dSent.notification.orgId === DEFAULT_ORG_ID);
  chk('…never reading as critical', !!dSent && /High 60/.test(dSent.notification.body) && /DRILL-/.test(dSent.notification.body), dSent && dSent.notification.body);

  // With a REAL drill and a REAL ladder: the only thing left to refuse it is the
  // route's own rule. (Against ids that do not exist it is refused for the wrong
  // reason, and the check passes with the rule deleted — measured.)
  const ladder = await call(drillAdmin, 'POST', '/api/oncall/policies', { name: 'Drill ladder', repeatN: 0, steps: [{ timeoutM: 5, targets: [{ kind: 'user', refId: ben.id }] }] });
  const countBeforeRaw = await alertCount();
  const rawRaise = await call(drillAdmin, 'POST', '/api/oncall/alerts', { subjectKind: 'drill', subjectId: drill.j.id, policyId: ladder.j.id, urgency: 'high' });
  chk('a drill cannot be given an escalation ladder through the ordinary alert route',
    Number.isInteger(ladder.j.id) && rawRaise.status === 400 && (await alertCount()) === countBeforeRaw, `${rawRaise.status} ${JSON.stringify(rawRaise.j)}`);

  const liveA = (await call(drillAdmin, 'GET', '/api/oncall/alerts?status=live')).j;
  const mineLive = liveA.find((a) => a.id === forAnna.alertId);
  chk('the drill is in the live alert list like any alert', !!mineLive && mineLive.status === 'active' && mineLive.subjectKind === 'drill'
    && mineLive.subjectTitle === 'Fire drill: Nachtübung Bcc: x' && mineLive.subjectLabel === `DRILL-${drill.j.id}`, JSON.stringify(mineLive));
  const detailA = (await call(drillAdmin, 'GET', `/api/oncall/alerts/${forAnna.alertId}`)).j;
  chk('…its detail names who was rung', !!detailA.attempts && detailA.attempts.length === 1 && detailA.attempts[0].user.id === anna.id, JSON.stringify(detailA.attempts));
  const cancelOne = await call(junior, 'POST', `/api/oncall/alerts/${forBen.alertId}/cancel`);
  chk('one participant cannot cancel the drill for everybody', cancelOne.status === 400
    && (await call(drillAdmin, 'GET', `/api/oncall/alerts/${forAnna.alertId}`)).j.status === 'active', String(cancelOne.status));

  const before = (await call(drillAdmin, 'GET', '/api/oncall/drills')).j;
  const rowA0 = before[0] && before[0].people.find((x) => x.userId === anna.id);
  chk('the results name the drill, who started it and each person', before.length === 1 && before[0].id === drill.j.id
    && before[0].title === 'Nachtübung Bcc: x' && before[0].createdBy.id === anna.id && before[0].people.length === 2, JSON.stringify(before));
  chk('…an unanswered alert has NO time — not zero', !!rowA0 && rowA0.status === 'active' && rowA0.ackSeconds === null && rowA0.ackedAt === null && rowA0.channel === 'app', JSON.stringify(rowA0));

  const ackA = await call(drillAdmin, 'POST', `/api/oncall/alerts/${forAnna.alertId}/ack`);
  chk('a drill is acknowledged the way any alert is', ackA.status === 200, `${ackA.status} ${JSON.stringify(ackA.j)}`);
  chk('…once', (await call(drillAdmin, 'POST', `/api/oncall/alerts/${forAnna.alertId}/ack`)).status === 409);
  const after = (await call(drillAdmin, 'GET', '/api/oncall/drills')).j;
  const rowA = after[0].people.find((x) => x.userId === anna.id);
  const rowB = after[0].people.find((x) => x.userId === ben.id);
  chk('the time to acknowledge is measured per person', rowA.status === 'resolved' && Number.isInteger(rowA.ackSeconds)
    && rowA.ackSeconds >= 0 && rowA.ackSeconds <= Math.ceil((Date.now() - t0) / 1000) + 1 && rowA.ackedAt >= t0, JSON.stringify(rowA));
  chk('…and the other person\'s alert keeps ringing', rowB.status === 'active' && rowB.ackSeconds === null, JSON.stringify(rowB));
  chk('an acknowledged drill leaves the live list — it has no subject that would ever close it',
    !(await call(drillAdmin, 'GET', '/api/oncall/alerts?status=live')).j.some((a) => a.id === forAnna.alertId));

  const endJ = await call(junior, 'POST', `/api/oncall/drills/${drill.j.id}/end`);
  chk('only an admin ends a drill', endJ.status === 403);
  const end1 = await call(drillAdmin, 'POST', `/api/oncall/drills/${drill.j.id}/end`);
  const ended = (await call(drillAdmin, 'GET', '/api/oncall/drills')).j[0];
  chk('ending a drill stops asking whoever has not answered', end1.status === 200 && Number.isInteger(ended.endedAt)
    && ended.people.find((x) => x.userId === ben.id).status === 'canceled', JSON.stringify(ended.people));
  chk('…and keeps the answer that was given', ended.people.find((x) => x.userId === anna.id).ackSeconds === rowA.ackSeconds);
  chk('…once', (await call(drillAdmin, 'POST', `/api/oncall/drills/${drill.j.id}/end`)).status === 409);
  chk('…and an unknown drill is a 404', (await call(drillAdmin, 'POST', '/api/oncall/drills/999999/end')).status === 404);

  // An unanswered drill ends by itself: it has no ladder to run out of.
  const lone = await call(drillAdmin, 'POST', '/api/oncall/drills', { userIds: [anna.id] });
  const chainMod = require('./src/engine/alert-chain');
  await chainMod.sweep(Date.now() + chainMod.DRILL_TTL_MS - 60000);
  chk('a drill still rings shortly before the hour is up', (await call(drillAdmin, 'GET', `/api/oncall/alerts/${lone.j.results[0].alertId}`)).j.status === 'active');
  await chainMod.sweep(Date.now() + chainMod.DRILL_TTL_MS + 60000);
  const expired = (await call(drillAdmin, 'GET', '/api/oncall/drills')).j.find((d) => d.id === lone.j.id).people[0];
  chk('…and ends unanswered after it, with no time recorded', expired.status === 'exhausted' && expired.ackSeconds === null, JSON.stringify(expired));

  // A rehearsal is not load: the on-call analytics must not count it.
  const an = (await call(drillAdmin, 'GET', '/api/oncall/analytics?days=7')).j;
  chk('drills are not counted in the on-call analytics', !!an && !!an.escalation && an.escalation.raised === alertsBefore,
    JSON.stringify(an && an.escalation));
  const dAud = await drillAudits();
  chk('the audit trail names who started each drill and how many were reached', dAud.length === 2 && dAud[0].user_id === anna.id
    && dAud[0].detail.includes(`drill=${drill.j.id}`) && dAud[0].detail.includes('people=2') && !dAud[0].detail.includes('Nachtübung'), JSON.stringify(dAud.map((x) => x.detail)));
  chk('another organization sees none of it', (await q.prepare('SELECT COUNT(*) AS c FROM fire_drills WHERE org_id = ?').get(OTHER)).c === 0);

  // A server that can ring no phone still runs the drill — and says per person that nothing arrived.
  noTransport();
  const deaf = await call(drillAdmin, 'POST', '/api/oncall/drills', { userIds: [anna.id] });
  const deafRow = (await call(drillAdmin, 'GET', '/api/oncall/drills')).j.find((d) => d.id === deaf.j.id).people[0];
  chk('a phone that could not be rung is said so, with the reason', deaf.status === 201 && deaf.j.results[0].delivered === null
    && deafRow.channel === null && typeof deafRow.error === 'string' && deafRow.error.length > 0, JSON.stringify(deafRow));
  await call(drillAdmin, 'POST', `/api/oncall/drills/${deaf.j.id}/end`);
  chk('…and the list says the server cannot ring', (await call(drillAdmin, 'GET', '/api/oncall/app-devices')).j.available === false);
  config.pushRelayUrl = RELAY;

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

  // ---- 4c. widget refresh: a silent "look again" (lib/widget-refresh.js) -----
  {
    const wr = require('./src/lib/widget-refresh');
    wr._reset();
    const addPhone = async (uid, token) => {
      const enc = contacts.encodeAddress('app', JSON.stringify(device(token)));
      return q.prepare(`INSERT INTO contact_methods (user_id, kind, address, encrypted, label, verified_at, created_at)
        VALUES (?, 'app', ?, ?, 'p', ?, ?)`).insert(uid, enc.address, enc.encrypted, now(), now());
    };
    const OTHER_ORG = newId();
    await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at)
      VALUES (?, 'Widget Other', 'widget-other', 'free', 'active', ?)`).run(OTHER_ORG, now());
    const carl = await mkUser('carl-widgets@e2e.test', 'analyst');
    const dora = await mkUser('dora-widgets@e2e.test', 'analyst');
    const outsider = newId();
    await q.prepare(`INSERT INTO users (id, org_id, email, name, role, is_super_admin, pass_salt, pass_hash,
        color, active, must_change_password, created_at) VALUES (?, ?, 'out-widgets@e2e.test', 'out', 'analyst', 0, '', '', '#388bfd', 1, 0, ?)`)
      .run(outsider, OTHER_ORG, now());
    await addMembership(outsider, OTHER_ORG, 'analyst');
    await addPhone(carl.id, 'c0c0c0c0'.repeat(8));
    await addPhone(dora.id, 'd0d0d0d0'.repeat(8));
    await addPhone(outsider, 'e0e0e0e0'.repeat(8));
    await q.prepare('UPDATE users SET active = 0 WHERE id = ?').run(dora.id);

    const T0 = 1_900_000_000_000;
    config.pushRelayUrl = RELAY;
    // The clock is driven, so it runs on an organization NOTHING else touches: the
    // sections above leave work in flight in DEFAULT_ORG, and one late event there
    // pokes with the real clock between two awaits. That was a red CI run.
    const QUIET = newId();
    const due1 = wr.poke(QUIET, T0);
    chk('a change is not pushed at once: it waits to collect the rest of the burst', due1 === T0 + wr.SETTLE_MS, `${due1 - T0}`);
    chk('…a second change in the burst rides along (same moment, no second push)', wr.poke(QUIET, T0 + 5000) === due1);
    await wr.flush(QUIET, due1);
    const due2 = wr.poke(QUIET, due1 + 60000);
    chk('after a push the organization waits its minimum gap before the next one', due2 === due1 + wr.MIN_GAP, `${due2 - due1}`);
    relay.length = 0;
    const n = await wr.flush(DEFAULT_ORG_ID, due1);
    await WAIT.untilAsync(async () => relay.length >= n);
    const tokens = relay.map((r) => r.body && r.body.device && r.body.device.token);
    chk('the flush reaches the phones of active members of the organization', tokens.includes('c0c0c0c0'.repeat(8)), tokens.join(' '));
    chk('…not a deactivated member', !tokens.includes('d0d0d0d0'.repeat(8)));
    chk('…and not the member of another organization', !tokens.includes('e0e0e0e0'.repeat(8)));
    const rn = relay.find((r) => r.body && r.body.device.token === 'c0c0c0c0'.repeat(8));
    chk('a refresh carries nothing to read: kind, organization and server only',
      !!rn && JSON.stringify(Object.keys(rn.body.notification).sort()) === '["kind","orgId","server"]'
        && rn.body.notification.kind === 'refresh' && rn.body.notification.orgId === DEFAULT_ORG_ID, JSON.stringify(rn && rn.body.notification));
    wr._reset();
    chk('another organization has its own clock', wr.poke(OTHER_ORG, T0) === T0 + wr.SETTLE_MS);
    wr._reset();
    noTransport();
    chk('a server that cannot ring a phone schedules nothing', wr.poke(DEFAULT_ORG_ID, T0) === null && wr._state.size === 0);
    config.pushRelayUrl = RELAY;
    wr.onEvent({ org_id: DEFAULT_ORG_ID, severity: wr.SEVERITY_MIN - 1 });
    chk('a quiet event wakes no phone', !wr._state.has(DEFAULT_ORG_ID));
    wr.onEvent({ org_id: DEFAULT_ORG_ID, severity: wr.SEVERITY_MIN });
    chk('a loud event does', !!wr._state.get(DEFAULT_ORG_ID) && wr._state.get(DEFAULT_ORG_ID).due !== null);
    wr._reset();
    // The incident first: declaring one is itself a loud event, so the state is
    // cleared AFTER it — otherwise the raise below would be credited with its poke.
    const wInc = await mkIncident('widget refresh');
    wr._reset();
    const fired = (await call(admin, 'POST', '/api/oncall/alerts', { subjectKind: 'incident', subjectId: wInc.id, policyId: policy.j.id, urgency: 'high', message: 'x' })).j;
    chk('raising an alert schedules a refresh', !!fired && Number.isInteger(fired.id) && !!wr._state.get(DEFAULT_ORG_ID) && wr._state.get(DEFAULT_ORG_ID).due !== null, JSON.stringify(fired));
    if (fired && fired.id) await waitRow(fired.id);
    wr._reset();
    if (fired && fired.id) {
      await require('./src/engine/alert-chain').ack(DEFAULT_ORG_ID, fired.id, anna.id);
      chk('acknowledging one does too', !!wr._state.get(DEFAULT_ORG_ID) && wr._state.get(DEFAULT_ORG_ID).due !== null);
    }
    wr._reset();
    await q.prepare("DELETE FROM contact_methods WHERE label = 'p'").run();
  }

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

    // A silent refresh, sent by us directly: wakes the app, shows nothing.
    apple.length = 0;
    await appPush.refresh(device(TOKEN), { orgId: DEFAULT_ORG_ID });
    const rf = apple[0] || { headers: {}, body: {} };
    chk('a refresh goes to Apple as a BACKGROUND push at priority 5 (Apple refuses 10 for content-available)',
      rf.headers['apns-push-type'] === 'background' && rf.headers['apns-priority'] === '5', JSON.stringify(rf.headers));
    const rfExp = Number(rf.headers['apns-expiration']) - Math.floor(Date.now() / 1000);
    chk('…expiring in about fifteen minutes (numbers move on)', rfExp > 800 && rfExp <= 900, `${rfExp}`);
    chk('…with content-available and no alert, no sound, no badge',
      !!rf.body.aps && rf.body.aps['content-available'] === 1 && JSON.stringify(Object.keys(rf.body.aps)) === '["content-available"]', JSON.stringify(rf.body));
    chk('…and nothing to read: kind, organization and server only',
      JSON.stringify(Object.keys(rf.body).sort()) === '["aps","kind","orgId","server"]' && rf.body.kind === 'refresh' && rf.body.orgId === DEFAULT_ORG_ID, JSON.stringify(rf.body));
    // …and relayed for a self-hosted server.
    apple.length = 0;
    const rr = await post('/v1/push/relay', { device: device(TOKEN), notification: { kind: 'refresh', orgId: 'org-y', server: 'https://opscat.example.com',
      title: 'SMUGGLED', body: 'SMUGGLED', alertId: 9, aps: { alert: 'SMUGGLED', sound: 'default' } } });
    const rrb = (apple[0] || { body: {}, headers: {} });
    chk('the relay forwards a refresh without a title', rr.status === 200 && apple.length === 1, `${rr.status} ${JSON.stringify(rr.j)}`);
    chk('…silently: a sender cannot smuggle a banner, a sound or text through the silent kind',
      rrb.headers['apns-push-type'] === 'background' && !JSON.stringify(rrb.body).includes('SMUGGLED') && JSON.stringify(Object.keys(rrb.body.aps || {})) === '["content-available"]'
        && JSON.stringify(Object.keys(rrb.body).sort()) === '["aps","kind","orgId","server"]', JSON.stringify(rrb.body));
    chk('a refresh that names THIS server is refused like any relayed notification',
      (await post('/v1/push/relay', { device: device(TOKEN), notification: { kind: 'refresh', orgId: 'x', server: 'http://127.0.0.1:3175' } })).status === 400);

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
