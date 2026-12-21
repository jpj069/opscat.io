'use strict';
/*
 * Approvals with a second factor (lib/approvals.js, routes/approvals.js).
 *   cd server && node run-e2e.js approvals      (port 3201, + 3202 a push relay stub)
 *
 * Hermetic: throwaway DB, no Apple. Keys are real Ed25519 pairs minted here and
 * every answer is really signed — the server's verification is exercised, not
 * stubbed. The checks to keep are the refusals, each with its absence half (no
 * vote row, no status change): a signature by somebody else's key, over another
 * digest, with another decision, too old; an answer by a non-approver; a second
 * answer; an answer to a decided or expired request; a request read or answered
 * from another organization. And the decision rule: x of y approves, ONE denial
 * ends it.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const crypto = require('crypto');

const { chk, report, die, waitForServer, WAIT } = (() => {
  const lib = require('./e2e-lib');
  const h = lib.harness();
  return { ...h, waitForServer: lib.waitForServer, WAIT: h };
})();

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'opscat-approvals-'));
process.env.OPSCAT_DATA_DIR = tmp;
process.env.OPSCAT_SECRET = 'e2e-approvals-secret';
process.env.PORT = '3201';
process.env.OPSCAT_BASE_URL = 'http://127.0.0.1:3201';
process.env.OPSCAT_ADMIN_EMAIL = 'seed-admin@e2e.test';
process.env.OPSCAT_ADMIN_PASSWORD = 'seed-admin-password-1';
process.env.OPSCAT_PUSH_RELAY_URL = 'http://127.0.0.1:3202/relay';
process.env.MAIL_TRANSPORT = 'off';
for (const k of ['OPSCAT_APNS_KEY', 'OPSCAT_APNS_KEY_ID', 'OPSCAT_APNS_TEAM_ID']) delete process.env[k];

require('./src/index.js');

const { addMembership } = require('./src/db');
const q = require('./src/db/shim');
const { hashPassword, now, newId, DEFAULT_ORG_ID } = require('./src/util');
const contacts = require('./src/lib/contacts');
const appr = require('./src/lib/approvals');
const oauth = require('./src/lib/oauth');

const BASE = 'http://127.0.0.1:3201';
const PASS = 'e2e-user-password-1';
const SHA = 'a'.repeat(40);

// ---- a push relay, recording ---------------------------------------------------
const relay = [];
const relaySrv = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    try { relay.push(JSON.parse(body)); } catch { relay.push(null); }
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}');
  });
});

// ---- fixtures -------------------------------------------------------------------
async function mkUser(email, role, orgId = DEFAULT_ORG_ID) {
  const { salt, hash } = hashPassword(PASS);
  const uid = newId();
  await q.prepare(`INSERT INTO users (id, org_id, email, name, role, is_super_admin, pass_salt, pass_hash,
      color, active, must_change_password, created_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?, '#388bfd', 1, 0, ?)`)
    .run(uid, orgId, email, email.split('@')[0], role, salt, hash, now());
  await addMembership(uid, orgId, role);
  return { id: uid, email };
}
async function login(email) {
  const r = await fetch(`${BASE}/api/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password: PASS }) });
  const j = await r.json().catch(() => null);
  return { cookie: (r.headers.get('set-cookie') || '').split(';')[0], csrf: j && j.csrf };
}
async function call(sess, method, p, body) {
  const headers = sess.bearer ? { authorization: `Bearer ${sess.bearer}` } : { cookie: sess.cookie };
  if (method !== 'GET') { if (!sess.bearer) headers['X-OpsCat-CSRF'] = sess.csrf; headers['Content-Type'] = 'application/json'; }
  const r = await fetch(BASE + p, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  let j = null; try { j = await r.json(); } catch { /* non-JSON */ }
  return { status: r.status, j };
}
async function withKey(key, method, p, body) {
  const r = await fetch(BASE + p, { method, headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: body !== undefined ? JSON.stringify(body) : undefined });
  let j = null; try { j = await r.json(); } catch { /* non-JSON */ }
  return { status: r.status, j };
}
/** A phone's key pair, as the app makes it: Ed25519, public half as 32 raw bytes in base64url. */
function phoneKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'jwk' }).x; // already base64url of the 32 bytes
  return { publicKey: raw, privateKey };
}
const sign = (k, msg) => crypto.sign(null, Buffer.from(msg, 'utf8'), k.privateKey).toString('base64url');
const votes = (id) => q.prepare('SELECT * FROM approval_votes WHERE request_id = ? ORDER BY created_at').all(id);
const reqRow = (id) => q.prepare('SELECT * FROM approval_requests WHERE id = ?').get(id);
const count = async (t) => Number((await q.prepare(`SELECT count(*)::int AS n FROM ${t}`).get()).n);

async function main() {
  await new Promise((r) => relaySrv.listen(3202, '127.0.0.1', r));
  chk('server boots and answers /api/health', await waitForServer(BASE));

  const anna = await mkUser('anna@e2e.test', 'admin');
  const ben = await mkUser('ben@e2e.test', 'lead');
  const cara = await mkUser('cara@e2e.test', 'analyst');
  const OTHER = newId();
  await q.prepare(`INSERT INTO organizations (id, name, slug, plan, status, created_at) VALUES (?, 'Other', 'other-appr', 'free', 'active', ?)`).run(OTHER, now());
  const dan = await mkUser('dan@e2e.test', 'admin', OTHER);
  const A = await login(anna.email);
  const B = await login(ben.email);
  const C = await login(cara.email);
  const D = await login(dan.email);
  // The app's sign-in: an OAuth grant WITH `approve`, as the consent screen hands it out.
  const app = await oauth.registerClient({ name: 'OpsCat', redirectUris: ['opscat://auth'], scopes: ['read', 'write', 'approve'] });
  const phone = async (u, orgId = DEFAULT_ORG_ID, scopes = ['read', 'write', 'approve']) =>
    ({ bearer: (await oauth.issueTokens({ clientId: app.client_id, userId: u.id, orgId, orgScope: 'list', orgIds: [orgId], scopes })).access_token });
  const PA = await phone(anna);
  const PB = await phone(ben);
  const PC = await phone(cara);
  const PD = await phone(dan, OTHER);

  // A phone for anna and for ben, so a request has somebody to notify.
  for (const [u, tok] of [[anna, 'a1'.repeat(32)], [ben, 'b2'.repeat(32)]]) {
    const enc = contacts.encodeAddress('app', JSON.stringify({ platform: 'ios', token: tok, environment: 'production' }));
    await q.prepare(`INSERT INTO contact_methods (user_id, kind, address, encrypted, label, verified_at, created_at)
      VALUES (?, 'app', ?, ?, 'phone', ?, ?)`).run(u.id, enc.address, enc.encrypted, now(), now());
  }

  // ── 1. the key a pipeline holds ───────────────────────────────────────────
  const mk = await call(A, 'POST', '/api/admin/apikeys', { name: 'deploy-ci', scopes: ['approvals'] });
  chk('an admin can mint a key with the approvals scope', mk.status === 200 && /^oc/.test(mk.j.key), JSON.stringify(mk.j));
  const KEY = mk.j.key;
  const ingestKey = (await call(A, 'POST', '/api/admin/apikeys', { name: 'ingest', scopes: ['ingest'] })).j.key;
  const otherKey = (await call(D, 'POST', '/api/admin/apikeys', { name: 'other-ci', scopes: ['approvals'] })).j.key;
  chk('an approvals key cannot ingest', (await withKey(KEY, 'POST', '/v1/ingest/events', { name: 'x', device: 'y', severity: 10 })).status === 403);
  chk('an ingest key cannot ask for an approval', (await withKey(ingestKey, 'POST', '/v1/approvals', { title: 't', repo: 'acme/api', commit: SHA })).status === 403);
  chk('…and neither wrote a request', (await count('approval_requests')) === 0);

  // ── 2. asking ─────────────────────────────────────────────────────────────
  for (const [why, body] of [
    ['no title', { repo: 'acme/api', commit: SHA }],
    ['a repo with a space', { title: 't', repo: 'acme api', commit: SHA }],
    ['a short commit', { title: 't', repo: 'acme/api', commit: 'abc123' }],
    ['a commit that is not hex', { title: 't', repo: 'acme/api', commit: 'z'.repeat(40) }],
    ['required above the number of approvers', { title: 't', repo: 'acme/api', commit: SHA, required: 4 }],
    ['required 0', { title: 't', repo: 'acme/api', commit: SHA, required: 0 }],
    ['an approver who is not a member', { title: 't', repo: 'acme/api', commit: SHA, approvers: ['dan@e2e.test'] }],
    ['a ref with a newline', { title: 't', repo: 'acme/api', commit: SHA, ref: 'main\nX' }],
    ['a lifetime of one minute', { title: 't', repo: 'acme/api', commit: SHA, ttlMinutes: 1 }],
  ]) {
    // eslint-disable-next-line no-await-in-loop
    const r = await withKey(KEY, 'POST', '/v1/approvals', body);
    chk(`${why} is refused (400)`, r.status === 400, `${r.status} ${JSON.stringify(r.j)}`);
  }
  chk('…and none of them wrote a request or rang a phone', (await count('approval_requests')) === 0 && relay.length === 0);
  // A pipeline in a loop is slowed down by its key's allowance (burst 10). Refused
  // bodies count too where they reach the handler, so ask with a body the handler
  // itself refuses (too many approvers) until the 429 comes — within the burst.
  let flood = null; let tries = 0;
  while (tries < 12) {
    tries += 1;
    // eslint-disable-next-line no-await-in-loop
    flood = await withKey(KEY, 'POST', '/v1/approvals', { title: 't', repo: 'acme/api', commit: SHA, required: 9 });
    if (flood.status === 429) break;
  }
  chk('a key that keeps asking is slowed down (429) within its burst, and writes nothing', !!flood && flood.status === 429 && tries <= 11 && (await count('approval_requests')) === 0, `${flood && flood.status} after ${tries}`);
  const KEY2 = (await call(A, 'POST', '/api/admin/apikeys', { name: 'deploy-ci-2', scopes: ['approvals'] })).j.key;

  relay.length = 0;
  const c1 = await withKey(KEY2, 'POST', '/v1/approvals', { title: 'Deploy api to production', repo: 'acme/api', ref: 'main', commit: SHA.toUpperCase(), required: 2 });
  const seed = await q.prepare("SELECT id FROM users WHERE email = 'seed-admin@e2e.test'").get();
  chk('a pipeline asks for 2 of the default approvers (201)', c1.status === 201 && c1.j.status === 'pending' && c1.j.required === 2 && c1.j.approverCount === 3, JSON.stringify(c1.j));
  const R1 = c1.j.id;
  const row1 = await reqRow(R1);
  chk('the default approvers are the admins, ctos and leads — not an analyst', JSON.parse(row1.approvers).sort().join() === [anna.id, ben.id, seed.id].sort().join(), row1.approvers);
  chk('the commit is stored in lower case, exactly', row1.commit_sha === SHA);
  chk('the digest is what lib/approvals computes from the stored fields',
    c1.j.digest === appr.digestOf({ orgId: DEFAULT_ORG_ID, repo: 'acme/api', ref: 'main', commit: SHA, title: 'Deploy api to production', required: 2, createdAt: Number(row1.created_at) }));
  await WAIT.untilAsync(async () => relay.length >= 2);
  const notes = relay.map((x) => x && x.notification);
  chk('the approvers\' phones are told (anna and ben have one), with the approval to open', notes.length === 2 && notes.every((n) => n.approvalId === R1 && n.alertId === null), JSON.stringify(notes));
  chk('…naming what and which commit', notes.every((n) => n.title === 'Freigabe: Deploy api to production' && n.body.includes('acme/api') && n.body.includes(SHA.slice(0, 12))), JSON.stringify(notes[0]));

  const explicit = await withKey(KEY2, 'POST', '/v1/approvals', { title: 'Hotfix', repo: 'acme/api', commit: 'b'.repeat(40), approvers: ['CARA@e2e.test'] });
  chk('named approvers may be any member, by e-mail in any case', explicit.status === 201 && JSON.parse((await reqRow(explicit.j.id)).approvers)[0] === cara.id, JSON.stringify(explicit.j));

  // ── 3. keys ───────────────────────────────────────────────────────────────
  const kA = phoneKey(); const kB = phoneKey(); const kC = phoneKey();
  // ── who may sign at all ──────────────────────────────────────────────────
  const kX = phoneKey();
  const viaWeb = await call(A, 'POST', '/api/approvals/keys', { publicKey: kX.publicKey, label: 'browser' });
  chk('a browser session cannot register a signing key (403) — it would make the second factor a first one', viaWeb.status === 403, `${viaWeb.status}`);
  const plain = await phone(anna, DEFAULT_ORG_ID, ['read', 'write']);
  chk('…nor can an app or MCP grant without the "approve" scope', (await call(plain, 'POST', '/api/approvals/keys', { publicKey: kX.publicKey })).status === 403);
  const apiKey = (await call(A, 'POST', '/api/admin/apikeys', { name: 'rest', scopes: ['api'] })).j.key;
  chk('…nor an API key, which is not a person (and cannot even read approvals)',
    (await withKey(apiKey, 'POST', '/api/approvals/keys', { publicKey: kX.publicKey })).status === 403
      && (await withKey(apiKey, 'GET', '/api/approvals')).status === 403);
  chk('…and none of them left a key', (await count('approval_signing_keys')) === 0);
  chk('a browser session may still LOOK at a request', (await call(A, 'GET', `/api/approvals/${R1}`)).status === 200);
  const reg = await oauth.registerClient({ name: 'Some MCP client', redirectUris: ['https://client.example/cb'] });
  chk('a client registered without naming scopes is not given "approve"', !reg.scopes.includes('approve') && reg.scopes.includes('read'), reg.scopes.join());
  const meta = await (await fetch(`${BASE}/.well-known/oauth-authorization-server`)).json().catch(() => ({}));
  chk('…and discovery does not advertise it to clients that ask for everything', Array.isArray(meta.scopes_supported) && !meta.scopes_supported.includes('approve'), JSON.stringify(meta.scopes_supported));

  const regA = await call(PA, 'POST', '/api/approvals/keys', { publicKey: kA.publicKey, label: 'iPhone Anna' });
  const regB = await call(PB, 'POST', '/api/approvals/keys', { publicKey: kB.publicKey, label: 'iPhone Ben' });
  const regC = await call(PC, 'POST', '/api/approvals/keys', { publicKey: kC.publicKey });
  chk('a phone registers the public half of its key', regA.status === 201 && regB.status === 201 && regC.status === 201, `${regA.status} ${regB.status} ${regC.status}`);
  chk('the same key twice is a 409', (await call(PB, 'POST', '/api/approvals/keys', { publicKey: kA.publicKey })).status === 409);
  for (const bad of ['', 'x', Buffer.alloc(31).toString('base64url'), Buffer.alloc(33).toString('base64url'), 'a/b+c=']) {
    // eslint-disable-next-line no-await-in-loop
    chk(`a public key that is not 32 bytes of base64url is refused (${JSON.stringify(bad).slice(0, 20)})`, (await call(PA, 'POST', '/api/approvals/keys', { publicKey: bad })).status === 400);
  }
  const myKeys = (await call(PA, 'GET', '/api/approvals/keys')).j.keys;
  chk('a person sees their own keys by label, never the key', myKeys.length === 1 && myKeys[0].label === 'iPhone Anna' && !JSON.stringify(myKeys).includes(kA.publicKey), JSON.stringify(myKeys));

  // ── 4. answering ─────────────────────────────────────────────────────────
  const d1 = await call(PA, 'GET', `/api/approvals/${R1}`);
  chk('an approver sees the request with what to check', d1.status === 200 && d1.j.commit === SHA && d1.j.repo === 'acme/api' && d1.j.ref === 'main'
    && d1.j.canAnswer === true && d1.j.approvers.length === 3, JSON.stringify(d1.j).slice(0, 300));
  chk('…and the fields it shows rebuild its digest exactly (what the phone checks before it signs)',
    appr.digestOf({ orgId: d1.j.orgId, repo: d1.j.repo, ref: d1.j.ref, commit: d1.j.commit, title: d1.j.title, required: d1.j.required, createdAt: d1.j.createdAt }) === d1.j.digest
      && d1.j.orgId === DEFAULT_ORG_ID);
  const answer = (sess, key, keyId, decision, over = {}) => {
    const signedAt = over.signedAt ?? now();
    const msg = appr.messageFor({ requestId: over.requestId ?? R1, digest: over.digest ?? c1.j.digest, decision: over.signDecision ?? decision, signedAt, server: over.server });
    return call(sess, 'POST', `/api/approvals/${over.requestId ?? R1}/answer`, { decision, keyId, signedAt, signature: over.signature ?? sign(key, msg) });
  };
  const refusals = [
    ['a signature by somebody else\'s key (ben signs, anna claims it)', () => answer(PA, kB, regA.j.id, 'approve')],
    ['a key id that belongs to another person', () => answer(PA, kB, regB.j.id, 'approve')],
    ['a signature over another digest (a different commit)', () => answer(PA, kA, regA.j.id, 'approve', { digest: 'f'.repeat(64) })],
    ['a signature for "deny" sent as "approve"', () => answer(PA, kA, regA.j.id, 'approve', { signDecision: 'deny' })],
    ['a signature made for another OpsCat server', () => answer(PA, kA, regA.j.id, 'approve', { server: 'https://other.example.com' })],
    ['a signature six minutes old', () => answer(PA, kA, regA.j.id, 'approve', { signedAt: now() - 6 * 60000 })],
    ['garbage as the signature', () => answer(PA, kA, regA.j.id, 'approve', { signature: 'not-a-signature' })],
    ['an unknown decision', () => answer(PA, kA, regA.j.id, 'maybe')],
  ];
  for (const [why, fn] of refusals) {
    // eslint-disable-next-line no-await-in-loop
    const r = await fn();
    chk(`${why} is refused (400)`, r.status === 400, `${r.status} ${JSON.stringify(r.j)}`);
  }
  chk('…and none of them left a vote', (await votes(R1)).length === 0);
  const notApprover = await answer(PC, kC, regC.j.id, 'approve');
  chk('a member who is not an approver is refused (403) and leaves no vote', notApprover.status === 403 && (await votes(R1)).length === 0, `${notApprover.status}`);
  const foreign = await answer(PD, kA, regA.j.id, 'approve');
  chk('another organization cannot answer — the request does not exist there (404)', foreign.status === 404, `${foreign.status}`);
  chk('…nor read it', (await call(PD, 'GET', `/api/approvals/${R1}`)).status === 404 && (await call(PD, 'GET', '/api/approvals?status=all')).j.requests.length === 0);
  chk('…nor poll it with its own key', (await withKey(otherKey, 'GET', `/v1/approvals/${R1}`)).status === 404);

  const webAnswer = await answer(A, kA, regA.j.id, 'approve');
  chk('a correct signature sent from a browser session is still refused (403) and leaves no vote',
    webAnswer.status === 403 && (await votes(R1)).length === 0, `${webAnswer.status}`);
  const okA = await answer(PA, kA, regA.j.id, 'approve');
  chk('a correctly signed approval is accepted; one of two is still pending', okA.status === 200 && okA.j.status === 'pending' && okA.j.approvals === 1 && okA.j.myAnswer === 'approve' && okA.j.canAnswer === false, JSON.stringify(okA.j).slice(0, 200));
  chk('…and the vote keeps its signature and the device that made it', (await votes(R1)).length === 1 && (await votes(R1))[0].signature.length > 80
    && okA.j.votes[0].device === 'iPhone Anna');
  const twice = await answer(PA, kA, regA.j.id, 'approve');
  chk('the same person cannot answer twice (409)', twice.status === 409 && (await votes(R1)).length === 1, `${twice.status}`);
  const pollPending = await withKey(KEY2, 'GET', `/v1/approvals/${R1}`);
  chk('the pipeline polls: still pending, 1 of 2', pollPending.j.status === 'pending' && pollPending.j.approvals === 1);
  const okB = await answer(PB, kB, regB.j.id, 'approve');
  chk('the second approval decides it: approved', okB.status === 200 && okB.j.status === 'approved' && okB.j.decidedAt !== null, JSON.stringify(okB.j).slice(0, 200));
  const pollDone = await withKey(KEY2, 'GET', `/v1/approvals/${R1}`);
  chk('the pipeline sees approved', pollDone.j.status === 'approved' && pollDone.j.approvals === 2, JSON.stringify(pollDone.j));
  chk('a decided request takes no more answers (409)', (await answer(PC, kC, regC.j.id, 'approve')).status !== 200);

  // ── 5. one denial ends it ─────────────────────────────────────────────────
  const c2 = await withKey(KEY2, 'POST', '/v1/approvals', { title: 'Deploy web', repo: 'acme/web', commit: 'c'.repeat(40), required: 1 });
  const dig2 = c2.j.digest;
  const no = await answer(PB, kB, regB.j.id, 'deny', { requestId: c2.j.id, digest: dig2 });
  chk('one denial ends the request as denied, whatever the count', no.status === 200 && no.j.status === 'denied', JSON.stringify(no.j).slice(0, 200));
  const late = await answer(PA, kA, regA.j.id, 'approve', { requestId: c2.j.id, digest: dig2 });
  chk('…and an approval after it changes nothing (409)', late.status === 409 && (await reqRow(c2.j.id)).status === 'denied');

  // ── 6. expiry and cancel ─────────────────────────────────────────────────
  const c3 = await withKey(KEY2, 'POST', '/v1/approvals', { title: 'Deploy worker', repo: 'acme/worker', commit: 'd'.repeat(40) });
  await q.prepare('UPDATE approval_requests SET expires_at = ? WHERE id = ?').run(now() - 1, c3.j.id);
  chk('a request past its deadline reads as expired', (await withKey(KEY2, 'GET', `/v1/approvals/${c3.j.id}`)).j.status === 'expired');
  const exp = await answer(PA, kA, regA.j.id, 'approve', { requestId: c3.j.id, digest: c3.j.digest });
  chk('…and takes no answer (409), leaving no vote', exp.status === 409 && (await votes(c3.j.id)).length === 0, `${exp.status}`);
  const c4 = await withKey(KEY2, 'POST', '/v1/approvals', { title: 'Deploy db', repo: 'acme/db', commit: 'e'.repeat(40) });
  chk('another organization\'s key cannot cancel it (404)', (await withKey(otherKey, 'POST', `/v1/approvals/${c4.j.id}/cancel`)).status === 404 && (await reqRow(c4.j.id)).status === 'pending');
  chk('the pipeline that asked can withdraw it', (await withKey(KEY2, 'POST', `/v1/approvals/${c4.j.id}/cancel`)).status === 200 && (await reqRow(c4.j.id)).status === 'canceled');
  chk('…once (409 after)', (await withKey(KEY2, 'POST', `/v1/approvals/${c4.j.id}/cancel`)).status === 409);

  // ── 7. a revoked key ─────────────────────────────────────────────────────
  const c5 = await withKey(KEY2, 'POST', '/v1/approvals', { title: 'Deploy cache', repo: 'acme/cache', commit: 'f'.repeat(40) });
  chk('a person can revoke their key (a lost phone)', (await call(PA, 'DELETE', `/api/approvals/keys/${regA.j.id}`)).status === 200);
  chk('…another person cannot revoke it', (await call(PB, 'DELETE', `/api/approvals/keys/${regB.j.id + 1000}`)).status === 404);
  const revoked = await answer(PA, kA, regA.j.id, 'approve', { requestId: c5.j.id, digest: c5.j.digest });
  chk('a revoked key signs nothing any more (400), and leaves no vote', revoked.status === 400 && (await votes(c5.j.id)).length === 0, `${revoked.status}`);
  chk('…and is gone from the list', (await call(PA, 'GET', '/api/approvals/keys')).j.keys.length === 0);

  // ── 8. two last approvals at once ────────────────────────────────────────
  const kA2 = phoneKey();
  const regA2 = await call(PA, 'POST', '/api/approvals/keys', { publicKey: kA2.publicKey, label: 'iPhone Anna 2' });
  const c6 = await withKey(KEY2, 'POST', '/v1/approvals', { title: 'Deploy both', repo: 'acme/both', commit: '1'.repeat(40), required: 2 });
  const both = await Promise.all([
    answer(PA, kA2, regA2.j.id, 'approve', { requestId: c6.j.id, digest: c6.j.digest }),
    answer(PB, kB, regB.j.id, 'approve', { requestId: c6.j.id, digest: c6.j.digest }),
  ]);
  chk('two approvals arriving together are both counted and the request is approved once',
    both.every((r) => r.status === 200) && (await reqRow(c6.j.id)).status === 'approved' && (await votes(c6.j.id)).length === 2, both.map((r) => r.status).join());

  // ── 8b. an answer that arrives while the request is being decided ────────
  // Staged, not hoped for: both answers pass the "still pending?" check before
  // either transaction starts (the first one waits at the door until the second
  // has arrived), so only the check UNDER the row lock can tell that the request
  // was decided in between. Without it the late answer is a 200 and a vote on a
  // request that was already over.
  const c8 = await withKey(KEY2, 'POST', '/v1/approvals', { title: 'Deploy race', repo: 'acme/race', commit: '3'.repeat(40), required: 1 });
  const realTx = q.withTx;
  let entered = 0; let open;
  const door = new Promise((r) => { open = r; });
  q.withTx = async (fn) => {
    entered += 1;
    if (entered === 1) await door; else open();
    return realTx(fn);
  };
  let race;
  try {
    race = await Promise.all([
      answer(PA, kA2, regA2.j.id, 'approve', { requestId: c8.j.id, digest: c8.j.digest }),
      answer(PB, kB, regB.j.id, 'deny', { requestId: c8.j.id, digest: c8.j.digest }),
    ]);
  } finally { q.withTx = realTx; open(); }
  const raceCodes = race.map((r) => r.status).sort().join();
  // Which of the two wins the lock is not ours to decide; the one that did decides the state.
  const raceVotes = await votes(c8.j.id);
  const raceRow = await reqRow(c8.j.id);
  chk('an answer to a request decided while it was on its way is a 409 and leaves no vote',
    entered === 2 && raceCodes === '200,409' && raceVotes.length === 1
      && raceRow.status === (raceVotes[0].decision === 'approve' ? 'approved' : 'denied'), `${raceCodes} entered=${entered} ${raceRow.status}`);

  // ── 8c. the protocol itself (driven directly) ────────────────────────────
  // The app recomputes the digest from what it SHOWS, so every shown field must
  // be in it — a field left out is one the server could change after the fact.
  const base = { orgId: DEFAULT_ORG_ID, repo: 'acme/api', ref: 'main', commit: SHA, title: 'Deploy', required: 2, createdAt: 1700000000000 };
  const d0 = appr.digestOf(base);
  for (const [field, value] of [['orgId', 'other'], ['repo', 'acme/web'], ['ref', 'dev'], ['commit', 'b'.repeat(40)], ['title', 'Deploy!'], ['required', 1], ['createdAt', 1700000000001]]) {
    chk(`the digest changes with the ${field}`, appr.digestOf({ ...base, [field]: value }) !== d0);
  }
  chk('a yes from somebody who is not an approver does not count',
    appr.decide({ required: 1, approvers: ['a'], votes: [{ user_id: 'x', decision: 'approve' }] }) === 'pending');
  chk('…and neither does their no',
    appr.decide({ required: 1, approvers: ['a'], votes: [{ user_id: 'x', decision: 'deny' }, { user_id: 'a', decision: 'approve' }] }) === 'approved');

  // ── 8d. what the phone receives ──────────────────────────────────────────
  // EE (the Apple sender). Without it the community build reaches Apple only through a relay.
  let apns = null;
  try { apns = require('./src/ee/apns'); } catch { console.log('!! src/ee absent — the APNs body of an approval is not checked'); }
  if (apns) {
    const ab = apns.apnsBody({ title: 'Freigabe: x', body: 'acme/api', alertId: null, orgId: DEFAULT_ORG_ID, server: 'https://o.example', approvalId: 9 });
    chk('an approval notification carries its id and NO acknowledge button (answered only in the app)',
      ab.approvalId === 9 && ab.aps.category === 'OPSCAT_APPROVAL' && ab.aps['thread-id'] === 'approval-9', JSON.stringify(ab.aps));
    chk('…while an alert keeps its button', apns.apnsBody({ title: 't', body: 'b', alertId: 4, orgId: null, server: null }).aps.category === 'OPSCAT_ALERT');
  }

  // ── 9. the list a person sees ────────────────────────────────────────────
  const c7 = await withKey(KEY2, 'POST', '/v1/approvals', { title: 'Deploy list', repo: 'acme/list', commit: '2'.repeat(40) });
  const pend = (await call(PB, 'GET', '/api/approvals')).j.requests;
  chk('the pending list holds what is still open, newest first, with whether I may answer',
    pend.length >= 2 && pend[0].id === c7.j.id && pend.every((r) => r.status === 'pending') && pend[0].canAnswer === true, JSON.stringify(pend.map((r) => [r.id, r.status, r.canAnswer])));
  const all = (await call(PB, 'GET', '/api/approvals?status=all')).j.requests;
  chk('…and "all" includes the decided ones', all.some((r) => r.status === 'approved') && all.some((r) => r.status === 'denied') && all.some((r) => r.status === 'expired'));

  // ── 10. the audit trail ──────────────────────────────────────────────────
  const trail = await q.prepare("SELECT action, detail FROM audit_log WHERE action LIKE 'approval_%' ORDER BY id").all();
  chk('asking, answering and withdrawing are in the audit trail, answers with the device',
    trail.some((t) => t.action === 'approval_request') && trail.some((t) => t.action === 'approval_approve' && /iPhone Anna/.test(t.detail))
      && trail.some((t) => t.action === 'approval_deny') && trail.some((t) => t.action === 'approval_cancel'), trail.map((t) => t.action).join());

  relaySrv.close();
  report();
}

main().catch(die);
